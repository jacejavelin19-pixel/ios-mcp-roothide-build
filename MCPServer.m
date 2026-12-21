#import "MCPServer.h"
#import "HIDManager.h"
#import "ScreenManager.h"
#import "ClipboardManager.h"
#import "AppManager.h"
#import "AccessibilityManager.h"
#import "MCPProcessUtil.h"
#import "TextInputManager.h"
#import "FileSystemManager.h"
#import "PlistPatchManager.h"
#import "MemoryManager.h"
#import "MCPMachOUtil.h"
#import "EntitlementManager.h"
#import "DylibInjectManager.h"
#import "ClassDumpManager.h"
#import "KeychainManager.h"
#import "SSLKillSwitchManager.h"
#import "CrashSymbolicateManager.h"
#import "NetworkCaptureManager.h"
#import "IL2CPPManager.h"
#import "FridaManager.h"
#import "MCPEngineManager.h"
#import "AppStoreManager.h"
#import "BinaryInspector.h"
#import "PersonaManager.h"
#import "ScreenStreamer.h"
#import "SystemCapabilitiesManager.h"
#import "SQLiteQueryManager.h"
#import "LogManager.h"
#import "OCRManager.h"
#import "MCPOCRRequestContext.h"
#import "MCPLogger.h"
#import "IOSMCPPreferences.h"
#import "src/server/MCPHTTPConnection.h"
#import "src/server/MCPEventBus.h"
#import "src/server/MCPToolRegistry.h"
#import "src/appstore/MCPAppStoreHybrid.h"
#import "src/vision/MCPAlertWatcher.h"
#import "src/vision/MCPObserveEngine.h"
#import "src/vision/MCPActionEngine.h"
#import "src/state/MCPNotificationWatcher.h"
#import "src/state/MCPAppSnapshot.h"
#import <UIKit/UIKit.h>
#import <sys/socket.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#import <netdb.h>
#import <net/if.h>
#import <unistd.h>

#import <fcntl.h>
#import <errno.h>
#import <string.h>
#import <math.h>
#import <stdlib.h>
#import <sys/utsname.h>
#import <sys/statvfs.h>
#import <sys/stat.h>
#import <sys/wait.h>
#import <poll.h>
#import <mach/mach.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>

#define MCP_PROTOCOL_VERSION_LATEST @"2025-11-25"
#define MCP_PROTOCOL_VERSION_LEGACY @"2025-03-26"
#define MCP_SERVER_NAME             @"ios-mcp"
#define MCP_SERVER_VERSION          @"3.0.0"
static NSString *const kMCPServerVersion = @"3.0.0";
#define HTTP_BUF_SIZE        (1024 * 1024)
#define MCP_MAX_CHUNK_LINE   (8 * 1024)
#define MCP_UPLOAD_DIR       @"/var/mobile/Library/Caches/ios-mcp-uploads"
#define MCP_MAX_UPLOAD_BYTES (500LL * 1024LL * 1024LL)
#define MCP_UPLOAD_CHUNK     (64 * 1024)
#define MCP_CLIENT_READ_TIMEOUT_SECONDS 10
#define MCP_CLIENT_SEND_TIMEOUT_SECONDS 3
#define MCP_DOWNLOAD_SEND_TIMEOUT_SECONDS 15
#define MCP_MAX_ACCEPTS_PER_EVENT 32
#define MCP_MAX_ACTIVE_CLIENTS 64
#define MCP_ACCEPT_RESOURCE_BACKOFF_MS 250
#define MCP_LARGE_WRITE_THRESHOLD (64 * 1024)
#define MCP_MAX_CONCURRENT_LARGE_RESPONSES 16
#define MCP_START_RETRY_INITIAL_MS 250
#define MCP_START_RETRY_MAX_MS 5000
#define MCP_START_RETRY_MAX_ATTEMPTS 8
#define MCP_LOG(fmt, ...) do { \
    if ([MCPLogger isDebugLoggingEnabled]) { \
        NSString *message = [NSString stringWithFormat:(fmt), ##__VA_ARGS__]; \
        NSLog(@"[witchan][ios-mcp] %@", message); \
        [MCPLogger logMessage:message]; \
    } \
} while (0)

static BOOL MCPSetCloseOnExec(int fd) {
    if (fd < 0) {
        errno = EBADF;
        return NO;
    }
    int flags = fcntl(fd, F_GETFD, 0);
    if (flags < 0) return NO;
    return fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0;
}

static BOOL MCPConfigureAcceptedSocket(int fd) {
    if (!MCPSetCloseOnExec(fd)) return NO;

    // Request sockets use blocking reads with explicit timeouts. Clear
    // O_NONBLOCK in case this platform inherited it from the listener.
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return NO;
    if ((flags & O_NONBLOCK) && fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) < 0) {
        return NO;
    }

    struct timeval readTimeout = {
        .tv_sec = MCP_CLIENT_READ_TIMEOUT_SECONDS,
        .tv_usec = 0
    };
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &readTimeout, sizeof(readTimeout)) < 0) {
        return NO;
    }

    int noSigPipe = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, sizeof(noSigPipe)) < 0) {
        MCP_LOG(@"Failed to set SO_NOSIGPIPE on client socket %d: %s", fd, strerror(errno));
    }

    struct timeval sendTimeout = {
        .tv_sec = MCP_CLIENT_SEND_TIMEOUT_SECONDS,
        .tv_usec = 0
    };
    if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &sendTimeout, sizeof(sendTimeout)) < 0) {
        MCP_LOG(@"Failed to set SO_SNDTIMEO on client socket %d: %s", fd, strerror(errno));
    }
    return YES;
}

static void MCPRejectOverloadedSocket(int fd) {
    if (fd < 0) return;

    static const char response[] =
        "HTTP/1.1 503 Service Unavailable\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: 26\r\n"
        "Retry-After: 1\r\n"
        "Connection: close\r\n"
        "\r\n"
        "{\"error\":\"Server is busy\"}";
    send(fd, response, sizeof(response) - 1, MSG_DONTWAIT | MSG_NOSIGNAL);
}

static BOOL MCPNumberFromArgs(NSDictionary *args, NSString *key, double defaultValue, BOOL required, double *outValue, NSString **outError) {
    id value = args[key];
    if (!value || value == [NSNull null]) {
        if (required) {
            if (outError) *outError = [NSString stringWithFormat:@"Missing required parameter: %@", key];
            return NO;
        }
        if (outValue) *outValue = defaultValue;
        return YES;
    }

    if ([value isKindOfClass:[NSNumber class]]) {
        if (outValue) *outValue = [value doubleValue];
        return YES;
    }

    if ([value isKindOfClass:[NSString class]]) {
        NSScanner *scanner = [NSScanner scannerWithString:(NSString *)value];
        double parsed = 0;
        if ([scanner scanDouble:&parsed] && scanner.isAtEnd) {
            if (outValue) *outValue = parsed;
            return YES;
        }
    }

    if (outError) *outError = [NSString stringWithFormat:@"Invalid parameter %@: expected number", key];
    return NO;
}

static BOOL MCPDoubleFromValue(id value, NSString *parameterName, double *outValue, NSString **outError) {
    if (!value || value == [NSNull null]) {
        if (outError) *outError = [NSString stringWithFormat:@"Missing required parameter: %@", parameterName];
        return NO;
    }

    if ([value isKindOfClass:[NSNumber class]]) {
        if (outValue) *outValue = [value doubleValue];
        return YES;
    }

    if ([value isKindOfClass:[NSString class]]) {
        NSScanner *scanner = [NSScanner scannerWithString:(NSString *)value];
        double parsed = 0;
        if ([scanner scanDouble:&parsed] && scanner.isAtEnd) {
            if (outValue) *outValue = parsed;
            return YES;
        }
    }

    if (outError) *outError = [NSString stringWithFormat:@"Invalid parameter %@: expected number", parameterName];
    return NO;
}

static BOOL MCPPointFromValue(id value, NSUInteger index, CGPoint *outPoint, NSString **outError) {
    double x = 0;
    double y = 0;
    NSString *xName = [NSString stringWithFormat:@"points[%lu].x", (unsigned long)index];
    NSString *yName = [NSString stringWithFormat:@"points[%lu].y", (unsigned long)index];

    if ([value isKindOfClass:[NSDictionary class]]) {
        NSDictionary *dict = (NSDictionary *)value;
        if (!MCPDoubleFromValue(dict[@"x"], xName, &x, outError) ||
            !MCPDoubleFromValue(dict[@"y"], yName, &y, outError)) {
            return NO;
        }
        if (outPoint) *outPoint = CGPointMake(x, y);
        return YES;
    }

    if ([value isKindOfClass:[NSArray class]]) {
        NSArray *array = (NSArray *)value;
        if (array.count < 2) {
            if (outError) *outError = [NSString stringWithFormat:@"Invalid parameter points[%lu]: expected object with x/y or [x, y]", (unsigned long)index];
            return NO;
        }
        if (!MCPDoubleFromValue(array[0], xName, &x, outError) ||
            !MCPDoubleFromValue(array[1], yName, &y, outError)) {
            return NO;
        }
        if (outPoint) *outPoint = CGPointMake(x, y);
        return YES;
    }

    if (outError) *outError = [NSString stringWithFormat:@"Invalid parameter points[%lu]: expected object with x/y or [x, y]", (unsigned long)index];
    return NO;
}

static BOOL MCPPointArrayFromArgs(NSDictionary *args, NSString *key, NSArray<NSValue *> **outPoints, NSString **outError) {
    id value = args[key];
    if (!value || value == [NSNull null]) {
        if (outPoints) *outPoints = nil;
        return YES;
    }

    if (![value isKindOfClass:[NSArray class]]) {
        if (outError) *outError = [NSString stringWithFormat:@"Invalid parameter %@: expected array of points", key];
        return NO;
    }

    NSArray *array = (NSArray *)value;
    if (array.count < 2) {
        if (outError) *outError = [NSString stringWithFormat:@"Invalid parameter %@: expected at least 2 points", key];
        return NO;
    }

    NSMutableArray<NSValue *> *points = [NSMutableArray arrayWithCapacity:array.count];
    for (NSUInteger i = 0; i < array.count; i++) {
        CGPoint point = CGPointZero;
        if (!MCPPointFromValue(array[i], i, &point, outError)) {
            return NO;
        }
        [points addObject:[NSValue valueWithCGPoint:point]];
    }

    if (outPoints) *outPoints = points;
    return YES;
}

static BOOL MCPStringFromArgs(NSDictionary *args, NSString *key, BOOL required, NSString **outValue, NSString **outError) {
    id value = args[key];
    if (!value || value == [NSNull null]) {
        if (required) {
            if (outError) *outError = [NSString stringWithFormat:@"Missing required parameter: %@", key];
            return NO;
        }
        if (outValue) *outValue = nil;
        return YES;
    }

    if ([value isKindOfClass:[NSString class]]) {
        if (outValue) *outValue = value;
        return YES;
    }

    if (outError) *outError = [NSString stringWithFormat:@"Invalid parameter %@: expected string", key];
    return NO;
}

static BOOL MCPBoolFromArgs(NSDictionary *args, NSString *key, BOOL defaultValue, BOOL *outValue, NSString **outError) {
    id value = args[key];
    if (!value || value == [NSNull null]) {
        if (outValue) *outValue = defaultValue;
        return YES;
    }

    if ([value isKindOfClass:[NSNumber class]]) {
        if (outValue) *outValue = [value boolValue];
        return YES;
    }

    if ([value isKindOfClass:[NSString class]]) {
        NSString *lower = [(NSString *)value lowercaseString];
        if ([lower isEqualToString:@"true"] || [lower isEqualToString:@"yes"] || [lower isEqualToString:@"1"]) {
            if (outValue) *outValue = YES;
            return YES;
        }
        if ([lower isEqualToString:@"false"] || [lower isEqualToString:@"no"] || [lower isEqualToString:@"0"]) {
            if (outValue) *outValue = NO;
            return YES;
        }
    }

    if (outError) *outError = [NSString stringWithFormat:@"Invalid parameter %@: expected boolean", key];
    return NO;
}

static NSString *MCPBasePath(NSString *path) {
    if (!path.length) return @"";
    NSRange query = [path rangeOfString:@"?"];
    if (query.location == NSNotFound) return path;
    return [path substringToIndex:query.location];
}

static NSString *MCPLogSafeFileName(NSString *fileName) {
    if (![fileName isKindOfClass:[NSString class]] || fileName.length == 0) {
        return @"-";
    }
    NSString *extension = fileName.pathExtension.lowercaseString;
    if (extension.length > 0 && extension.length <= 12) {
        return [NSString stringWithFormat:@"<file:.%@>", extension];
    }
    return @"<file>";
}

static NSString *MCPNextLogRequestId(void) {
    static unsigned long long counter = 0;
    unsigned long long seq = __sync_add_and_fetch(&counter, 1);
    return [NSString stringWithFormat:@"%d-%llu", getpid(), seq];
}

static BOOL MCPWriteAllToFD(int fd, const void *bytes, size_t length) {
    const uint8_t *cursor = bytes;
    size_t remaining = length;
    while (remaining > 0) {
        ssize_t written = write(fd, cursor, remaining);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) return NO;
        cursor += written;
        remaining -= (size_t)written;
    }
    return YES;
}

static NSRange MCPFindCRLF(NSData *data, NSUInteger offset) {
    const uint8_t *bytes = data.bytes;
    NSUInteger length = data.length;
    if (!bytes || offset >= length) {
        return NSMakeRange(NSNotFound, 0);
    }

    for (NSUInteger i = offset; i + 1 < length; i++) {
        if (bytes[i] == '\r' && bytes[i + 1] == '\n') {
            return NSMakeRange(i, 2);
        }
    }
    return NSMakeRange(NSNotFound, 0);
}

static BOOL MCPParseHTTPChunkSize(const uint8_t *line, NSUInteger length, unsigned long long *outSize) {
    NSUInteger i = 0;
    while (i < length && (line[i] == ' ' || line[i] == '\t')) ++i;
    NSUInteger digits = i;
    unsigned long long value = 0;
    for (; i < length; ++i) {
        unsigned c = line[i], d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else break;
        if (value > (~0ULL - d) / 16) return NO;
        value = value * 16 + d;
    }
    if (i == digits) return NO;
    while (i < length && (line[i] == ' ' || line[i] == '\t')) ++i;
    if (i < length && line[i] != ';') return NO;
    if (outSize) *outSize = value;
    return YES;
}

static void MCPSetHTTPBodyError(int *errorStatus, NSString **errorMessage, int status, NSString *message) {
    if (errorStatus) {
        *errorStatus = status;
    }
    if (errorMessage) {
        *errorMessage = message;
    }
}

static NSArray<NSString *> *MCPSupportedProtocolVersions(void) {
    static NSArray<NSString *> *versions = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        versions = @[
            MCP_PROTOCOL_VERSION_LATEST,
            @"2025-06-18",
            MCP_PROTOCOL_VERSION_LEGACY
        ];
    });
    return versions;
}

static BOOL MCPSupportsProtocolVersion(NSString *version) {
    if (![version isKindOfClass:[NSString class]] || version.length == 0) {
        return NO;
    }
    return [MCPSupportedProtocolVersions() containsObject:version];
}

static NSString *MCPNegotiateProtocolVersion(NSString *clientVersion) {
    if (MCPSupportsProtocolVersion(clientVersion)) {
        return clientVersion;
    }
    return MCP_PROTOCOL_VERSION_LATEST;
}

static void MCPAddWhitelistedKeys(NSMutableDictionary *destination, NSDictionary *source, NSArray<NSString *> *keys) {
    if (![destination isKindOfClass:[NSMutableDictionary class]] ||
        ![source isKindOfClass:[NSDictionary class]] ||
        ![keys isKindOfClass:[NSArray class]]) {
        return;
    }

    for (NSString *key in keys) {
        id value = source[key];
        if (value && value != [NSNull null]) {
            destination[key] = value;
        }
    }
}

static BOOL MCPRectValuesFromDictionary(NSDictionary *rect, double *outX, double *outY, double *outWidth, double *outHeight) {
    if (![rect isKindOfClass:[NSDictionary class]]) {
        return NO;
    }

    id xValue = rect[@"x"] ?: rect[@"X"];
    id yValue = rect[@"y"] ?: rect[@"Y"];
    id widthValue = rect[@"width"] ?: rect[@"Width"];
    id heightValue = rect[@"height"] ?: rect[@"Height"];
    if (![xValue respondsToSelector:@selector(doubleValue)] ||
        ![yValue respondsToSelector:@selector(doubleValue)] ||
        ![widthValue respondsToSelector:@selector(doubleValue)] ||
        ![heightValue respondsToSelector:@selector(doubleValue)]) {
        return NO;
    }

    double x = [xValue doubleValue];
    double y = [yValue doubleValue];
    double width = [widthValue doubleValue];
    double height = [heightValue doubleValue];
    if (!isfinite(x) || !isfinite(y) || !isfinite(width) || !isfinite(height) || width <= 0.0 || height <= 0.0) {
        return NO;
    }

    if (outX) *outX = x;
    if (outY) *outY = y;
    if (outWidth) *outWidth = width;
    if (outHeight) *outHeight = height;
    return YES;
}
static BOOL MCPDirectoryExists(NSString *path) {
    if (path.length == 0) return NO;
    BOOL isDirectory = NO;
    return [[NSFileManager defaultManager] fileExistsAtPath:path isDirectory:&isDirectory] && isDirectory;
}

static NSDictionary *MCPHelperExecutableStatus(NSString *logicalPath) {
    NSString *resolvedPath = MCPResolvedJailbreakPath(logicalPath);
    BOOL executable = resolvedPath.length > 0 && MCPIsExecutableFile(resolvedPath);
    return @{
        @"path": resolvedPath ?: @"",
        @"executable": @(executable)
    };
}

static NSDictionary *MCPPayloadFileStatus(NSString *logicalPath) {
    NSString *resolvedPath = MCPResolvedJailbreakPath(logicalPath);
    struct stat st;
    BOOL exists = resolvedPath.length > 0 && stat(resolvedPath.fileSystemRepresentation, &st) == 0 && S_ISREG(st.st_mode);
    return @{
        @"path": resolvedPath ?: @"",
        @"exists": @(exists),
        @"size": @(exists ? (unsigned long long)st.st_size : 0ULL)
    };
}

static NSDictionary *MCPJailbreakInfo(BOOL debug) {
    NSString *packageScheme = nil;
    NSString *packageArchitecture = nil;
#ifdef MCP_ROOTHIDE
    packageScheme = @"roothide";
    packageArchitecture = @"iphoneos-arm64e";
#elif defined(MCP_ROOTLESS)
    packageScheme = @"rootless";
    packageArchitecture = @"iphoneos-arm64";
#else
    packageScheme = @"rootful";
    packageArchitecture = @"iphoneos-arm";
#endif

    NSString *type = packageScheme;
    NSString *rootPath = @"/";
    if ([packageScheme isEqualToString:@"roothide"]) {
        NSString *candidate = MCPResolvedJailbreakPath(@"/");
        rootPath = candidate.length > 0 ? candidate : @"/var/jb";
    } else if ([packageScheme isEqualToString:@"rootless"] || MCPDirectoryExists(@"/var/jb")) {
        if (![packageScheme isEqualToString:@"roothide"]) {
            type = @"rootless";
        }
        rootPath = @"/var/jb";
    }

    NSMutableDictionary *info = [@{
        @"type": type ?: @"unknown",
        @"packageScheme": packageScheme ?: @"unknown",
        @"packageArchitecture": packageArchitecture ?: @"unknown",
        @"rootPath": rootPath ?: @""
    } mutableCopy];

    if (debug) {
        info[@"helpers"] = @{
            @"mcpRoot": MCPHelperExecutableStatus(@"/usr/bin/mcp-root"),
            @"mcpRootHelper": MCPHelperExecutableStatus(@"/usr/bin/mcp-roothelper"),
            @"mcpAppInst": MCPHelperExecutableStatus(@"/usr/bin/mcp-appinst"),
            @"mcpLdid": MCPHelperExecutableStatus(@"/usr/bin/mcp-ldid"),
            @"mcpLogReader": MCPHelperExecutableStatus(@"/usr/bin/mcp-logreader"),
            @"mcpMemory": MCPHelperExecutableStatus(@"/usr/libexec/ios-mcp/mcp-memory"),
            @"mcpKeychain": MCPHelperExecutableStatus(@"/usr/libexec/ios-mcp/mcp-keychain"),
            @"mcpAppMod": MCPHelperExecutableStatus(@"/usr/libexec/ios-mcp/mcp-appmod"),
            @"mcpAppStore": MCPHelperExecutableStatus(@"/usr/libexec/ios-mcp/mcp-appstore"),
            @"mcpHelperd": MCPHelperExecutableStatus(@"/usr/libexec/ios-mcp/mcp-helperd"),
            @"mcpOcrWorker": MCPHelperExecutableStatus(@"/usr/libexec/ios-mcp/mcp-ocr-worker")
        };
        info[@"payloads"] = @{
            @"sslKillSwitch": MCPPayloadFileStatus(@"/usr/lib/ios-mcp/libmcp_sslks.dylib"),
            @"netCapture": MCPPayloadFileStatus(@"/usr/lib/ios-mcp/libmcp_netcap.dylib"),
            @"fridaStealth": MCPPayloadFileStatus(@"/usr/lib/ios-mcp/libmcp_stealth.dylib")
        };
    }

    return [info copy];
}

static NSDictionary<NSString *, NSString *> *MCPToolAliasMap(void) {
    static NSDictionary<NSString *, NSString *> *aliases = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        aliases = @{
            // UI & Touch
            @"ui_tap": @"tap_screen",
            @"ui_tap_element": @"tap_element",
            @"ui_swipe": @"swipe_screen",
            @"ui_long_press": @"long_press",
            @"ui_double_tap": @"double_tap",
            @"ui_drag_drop": @"drag_and_drop",
            @"ui_get_elements": @"get_ui_elements",
            @"ui_element_at_point": @"get_element_at_point",
            @"ui_wait_for": @"wait_for_element",
            @"ui_wait_disappear": @"wait_for_disappear",
            @"ui_wait_texts": @"wait_until_texts",
            @"ui_ocr": @"ocr_screen",
            @"ui_describe": @"describe_screen",
            @"ui_screenshot": @"screenshot",
            @"ui_screen_info": @"get_screen_info",
            @"ui_input_text": @"input_text",
            @"ui_type_text": @"type_text",
            @"ui_press_key": @"press_key",
            @"ui_human_touch": @"human_touch_physics_and_stream",
            @"ui_human_pause": @"human_pause",
            @"ui_set_otp": @"set_otp",
            // Device & Session
            @"device_press_home": @"press_home",
            @"device_press_power": @"press_power",
            @"device_press_volume_up": @"press_volume_up",
            @"device_press_volume_down": @"press_volume_down",
            @"device_toggle_mute": @"toggle_mute",
            @"device_wake_and_home": @"wake_and_home",
            @"device_info": @"get_device_info",
            @"device_get_brightness": @"get_brightness",
            @"device_set_brightness": @"set_brightness",
            @"device_get_volume": @"get_volume",
            @"device_set_volume": @"set_volume",
            @"device_get_clipboard": @"get_clipboard",
            @"device_set_clipboard": @"set_clipboard",
            @"device_open_url": @"open_url",
            @"device_run_command": @"run_command",
            @"device_respring": @"respring",
            @"device_force_unlock": @"session_force_unlock",
            @"device_respawn": @"session_respawn",
            @"device_port_forward": @"port_forward",
            @"device_diagnose_roots": @"diagnose_roots",
            @"device_diagnostics": @"diagnostics_collect",
            // App & AppStore
            @"app_launch": @"launch_app",
            @"app_kill": @"kill_app",
            @"app_list": @"list_apps",
            @"app_list_running": @"list_running_apps",
            @"app_frontmost": @"get_frontmost_app",
            @"app_info": @"get_app_info",
            @"app_install": @"install_app",
            @"app_uninstall": @"uninstall_app",
            @"app_checkpoint": @"checkpoint_app_state",
            @"app_immortality": @"background_immortality_governor",
            @"app_groups_icloud": @"appgroup_icloud_account_inspector",
            // Filesystem, Plist, SQLite, Keychain, Logs
            @"fs_list_dir": @"list_dir",
            @"fs_read_file": @"read_file",
            @"fs_read_chunk": @"read_file_chunk",
            @"fs_tail_file": @"tail_file",
            @"fs_write_file": @"write_file",
            @"fs_hash_file": @"hash_file",
            @"fs_zip_download": @"zip_download",
            @"fs_search_files": @"search_files",
            @"plist_get": @"get_plist_value",
            @"plist_set": @"set_plist_value",
            @"sqlite_query": @"query_sqlite",
            @"keychain_get": @"get_keychain_item",
            @"keychain_set": @"set_keychain_item",
            @"keychain_delete": @"delete_keychain_item",
            @"log_get_syslog": @"get_syslog",
            @"log_list_crashes": @"get_crash_logs",
            @"log_read_crash": @"read_crash_log",
            @"log_symbolicate_crash": @"symbolicate_crash",
            // Network & Crypto
            @"net_start_capture": @"start_capture",
            @"net_stop_capture": @"stop_capture",
            @"net_get_requests": @"get_captured_requests",
            @"net_bypass_pinning": @"bypass_pinning",
            @"net_restore_pinning": @"restore_pinning",
            @"net_hook_quic": @"hook_quic_http3",
            @"net_decode_protobuf": @"decode_protobuf",
            @"net_replay_request": @"replay_request_native",
            @"net_tls_cloak": @"tls_ja3_ja4_http2_cloak",
            @"net_wan_cellular": @"wan_cellular_controller",
            @"cellular_rotate_ip": @"wan_cellular_controller",
            @"net_enable": @"start_capture",
            @"net_disable": @"stop_capture",
            @"net_dump": @"get_captured_requests",
            @"engine_decode_protobuf": @"decode_protobuf",
            @"engine_replay_request": @"replay_request_native",
            @"engine_trace_crypto": @"trace_crypto_primitives",
            @"engine_get_crypto_events": @"get_crypto_events",
            @"engine_hook_quic_http3": @"hook_quic_http3",
            @"crypto_trace": @"trace_crypto_primitives",
            @"crypto_get_events": @"get_crypto_events",
            // Memory & Reverse Engineering
            @"mem_read": @"read_memory",
            @"mem_write": @"write_memory",
            @"mem_search": @"search_memory",
            @"mem_list_regions": @"list_memory_regions",
            @"re_inspect_macho": @"inspect_macho",
            @"re_dump_classes": @"dump_classes",
            @"re_dump_entitlements": @"dump_entitlements",
            @"re_patch_entitlements": @"patch_entitlements",
            @"re_inject_dylib": @"inject_dylib",
            @"re_remove_dylib": @"remove_dylib",
            @"re_dump_il2cpp": @"dump_il2cpp",
            @"re_decrypt_ipa": @"decrypt_app_ipa",
            @"re_decompile_function": @"decompile_function",
            @"re_decompile_objc": @"decompile_objc_method",
            @"re_find_xrefs": @"find_xrefs_to",
            @"re_hw_breakpoint": @"hardware_breakpoint_hook",
            @"re_dump_swift": @"dump_swift_metadata",
            @"re_extract_dsc": @"extract_dyld_shared_cache",
            @"re_inspect_hermes_flutter": @"inspect_hermes_flutter",
            @"re_inspect_js_bundle": @"inspect_js_bundle",
            @"re_decode_js_bundle": @"decode_js_bundle",
            @"re_list_hermes_decoders": @"list_hermes_decoders",
            // Stealth & Anti-Fraud
            @"stealth_spoof_fingerprint": @"spoof_device_fingerprint",
            @"stealth_kernel_proc": @"kernel_proc_cloak",
            @"stealth_proxy_vpn": @"proxy_vpn_network_cloak",
            @"stealth_canvas_gpu_audio": @"hardware_canvas_gpu_audio_randomizer",
            @"stealth_biometrics_ghost": @"behavioral_biometrics_ghost_player",
            @"stealth_bot_sdks": @"perimeterx_akamai_datadome_kasada_tap",
            @"stealth_fraud_sdks": @"threatmetrix_sardine_forter_seon_neutralizer",
            @"stealth_app_attest": @"apple_app_attest_devicecheck_bridge",
            @"stealth_sync_persona": @"sync_fraud_persona",
            @"stealth_objc_dladdr": @"objc_swizzle_and_dladdr_integrity_cloak",
            @"stealth_thread_stack": @"thread_mach_port_and_stack_cloaker",
            @"stealth_wipe_canaries": @"wipe_fraud_canaries",
            @"stealth_apply_persona": @"apply_fraud_persona",
            @"stealth_audit_surface": @"audit_fraud_surface",
            // Simulation & Hardware Buses
            @"sim_camera_mic": @"virtual_camera_and_mic_feed",
            @"sim_sms_otp": @"telephony_sms_otp_controller",
            @"sim_biometric_vault": @"biometric_passkey_se_vault",
            @"sim_webkit_bridge": @"webkit_cdp_dom_bridge",
            @"sim_gps_motion": @"gps_motion_sensor_teleporter",
            @"sim_xpc_fuzzer": @"xpc_mach_ipc_sniffer_fuzzer",
            @"sim_apns_deeplink": @"apns_notification_deeplink_bus",
            @"sim_wireless_recon": @"wireless_radio_recon_suite",
            @"sim_fs_iokit_tracer": @"fs_io_and_iokit_tracer",
            // Tweak & Photos
            @"tweak_self_update": @"self_update",
            @"photos_media_upload": @"media_upload"
        };
    });
    return aliases;
}

static NSString *MCPCanonicalToolName(NSString *toolName) {
    if (![toolName isKindOfClass:[NSString class]] || toolName.length == 0) return @"";
    NSString *mapped = MCPToolAliasMap()[toolName];
    return mapped ?: toolName;
}

static NSString *MCPTierForToolName(NSString *toolName) {
    NSString *canonical = MCPCanonicalToolName(toolName);
    if ([canonical hasPrefix:@"engine_"] ||
        [canonical hasPrefix:@"frida_"] ||
        [canonical isEqualToString:@"inject_frida_gadget"] ||
        [canonical isEqualToString:@"remove_frida_gadget"] ||
        [canonical isEqualToString:@"scrub_gadget_binary"] ||
        [canonical isEqualToString:@"configure_frida_stealth"] ||
        [canonical isEqualToString:@"get_frida_stealth_status"] ||
        [canonical isEqualToString:@"tweak_build"] ||
        [canonical isEqualToString:@"tweak_deploy"] ||
        [canonical isEqualToString:@"tweak_rollback"] ||
        [canonical isEqualToString:@"self_update"] ||
        [canonical isEqualToString:@"diagnostics_collect"] ||
        [canonical isEqualToString:@"diagnose_roots"] ||
        [canonical isEqualToString:@"port_forward"] ||
        [canonical isEqualToString:@"session_force_unlock"] ||
        [canonical isEqualToString:@"session_respawn"]) {
        return @"debug";
    }
    static NSSet<NSString *> *coreSet = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        coreSet = [NSSet setWithArray:@[
            @"press_volume_up", @"press_volume_down", @"press_power", @"press_home",
            @"wake_and_home", @"toggle_mute", @"tap_screen", @"tap_element",
            @"wait_for_element", @"wait_for_disappear", @"wait_until_texts", @"swipe_screen",
            @"get_screen_info", @"screenshot", @"get_clipboard", @"set_clipboard",
            @"launch_app", @"kill_app", @"list_apps", @"list_running_apps",
            @"get_frontmost_app", @"get_ui_elements", @"get_element_at_point",
            @"ocr_screen", @"describe_screen", @"input_text", @"type_text",
            @"press_key", @"long_press", @"double_tap", @"drag_and_drop",
            @"open_url", @"get_device_info", @"run_command", @"get_brightness",
            @"set_brightness", @"get_volume", @"set_volume", @"install_app",
            @"uninstall_app", @"get_app_info", @"list_dir", @"read_file",
            @"read_file_chunk", @"tail_file", @"write_file", @"hash_file",
            @"zip_download", @"search_files", @"get_plist_value", @"set_plist_value",
            @"query_sqlite", @"get_syslog", @"get_crash_logs", @"read_crash_log",
            @"set_otp", @"human_pause", @"respring", @"device_reboot", @"probe_help",
            @"wan_cellular_controller"
        ]];
    });
    if ([coreSet containsObject:canonical]) {
        return @"core";
    }
    return @"advanced";
}

static NSArray<NSString *> *MCPLockGuardAllowedTools(void) {
    static NSArray<NSString *> *tools = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        tools = @[
            @"press_power",
            @"press_home",
            @"wake_and_home",
            @"session_force_unlock",
            @"session_respawn",
            @"respring",
            @"device_reboot",
            @"probe_help",
            @"diagnostics_collect",
            @"diagnose_roots",
            @"port_forward",
            @"get_screen_info",
            @"screenshot",
            @"get_frontmost_app",
            @"get_ui_elements",
            @"get_element_at_point",
            @"ocr_screen",
            @"describe_screen",
            @"wait_for_element",
            @"wait_for_disappear",
            @"wait_until_texts",
            @"list_apps",
            @"list_running_apps",
            @"get_device_info",
            @"get_clipboard",
            @"get_brightness",
            @"get_volume",
            @"get_app_info",
            @"list_dir",
            @"read_file",
            @"read_file_chunk",
            @"tail_file",
            @"hash_file",
            @"zip_download",
            @"search_files",
            @"get_plist_value",
            @"read_memory",
            @"search_memory",
            @"list_memory_regions",
            @"dump_entitlements",
            @"inspect_macho",
            @"dump_classes",
            @"symbolicate_crash",
            @"get_captured_requests",
            @"net_status",
            @"net_dump",
            @"net_clear",
            @"net_enable",
            @"net_disable",
            @"dump_il2cpp",
            @"query_sqlite",
            @"get_frida_stealth_status",
            @"get_syslog",
            @"get_crash_logs",
            @"read_crash_log",
            @"appstore_search_and_versions",
            @"appstore_install",
            @"appstore_downgrade",
            @"appstore_auto_rollback_diff",
            @"decrypt_app_ipa",
            @"decompile_function",
            @"decompile_objc_method",
            @"find_xrefs_to",
            @"hardware_breakpoint_hook",
            @"dump_swift_metadata",
            @"extract_dyld_shared_cache",
            @"inspect_hermes_flutter",
            @"inspect_js_bundle",
            @"decode_js_bundle",
            @"list_hermes_decoders",
            @"tweak_build",
            @"tweak_deploy",
            @"tweak_rollback",
            @"self_update",
            @"photos_list",
            @"photos_ensure",
            @"engine_eval_js",
            @"engine_trace_crypto",
            @"engine_get_crypto_events",
            @"engine_stop_crypto",
            @"engine_hook_quic_http3",
            @"engine_decode_protobuf",
            @"engine_replay_request",
            @"trace_crypto_primitives",
            @"get_crypto_events",
            @"hook_quic_http3",
            @"decode_protobuf",
            @"replay_request_native",
            @"tls_ja3_ja4_http2_cloak",
            @"stealth_syscall_shield",
            @"spoof_device_fingerprint",
            @"kernel_proc_cloak",
            @"proxy_vpn_network_cloak",
            @"hardware_canvas_gpu_audio_randomizer",
            @"behavioral_biometrics_ghost_player",
            @"perimeterx_akamai_datadome_kasada_tap",
            @"threatmetrix_sardine_forter_seon_neutralizer",
            @"apple_app_attest_devicecheck_bridge",
            @"sync_fraud_persona",
            @"objc_swizzle_and_dladdr_integrity_cloak",
            @"thread_mach_port_and_stack_cloaker",
            @"wipe_fraud_canaries",
            @"apply_fraud_persona",
            @"audit_fraud_surface",
            @"checkpoint_app_state",
            @"virtual_camera_and_mic_feed",
            @"telephony_sms_otp_controller",
            @"biometric_passkey_se_vault",
            @"webkit_cdp_dom_bridge",
            @"gps_motion_sensor_teleporter",
            @"xpc_mach_ipc_sniffer_fuzzer",
            @"apns_notification_deeplink_bus",
            @"wireless_radio_recon_suite",
            @"fs_io_and_iokit_tracer",
            @"human_touch_physics_and_stream",
            @"human_pause",
            @"background_immortality_governor",
            @"appgroup_icloud_account_inspector",
            @"wan_cellular_controller",
            @"observe_screen",
            @"wait_for_condition",
            @"handle_system_alert",
            @"auto_dismiss_popups",
            @"watch_notifications",
            @"get_notifications",
            @"wait_for_otp",
            @"app_snapshot",
            @"appstore_auth",
            @"appstore_status",
            @"appstore_cancel_downloads"
        ];
    });
    return tools;
}

static BOOL MCPLockGuardToolAllowed(NSString *toolName) {
    NSString *canonical = MCPCanonicalToolName(toolName);
    if (canonical.length == 0) return NO;
    return [MCPLockGuardAllowedTools() containsObject:canonical];
}

static BOOL MCPStateBool(NSDictionary *state, NSString *key, BOOL *outValue) {
    id value = [state isKindOfClass:[NSDictionary class]] ? state[key] : nil;
    if (!value || value == [NSNull null] || ![value respondsToSelector:@selector(boolValue)]) {
        return NO;
    }
    if (outValue) *outValue = [value boolValue];
    return YES;
}

static BOOL MCPDeviceStateRequiresWakeOrUnlock(NSDictionary *state) {
    BOOL locked = NO;
    if (MCPStateBool(state, @"locked", &locked) && locked) {
        return YES;
    }

    BOOL lockScreenVisible = NO;
    if (MCPStateBool(state, @"lock_screen_visible", &lockScreenVisible) && lockScreenVisible) {
        return YES;
    }

    BOOL screenOn = YES;
    if (MCPStateBool(state, @"screen_on", &screenOn) && !screenOn) {
        return YES;
    }

    return NO;
}

static double MCPRoundedScreenPoint(double value) {
    return round(value * 10.0) / 10.0;
}

static NSDictionary *MCPCenterTapPointForElement(NSDictionary *element) {
    if (![element isKindOfClass:[NSDictionary class]]) {
        return nil;
    }

    NSDictionary *rect = [element[@"visible_rect"] isKindOfClass:[NSDictionary class]] ? element[@"visible_rect"] : nil;
    if (!rect) {
        rect = [element[@"rect"] isKindOfClass:[NSDictionary class]] ? element[@"rect"] : nil;
    }

    double x = 0.0;
    double y = 0.0;
    double width = 0.0;
    double height = 0.0;

    if (!MCPRectValuesFromDictionary(rect, &x, &y, &width, &height)) {
        NSDictionary *tap = [element[@"tap"] isKindOfClass:[NSDictionary class]] ? element[@"tap"] : nil;
        return tap;
    }

    // Tap the geometric center of the element's rect.
    double tapX = x + width / 2.0;
    double tapY = y + height / 2.0;

    return @{
        @"x": @(MCPRoundedScreenPoint(tapX)),
        @"y": @(MCPRoundedScreenPoint(tapY))
    };
}

#pragma mark - Element Matching (tap_element / wait_for_*)

// Collect the candidate text strings for an element: primary "text" plus any "aliases".
static NSArray<NSString *> *MCPElementTexts(NSDictionary *element) {
    NSMutableArray<NSString *> *texts = [NSMutableArray array];
    NSString *primary = [element[@"text"] isKindOfClass:[NSString class]] ? element[@"text"] : nil;
    if (primary.length > 0) [texts addObject:primary];
    NSArray *aliases = [element[@"aliases"] isKindOfClass:[NSArray class]] ? element[@"aliases"] : nil;
    for (id a in aliases) {
        if ([a isKindOfClass:[NSString class]] && [(NSString *)a length] > 0) [texts addObject:a];
    }
    return texts;
}

// Does a single element satisfy the match criteria?
//   text:     substring (contains) or exact text match against text/aliases (nil = any)
//   exact:    YES for exact match, NO for case-insensitive contains
//   type:     "control"/"element" filter (nil = any)
//   clickableOnly: require clickable == YES
//   visibleOnly:   require an on-screen visible_rect
static BOOL MCPElementMatches(NSDictionary *element,
                              NSString *text,
                              BOOL exact,
                              NSString *type,
                              BOOL clickableOnly,
                              BOOL visibleOnly) {
    if (![element isKindOfClass:[NSDictionary class]]) return NO;

    if (clickableOnly) {
        id c = element[@"clickable"];
        if (![c respondsToSelector:@selector(boolValue)] || ![c boolValue]) return NO;
    }
    if (type.length > 0) {
        NSString *t = [element[@"type"] isKindOfClass:[NSString class]] ? element[@"type"] : nil;
        if (![t isEqualToString:type]) return NO;
    }
    if (visibleOnly) {
        if (![element[@"visible_rect"] isKindOfClass:[NSDictionary class]]) return NO;
    }
    if (text.length > 0) {
        BOOL hit = NO;
        for (NSString *candidate in MCPElementTexts(element)) {
            if (exact) {
                if ([candidate isEqualToString:text]) { hit = YES; break; }
            } else {
                if ([candidate rangeOfString:text options:NSCaseInsensitiveSearch].location != NSNotFound) { hit = YES; break; }
            }
        }
        if (!hit) return NO;
    }
    return YES;
}

// Filter a payload's "elements" array by criteria, returning the matches in order.
static NSArray<NSDictionary *> *MCPMatchingElements(NSDictionary *payload,
                                                    NSString *text,
                                                    BOOL exact,
                                                    NSString *type,
                                                    BOOL clickableOnly,
                                                    BOOL visibleOnly) {
    NSArray *elements = [payload[@"elements"] isKindOfClass:[NSArray class]] ? payload[@"elements"] : nil;
    if (!elements) return @[];
    NSMutableArray<NSDictionary *> *matches = [NSMutableArray array];
    for (id item in elements) {
        if ([item isKindOfClass:[NSDictionary class]] &&
            MCPElementMatches(item, text, exact, type, clickableOnly, visibleOnly)) {
            [matches addObject:item];
        }
    }
    return matches;
}

// Compact summary of an element for tool responses (no internal AX noise).
static NSDictionary *MCPElementSummary(NSDictionary *element) {
    NSMutableDictionary *s = [NSMutableDictionary dictionary];
    if ([element[@"text"] isKindOfClass:[NSString class]]) s[@"text"] = element[@"text"];
    if ([element[@"type"] isKindOfClass:[NSString class]]) s[@"type"] = element[@"type"];
    if (element[@"clickable"]) s[@"clickable"] = element[@"clickable"];
    NSDictionary *rect = [element[@"visible_rect"] isKindOfClass:[NSDictionary class]] ? element[@"visible_rect"]
                       : ([element[@"rect"] isKindOfClass:[NSDictionary class]] ? element[@"rect"] : nil);
    if (rect) s[@"rect"] = rect;
    return s;
}


typedef NS_ENUM(NSUInteger, MCPServerLifecycleState) {
    MCPServerLifecycleStateStopped = 0,
    MCPServerLifecycleStateStarting,
    MCPServerLifecycleStateRunning,
    MCPServerLifecycleStateStopping,
};

static const void *MCPServerLifecycleQueueKey = &MCPServerLifecycleQueueKey;
@interface MCPServer ()
+ (instancetype)sharedInstance;
- (instancetype)init;
- (void)startOnPort:(uint16_t)port;
- (void)restartOnPort:(uint16_t)port;
- (void)stop;
- (void)performLifecycleSync:(dispatch_block_t)block;
- (void)startListenerLockedOnPort:(uint16_t)port;
- (void)scheduleStartRetryLockedOnPort:(uint16_t)port error:(int)errorNumber;
- (void)beginStopLocked;
- (void)listenerDidCloseSocketLocked:(int)socket generation:(uint64_t)generation;
- (void)acceptClientsLockedFromSocket:(int)socket generation:(uint64_t)generation;
- (void)backoffAcceptSourceLockedForSocket:(int)socket generation:(uint64_t)generation;
- (void)shutdownActiveClientsLocked;
- (BOOL)handleClient:(int)clientSocket listenerPort:(uint16_t)listenerPort;
- (NSDictionary *)liveStatusSnapshot;
- (NSDictionary *)handleMCPRequestData:(NSData *)bodyData
                               request:(MCPHTTPRequest *)httpReq
                             statusOut:(int *)statusOut;
- (NSString *)uploadFileNameFromRequestPath:(NSString *)path headers:(NSDictionary *)headers;
- (void)handleUploadFileRequestPath:(NSString *)path
                             headers:(NSDictionary *)headers
                       contentLength:(NSInteger)contentLength
                         initialBody:(const char *)initialBody
                   initialBodyLength:(ssize_t)initialBodyLength
                        clientSocket:(int)clientSocket
                         requestLogId:(NSString *)requestLogId;
- (void)handleDownloadFileRequestPath:(NSString *)path
                         clientSocket:(int)clientSocket
                         requestLogId:(NSString *)requestLogId;
- (NSData *)readChunkedMCPBodyFromSocket:(int)clientSocket
                             initialBody:(const char *)initialBody
                       initialBodyLength:(ssize_t)initialBodyLength
                             errorStatus:(int *)errorStatus
                            errorMessage:(NSString **)errorMessage;
- (void)handleMCPRequest:(NSData *)bodyData clientSocket:(int)clientSocket requestLogId:(NSString *)requestLogId session:(NSString *)session;
- (NSDictionary *)routeMCPRequest:(NSDictionary *)request;
- (NSDictionary *)handleInitialize:(id)reqId params:(NSDictionary *)params;
- (NSDictionary *)handleToolsList:(id)reqId;
- (NSDictionary *)handleToolsCall:(id)reqId params:(NSDictionary *)params;
- (NSDictionary *)lockedScreenGuardResponseForTool:(NSString *)toolName reqId:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeButtonPress:(id)reqId button:(HIDButtonType)button args:(NSDictionary *)args label:(NSString *)label;
- (BOOL)pressButtonSynchronously:(HIDButtonType)button duration:(NSTimeInterval)duration timeout:(NSTimeInterval)timeout error:(NSString **)error;
- (NSDictionary *)executeWakeAndHome:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeTap:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeTapElement:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeWaitForElement:(id)reqId args:(NSDictionary *)args waitForAppear:(BOOL)waitForAppear;
- (NSDictionary *)executeSwipe:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeScreenInfo:(id)reqId;
- (NSDictionary *)executeScreenshot:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeGetClipboard:(id)reqId;
- (NSDictionary *)executeSetClipboard:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeLaunchApp:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeKillApp:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeListApps:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeListRunningApps:(id)reqId;
- (NSDictionary *)executeGetFrontmostApp:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeGetUIElements:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeGetElementAtPoint:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeOCRScreen:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeDescribeScreen:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeInputText:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeTypeText:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executePressKey:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeLongPress:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeDoubleTap:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeDragAndDrop:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeOpenURL:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeGetDeviceInfo:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeRunCommand:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeGetBrightness:(id)reqId;
- (NSDictionary *)executeSetBrightness:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeGetVolume:(id)reqId;
- (NSDictionary *)executeSetVolume:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeInstallApp:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeUninstallApp:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeGetAppInfo:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeListDir:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeReadFile:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executePlistValue:(id)reqId args:(NSDictionary *)args write:(BOOL)write;
- (NSDictionary *)executeMemory:(id)reqId args:(NSDictionary *)args operation:(NSString *)operation;
- (NSDictionary *)executeDumpEntitlements:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executePatchEntitlements:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeInjectDylib:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeRemoveDylib:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeInspectMachO:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeDumpClasses:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeKeychainOperation:(id)reqId args:(NSDictionary *)args action:(NSString *)action;
- (NSDictionary *)executeSSLKillSwitch:(id)reqId args:(NSDictionary *)args enable:(BOOL)enable;
- (NSDictionary *)executeSymbolicateCrash:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeStartCapture:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeStopCapture:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeGetCapturedRequests:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeDumpIL2CPP:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeQuerySQLite:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeInjectFridaGadget:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeRemoveFridaGadget:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeFridaRPCCall:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeScrubGadgetBinary:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeConfigureFridaStealth:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeGetFridaStealthStatus:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeFridaAntiDetectionProbe:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeFridaListModules:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeFridaHookObjC:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeFridaMemoryScan:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeWriteFile:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeGetSyslog:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeGetCrashLogs:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeReadCrashLog:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeAppStoreSearchAndVersions:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeAppStoreInstall:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeAppStoreDowngrade:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeAppStoreAutoRollbackDiff:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeStealthSyscallShield:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeSpoofDeviceFingerprint:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeKernelProcCloak:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeProxyVpnNetworkCloak:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeHardwareCanvasGpuAudioRandomizer:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeBehavioralBiometricsGhostPlayer:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executePerimeterxAkamaiDatadomeKasadaTap:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeThreatmetrixSardineForterSeonNeutralizer:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeAppleAppAttestDevicecheckBridge:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeSyncFraudPersona:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeObjcSwizzleAndDladdrIntegrityCloak:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeThreadMachPortAndStackCloaker:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeWipeFraudCanaries:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeApplyFraudPersona:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeAuditFraudSurface:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeCheckpointAppState:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeVirtualCameraAndMicFeed:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeTelephonySmsOtpController:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeBiometricPasskeySeVault:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeWebkitCdpDomBridge:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeGpsMotionSensorTeleporter:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeXpcMachIpcSnifferFuzzer:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeApnsNotificationDeeplinkBus:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeWirelessRadioReconSuite:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeFsIoAndIokitTracer:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeHumanTouchPhysicsAndStream:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeBackgroundImmortalityGovernor:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeAppgroupIcloudAccountInspector:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeWanCellularController:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeObserveScreen:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeTapTarget:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeFillTarget:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeBatchActions:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeWaitForCondition:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeHandleSystemAlert:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeAutoDismissPopups:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeWatchNotifications:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeGetNotifications:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeWaitForOTP:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeAppSnapshot:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeAppStoreAuth:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeAppStoreStatus:(id)reqId args:(NSDictionary *)args;
- (NSDictionary *)executeAppStoreCancelDownloads:(id)reqId args:(NSDictionary *)args;
- (NSString *)jsonTextForObject:(id)object;
- (NSString *)jsonTextForDictionary:(NSDictionary *)dict;
- (NSDictionary *)sanitizeFrontmostInfo:(NSDictionary *)info debug:(BOOL)debug;
- (NSDictionary *)sanitizeUIElementsPayload:(NSDictionary *)payload debug:(BOOL)debug;
- (NSDictionary *)sanitizeUIElement:(NSDictionary *)element debug:(BOOL)debug;
- (NSDictionary *)sanitizeElementAtPointPayload:(NSDictionary *)payload debug:(BOOL)debug;
- (NSDictionary *)sanitizeScreenshotContent:(NSDictionary *)content debug:(BOOL)debug;
- (NSDictionary *)sanitizeAccessibilityFailurePayload:(NSDictionary *)payload debug:(BOOL)debug;
- (NSDictionary *)mcpSuccess:(id)reqId text:(NSString *)text;
- (NSDictionary *)mcpSuccess:(id)reqId text:(NSString *)text isError:(BOOL)isError;
- (NSDictionary *)mcpSuccess:(id)reqId structuredContent:(NSDictionary *)structuredContent;
- (NSDictionary *)mcpSuccess:(id)reqId structuredContent:(NSDictionary *)structuredContent isError:(BOOL)isError;
- (NSDictionary *)mcpSuccess:(id)reqId text:(NSString *)text structuredContent:(NSDictionary *)structuredContent isError:(BOOL)isError;
- (NSDictionary *)mcpSuccess:(id)reqId text:(NSString *)text structuredContent:(NSDictionary *)structuredContent imageData:(NSData *)imageData mimeType:(NSString *)mimeType isError:(BOOL)isError;
- (NSDictionary *)mcpError:(id)reqId code:(NSInteger)code message:(NSString *)message;
- (void)sendJSONResponse:(int)socket status:(int)status body:(NSDictionary *)body requestLogId:(NSString *)requestLogId;
- (void)sendErrorResponse:(int)socket status:(int)status message:(NSString *)message requestLogId:(NSString *)requestLogId;
- (void)sendMethodNotAllowedResponse:(int)socket allowedMethods:(NSString *)allowedMethods message:(NSString *)message requestLogId:(NSString *)requestLogId;
- (void)sendEmptyResponse:(int)socket status:(int)status requestLogId:(NSString *)requestLogId;
- (BOOL)writeAll:(int)socket data:(NSData *)data requestLogId:(NSString *)requestLogId;
- (BOOL)writeAll:(int)socket data:(NSData *)data noProgressTimeout:(NSTimeInterval)timeout requestLogId:(NSString *)requestLogId;
- (BOOL)tryAcquireLargeResponseSlotForSocket:(int)socket bytes:(unsigned long long)bytes requestLogId:(NSString *)requestLogId;
- (void)releaseLargeResponseSlot;
- (NSString *)negotiatedProtocolVersion;
- (void)setNegotiatedProtocolVersion:(NSString *)version;
- (void)maintainWanBridgePool;
- (void)spawnWanBridgeWorker;
@end

#define MCP_WAN_BRIDGE_POOL_SIZE 3

@interface MCPSSERegistration : NSObject
@property (nonatomic, assign) int fd;
@end

@implementation MCPSSERegistration
@end

@implementation MCPServer {
    uint16_t _port;
    BOOL _running;
    int _serverSocket;
    dispatch_source_t _acceptSource;
    dispatch_queue_t _lifecycleQueue;
    dispatch_queue_t _clientQueue;
    dispatch_semaphore_t _largeResponseSemaphore;
    MCPServerLifecycleState _lifecycleState;
    BOOL _acceptSourceSuspended;
    BOOL _desiredRunning;
    uint16_t _desiredPort;
    uint64_t _listenerGeneration;
    uint64_t _startRetryToken;
    NSUInteger _startRetryAttempt;
    uint64_t _nextClientIdentifier;
    NSMutableDictionary<NSNumber *, NSNumber *> *_activeClients;
    NSString *_sessionId;
    NSString *_negotiatedProtocolVersion;
    NSObject *_wanBridgeLock;
    NSMutableSet<NSNumber *> *_wanBridgeIdleSockets;
    NSInteger _wanBridgeConnectingCount;
    NSInteger _wanBridgeActiveRequests;
    NSString *_wanBridgeLastBoundInterface;
    NSString *_wanBridgeLastError;
    NSString *_wanBridgeLastTargetFingerprint;
    NSTimeInterval _wanBridgeLastConnectedAt;
    dispatch_source_t _wanBridgeTimer;
    NSObject *_sseLock;
    NSMutableSet<MCPSSERegistration *> *_sseClientSockets;
    NSNetService *_bonjourService;
}

+ (instancetype)sharedInstance {
    static MCPServer *instance;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[MCPServer alloc] init];
    });
    return instance;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _serverSocket = -1;
        _lifecycleQueue = dispatch_queue_create("com.witchan.ios-mcp.lifecycle", DISPATCH_QUEUE_SERIAL);
        dispatch_queue_set_specific(_lifecycleQueue,
                                    MCPServerLifecycleQueueKey,
                                    (void *)MCPServerLifecycleQueueKey,
                                    NULL);
        _clientQueue = dispatch_queue_create("com.witchan.ios-mcp.client", DISPATCH_QUEUE_CONCURRENT);
        _largeResponseSemaphore = dispatch_semaphore_create(MCP_MAX_CONCURRENT_LARGE_RESPONSES);
        _lifecycleState = MCPServerLifecycleStateStopped;
        _activeClients = [NSMutableDictionary dictionary];
        _wanBridgeLock = [[NSObject alloc] init];
        _wanBridgeIdleSockets = [NSMutableSet set];
        _wanBridgeLastBoundInterface = @"";
        _wanBridgeLastError = @"";
        _wanBridgeLastTargetFingerprint = @"";
        _sseLock = [[NSObject alloc] init];
        _sseClientSockets = [NSMutableSet set];
        NSString *sessFile = [MCPResolvedJailbreakPath(@"/var/mobile/Library/Caches/ios-mcp-work") stringByAppendingPathComponent:@".mcp_session_id"];
        NSString *savedSess = [[NSString stringWithContentsOfFile:sessFile encoding:NSUTF8StringEncoding error:nil] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (savedSess.length > 0) {
            _sessionId = [savedSess copy];
        } else {
            _sessionId = [[NSUUID UUID] UUIDString];
            [savedSess ?: _sessionId writeToFile:sessFile atomically:YES encoding:NSUTF8StringEncoding error:nil];
        }
        _negotiatedProtocolVersion = MCP_PROTOCOL_VERSION_LATEST;

        __weak typeof(self) weakSelf = self;
        [MCPEventBus sharedInstance].onWSRPCRequest = ^(NSDictionary *rpcRequest, NSString *sessionId, MCPWSRPCResponseBlock reply) {
            __strong typeof(weakSelf) strongSelf = weakSelf;
            if (!strongSelf) {
                if (reply) reply(nil);
                return;
            }
            if ([sessionId isKindOfClass:[NSString class]] && sessionId.length > 0) {
                @synchronized (strongSelf) {
                    strongSelf->_sessionId = [sessionId copy];
                }
            }
            NSString *wsMethod = [rpcRequest[@"method"] isKindOfClass:[NSString class]] ? rpcRequest[@"method"] : nil;
            if ([wsMethod isEqualToString:@"notifications/cancelled"]) {
                NSDictionary *wsParams = [rpcRequest[@"params"] isKindOfClass:[NSDictionary class]] ? rpcRequest[@"params"] : nil;
                [MCPOCRRequestContext cancelRequest:wsParams[@"requestId"] session:sessionId];
                if (reply) reply(nil);
                return;
            }
            NSDictionary *wsResp = [strongSelf routeMCPRequest:rpcRequest];
            if (reply) reply(wsResp);
        };
        [MCPAlertWatcher sharedInstance].onAlertEvent = ^(NSString *eventName, NSDictionary *payload) {
            [[MCPEventBus sharedInstance] publishEvent:(eventName.length ? eventName : MCPEventTopicAlertAppeared) payload:payload];
        };
        [MCPNotificationWatcher sharedInstance].onNotificationEvent = ^(NSString *eventName, NSDictionary *payload) {
            [[MCPEventBus sharedInstance] publishEvent:(eventName.length ? eventName : MCPEventTopicNotificationReceived) payload:payload];
        };
        [MCPAppStoreHybrid sharedInstance].onProgressEvent = ^(NSString *eventName, NSDictionary *payload) {
            [[MCPEventBus sharedInstance] publishEvent:(eventName.length ? eventName : MCPEventTopicInstallProgress) payload:payload];
        };

        _wanBridgeTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_global_queue(QOS_CLASS_UTILITY, 0));
        if (_wanBridgeTimer) {
            dispatch_source_set_timer(_wanBridgeTimer,
                                      dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC),
                                      15 * NSEC_PER_SEC,
                                      3 * NSEC_PER_SEC);
            dispatch_source_set_event_handler(_wanBridgeTimer, ^{
                [weakSelf maintainWanBridgePool];
            });
            dispatch_resume(_wanBridgeTimer);
        }
    }
    return self;
}

- (NSString *)currentSessionId {
    @synchronized (self) {
        return _sessionId ?: @"";
    }
}

- (NSString *)negotiatedProtocolVersion {
    @synchronized (self) {
        return _negotiatedProtocolVersion ?: MCP_PROTOCOL_VERSION_LATEST;
    }
}

- (void)setNegotiatedProtocolVersion:(NSString *)version {
    if (!MCPSupportsProtocolVersion(version)) {
        return;
    }
    @synchronized (self) {
        _negotiatedProtocolVersion = [version copy];
    }
}

#pragma mark - Server Lifecycle

- (void)performLifecycleSync:(dispatch_block_t)block {
    if (!block) return;
    if (dispatch_get_specific(MCPServerLifecycleQueueKey)) {
        block();
    } else {
        dispatch_sync(_lifecycleQueue, block);
    }
}

- (uint16_t)port {
    __block uint16_t port = 0;
    [self performLifecycleSync:^{
        port = self->_port;
    }];
    return port;
}

- (BOOL)isRunning {
    __block BOOL running = NO;
    [self performLifecycleSync:^{
        running = self->_running;
    }];
    return running;
}

- (void)startOnPort:(uint16_t)port {
    [self performLifecycleSync:^{
        self->_desiredRunning = YES;
        self->_desiredPort = port;

        if (self->_lifecycleState == MCPServerLifecycleStateStopped) {
            self->_startRetryToken++;
            self->_startRetryAttempt = 0;
            [self startListenerLockedOnPort:port];
            return;
        }

        if (self->_lifecycleState == MCPServerLifecycleStateRunning) {
            if (self->_port == port) {
                MCP_LOG(@"MCP server already running on port %d; start skipped", port);
            } else {
                MCP_LOG(@"MCP server switching from port %d to port %d", self->_port, port);
                [self beginStopLocked];
            }
            return;
        }

        MCP_LOG(@"MCP server start deferred while lifecycle state=%lu port=%d",
                (unsigned long)self->_lifecycleState,
                port);
    }];
}

- (void)restartOnPort:(uint16_t)port {
    [self performLifecycleSync:^{
        self->_desiredRunning = YES;
        self->_desiredPort = port;

        if (self->_lifecycleState == MCPServerLifecycleStateStopped) {
            self->_startRetryToken++;
            self->_startRetryAttempt = 0;
            [self startListenerLockedOnPort:port];
        } else if (self->_lifecycleState == MCPServerLifecycleStateRunning) {
            MCP_LOG(@"MCP server restart requested on port %d", port);
            [self beginStopLocked];
        } else {
            MCP_LOG(@"MCP server restart queued while lifecycle state=%lu port=%d",
                    (unsigned long)self->_lifecycleState,
                    port);
        }
    }];
}

- (void)startListenerLockedOnPort:(uint16_t)port {
    if (_lifecycleState != MCPServerLifecycleStateStopped) return;
    _lifecycleState = MCPServerLifecycleStateStarting;

    int sock = -1;
    int reuse = 1;
    int keepalive = 1;
    BOOL boundOk = NO;

    // 1. Prefer dual-stack AF_INET6 with IPV6_V6ONLY=0 so a single listener
    // accepts connections across Wi-Fi (en0), Cellular IPv4/IPv6 (pdp_ip0..4),
    // Tailscale/WireGuard VPN (utun*), USB, and loopback.
    sock = socket(AF_INET6, SOCK_STREAM, 0);
    if (sock >= 0) {
        int v6only = 0;
        setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
        setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
#ifdef SO_REUSEPORT
        setsockopt(sock, SOL_SOCKET, SO_REUSEPORT, &reuse, sizeof(reuse));
#endif
        setsockopt(sock, SOL_SOCKET, SO_KEEPALIVE, &keepalive, sizeof(keepalive));

        struct sockaddr_in6 addr6;
        memset(&addr6, 0, sizeof(addr6));
        addr6.sin6_len = sizeof(addr6);
        addr6.sin6_family = AF_INET6;
        addr6.sin6_port = htons(port);
        addr6.sin6_addr = in6addr_any;

        if (bind(sock, (struct sockaddr *)&addr6, sizeof(addr6)) == 0) {
            boundOk = YES;
        } else {
            close(sock);
            sock = -1;
        }
    }

    // 2. Fallback to AF_INET (0.0.0.0) if dual-stack AF_INET6 bind failed.
    if (!boundOk) {
        sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock < 0) {
            int socketError = errno;
            MCP_LOG(@"Failed to create socket: %s", strerror(socketError));
            _lifecycleState = MCPServerLifecycleStateStopped;
            [self scheduleStartRetryLockedOnPort:port error:socketError];
            return;
        }
        setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
#ifdef SO_REUSEPORT
        setsockopt(sock, SOL_SOCKET, SO_REUSEPORT, &reuse, sizeof(reuse));
#endif
        setsockopt(sock, SOL_SOCKET, SO_KEEPALIVE, &keepalive, sizeof(keepalive));

        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family      = AF_INET;
        addr.sin_port        = htons(port);
        addr.sin_addr.s_addr = INADDR_ANY;

        if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
            int socketError = errno;
            MCP_LOG(@"Failed to bind on port %d: %s", port, strerror(socketError));
            close(sock);
            _lifecycleState = MCPServerLifecycleStateStopped;
            [self scheduleStartRetryLockedOnPort:port error:socketError];
            return;
        }
    }

    if (!MCPSetCloseOnExec(sock)) {
        int socketError = errno;
        MCP_LOG(@"Failed to set close-on-exec on listener: %s", strerror(socketError));
        close(sock);
        _lifecycleState = MCPServerLifecycleStateStopped;
        [self scheduleStartRetryLockedOnPort:port error:socketError];
        return;
    }

    int socketFlags = fcntl(sock, F_GETFL, 0);
    if (socketFlags < 0 || fcntl(sock, F_SETFL, socketFlags | O_NONBLOCK) < 0) {
        int socketError = errno;
        MCP_LOG(@"Failed to make listener non-blocking: %s", strerror(socketError));
        close(sock);
        _lifecycleState = MCPServerLifecycleStateStopped;
        [self scheduleStartRetryLockedOnPort:port error:socketError];
        return;
    }

    if (listen(sock, MCP_MAX_ACTIVE_CLIENTS) < 0) {
        int socketError = errno;
        MCP_LOG(@"Failed to listen: %s", strerror(socketError));
        close(sock);
        _lifecycleState = MCPServerLifecycleStateStopped;
        [self scheduleStartRetryLockedOnPort:port error:socketError];
        return;
    }

    dispatch_source_t source = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ,
                                                      sock,
                                                      0,
                                                      _lifecycleQueue);
    if (!source) {
        MCP_LOG(@"Failed to create listener dispatch source on port %d", port);
        close(sock);
        _lifecycleState = MCPServerLifecycleStateStopped;
        [self scheduleStartRetryLockedOnPort:port error:ENOMEM];
        return;
    }

    uint64_t generation = ++_listenerGeneration;

    __weak typeof(self) weakSelf = self;
    dispatch_source_set_event_handler(source, ^{
        __strong typeof(weakSelf) self = weakSelf;
        if (!self) return;
        [self acceptClientsLockedFromSocket:sock generation:generation];
    });

    dispatch_source_set_cancel_handler(source, ^{
        close(sock);
        __strong typeof(weakSelf) self = weakSelf;
        if (!self) return;
        [self listenerDidCloseSocketLocked:sock generation:generation];
    });

    _serverSocket = sock;
    _acceptSource = source;
    _port = port;
    _running = YES;
    _lifecycleState = MCPServerLifecycleStateRunning;
    _acceptSourceSuspended = NO;
    _startRetryToken++;
    _startRetryAttempt = 0;

    dispatch_resume(source);
    [[MCPEventBus sharedInstance] start];
    MCP_LOG(@"MCP server v%@ started on port %d (dual-stack Wi-Fi + Cellular + EventBus)", MCP_SERVER_VERSION, port);
    dispatch_async(dispatch_get_main_queue(), ^{
        if (self->_bonjourService) {
            [self->_bonjourService stop];
            self->_bonjourService = nil;
        }
        NSNetService *svc = [[NSNetService alloc] initWithDomain:@"local."
                                                            type:@"_ios-mcp._tcp."
                                                            name:@""
                                                            port:(int)port];
        NSDictionary *txt = @{
            @"version": [MCP_SERVER_VERSION dataUsingEncoding:NSUTF8StringEncoding],
            @"path": [@"/mcp" dataUsingEncoding:NSUTF8StringEncoding],
            @"auth": [(IOSMCPApiAuthEnabled() ? @"bearer" : @"none") dataUsingEncoding:NSUTF8StringEncoding]
        };
        [svc setTXTRecordData:[NSNetService dataFromTXTRecordDictionary:txt]];
        [svc publish];
        self->_bonjourService = svc;
    });
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        [self maintainWanBridgePool];
    });
}

#pragma mark - Outbound Cellular/Wi-Fi WAN Reverse Bridge Pool

static int MCPConnectOutboundSocket(NSString *host,
                                    uint16_t port,
                                    BOOL forceCellular,
                                    NSString **outInterface,
                                    NSString **outError) {
    if (outInterface) *outInterface = @"default";
    if (outError) *outError = nil;
    if (!host.length || port == 0) {
        if (outError) *outError = @"Missing bridge host or port";
        return -1;
    }

    NSDictionary *netSummary = IOSMCPNetworkInterfacesSummary();
    NSString *cellIf = [netSummary[@"cellular_interface"] isKindOfClass:[NSString class]] ? netSummary[@"cellular_interface"] : @"pdp_ip0";
    unsigned int cellIfIdx = forceCellular ? if_nametoindex(cellIf.UTF8String) : 0;
    if (forceCellular && cellIfIdx == 0) {
        for (NSString *cand in @[@"pdp_ip0", @"pdp_ip1", @"pdp_ip2", @"pdp_ip3"]) {
            cellIfIdx = if_nametoindex(cand.UTF8String);
            if (cellIfIdx != 0) {
                cellIf = cand;
                break;
            }
        }
    }

    char portStr[16];
    snprintf(portStr, sizeof(portStr), "%u", (unsigned int)port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    int gai = getaddrinfo(host.UTF8String, portStr, &hints, &res);
    if (gai != 0 || !res) {
        if (outError) *outError = [NSString stringWithFormat:@"DNS resolve failed for %@: %s", host, gai_strerror(gai)];
        return -1;
    }

    int connectedFd = -1;
    NSString *lastErr = nil;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        MCPSetCloseOnExec(fd);

        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
        setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));

        if (forceCellular && cellIfIdx != 0) {
            if (ai->ai_family == AF_INET) {
                setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &cellIfIdx, sizeof(cellIfIdx));
            } else if (ai->ai_family == AF_INET6) {
                setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &cellIfIdx, sizeof(cellIfIdx));
            }
            if (outInterface) *outInterface = cellIf;
        }

        int fl = fcntl(fd, F_GETFL, 0);
        if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);

        int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc < 0 && errno != EINPROGRESS) {
            lastErr = [NSString stringWithFormat:@"%s", strerror(errno)];
            close(fd);
            continue;
        }
        if (rc != 0) {
            struct pollfd pfd = {.fd = fd, .events = POLLOUT, .revents = 0};
            int prc = poll(&pfd, 1, 5000);
            int soErr = 0;
            socklen_t soLen = sizeof(soErr);
            if (prc <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &soLen) < 0 || soErr != 0) {
                lastErr = [NSString stringWithFormat:@"connect timeout/error (%d)", soErr ?: errno];
                close(fd);
                continue;
            }
        }
        if (fl >= 0) fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
        connectedFd = fd;
        break;
    }

    freeaddrinfo(res);
    if (connectedFd < 0 && outError) {
        *outError = lastErr ?: @"Unable to connect to WAN bridge";
    }
    return connectedFd;
}

- (NSString *)currentWanTargetFingerprint {
    NSString *host = IOSMCPWanBridgeHost();
    if (!IOSMCPWanBridgeEnabled() || !host.length) {
        return @"disabled";
    }
    NSDictionary *net = IOSMCPNetworkInterfacesSummary();
    return [NSString stringWithFormat:@"%@:%u:cell=%d:wifi=%@:cell4=%@:cell6=%@",
            host,
            (unsigned int)IOSMCPWanBridgePort(),
            IOSMCPPreferCellularWan() ? 1 : 0,
            net[@"wifi_ipv4"] ?: @"",
            net[@"cellular_ipv4"] ?: @"",
            net[@"cellular_ipv6"] ?: @""];
}

- (void)handleNetworkOrWanConfigurationChange {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSString *newFp = [self currentWanTargetFingerprint];
        @synchronized (self->_wanBridgeLock) {
            if ([newFp isEqualToString:self->_wanBridgeLastTargetFingerprint] && self->_wanBridgeIdleSockets.count > 0) {
                return;
            }
            self->_wanBridgeLastTargetFingerprint = [newFp copy];
            for (NSNumber *n in self->_wanBridgeIdleSockets) {
                shutdown(n.intValue, SHUT_RDWR);
            }
            [self->_wanBridgeIdleSockets removeAllObjects];
        }
        [self maintainWanBridgePool];
    });
}

- (NSDictionary *)wanBridgeStatusSummary {
    NSString *host = IOSMCPWanBridgeHost();
    uint16_t port = IOSMCPWanBridgePort();
    BOOL enabled = IOSMCPWanBridgeEnabled();
    BOOL preferCell = IOSMCPPreferCellularWan();
    NSString *statusFile = [MCPResolvedJailbreakPath(@"/var/mobile/Library/Caches/ios-mcp-work") stringByAppendingPathComponent:@"wan_status.json"];
    NSData *statusData = [NSData dataWithContentsOfFile:statusFile];
    NSDictionary *diskStatus = nil;
    if (statusData.length > 0) {
        id parsed = [NSJSONSerialization JSONObjectWithData:statusData options:0 error:NULL];
        if ([parsed isKindOfClass:[NSDictionary class]]) diskStatus = parsed;
    }
    NSString *publicTunnelUrl = @"";
    if ([diskStatus[@"public_url"] isKindOfClass:[NSString class]] && [diskStatus[@"public_url"] length] > 0) {
        publicTunnelUrl = diskStatus[@"public_url"];
    } else if ([diskStatus[@"public_tunnel_url"] isKindOfClass:[NSString class]]) {
        publicTunnelUrl = diskStatus[@"public_tunnel_url"];
    }

    NSUInteger idleCount = 0;
    NSInteger connecting = 0;
    NSInteger activeReqs = 0;
    NSString *boundIf = @"";
    NSString *lastErr = @"";
    NSTimeInterval lastConn = 0;
    @synchronized (_wanBridgeLock) {
        idleCount = _wanBridgeIdleSockets.count;
        connecting = _wanBridgeConnectingCount;
        activeReqs = _wanBridgeActiveRequests;
        boundIf = _wanBridgeLastBoundInterface ?: @"";
        lastErr = _wanBridgeLastError ?: @"";
        lastConn = _wanBridgeLastConnectedAt;
    }

    return @{
        @"enabled": @(enabled),
        @"configured": @(host.length > 0),
        @"bridge_host": host ?: @"",
        @"bridge_port": @(port),
        @"prefer_cellular": @(preferCell),
        @"connected": @(idleCount > 0 || activeReqs > 0),
        @"idle_pool_connections": @(idleCount),
        @"connecting_workers": @(connecting),
        @"active_requests": @(activeReqs),
        @"bound_interface": boundIf,
        @"last_connected_at": @(lastConn),
        @"last_error": lastErr,
        @"public_tunnel_url": publicTunnelUrl
    };
}

// Caller holds _wanBridgeLock. The worker alone closes the descriptor.
- (BOOL)writeIdleControlLocked:(int)fd bytes:(const void *)bytes length:(size_t)length {
    NSNumber *key = @(fd);
    if (![_wanBridgeIdleSockets containsObject:key]) return NO;
    const uint8_t *cursor = bytes;
    while (length) {
        ssize_t n = send(fd, cursor, length, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            [_wanBridgeIdleSockets removeObject:key];
            shutdown(fd, SHUT_RDWR);
            return NO;
        }
        cursor += n;
        length -= (size_t)n;
    }
    return YES;
}

- (void)broadcastWanBridgeControlLine:(NSString *)line {
    if (!line.length) return;
    NSData *bytes = [line dataUsingEncoding:NSUTF8StringEncoding];
    if (!bytes.length) return;
    @synchronized (_wanBridgeLock) {
        for (NSNumber *n in _wanBridgeIdleSockets.allObjects)
            [self writeIdleControlLocked:n.intValue bytes:bytes.bytes length:bytes.length];
    }
}

- (void)publishSSEEvent:(NSString *)eventType payload:(NSDictionary *)payload {
    if (!eventType.length) return;
    [[MCPEventBus sharedInstance] publishEvent:eventType payload:payload];
}

- (void)maintainWanBridgePool {
    if (!self.isRunning || !IOSMCPWanBridgeEnabled()) return;
    NSString *host = IOSMCPWanBridgeHost();
    if (!host.length) return;

    NSInteger toSpawn = 0;
    @synchronized (_wanBridgeLock) {
        NSInteger total = (NSInteger)_wanBridgeIdleSockets.count + _wanBridgeConnectingCount;
        if (total < MCP_WAN_BRIDGE_POOL_SIZE) {
            toSpawn = MCP_WAN_BRIDGE_POOL_SIZE - total;
            _wanBridgeConnectingCount += toSpawn;
        }
    }

    for (NSInteger i = 0; i < toSpawn; i++) {
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            [self spawnWanBridgeWorker];
        });
    }
}

- (void)spawnWanBridgeWorker {
    NSString *host = IOSMCPWanBridgeHost();
    uint16_t bridgePort = IOSMCPWanBridgePort();
    BOOL preferCellular = IOSMCPPreferCellularWan();
    NSString *usedIf = nil;
    NSString *connErr = nil;

    int sock = MCPConnectOutboundSocket(host, bridgePort, preferCellular, &usedIf, &connErr);
    if (sock < 0 && !preferCellular) {
        // Automatic Cellular Failover: if default Wi-Fi route is blocked (e.g. school/corporate firewall),
        // retry bound directly to pdp_ip0 (Cellular Data)!
        NSDictionary *net = IOSMCPNetworkInterfacesSummary();
        if ([net[@"cellular_ipv4"] length] > 0 || [net[@"cellular_ipv6"] length] > 0) {
            sock = MCPConnectOutboundSocket(host, bridgePort, YES, &usedIf, &connErr);
        }
    }

    if (sock < 0) {
        @synchronized (_wanBridgeLock) {
            if (_wanBridgeConnectingCount > 0) _wanBridgeConnectingCount--;
            _wanBridgeLastError = connErr ?: @"connect failed";
        }
        return;
    }

    NSDictionary *net = IOSMCPNetworkInterfacesSummary();
    NSString *bridgeSecret = IOSMCPWanBridgeSecret();
    NSMutableDictionary *helloPayload = [NSMutableDictionary dictionaryWithDictionary:@{
        @"version": MCP_SERVER_VERSION,
        @"port": @(self.port ?: IOSMCPConfiguredPort()),
        @"mode": net[@"active_connection_mode"] ?: @"unknown",
        @"wifi_ipv4": net[@"wifi_ipv4"] ?: @"",
        @"wifi_ip": net[@"wifi_ipv4"] ?: @"",
        @"cellular_connected": net[@"cellular_connected"] ?: @NO,
        @"cellular_ipv4": net[@"cellular_ipv4"] ?: @"",
        @"cellular_ipv6": net[@"cellular_ipv6"] ?: @"",
        @"vpn_tailscale_ipv4": net[@"vpn_tailscale_ipv4"] ?: @"",
        @"vpn_ip": net[@"vpn_tailscale_ipv4"] ?: @"",
        @"bound_interface": usedIf ?: @"default",
        @"bound_if": usedIf ?: @"default",
        @"session_id": [self currentSessionId]
    }];
    if (bridgeSecret.length > 0) {
        helloPayload[@"bridge_secret"] = bridgeSecret;
    }
    NSData *helloJson = [NSJSONSerialization dataWithJSONObject:helloPayload options:0 error:nil];
    NSString *helloStr = [[NSString alloc] initWithData:helloJson encoding:NSUTF8StringEncoding] ?: @"{}";
    NSString *helloLine = [NSString stringWithFormat:@"MCP-HELLO %@\n", helloStr];
    NSData *helloBytes = [helloLine dataUsingEncoding:NSUTF8StringEncoding];
    if (!MCPWriteAllToFD(sock, helloBytes.bytes, helloBytes.length)) {
        close(sock);
        @synchronized (_wanBridgeLock) {
            if (_wanBridgeConnectingCount > 0) _wanBridgeConnectingCount--;
            _wanBridgeLastError = @"handshake write failed";
        }
        return;
    }

    @synchronized (_wanBridgeLock) {
        if (_wanBridgeConnectingCount > 0) _wanBridgeConnectingCount--;
        [_wanBridgeIdleSockets addObject:@(sock)];
        _wanBridgeLastBoundInterface = usedIf ?: @"default";
        _wanBridgeLastError = @"";
        _wanBridgeLastConnectedAt = [[NSDate date] timeIntervalSince1970];
        _wanBridgeLastTargetFingerprint = [[self currentWanTargetFingerprint] copy];
    }

    // Wait for MCP-PING or MCP-REQ line (1-byte line reader prevents consuming any HTTP request bytes)
    char lineBuf[256];
    size_t lineLen = 0;
    BOOL handoffToHttp = NO;

    while (self.isRunning && IOSMCPWanBridgeEnabled() && IOSMCPWanBridgeHost().length > 0) {
        struct pollfd pfd = {.fd = sock, .events = POLLIN, .revents = 0};
        int prc = poll(&pfd, 1, 25000);
        if (prc == 0) {
            // 25s keepalive heartbeat to hold cellular CGNAT pinhole open
            static const char kPing[] = "MCP-PING\n";
            @synchronized (_wanBridgeLock) {
                if (![self writeIdleControlLocked:sock bytes:kPing length:sizeof(kPing) - 1]) break;
            }
            continue;
        }
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        char ch = 0;
        ssize_t n = read(sock, &ch, 1);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        if (ch == '\n') {
            lineBuf[lineLen] = '\0';
            if (lineLen > 0 && lineBuf[lineLen - 1] == '\r') {
                lineBuf[lineLen - 1] = '\0';
            }
            if (strncmp(lineBuf, "MCP-PING", 8) == 0) {
                static const char kPong[] = "MCP-PONG\n";
                @synchronized (_wanBridgeLock) {
                    if (![self writeIdleControlLocked:sock bytes:kPong length:sizeof(kPong) - 1]) break;
                }
                lineLen = 0;
                continue;
            } else if (strncmp(lineBuf, "MCP-PONG", 8) == 0) {
                lineLen = 0;
                continue;
            } else if (strncmp(lineBuf, "MCP-REQ", 7) == 0) {
                handoffToHttp = YES;
                break;
            }
            lineLen = 0;
        } else if (lineLen + 1 < sizeof(lineBuf)) {
            lineBuf[lineLen++] = ch;
        } else {
            lineLen = 0;
        }
    }

    @synchronized (_wanBridgeLock) {
        handoffToHttp = handoffToHttp && [_wanBridgeIdleSockets containsObject:@(sock)];
        [_wanBridgeIdleSockets removeObject:@(sock)];
        if (handoffToHttp) {
            _wanBridgeActiveRequests++;
        }
    }

    // Immediately replenish the pool
    [self maintainWanBridgePool];

    if (handoffToHttp) {
        BOOL tookOwnership = NO;
        @try {
            if (MCPConfigureAcceptedSocket(sock)) {
                tookOwnership = [self handleClient:sock listenerPort:(self.port ?: IOSMCPConfiguredPort())];
            }
        } @finally {
            @synchronized (_wanBridgeLock) {
                if (_wanBridgeActiveRequests > 0) _wanBridgeActiveRequests--;
            }
            if (!tookOwnership) {
                close(sock);
            }
        }
    } else {
        close(sock);
    }
}


- (void)scheduleStartRetryLockedOnPort:(uint16_t)port error:(int)errorNumber {
    if (!_desiredRunning || _desiredPort != port ||
        _lifecycleState != MCPServerLifecycleStateStopped) {
        return;
    }

    if (_startRetryAttempt >= MCP_START_RETRY_MAX_ATTEMPTS) {
        MCP_LOG(@"MCP server retry limit reached on port %d after error %d (%s)",
                port,
                errorNumber,
                errorNumber ? strerror(errorNumber) : "unknown");
        return;
    }
    _startRetryAttempt++;
    NSUInteger shift = MIN(_startRetryAttempt > 0 ? _startRetryAttempt - 1 : 0, (NSUInteger)5);
    uint64_t delayMs = MIN((uint64_t)MCP_START_RETRY_INITIAL_MS << shift,
                           (uint64_t)MCP_START_RETRY_MAX_MS);
    uint64_t token = ++_startRetryToken;

    MCP_LOG(@"MCP server retry scheduled on port %d in %llu ms after error %d (%s)",
            port,
            (unsigned long long)delayMs,
            errorNumber,
            errorNumber ? strerror(errorNumber) : "unknown");

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delayMs * NSEC_PER_MSEC)),
                   _lifecycleQueue,
                   ^{
        if (self->_startRetryToken != token ||
            !self->_desiredRunning ||
            self->_desiredPort != port ||
            self->_lifecycleState != MCPServerLifecycleStateStopped) {
            return;
        }
        [self startListenerLockedOnPort:port];
    });
}

- (void)stop {
    [self performLifecycleSync:^{
        self->_desiredRunning = NO;
        self->_startRetryToken++;
        self->_startRetryAttempt = 0;
        if (self->_lifecycleState == MCPServerLifecycleStateRunning) {
            [self beginStopLocked];
        } else if (self->_lifecycleState == MCPServerLifecycleStateStopping) {
            [self shutdownActiveClientsLocked];
        }
    }];
}

- (void)beginStopLocked {
    if (_lifecycleState != MCPServerLifecycleStateRunning) return;

    _lifecycleState = MCPServerLifecycleStateStopping;
    _running = NO;
    [self shutdownActiveClientsLocked];

    if (_acceptSource) {
        if (_acceptSourceSuspended) {
            _acceptSourceSuspended = NO;
            dispatch_resume(_acceptSource);
        }
        dispatch_source_cancel(_acceptSource);
    } else {
        int socket = _serverSocket;
        uint64_t generation = _listenerGeneration;
        if (socket >= 0) close(socket);
        [self listenerDidCloseSocketLocked:socket generation:generation];
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        if (self->_bonjourService) {
            [self->_bonjourService stop];
            self->_bonjourService = nil;
        }
    });
    [[MCPAlertWatcher sharedInstance] stopAutoDismiss];
    [[MCPEventBus sharedInstance] stop];
    @synchronized (_sseLock) {
        for (MCPSSERegistration *writer in _sseClientSockets) {
            shutdown(writer.fd, SHUT_RDWR);
        }
        [_sseClientSockets removeAllObjects];
    }
    MCP_LOG(@"MCP server stopping");
}

- (void)listenerDidCloseSocketLocked:(int)socket generation:(uint64_t)generation {
    if (generation != _listenerGeneration || socket != _serverSocket) return;

    _acceptSource = nil;
    _serverSocket = -1;
    _port = 0;
    _running = NO;
    _lifecycleState = MCPServerLifecycleStateStopped;
    _acceptSourceSuspended = NO;
    MCP_LOG(@"MCP server stopped");

    if (_desiredRunning) {
        _startRetryToken++;
        _startRetryAttempt = 0;
        [self startListenerLockedOnPort:_desiredPort];
    }
}

- (void)acceptClientsLockedFromSocket:(int)socket generation:(uint64_t)generation {
    if (_lifecycleState != MCPServerLifecycleStateRunning ||
        generation != _listenerGeneration ||
        socket != _serverSocket) {
        return;
    }

    NSUInteger accepted = 0;
    while (accepted < MCP_MAX_ACCEPTS_PER_EVENT) {
        int client = accept(socket, NULL, NULL);
        if (client < 0) {
            int acceptError = errno;
            if (acceptError == EINTR) continue;
            if (acceptError == EMFILE || acceptError == ENFILE ||
                acceptError == ENOBUFS || acceptError == ENOMEM) {
                MCP_LOG(@"Temporarily pausing accepts on port %d after resource error: %s",
                        _port,
                        strerror(acceptError));
                [self backoffAcceptSourceLockedForSocket:socket generation:generation];
            } else if (acceptError != EAGAIN && acceptError != EWOULDBLOCK) {
                MCP_LOG(@"Failed to accept client on port %d: %s", _port, strerror(acceptError));
            }
            break;
        }
        accepted++;

        if (!MCPConfigureAcceptedSocket(client)) {
            int configurationError = errno;
            [MCPLogger log:@"client_socket_rejected sock=%d stage=configure errno=%d error=%s",
             client,
             configurationError,
             strerror(configurationError)];
            close(client);
            continue;
        }
        if (_activeClients.count >= MCP_MAX_ACTIVE_CLIENTS) {
            MCP_LOG(@"Rejecting client on port %d: active client limit reached (%lu)",
                    _port,
                    (unsigned long)_activeClients.count);
            MCPRejectOverloadedSocket(client);
            close(client);
            continue;
        }

        uint16_t listenerPort = _port;
        NSNumber *clientIdentifier = @(++_nextClientIdentifier);
        _activeClients[clientIdentifier] = @(client);

        dispatch_async(_clientQueue, ^{
            BOOL tookOwnership = NO;
            @try {
                tookOwnership = [self handleClient:client listenerPort:listenerPort];
            } @finally {
                dispatch_sync(self->_lifecycleQueue, ^{
                    NSNumber *registeredSocket = self->_activeClients[clientIdentifier];
                    if (registeredSocket && registeredSocket.intValue == client) {
                        [self->_activeClients removeObjectForKey:clientIdentifier];
                    }
                });
                if (!tookOwnership) {
                    close(client);
                }
            }
        });
    }
}

- (void)backoffAcceptSourceLockedForSocket:(int)socket generation:(uint64_t)generation {
    if (_acceptSourceSuspended || !_acceptSource ||
        _lifecycleState != MCPServerLifecycleStateRunning ||
        generation != _listenerGeneration || socket != _serverSocket) {
        return;
    }

    dispatch_source_t source = _acceptSource;
    _acceptSourceSuspended = YES;
    dispatch_suspend(source);

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,
                                 (int64_t)MCP_ACCEPT_RESOURCE_BACKOFF_MS * NSEC_PER_MSEC),
                   _lifecycleQueue,
                   ^{
        if (self->_acceptSourceSuspended &&
            self->_acceptSource == source &&
            self->_lifecycleState == MCPServerLifecycleStateRunning &&
            self->_listenerGeneration == generation &&
            self->_serverSocket == socket) {
            self->_acceptSourceSuspended = NO;
            dispatch_resume(source);
        }
    });
}

- (void)shutdownActiveClientsLocked {
    for (NSNumber *socketNumber in _activeClients.allValues) {
        int client = socketNumber.intValue;
        if (client >= 0) shutdown(client, SHUT_RDWR);
    }
}

#pragma mark - HTTP Handling

static NSDictionary<NSString *, NSString *> *MCPParseQueryParamsDict(NSString *queryString) {
    if (!queryString.length) return nil;
    NSMutableDictionary<NSString *, NSString *> *out = [NSMutableDictionary dictionary];
    for (NSString *pair in [queryString componentsSeparatedByString:@"&"]) {
        if (!pair.length) continue;
        NSRange eq = [pair rangeOfString:@"="];
        if (eq.location == NSNotFound) continue;
        NSString *name = [pair substringToIndex:eq.location];
        NSString *val = [pair substringFromIndex:eq.location + 1];
        val = [val stringByReplacingOccurrencesOfString:@"+" withString:@" "];
        val = [val stringByRemovingPercentEncoding] ?: val;
        if (name.length > 0) out[name] = val;
    }
    return out.count ? out : nil;
}

- (NSDictionary *)liveStatusSnapshot {
    return @{
        @"cellular": [[SystemCapabilitiesManager sharedInstance] cellularRadioSnapshotWithEgressProbe:NO] ?: @{},
        @"public_tunnel": [[SystemCapabilitiesManager sharedInstance] publicTunnelStatus] ?: @{},
        @"rotation_state": [[SystemCapabilitiesManager sharedInstance] latestRotationState] ?: @{}
    };
}

- (BOOL)handleClient:(int)clientSocket listenerPort:(uint16_t)listenerPort {
    MCPHTTPConnection *conn = [[MCPHTTPConnection alloc] init];
    conn.defaultProtocolVersion = [self negotiatedProtocolVersion];
    conn.defaultSessionId = [self currentSessionId];
    conn.logCallback = ^(NSString *line) {
        [MCPLogger log:@"%@", line];
    };
    __weak typeof(self) weakSelf = self;
    conn.largeWriteAcquire = ^BOOL(int sock, unsigned long long bytes, NSString *reqLogId) {
        __strong typeof(weakSelf) strongSelf = weakSelf;
        if (!strongSelf) return NO;
        return [strongSelf tryAcquireLargeResponseSlotForSocket:sock bytes:bytes requestLogId:reqLogId];
    };
    conn.largeWriteRelease = ^{
        __strong typeof(weakSelf) strongSelf = weakSelf;
        if (strongSelf) [strongSelf releaseLargeResponseSlot];
    };

    return [conn serveSocket:clientSocket
                listenerPort:listenerPort
                 shouldAbort:^BOOL {
        __strong typeof(weakSelf) strongSelf = weakSelf;
        return !strongSelf || !strongSelf.isRunning;
    }
              requestHandler:^(MCPHTTPRequest *req, MCPHTTPConnection *httpConn, BOOL *outTookOwnership, BOOL *outForceClose) {
        __strong typeof(weakSelf) strongSelf = weakSelf;
        if (!strongSelf) {
            if (outForceClose) *outForceClose = YES;
            return;
        }
        MCPHTTPAbortCheck abortCheck = ^BOOL { return !strongSelf.isRunning; };
        NSString *basePath = req.path ?: @"/";
        NSString *method = req.method ?: @"";
        NSString *protoHdr = req.protocolVersion;

        if ([basePath isEqualToString:@"/mcp"] && protoHdr.length > 0) {
            if (!MCPSupportsProtocolVersion(protoHdr)) {
                [httpConn writeErrorToSocket:req.clientSocket
                                      status:400
                                     message:[NSString stringWithFormat:@"Unsupported MCP protocol version: %@", protoHdr]
                             protocolVersion:[strongSelf negotiatedProtocolVersion]
                                   keepAlive:NO
                                 shouldAbort:abortCheck
                                requestLogId:req.requestLogId];
                if (outForceClose) *outForceClose = YES;
                return;
            }
            [strongSelf setNegotiatedProtocolVersion:protoHdr];
            httpConn.defaultProtocolVersion = protoHdr;
        }

        // Optional constant-time Bearer token auth (/health remains readable without leaking token).
        if (IOSMCPApiAuthEnabled() && IOSMCPApiAuthToken().length > 0 && ![basePath isEqualToString:@"/health"]) {
            if (![MCPHTTPConnection authorizeRequest:req expectedBearerToken:IOSMCPApiAuthToken()]) {
                [httpConn writeErrorToSocket:req.clientSocket
                                      status:401
                                     message:@"Unauthorized: valid Bearer token required"
                             protocolVersion:[strongSelf negotiatedProtocolVersion]
                                   keepAlive:NO
                                 shouldAbort:abortCheck
                                requestLogId:req.requestLogId];
                if (outForceClose) *outForceClose = YES;
                return;
            }
        }

        if ([method isEqualToString:@"POST"] && [basePath isEqualToString:@"/mcp"]) {
            int readErrStatus = 400;
            NSString *readErrMsg = nil;
            NSData *bodyData = [httpConn readMCPBodyForRequest:req
                                                   shouldAbort:abortCheck
                                                   errorStatus:&readErrStatus
                                                  errorMessage:&readErrMsg];
            if (!bodyData) {
                [httpConn writeErrorToSocket:req.clientSocket
                                      status:readErrStatus
                                     message:(readErrMsg ?: @"Invalid MCP request body")
                             protocolVersion:[strongSelf negotiatedProtocolVersion]
                                   keepAlive:NO
                                 shouldAbort:abortCheck
                                requestLogId:req.requestLogId];
                if (outForceClose) *outForceClose = YES;
                return;
            }

            int respStatus = 200;
            NSDictionary *response = [strongSelf handleMCPRequestData:bodyData request:req statusOut:&respStatus];
            httpConn.defaultSessionId = [strongSelf currentSessionId];
            httpConn.defaultProtocolVersion = [strongSelf negotiatedProtocolVersion];

            if (response) {
                if (![httpConn writeJSONToSocket:req.clientSocket
                                          status:respStatus
                                            body:response
                                       sessionId:[strongSelf currentSessionId]
                                 protocolVersion:[strongSelf negotiatedProtocolVersion]
                                       keepAlive:req.keepAlive
                                     shouldAbort:abortCheck
                                    requestLogId:req.requestLogId]) {
                    if (outForceClose) *outForceClose = YES;
                }
            } else {
                if (![httpConn writeEmptyToSocket:req.clientSocket
                                           status:(respStatus > 0 ? respStatus : 202)
                                        sessionId:[strongSelf currentSessionId]
                                  protocolVersion:[strongSelf negotiatedProtocolVersion]
                                        keepAlive:req.keepAlive
                                      shouldAbort:abortCheck
                                     requestLogId:req.requestLogId]) {
                    if (outForceClose) *outForceClose = YES;
                }
            }
        } else if ([basePath isEqualToString:@"/mcp"]) {
            [httpConn writeMethodNotAllowedToSocket:req.clientSocket
                                     allowedMethods:@"POST"
                                            message:@"Method Not Allowed"
                                    protocolVersion:[strongSelf negotiatedProtocolVersion]
                                          keepAlive:req.keepAlive
                                        shouldAbort:abortCheck
                                       requestLogId:req.requestLogId];
        } else if ([method isEqualToString:@"POST"] && [basePath isEqualToString:@"/upload_file"]) {
            int upStatus = 400;
            NSString *upErr = nil;
            NSDictionary *upBody = [httpConn streamUploadForRequest:req
                                                    uploadDirectory:MCPResolvedJailbreakPath(MCP_UPLOAD_DIR)
                                                           maxBytes:kMCPHTTPMaxUploadBytes
                                                        shouldAbort:abortCheck
                                                        errorStatus:&upStatus
                                                       errorMessage:&upErr];
            if (!upBody) {
                [httpConn writeErrorToSocket:req.clientSocket
                                      status:upStatus
                                     message:(upErr ?: @"File upload failed")
                             protocolVersion:[strongSelf negotiatedProtocolVersion]
                                   keepAlive:NO
                                 shouldAbort:abortCheck
                                requestLogId:req.requestLogId];
                if (outForceClose) *outForceClose = YES;
            } else {
                [httpConn writeJSONToSocket:req.clientSocket
                                     status:200
                                       body:upBody
                                  sessionId:[strongSelf currentSessionId]
                            protocolVersion:[strongSelf negotiatedProtocolVersion]
                                  keepAlive:req.keepAlive
                                shouldAbort:abortCheck
                               requestLogId:req.requestLogId];
            }
        } else if ([basePath isEqualToString:@"/upload_file"]) {
            [httpConn writeMethodNotAllowedToSocket:req.clientSocket
                                     allowedMethods:@"POST"
                                            message:@"Method Not Allowed"
                                    protocolVersion:[strongSelf negotiatedProtocolVersion]
                                          keepAlive:req.keepAlive
                                        shouldAbort:abortCheck
                                       requestLogId:req.requestLogId];
        } else if ([method isEqualToString:@"GET"] && [basePath isEqualToString:@"/download_file"]) {
            NSDictionary *deviceState = [[ScreenManager sharedInstance] deviceInteractionState];
            if (MCPDeviceStateRequiresWakeOrUnlock(deviceState)) {
                [httpConn writeErrorToSocket:req.clientSocket
                                      status:403
                                     message:@"Device is locked or screen is off; wake the device before downloading files"
                             protocolVersion:[strongSelf negotiatedProtocolVersion]
                                   keepAlive:req.keepAlive
                                 shouldAbort:abortCheck
                                requestLogId:req.requestLogId];
                return;
            }
            NSString *filePath = [req queryParameter:@"path"];
            if (!filePath.length) {
                [httpConn writeErrorToSocket:req.clientSocket
                                      status:400
                                     message:@"Missing required query parameter: path"
                             protocolVersion:[strongSelf negotiatedProtocolVersion]
                                   keepAlive:req.keepAlive
                                 shouldAbort:abortCheck
                                requestLogId:req.requestLogId];
                return;
            }
            BOOL isTemporary = NO;
            NSString *resolveError = nil;
            NSString *diskPath = [[FileSystemManager sharedInstance] resolveDownloadPath:filePath
                                                                             isTemporary:&isTemporary
                                                                                   error:&resolveError];
            if (!diskPath) {
                [httpConn writeErrorToSocket:req.clientSocket
                                      status:404
                                     message:(resolveError ?: @"File not found")
                             protocolVersion:[strongSelf negotiatedProtocolVersion]
                                   keepAlive:req.keepAlive
                                 shouldAbort:abortCheck
                                requestLogId:req.requestLogId];
                return;
            }
            int dlStatus = 500;
            NSString *dlErr = nil;
            BOOL ok = NO;
            @try {
                ok = [httpConn streamDownloadFileAtPath:diskPath
                                           downloadName:(filePath.lastPathComponent ?: @"file")
                                                request:req
                                            shouldAbort:abortCheck
                                            errorStatus:&dlStatus
                                           errorMessage:&dlErr];
            } @finally {
                if (isTemporary) [[NSFileManager defaultManager] removeItemAtPath:diskPath error:nil];
            }
            if (!ok) {
                if (dlStatus >= 400 && dlErr.length) {
                    [httpConn writeErrorToSocket:req.clientSocket
                                          status:dlStatus
                                         message:dlErr
                                 protocolVersion:[strongSelf negotiatedProtocolVersion]
                                       keepAlive:NO
                                     shouldAbort:abortCheck
                                    requestLogId:req.requestLogId];
                }
                if (outForceClose) *outForceClose = YES;
            }
        } else if ([basePath isEqualToString:@"/download_file"]) {
            [httpConn writeMethodNotAllowedToSocket:req.clientSocket
                                     allowedMethods:@"GET"
                                            message:@"Method Not Allowed"
                                    protocolVersion:[strongSelf negotiatedProtocolVersion]
                                          keepAlive:req.keepAlive
                                        shouldAbort:abortCheck
                                       requestLogId:req.requestLogId];
        } else if ([method isEqualToString:@"GET"] && [basePath isEqualToString:@"/stream.mjpeg"]) {
            NSInteger fps = 15;
            CGFloat quality = 0.65;
            NSInteger maxFrames = 300;
            NSString *fpsStr = [req queryParameter:@"fps"];
            NSString *qStr = [req queryParameter:@"quality"];
            NSString *mfStr = [req queryParameter:@"max_frames"];
            if (fpsStr.length) fps = [fpsStr integerValue];
            if (qStr.length) quality = (CGFloat)[qStr doubleValue];
            if (mfStr.length) maxFrames = [mfStr integerValue];
            [[ScreenStreamer sharedInstance] streamMJPEGToSocket:req.clientSocket fps:fps quality:quality maxFrames:maxFrames];
            if (outForceClose) *outForceClose = YES;
        } else if ([method isEqualToString:@"GET"] && [basePath isEqualToString:@"/events"]) {
            NSDictionary<NSString *, NSString *> *qp = MCPParseQueryParamsDict(req.queryString);
            BOOL adopted = [[MCPEventBus sharedInstance] acceptSSEClientSocket:req.clientSocket
                                                                       headers:req.headers
                                                                     sessionId:(req.sessionId ?: [strongSelf currentSessionId])
                                                                   queryParams:qp
                                                               initialSnapshot:[strongSelf liveStatusSnapshot]];
            if (adopted) {
                if (outTookOwnership) *outTookOwnership = YES;
            } else {
                if (outForceClose) *outForceClose = YES;
            }
        } else if ([method isEqualToString:@"GET"] && [basePath isEqualToString:@"/ws"]) {
            NSDictionary<NSString *, NSString *> *qp = MCPParseQueryParamsDict(req.queryString);
            BOOL adopted = [[MCPEventBus sharedInstance] acceptWebSocketClientSocket:req.clientSocket
                                                                             headers:req.headers
                                                                           sessionId:(req.sessionId ?: [strongSelf currentSessionId])
                                                                         queryParams:qp
                                                                         initialBody:req.initialBody
                                                                     initialSnapshot:[strongSelf liveStatusSnapshot]];
            if (adopted) {
                if (outTookOwnership) *outTookOwnership = YES;
            } else {
                [httpConn writeErrorToSocket:req.clientSocket
                                      status:400
                                     message:@"Invalid WebSocket upgrade request"
                             protocolVersion:[strongSelf negotiatedProtocolVersion]
                                   keepAlive:NO
                                 shouldAbort:abortCheck
                                requestLogId:req.requestLogId];
                if (outForceClose) *outForceClose = YES;
            }
        } else if ([method isEqualToString:@"GET"] && [basePath isEqualToString:@"/health"]) {
            NSDictionary *cellSnap = [[SystemCapabilitiesManager sharedInstance] cellularRadioSnapshotWithEgressProbe:NO];
            NSDictionary *health = @{
                @"status": @"ok",
                @"server": MCP_SERVER_NAME,
                @"version": MCP_SERVER_VERSION,
                @"port": @(req.listenerPort),
                @"auth_required": (IOSMCPApiAuthEnabled() && IOSMCPApiAuthToken().length > 0) ? @YES : @NO,
                @"protocolVersion": [strongSelf negotiatedProtocolVersion],
                @"supportedProtocolVersions": MCPSupportedProtocolVersions(),
                @"network": IOSMCPNetworkInterfacesSummary(),
                @"cellular": cellSnap ?: @{},
                @"wan_bridge": [strongSelf wanBridgeStatusSummary],
                @"event_bus": [[MCPEventBus sharedInstance] statusSummary] ?: @{},
                @"public_tunnel": [[SystemCapabilitiesManager sharedInstance] publicTunnelStatus],
                @"rotation_state": [[SystemCapabilitiesManager sharedInstance] latestRotationState]
            };
            [httpConn writeJSONToSocket:req.clientSocket
                                 status:200
                                   body:health
                              sessionId:[strongSelf currentSessionId]
                        protocolVersion:[strongSelf negotiatedProtocolVersion]
                              keepAlive:req.keepAlive
                            shouldAbort:abortCheck
                           requestLogId:nil];
        } else {
            [httpConn writeErrorToSocket:req.clientSocket
                                  status:404
                                 message:@"Not Found"
                         protocolVersion:[strongSelf negotiatedProtocolVersion]
                               keepAlive:req.keepAlive
                             shouldAbort:abortCheck
                            requestLogId:req.requestLogId];
        }
    }];
}

- (NSData *)readChunkedMCPBodyFromSocket:(int)clientSocket
                             initialBody:(const char *)initialBody
                       initialBodyLength:(ssize_t)initialBodyLength
                             errorStatus:(int *)errorStatus
                            errorMessage:(NSString **)errorMessage {
    NSMutableData *encoded = [NSMutableData data];
    if (initialBody && initialBodyLength > 0) {
        [encoded appendBytes:initialBody length:(NSUInteger)initialBodyLength];
    }

    NSMutableData *decoded = [NSMutableData data];
    NSUInteger offset = 0;

    BOOL (^readMore)(void) = ^BOOL {
        uint8_t chunk[MCP_UPLOAD_CHUNK];
        while (YES) {
            ssize_t n = read(clientSocket, chunk, sizeof(chunk));
            if (n < 0 && errno == EINTR) {
                continue;
            }
            if (n <= 0) {
                return NO;
            }
            [encoded appendBytes:chunk length:(NSUInteger)n];
            return YES;
        }
    };

    while (YES) {
        NSRange lineEnd = MCPFindCRLF(encoded, offset);
        while (lineEnd.location == NSNotFound) {
            NSUInteger pending = encoded.length - offset;
            NSUInteger scan = pending ? encoded.length - 1 : offset;
            BOOL splitCR = pending && ((const uint8_t *)encoded.bytes)[scan] == '\r';
            if (pending > MCP_MAX_CHUNK_LINE + (NSUInteger)splitCR) {
                MCPSetHTTPBodyError(errorStatus, errorMessage, 400, @"Malformed chunked MCP request body");
                return nil;
            }
            if (!readMore()) {
                MCPSetHTTPBodyError(errorStatus, errorMessage, 400, @"Incomplete chunked MCP request body");
                return nil;
            }
            lineEnd = MCPFindCRLF(encoded, scan);
        }

        NSUInteger length = lineEnd.location - offset;
        unsigned long long chunkSize = 0;
        if (length > MCP_MAX_CHUNK_LINE ||
            !MCPParseHTTPChunkSize((const uint8_t *)encoded.bytes + offset, length, &chunkSize)) {
            MCPSetHTTPBodyError(errorStatus, errorMessage, 400, @"Malformed chunked MCP request body");
            return nil;
        }

        offset = lineEnd.location + 2;
        if (chunkSize == 0) {
            return [decoded copy];
        }

        if (chunkSize > (unsigned long long)HTTP_BUF_SIZE ||
            decoded.length > HTTP_BUF_SIZE - (NSUInteger)chunkSize) {
            MCPSetHTTPBodyError(errorStatus, errorMessage, 413, @"MCP request body too large");
            return nil;
        }

        NSUInteger chunkLength = (NSUInteger)chunkSize;
        NSUInteger needed = chunkLength + 2;
        while (encoded.length < offset || encoded.length - offset < needed) {
            if (!readMore()) {
                MCPSetHTTPBodyError(errorStatus, errorMessage, 400, @"Incomplete chunked MCP request body");
                return nil;
            }
        }

        const uint8_t *bytes = encoded.bytes;
        if (bytes[offset + chunkLength] != '\r' || bytes[offset + chunkLength + 1] != '\n') {
            MCPSetHTTPBodyError(errorStatus, errorMessage, 400, @"Malformed chunked MCP request body");
            return nil;
        }

        [decoded appendBytes:bytes + offset length:chunkLength];
        offset += needed;

        if (offset > MCP_UPLOAD_CHUNK) {
            [encoded replaceBytesInRange:NSMakeRange(0, offset) withBytes:NULL length:0];
            offset = 0;
        }
    }
}

- (NSString *)uploadFileNameFromRequestPath:(NSString *)path headers:(NSDictionary *)headers {
    NSString *candidate = headers[@"x-filename"];
    if (candidate.length == 0 && path.length > 0) {
        NSString *componentSource = [@"http://ios-mcp" stringByAppendingString:path];
        NSURLComponents *components = [NSURLComponents componentsWithString:componentSource];
        for (NSURLQueryItem *item in components.queryItems) {
            if ([item.name isEqualToString:@"filename"] && item.value.length > 0) {
                candidate = item.value;
                break;
            }
        }
    }

    NSString *safeName = candidate.lastPathComponent;
    if (safeName.length == 0 || [safeName isEqualToString:@"."] || [safeName isEqualToString:@".."]) {
        safeName = @"upload.bin";
    }
    return safeName;
}

- (void)handleUploadFileRequestPath:(NSString *)path
                             headers:(NSDictionary *)headers
                       contentLength:(NSInteger)contentLength
                         initialBody:(const char *)initialBody
                   initialBodyLength:(ssize_t)initialBodyLength
                        clientSocket:(int)clientSocket
                         requestLogId:(NSString *)requestLogId {
    NSString *contentType = [headers[@"content-type"] lowercaseString] ?: @"";
    if ([contentType hasPrefix:@"multipart/form-data"]) {
        [self sendErrorResponse:clientSocket status:415 message:@"multipart/form-data is not supported; upload raw file bytes with curl --data-binary @file" requestLogId:requestLogId];
        return;
    }

    if (contentLength <= 0) {
        [self sendErrorResponse:clientSocket status:411 message:@"Content-Length is required for file upload" requestLogId:requestLogId];
        return;
    }
    if ((long long)contentLength > MCP_MAX_UPLOAD_BYTES) {
        [self sendErrorResponse:clientSocket status:413 message:@"File upload is too large" requestLogId:requestLogId];
        return;
    }

    struct timeval uploadTimeout = { .tv_sec = 120, .tv_usec = 0 };
    setsockopt(clientSocket, SOL_SOCKET, SO_RCVTIMEO, &uploadTimeout, sizeof(uploadTimeout));

    NSString *expect = [headers[@"expect"] lowercaseString] ?: @"";
    if ([expect containsString:@"100-continue"]) {
        NSData *continueData = [@"HTTP/1.1 100 Continue\r\n\r\n" dataUsingEncoding:NSUTF8StringEncoding];
        [self writeAll:clientSocket data:continueData requestLogId:requestLogId];
    }

    NSFileManager *fm = [NSFileManager defaultManager];
    NSError *dirError = nil;
    NSString *uploadDir = MCPResolvedJailbreakPath(MCP_UPLOAD_DIR);
    if (![fm createDirectoryAtPath:uploadDir
        withIntermediateDirectories:YES
                         attributes:@{NSFilePosixPermissions: @0777}
                              error:&dirError]) {
        [self sendErrorResponse:clientSocket status:500 message:[NSString stringWithFormat:@"Failed to create upload directory: %@", dirError.localizedDescription ?: @"unknown"] requestLogId:requestLogId];
        return;
    }
    chmod(uploadDir.fileSystemRepresentation, 0777);
    chown(uploadDir.fileSystemRepresentation, 501, 501);

    NSString *safeName = [self uploadFileNameFromRequestPath:path headers:headers];
    NSString *uploadId = [[NSUUID UUID] UUIDString];
    NSString *fileName = [NSString stringWithFormat:@"%@-%@", uploadId, safeName];
    NSString *destPath = [uploadDir stringByAppendingPathComponent:fileName];
    int fd = open(destPath.fileSystemRepresentation, O_CREAT | O_EXCL | O_WRONLY, 0644);
    if (fd < 0) {
        [self sendErrorResponse:clientSocket status:500 message:[NSString stringWithFormat:@"Failed to open upload file: %s", strerror(errno)] requestLogId:requestLogId];
        return;
    }

    BOOL ok = YES;
    BOOL writeFailed = NO;
    long long bytesWritten = 0;
    ssize_t remaining = (ssize_t)contentLength;
    ssize_t firstBytes = MIN(initialBodyLength, remaining);

    if (firstBytes > 0) {
        ok = MCPWriteAllToFD(fd, initialBody, (size_t)firstBytes);
        writeFailed = !ok;
        if (ok) {
            bytesWritten += firstBytes;
            remaining -= firstBytes;
        }
    }

    char *chunk = ok && remaining > 0 ? malloc(MCP_UPLOAD_CHUNK) : NULL;
    if (ok && remaining > 0 && !chunk) {
        ok = NO;
        writeFailed = YES;
    }

    while (ok && remaining > 0) {
        size_t toRead = (size_t)MIN((ssize_t)MCP_UPLOAD_CHUNK, remaining);
        ssize_t n = read(clientSocket, chunk, toRead);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            ok = NO;
            break;
        }
        if (!MCPWriteAllToFD(fd, chunk, (size_t)n)) {
            ok = NO;
            writeFailed = YES;
            break;
        }
        bytesWritten += n;
        remaining -= n;
    }

    if (chunk) free(chunk);
    if (close(fd) < 0) {
        ok = NO;
        writeFailed = YES;
    }

    if (!ok || remaining != 0) {
        [fm removeItemAtPath:destPath error:nil];
        NSString *message = writeFailed ? @"Failed to write uploaded file" : @"Incomplete file upload";
        [MCPLogger log:@"file_upload req=%@ sock=%d ok=no reason=%@ filename=%@ bytesWritten=%lld expected=%ld",
         requestLogId ?: @"-",
         clientSocket,
         writeFailed ? @"write_failed" : @"incomplete",
         MCPLogSafeFileName(safeName),
         bytesWritten,
         (long)contentLength];
        [self sendErrorResponse:clientSocket status:(writeFailed ? 500 : 400) message:message requestLogId:requestLogId];
        return;
    }

    [MCPLogger log:@"file_upload req=%@ sock=%d ok=yes filename=%@ bytes=%lld path=<upload:%@>",
     requestLogId ?: @"-",
     clientSocket,
     MCPLogSafeFileName(safeName),
     bytesWritten,
     uploadId ?: @"-"];

    NSDictionary *body = @{
        @"path": destPath,
        @"filename": safeName,
        @"size": @(bytesWritten)
    };
    [self sendJSONResponse:clientSocket status:200 body:body requestLogId:requestLogId];
}

// Extract and percent-decode the "path" query parameter from a request target.
static NSString *MCPQueryParameter(NSString *requestTarget, NSString *key) {
    NSRange q = [requestTarget rangeOfString:@"?"];
    if (q.location == NSNotFound) return nil;
    NSString *query = [requestTarget substringFromIndex:q.location + 1];
    for (NSString *pair in [query componentsSeparatedByString:@"&"]) {
        NSRange eq = [pair rangeOfString:@"="];
        if (eq.location == NSNotFound) continue;
        NSString *name = [pair substringToIndex:eq.location];
        if (![name isEqualToString:key]) continue;
        NSString *value = [pair substringFromIndex:eq.location + 1];
        value = [value stringByReplacingOccurrencesOfString:@"+" withString:@" "];
        return [value stringByRemovingPercentEncoding] ?: value;
    }
    return nil;
}

- (void)handleDownloadFileRequestPath:(NSString *)path
                         clientSocket:(int)clientSocket
                         requestLogId:(NSString *)requestLogId {
    // Honor the lock guard: do not serve device files while locked or screen off.
    NSDictionary *deviceState = [[ScreenManager sharedInstance] deviceInteractionState];
    if (MCPDeviceStateRequiresWakeOrUnlock(deviceState)) {
        [self sendErrorResponse:clientSocket status:403 message:@"Device is locked or screen is off; wake the device before downloading files" requestLogId:requestLogId];
        return;
    }

    NSString *filePath = MCPQueryParameter(path, @"path");
    if (filePath.length == 0) {
        [self sendErrorResponse:clientSocket status:400 message:@"Missing required query parameter: path" requestLogId:requestLogId];
        return;
    }

    BOOL isTemporary = NO;
    NSString *resolveError = nil;
    NSString *diskPath = [[FileSystemManager sharedInstance] resolveDownloadPath:filePath
                                                                     isTemporary:&isTemporary
                                                                           error:&resolveError];
    if (!diskPath) {
        [self sendErrorResponse:clientSocket status:404 message:(resolveError ?: @"File not found") requestLogId:requestLogId];
        return;
    }

    int fd = open(diskPath.fileSystemRepresentation, O_RDONLY);
    if (fd < 0) {
        if (isTemporary) [[NSFileManager defaultManager] removeItemAtPath:diskPath error:nil];
        [self sendErrorResponse:clientSocket status:500 message:[NSString stringWithFormat:@"Failed to open file: %s", strerror(errno)] requestLogId:requestLogId];
        return;
    }

    struct stat st;
    int statResult = fstat(fd, &st);
    if (statResult < 0 || st.st_size < 0) {
        int statError = statResult < 0 ? errno : EIO;
        close(fd);
        if (isTemporary) [[NSFileManager defaultManager] removeItemAtPath:diskPath error:nil];
        [self sendErrorResponse:clientSocket
                          status:500
                         message:[NSString stringWithFormat:@"Failed to inspect file: %s", strerror(statError)]
                    requestLogId:requestLogId];
        return;
    }
    long long fileSize = st.st_size;

    char *chunk = NULL;
    if (fileSize > 0) {
        chunk = malloc(MCP_UPLOAD_CHUNK);
        if (!chunk) {
            close(fd);
            if (isTemporary) [[NSFileManager defaultManager] removeItemAtPath:diskPath error:nil];
            [self sendErrorResponse:clientSocket
                              status:500
                             message:@"Failed to allocate download buffer"
                        requestLogId:requestLogId];
            return;
        }
    }

    BOOL ownsLargeResponseSlot = fileSize >= MCP_LARGE_WRITE_THRESHOLD;
    if (ownsLargeResponseSlot &&
        ![self tryAcquireLargeResponseSlotForSocket:clientSocket
                                              bytes:(unsigned long long)fileSize
                                       requestLogId:requestLogId]) {
        if (chunk) free(chunk);
        close(fd);
        if (isTemporary) [[NSFileManager defaultManager] removeItemAtPath:diskPath error:nil];
        [self sendErrorResponse:clientSocket
                          status:503
                         message:@"Server is busy; retry the download later"
                    requestLogId:requestLogId];
        [MCPLogger log:@"file_download req=%@ sock=%d ok=no bytes=0 privilegedTemp=%@ reason=busy",
         requestLogId ?: @"-", clientSocket, isTemporary ? @"yes" : @"no"];
        return;
    }

    BOOL writeSucceeded = YES;
    long long sent = 0;
    @try {
        NSString *downloadName = filePath.lastPathComponent ?: @"file";
        NSString *header = [NSString stringWithFormat:
            @"HTTP/1.1 200 OK\r\n"
            @"Content-Type: application/octet-stream\r\n"
            @"Content-Length: %lld\r\n"
            @"Content-Disposition: attachment; filename=\"%@\"\r\n"
            @"Connection: close\r\n"
            @"\r\n",
            fileSize, downloadName];
        writeSucceeded = [self writeAll:clientSocket
                                   data:[header dataUsingEncoding:NSUTF8StringEncoding]
                      noProgressTimeout:MCP_DOWNLOAD_SEND_TIMEOUT_SECONDS
                           requestLogId:requestLogId];

        if (chunk && writeSucceeded) {
            while (sent < fileSize) {
                size_t want = (size_t)MIN((long long)MCP_UPLOAD_CHUNK, fileSize - sent);
                ssize_t n = read(fd, chunk, want);
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) { writeSucceeded = NO; break; }
                NSData *data = [NSData dataWithBytesNoCopy:chunk length:(NSUInteger)n freeWhenDone:NO];
                if (![self writeAll:clientSocket
                               data:data
                  noProgressTimeout:MCP_DOWNLOAD_SEND_TIMEOUT_SECONDS
                       requestLogId:requestLogId]) {
                    writeSucceeded = NO;
                    break;
                }
                sent += n;
            }
        }
    } @finally {
        if (chunk) free(chunk);
        close(fd);
        if (isTemporary) [[NSFileManager defaultManager] removeItemAtPath:diskPath error:nil];
        if (ownsLargeResponseSlot) [self releaseLargeResponseSlot];
    }

    [MCPLogger log:@"file_download req=%@ sock=%d ok=%@ bytes=%lld privilegedTemp=%@",
     requestLogId ?: @"-", clientSocket, writeSucceeded ? @"yes" : @"no", sent, isTemporary ? @"yes" : @"no"];
}

static NSString *MCPRedactedLogText(NSString *s) {
    if (![s isKindOfClass:[NSString class]] || s.length == 0) {
        return @"-";
    }

    NSString *text = [[s stringByReplacingOccurrencesOfString:@"\r" withString:@" "]
                      stringByReplacingOccurrencesOfString:@"\n" withString:@" "];
    static NSArray<NSDictionary *> *compiled;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSArray<NSDictionary<NSString *, NSString *> *> *rules = @[
            @{@"pattern": @"(?i)\\b[a-z][a-z0-9+.-]*://[^\\s\\\"'<>]+", @"replacement": @"<url>"},
            @{@"pattern": @"(?i)\\b(prefs|app-prefs):[^\\s\\\"'<>]+", @"replacement": @"<url>"},
            @{@"pattern": @"(/private)?/(var|tmp|Applications|User|Users|Library)[^\\s\\\"'<>]*", @"replacement": @"<path>"}
        ];
        NSMutableArray *entries = [NSMutableArray arrayWithCapacity:rules.count];
        for (NSDictionary *rule in rules) {
            NSRegularExpression *regex = [NSRegularExpression regularExpressionWithPattern:rule[@"pattern"]
                                                                                options:0 error:NULL];
            if (regex) [entries addObject:@{@"regex": regex, @"replacement": rule[@"replacement"]}];
        }
        compiled = [entries copy];
    });
    for (NSDictionary *rule in compiled) {
        NSRegularExpression *regex = rule[@"regex"];
        text = [regex stringByReplacingMatchesInString:text
                                               options:0
                                                 range:NSMakeRange(0, text.length)
                                          withTemplate:rule[@"replacement"]];
    }
    return text;
}

static NSString *MCPLogSnippet(NSString *s, NSUInteger maxLen) {
    if (![s isKindOfClass:[NSString class]] || s.length == 0) {
        return @"-";
    }
    NSString *t = MCPRedactedLogText(s);
    if (t.length > maxLen) {
        t = [[t substringToIndex:maxLen] stringByAppendingString:@"…"];
    }
    return t;
}

static NSString *MCPFirstResultText(NSDictionary *result) {
    NSArray *content = [result[@"content"] isKindOfClass:[NSArray class]] ? result[@"content"] : nil;
    for (id item in content) {
        if ([item isKindOfClass:[NSDictionary class]] &&
            [item[@"type"] isEqual:@"text"] &&
            [item[@"text"] isKindOfClass:[NSString class]]) {
            return item[@"text"];
        }
    }
    return nil;
}

static BOOL MCPRunCommandResultTextHasExitCode(NSString *text) {
    if (![text isKindOfClass:[NSString class]] || text.length == 0) {
        return NO;
    }
    NSData *data = [text dataUsingEncoding:NSUTF8StringEncoding];
    if (!data) {
        return NO;
    }
    id json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    return [json isKindOfClass:[NSDictionary class]] && ((NSDictionary *)json)[@"exitCode"] != nil;
}

static NSString *MCPLogId(id reqId) {
    if (!reqId || reqId == [NSNull null]) {
        return @"-";
    }
    NSString *raw = nil;
    if ([reqId isKindOfClass:[NSString class]]) {
        raw = reqId;
    } else if ([reqId respondsToSelector:@selector(stringValue)]) {
        raw = [reqId stringValue];
    } else {
        raw = [reqId description];
    }
    return MCPLogSnippet(raw, 128);
}

- (NSDictionary *)handleMCPRequestData:(NSData *)bodyData
                               request:(MCPHTTPRequest *)httpReq
                             statusOut:(int *)statusOut {
    if (statusOut) *statusOut = 200;
    NSString *session = httpReq.sessionId;
    NSString *requestLogId = httpReq.requestLogId;
    int clientSocket = httpReq.clientSocket;
    if ([session isKindOfClass:[NSString class]] && session.length > 0) {
        @synchronized (self) {
            if (![_sessionId isEqualToString:session]) {
                _sessionId = [session copy];
                NSString *sessFile = [MCPResolvedJailbreakPath(@"/var/mobile/Library/Caches/ios-mcp-work") stringByAppendingPathComponent:@".mcp_session_id"];
                [_sessionId writeToFile:sessFile atomically:YES encoding:NSUTF8StringEncoding error:nil];
            }
        }
    }
    NSDate *mcpStart = [NSDate date];
    id logReqId = nil;
    NSString *methodName = @"<parse_error>";
    NSString *toolName = nil;
    MCPOCRRequestContext *ocrContext = nil;

    @try {
        NSError *jsonError = nil;
        id jsonObj = [NSJSONSerialization JSONObjectWithData:bodyData options:0 error:&jsonError];
        if (jsonError || ![jsonObj isKindOfClass:[NSDictionary class]]) {
            NSDictionary *errResp = @{
                @"jsonrpc": @"2.0",
                @"id": [NSNull null],
                @"error": @{@"code": @(-32700), @"message": @"Parse error"}
            };
            [MCPLogger log:@"mcp_request req=%@ sock=%d id=- method=%@ tool=- response=error errorCode=-32700 errorMsg=Parse error durationMs=%.0f",
             requestLogId ?: @"-", clientSocket, methodName,
             [[NSDate date] timeIntervalSinceDate:mcpStart] * 1000.0];
            return errResp;
        }

        NSDictionary *request = (NSDictionary *)jsonObj;
        logReqId = request[@"id"];
        methodName = [request[@"method"] isKindOfClass:[NSString class]] ? request[@"method"] : @"<missing>";
        NSDictionary *params = [request[@"params"] isKindOfClass:[NSDictionary class]] ? request[@"params"] : nil;
        if ([methodName isEqualToString:@"tools/call"]) {
            toolName = [params[@"name"] isKindOfClass:[NSString class]] ? params[@"name"] : @"<missing>";
        }

        if ([methodName isEqualToString:@"notifications/cancelled"]) {
            [MCPOCRRequestContext cancelRequest:params[@"requestId"] session:session];
            if (statusOut) *statusOut = 202;
            return nil;
        }
        NSDictionary *arguments = [params[@"arguments"] isKindOfClass:NSDictionary.class] ? params[@"arguments"] : nil;
        BOOL performsOCR = [toolName isEqualToString:@"ocr_screen"];
        if ([toolName isEqualToString:@"describe_screen"]) {
            BOOL includeOCR = NO;
            performsOCR = MCPBoolFromArgs(arguments, @"include_ocr", NO, &includeOCR, NULL) && includeOCR;
        }
        if (performsOCR && [(arguments[@"engine"] ?: [OCRManager defaultEngine]) isEqual:@"paddleocr"]) {
            ocrContext = [MCPOCRRequestContext beginRequest:request[@"id"] session:session socket:clientSocket];
            if (!ocrContext) {
                return [self mcpError:request[@"id"] code:-32600 message:@"Duplicate active OCR request id"];
            }
        }
        NSDictionary *response = [self routeMCPRequest:request];
        NSString *responseKind = @"notification";
        NSString *detail = @"";
        if ([response[@"error"] isKindOfClass:[NSDictionary class]]) {
            responseKind = @"error";
            NSDictionary *err = response[@"error"];
            detail = [NSString stringWithFormat:@" errorCode=%@ errorMsg=%@",
                      err[@"code"] ?: @"?",
                      MCPLogSnippet([err[@"message"] isKindOfClass:[NSString class]] ? err[@"message"] : nil, 256)];
        } else if ([response[@"result"] isKindOfClass:[NSDictionary class]]) {
            NSDictionary *result = response[@"result"];
            if ([result[@"isError"] respondsToSelector:@selector(boolValue)] && [result[@"isError"] boolValue]) {
                responseKind = @"tool_error";
                NSString *errText = MCPFirstResultText(result);
                if ([toolName isEqualToString:@"run_command"] && MCPRunCommandResultTextHasExitCode(errText)) {
                    detail = @" errorText=<see run_command line>";
                } else {
                    detail = [NSString stringWithFormat:@" errorText=%@", MCPLogSnippet(errText, 256)];
                }
            } else {
                responseKind = @"result";
            }
        }
        [MCPLogger log:@"mcp_request req=%@ sock=%d id=%@ method=%@ tool=%@ response=%@%@ durationMs=%.0f",
         requestLogId ?: @"-", clientSocket, MCPLogId(request[@"id"]), methodName ?: @"<nil>",
         toolName ?: @"-", responseKind, detail,
         [[NSDate date] timeIntervalSinceDate:mcpStart] * 1000.0];

        if (!response && statusOut) *statusOut = 202;
        return response;
    } @catch (NSException *exception) {
        MCP_LOG(@"Unhandled exception while processing MCP request: %@ - %@", exception.name, exception.reason);
        [MCPLogger log:@"mcp_request req=%@ sock=%d id=%@ method=%@ tool=%@ response=error errorCode=-32000 errorMsg=%@ durationMs=%.0f",
         requestLogId ?: @"-", clientSocket, MCPLogId(logReqId), methodName ?: @"<exception>",
         toolName ?: @"-", MCPLogSnippet(exception.reason ?: exception.name ?: @"unknown", 256),
         [[NSDate date] timeIntervalSinceDate:mcpStart] * 1000.0];
        return @{
            @"jsonrpc": @"2.0",
            @"id": [NSNull null],
            @"error": @{
                @"code": @(-32000),
                @"message": [NSString stringWithFormat:@"Internal server exception: %@", exception.reason ?: exception.name ?: @"unknown"]
            }
        };
    } @finally {
        [ocrContext finish];
    }
}

- (void)handleMCPRequest:(NSData *)bodyData clientSocket:(int)clientSocket requestLogId:(NSString *)requestLogId session:(NSString *)session {
    if ([session isKindOfClass:[NSString class]] && session.length > 0) {
        @synchronized (self) {
            if (![_sessionId isEqualToString:session]) {
                _sessionId = [session copy];
                NSString *sessFile = [MCPResolvedJailbreakPath(@"/var/mobile/Library/Caches/ios-mcp-work") stringByAppendingPathComponent:@".mcp_session_id"];
                [_sessionId writeToFile:sessFile atomically:YES encoding:NSUTF8StringEncoding error:nil];
            }
        }
    }
    NSDate *mcpStart = [NSDate date];
    id logReqId = nil;
    NSString *methodName = @"<parse_error>";
    NSString *toolName = nil;
    MCPOCRRequestContext *ocrContext = nil;

    @try {
        NSError *jsonError;
        id jsonObj = [NSJSONSerialization JSONObjectWithData:bodyData options:0 error:&jsonError];
        if (jsonError || ![jsonObj isKindOfClass:[NSDictionary class]]) {
            NSDictionary *errResp = @{
                @"jsonrpc": @"2.0",
	                @"id": [NSNull null],
	                @"error": @{@"code": @(-32700), @"message": @"Parse error"}
	            };
            [MCPLogger log:@"mcp_request req=%@ sock=%d id=- method=%@ tool=- response=error errorCode=-32700 errorMsg=Parse error durationMs=%.0f",
             requestLogId ?: @"-",
             clientSocket,
             methodName,
             [[NSDate date] timeIntervalSinceDate:mcpStart] * 1000.0];
            [self sendJSONResponse:clientSocket status:200 body:errResp requestLogId:requestLogId];
            return;
        }

        NSDictionary *request = (NSDictionary *)jsonObj;
        logReqId = request[@"id"];
        methodName = [request[@"method"] isKindOfClass:[NSString class]] ? request[@"method"] : @"<missing>";
        NSDictionary *params = [request[@"params"] isKindOfClass:[NSDictionary class]] ? request[@"params"] : nil;
        if ([methodName isEqualToString:@"tools/call"]) {
            toolName = [params[@"name"] isKindOfClass:[NSString class]] ? params[@"name"] : @"<missing>";
        }

        if ([methodName isEqualToString:@"notifications/cancelled"]) {
            [MCPOCRRequestContext cancelRequest:params[@"requestId"] session:session];
            [self sendEmptyResponse:clientSocket status:202 requestLogId:requestLogId];
            return;
        }
        NSDictionary *arguments = [params[@"arguments"] isKindOfClass:NSDictionary.class] ? params[@"arguments"] : nil;
        BOOL performsOCR = [toolName isEqualToString:@"ocr_screen"];
        if ([toolName isEqualToString:@"describe_screen"]) {
            BOOL includeOCR = NO;
            performsOCR = MCPBoolFromArgs(arguments, @"include_ocr", NO, &includeOCR, NULL) && includeOCR;
        }
        // Resolve omitted engine exactly as the execution layer does: default Paddle
        // requests also need cancellation, disconnect and request-deadline tracking.
        if (performsOCR && [(arguments[@"engine"] ?: [OCRManager defaultEngine]) isEqual:@"paddleocr"]) {
            ocrContext = [MCPOCRRequestContext beginRequest:request[@"id"] session:session socket:clientSocket];
            if (!ocrContext) {
                [self sendJSONResponse:clientSocket status:200 body:[self mcpError:request[@"id"] code:-32600 message:@"Duplicate active OCR request id"] requestLogId:requestLogId];
                return;
            }
        }
        NSDictionary *response = [self routeMCPRequest:request];

    // Internal server helper comment
    // Internal server helper comment
        NSString *responseKind = @"notification";
        NSString *detail = @"";
        if ([response[@"error"] isKindOfClass:[NSDictionary class]]) {
            responseKind = @"error";
            NSDictionary *err = response[@"error"];
            detail = [NSString stringWithFormat:@" errorCode=%@ errorMsg=%@",
                      err[@"code"] ?: @"?",
                      MCPLogSnippet([err[@"message"] isKindOfClass:[NSString class]] ? err[@"message"] : nil, 256)];
        } else if ([response[@"result"] isKindOfClass:[NSDictionary class]]) {
            NSDictionary *result = response[@"result"];
            if ([result[@"isError"] respondsToSelector:@selector(boolValue)] && [result[@"isError"] boolValue]) {
                responseKind = @"tool_error";
                NSString *errText = MCPFirstResultText(result);
    // Internal server helper comment
    // Internal server helper comment
    // Internal server helper comment
                if ([toolName isEqualToString:@"run_command"] &&
                    MCPRunCommandResultTextHasExitCode(errText)) {
                    detail = @" errorText=<see run_command line>";
                } else {
                    detail = [NSString stringWithFormat:@" errorText=%@", MCPLogSnippet(errText, 256)];
                }
            } else {
                responseKind = @"result";
            }
        }
        [MCPLogger log:@"mcp_request req=%@ sock=%d id=%@ method=%@ tool=%@ response=%@%@ durationMs=%.0f",
         requestLogId ?: @"-",
         clientSocket,
         MCPLogId(request[@"id"]),
         methodName ?: @"<nil>",
         toolName ?: @"-",
         responseKind,
         detail,
         [[NSDate date] timeIntervalSinceDate:mcpStart] * 1000.0];

        if (response) {
            [self sendJSONResponse:clientSocket status:200 body:response requestLogId:requestLogId];
        } else {
            // Notification — no response needed, but send 202
            [self sendEmptyResponse:clientSocket status:202 requestLogId:requestLogId];
        }
    } @catch (NSException *exception) {
        MCP_LOG(@"Unhandled exception while processing MCP request: %@ - %@", exception.name, exception.reason);
        [MCPLogger log:@"mcp_request req=%@ sock=%d id=%@ method=%@ tool=%@ response=error errorCode=-32000 errorMsg=%@ durationMs=%.0f",
         requestLogId ?: @"-",
         clientSocket,
         MCPLogId(logReqId),
         methodName ?: @"<exception>",
         toolName ?: @"-",
         MCPLogSnippet(exception.reason ?: exception.name ?: @"unknown", 256),
         [[NSDate date] timeIntervalSinceDate:mcpStart] * 1000.0];
        NSDictionary *errResp = @{
            @"jsonrpc": @"2.0",
            @"id": [NSNull null],
            @"error": @{
                @"code": @(-32000),
                @"message": [NSString stringWithFormat:@"Internal server exception: %@", exception.reason ?: exception.name ?: @"unknown"]
            }
        };
        [self sendJSONResponse:clientSocket status:200 body:errResp requestLogId:requestLogId];
    } @finally {
        [ocrContext finish];
    }
}

#pragma mark - MCP Protocol Router

- (NSDictionary *)routeMCPRequest:(NSDictionary *)request {
    id methodValue = request[@"method"];
    NSString *method = [methodValue isKindOfClass:[NSString class]] ? methodValue : nil;
    id reqId = request[@"id"];
    id paramsValue = request[@"params"];
    NSDictionary *params = nil;

    if (!method) {
        return [self mcpError:reqId code:-32600 message:@"Invalid request: method must be a string"];
    }

    if (!paramsValue || paramsValue == [NSNull null]) {
        params = @{};
    } else if ([paramsValue isKindOfClass:[NSDictionary class]]) {
        params = paramsValue;
    } else {
        return [self mcpError:reqId code:-32602 message:@"Invalid params: expected object"];
    }

    if ([method isEqualToString:@"initialize"]) {
        return [self handleInitialize:reqId params:params];
    } else if ([method isEqualToString:@"notifications/initialized"]) {
        return nil; // notification, no response
    } else if ([method isEqualToString:@"ping"]) {
        return @{@"jsonrpc": @"2.0", @"id": reqId ?: [NSNull null], @"result": @{}};
    } else if ([method isEqualToString:@"tools/list"]) {
        return [self handleToolsList:reqId params:params];
    } else if ([method isEqualToString:@"tools/call"]) {
        return [self handleToolsCall:reqId params:params];
    } else if ([method isEqualToString:@"resources/list"]) {
        return @{
            @"jsonrpc": @"2.0",
            @"id": reqId ?: [NSNull null],
            @"result": @{
                @"resources": @[
                    @{@"uri": @"ios://device/network", @"name": @"Device Network Interfaces", @"mimeType": @"application/json", @"description": @"Live Wi-Fi, Cellular (pdp_ip*), VPN/Tailscale, and CGNAT interface summary"},
                    @{@"uri": @"ios://device/cellular", @"name": @"Cellular Radio & Egress Capabilities", @"mimeType": @"application/json", @"description": @"Live SIM, carrier, RAT, Airplane Mode, cellular egress reachability, and IP rotation capabilities"},
                    @{@"uri": @"ios://device/rotation-history", @"name": @"Cellular Egress IP Rotation History", @"mimeType": @"application/json", @"description": @"Last 50 carrier egress IP rotations and active rotation job state"},
                    @{@"uri": @"ios://device/health", @"name": @"iOS MCP Server Health", @"mimeType": @"application/json", @"description": @"Server version, port, WAN bridge status, and standalone public tunnel state"}
                ]
            }
        };
    } else if ([method isEqualToString:@"resources/read"]) {
        NSString *uri = [params[@"uri"] isKindOfClass:[NSString class]] ? params[@"uri"] : @"";
        NSDictionary *payload = nil;
        if ([uri isEqualToString:@"ios://device/network"]) {
            payload = IOSMCPNetworkInterfacesSummary();
        } else if ([uri isEqualToString:@"ios://device/cellular"]) {
            payload = [[SystemCapabilitiesManager sharedInstance] cellularRadioSnapshotWithEgressProbe:NO];
        } else if ([uri isEqualToString:@"ios://device/rotation-history"]) {
            payload = @{
                @"latest": [[SystemCapabilitiesManager sharedInstance] latestRotationState],
                @"history": [[SystemCapabilitiesManager sharedInstance] rotationHistory]
            };
        } else if ([uri isEqualToString:@"ios://device/health"]) {
            payload = @{
                @"status": @"ok",
                @"version": MCP_SERVER_VERSION,
                @"port": @(self.port ?: IOSMCPConfiguredPort()),
                @"network": IOSMCPNetworkInterfacesSummary(),
                @"cellular": [[SystemCapabilitiesManager sharedInstance] cellularRadioSnapshotWithEgressProbe:NO],
                @"wan_bridge": [self wanBridgeStatusSummary],
                @"public_tunnel": [[SystemCapabilitiesManager sharedInstance] publicTunnelStatus]
            };
        } else {
            return [self mcpError:reqId code:-32602 message:[NSString stringWithFormat:@"Unknown resource URI: %@", uri]];
        }
        NSData *j = [NSJSONSerialization dataWithJSONObject:(payload ?: @{}) options:NSJSONWritingPrettyPrinted error:NULL];
        NSString *txt = j ? [[NSString alloc] initWithData:j encoding:NSUTF8StringEncoding] : @"{}";
        return @{
            @"jsonrpc": @"2.0",
            @"id": reqId ?: [NSNull null],
            @"result": @{
                @"contents": @[
                    @{@"uri": uri, @"mimeType": @"application/json", @"text": txt ?: @"{}"}
                ]
            }
        };
    } else {
        return @{
            @"jsonrpc": @"2.0",
            @"id": reqId ?: [NSNull null],
            @"error": @{@"code": @(-32601), @"message": [NSString stringWithFormat:@"Method not found: %@", method]}
        };
    }
}
#pragma mark - MCP: initialize

- (NSDictionary *)handleInitialize:(id)reqId params:(NSDictionary *)params {
    NSString *clientProtocolVersion = [params[@"protocolVersion"] isKindOfClass:[NSString class]] ? params[@"protocolVersion"] : nil;
    NSString *negotiatedProtocolVersion = MCPNegotiateProtocolVersion(clientProtocolVersion);
    [self setNegotiatedProtocolVersion:negotiatedProtocolVersion];

    NSDictionary *cellCap = [[SystemCapabilitiesManager sharedInstance] cellularRadioSnapshotWithEgressProbe:NO] ?: @{};
    NSString *cellSummaryLine = [NSString stringWithFormat:
        @"\n\nCellular & Egress IP Control (live snapshot): mode=%@, sim_present=%@, cellular_connected=%@, carrier=%@, rat=%@, airplane_mode=%@, system_proxy_active=%@, dead_local_proxy=%@, can_switch_to_cellular=%@, can_rotate_ip=%@, recommended_rotation_method=%@. If an app or target hits a Wi-Fi IP block, call wan_cellular_controller with action='switch_egress', target='cellular', scope='app', bundle_id='<id>' (zero Wi-Fi drop via per-app NSURLSession/NWConnection/BSD pdp_ip0 binding with live egress IP verification) or scope='device'. If cellular egress gets blocked, call wan_cellular_controller with action='rotate_egress' (tries CoreTelephony PDP toggle first, then Airplane Mode with mcp-helperd failsafe watchdog and automatic reconnect) and poll action='rotation_status' if async=true. If dead_local_proxy=true or Wi-Fi/cellular tasks are stuck, call wan_cellular_controller with action='reset_network' to clear stuck system proxies, watchdogs, tunnels, and app pins.",
        cellCap[@"active_connection_mode"] ?: @"unknown",
        [cellCap[@"sim_present"] boolValue] ? @"true" : @"false",
        [cellCap[@"cellular_connected"] boolValue] ? @"true" : @"false",
        [cellCap[@"carrier_name"] length] ? cellCap[@"carrier_name"] : @"none",
        [cellCap[@"radio_access_technology"] length] ? cellCap[@"radio_access_technology"] : @"none",
        [cellCap[@"airplane_mode"] boolValue] ? @"true" : @"false",
        [cellCap[@"system_proxy_active"] boolValue] ? @"true" : @"false",
        [cellCap[@"dead_local_proxy"] boolValue] ? @"true" : @"false",
        [cellCap[@"can_switch_to_cellular"] boolValue] ? @"true" : @"false",
        [cellCap[@"can_rotate_ip"] boolValue] ? @"true" : @"false",
        cellCap[@"recommended_rotation_method"] ?: @"auto"];

    NSString *baseInstructions = @"Use ios-mcp to inspect and operate the connected iPhone.\n\nGetting started: call get_frontmost_app, get_screen_info, get_ui_elements, and screenshot to understand the current device state. get_screen_info includes device_state when SpringBoard exposes it. If locked is true, screen_on is false, the screenshot looks like the Lock Screen, or UI elements are from SpringBoard/Lock Screen, do not continue normal app automation until the device is awake/unlocked.\n\nLock screen handling: a single press_home only wakes or advances the Lock Screen and must not be treated as reaching the Home screen. Use wake_and_home when the device may be locked/off. The equivalent manual sequence is Power then Home when the screen is off, or Home twice when the Lock Screen is already visible. After wake_and_home, verify with screenshot/get_ui_elements/get_frontmost_app before continuing. The server enforces a lock guard: while locked or screen_off, interactive and mutating tools are blocked; only observation and recovery tools are allowed.\n\nTouch and gestures: use screen point coordinates for tap_screen, swipe_screen, long_press, double_tap, and drag_and_drop. There is a single coordinate space: screenshots are returned at point size (one image pixel = one screen point), and get_ui_elements/tap_element/ocr_screen also report points, so coordinates from any of them are passed to the touch tools unchanged — never divide by the Retina scale. drag_and_drop accepts either fromX/fromY/toX/toY for a straight drag, or points for a path where the first point is pressed and the last point is released. For Flutter or custom-rendered apps, accessibility may expose only a container such as FlutterView; use screenshot plus coordinates in that case.\n\nText input: use input_text first for fast bulk text through system keyboard events. If input_text returns isError or reports failure/timeout, immediately retry the same text with type_text; do not repeat input_text. Use type_text for character-by-character input and press_key for special keys (enter, delete, tab, etc.).\n\nHardware buttons: press_home, press_power, press_volume_up, press_volume_down, toggle_mute, wake_and_home.\n\nClipboard: get_clipboard and set_clipboard to read/write clipboard contents.\n\nScreenshot: the screenshot tool returns MCP image content, not text — result.content[0].data contains the base64 JPEG payload and result.content[0].mimeType is image/jpeg. The image is point-sized, so coordinates measured on it are valid tap_screen coordinates directly.\n\nApp management: launch_app, kill_app, list_apps, list_running_apps, get_frontmost_app. launch_app waits until the target app is actually frontmost before returning, so do not immediately re-issue redundant foreground checks unless you need to verify a later transition. To install an IPA, TIPA or DEB from the computer, first upload raw file bytes to POST /upload_file (for example: curl -H 'X-Filename: app.ipa' --data-binary @app.ipa http://device-ip:<server-port>/upload_file or curl -H 'X-Filename: package.deb' --data-binary @package.deb http://device-ip:<server-port>/upload_file). The upload response returns a device path under /var/mobile/Library/Caches/ios-mcp-uploads; pass that path to install_app. To install an IPA, TIPA or DEB already on the phone, call install_app directly with its device path. TIPA files use the same IPA install flow. Unsigned or fakesigned IPAs are supported. DEB installs use dpkg and restart SpringBoard after installation succeeds. To uninstall an app, use list_apps to find the bundle_id, then call uninstall_app. To uninstall a DEB package, call uninstall_app with package_id; DEB removal uses dpkg and restarts SpringBoard after success.\n\nDevice control: get_brightness/set_brightness, get_volume/set_volume, open_url (supports http/https and URL schemes like tel://, prefs:root=WIFI, etc.).\n\nDevice info: get_device_info for model, iOS version, battery, storage, memory, and jailbreak type/package information. Pass debug=true only when diagnosing installation integrity to include bundled helper executable status.\n\nHealth checks: avoid shell brace expansion such as for i in {1..30}; ios-mcp commands often run under /bin/sh where that may execute only once. Use seq or a while loop, and use at least --connect-timeout 3 plus --max-time 5 for /health.\n\nShell: run_command to execute shell commands on the device (timeout default 10s, max 30s).\n\nReverse engineering and debugging: get_app_info returns an installed app's bundle path, data container (sandbox) path, App Group container paths, executable path, version, and entitlements — call it first to locate files. list_dir, read_file, and write_file operate on the device filesystem and fall back to the privileged mcp-root helper for protected paths (other apps' sandboxes, system dirs). read_file returns utf8 for text and base64 for binary; it is capped (default 512KB), so for large or binary files use GET /download_file?path=<device-path> to stream the full file (for example: curl 'http://device-ip:<server-port>/download_file?path=/var/mobile/...' -o out.bin). get_syslog captures the live unified system log across all processes (the stream Console.app shows) for a few seconds — it is a live capture, so trigger the activity you want to observe during the window. get_crash_logs lists crash reports (filter by bundle_id), and read_crash_log returns a single report's full text. write_file is blocked while the device is locked or the screen is off.";
    return @{
        @"jsonrpc": @"2.0",
        @"id": reqId ?: [NSNull null],
        @"result": @{
            @"protocolVersion": negotiatedProtocolVersion,
            @"capabilities": @{
                @"tools": @{@"listChanged": @NO},
                @"resources": @{@"listChanged": @NO}
            },
            @"serverInfo": @{
                @"name": MCP_SERVER_NAME,
                @"version": MCP_SERVER_VERSION
            },
            @"_meta": @{
                @"protocolCompatibility": @{
                    @"requestedVersion": clientProtocolVersion ?: @"",
                    @"negotiatedVersion": negotiatedProtocolVersion,
                    @"supportedVersions": MCPSupportedProtocolVersions(),
                    @"httpHeader": @"MCP-Protocol-Version"
                },
                @"networkCapabilities": cellCap
            },
            @"instructions": [baseInstructions stringByAppendingString:cellSummaryLine]
        }
    };
}

#pragma mark - MCP: tools/list

- (NSDictionary *)handleToolsList:(id)reqId {
    return [self handleToolsList:reqId params:nil];
}

- (NSDictionary *)handleToolsList:(id)reqId params:(NSDictionary *)params {
    NSArray *tools = @[
        @{
            @"name": @"press_volume_up",
            @"description": @"Press the volume up button",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"duration": @{@"type": @"number", @"description": @"Hold duration in milliseconds (default: 100)"}
                }
            }
        },
        @{
            @"name": @"press_volume_down",
            @"description": @"Press the volume down button",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"duration": @{@"type": @"number", @"description": @"Hold duration in milliseconds (default: 100)"}
                }
            }
        },
        @{
            @"name": @"press_power",
            @"description": @"Press the power/sleep button",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"duration": @{@"type": @"number", @"description": @"Hold duration in milliseconds (default: 100)"}
                }
            }
        },
        @{
            @"name": @"press_home",
            @"description": @"Press the home button. On the Lock Screen, one Home press is not enough to assume the device reached the Home screen; use wake_and_home or verify with screenshot/get_ui_elements.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"duration": @{@"type": @"number", @"description": @"Hold duration in milliseconds (default: 100)"}
                }
            }
        },
        @{
            @"name": @"wake_and_home",
            @"description": @"Wake a possibly locked/off device and try to reach the Home screen or unlock prompt using a realistic sequence. In auto mode, uses Power then Home if the screen appears off/unknown, or Home twice if the screen is already on. Always verify with screenshot/get_ui_elements after this tool.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"sequence": @{@"type": @"string", @"description": @"auto, power_then_home, or home_twice (default: auto)"},
                    @"duration": @{@"type": @"number", @"description": @"Button hold duration in milliseconds (default: 100)"},
                    @"delay_ms": @{@"type": @"number", @"description": @"Delay between button presses in milliseconds (default: 300)"}
                }
            }
        },
        @{
            @"name": @"toggle_mute",
            @"description": @"Toggle the mute/silent switch",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"duration": @{@"type": @"number", @"description": @"Hold duration in milliseconds (default: 100)"}
                }
            }
        },
        @{
            @"name": @"tap_screen",
            @"description": @"Tap the screen at the given point coordinates. Coordinates read off a screenshot are used as-is: screenshots are returned at point size, so no scale conversion is needed.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"x": @{@"type": @"number", @"description": @"X coordinate in screen points (same space as screenshot pixels and get_ui_elements frames)"},
                    @"y": @{@"type": @"number", @"description": @"Y coordinate in screen points (same space as screenshot pixels and get_ui_elements frames)"}
                },
                @"required": @[@"x", @"y"]
            }
        },
        @{
            @"name": @"tap_element",
            @"description": @"Find a UI element by its text/accessibility label and tap it, instead of computing raw coordinates yourself. Matches against an element's accessibility text (label/title/identifier/value). Prefer this over tap_screen for reliable, layout-independent tapping. Returns tapped=true with the matched element, or tapped=false with a reason when no element matches.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"text": @{@"type": @"string", @"description": @"Text/label to match (case-insensitive substring by default). e.g. 'Sign In', '设置'."},
                    @"identifier": @{@"type": @"string", @"description": @"Exact accessibility identifier/label to match (takes precedence over text, exact match)."},
                    @"role": @{@"type": @"string", @"description": @"Optional element type filter: 'control' (interactive/labeled) or 'element'."},
                    @"match": @{@"type": @"string", @"description": @"Text match mode: 'contains' (default) or 'exact'."},
                    @"index": @{@"type": @"integer", @"description": @"When multiple elements match, which one to tap (0-based, default 0)."}
                }
            }
        },
        @{
            @"name": @"wait_for_element",
            @"description": @"Poll the UI until an element matching the given text/label/role appears (or until timeout). Use this to synchronize automation after an action that triggers a screen transition or async load, instead of sleeping or repeatedly calling get_ui_elements. Returns found=true with waited_ms once it appears, or found=false on timeout.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"text": @{@"type": @"string", @"description": @"Text/label to wait for (case-insensitive substring by default)."},
                    @"identifier": @{@"type": @"string", @"description": @"Exact accessibility identifier/label to wait for (exact match)."},
                    @"role": @{@"type": @"string", @"description": @"Optional element type filter: 'control' or 'element'."},
                    @"match": @{@"type": @"string", @"description": @"Text match mode: 'contains' (default) or 'exact'."},
                    @"timeout_ms": @{@"type": @"number", @"description": @"Max time to wait in milliseconds (default 5000, max 30000)."},
                    @"interval_ms": @{@"type": @"number", @"description": @"Poll interval in milliseconds (default 500, min 100)."}
                }
            }
        },
        @{
            @"name": @"wait_for_disappear",
            @"description": @"Poll the UI until an element matching the given text/label/role is no longer present (or until timeout). Use this to wait for a loading spinner, overlay, or transition view to go away before continuing. Returns disappeared=true with waited_ms, or disappeared=false on timeout.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"text": @{@"type": @"string", @"description": @"Text/label that should disappear (case-insensitive substring by default)."},
                    @"identifier": @{@"type": @"string", @"description": @"Exact accessibility identifier/label that should disappear (exact match)."},
                    @"role": @{@"type": @"string", @"description": @"Optional element type filter: 'control' or 'element'."},
                    @"match": @{@"type": @"string", @"description": @"Text match mode: 'contains' (default) or 'exact'."},
                    @"timeout_ms": @{@"type": @"number", @"description": @"Max time to wait in milliseconds (default 5000, max 30000)."},
                    @"interval_ms": @{@"type": @"number", @"description": @"Poll interval in milliseconds (default 500, min 100)."}
                }
            }
        },
        @{
            @"name": @"swipe_screen",
            @"description": @"Swipe from one point to another on screen. Coordinates are screen points, the same space as screenshot pixels — no scale conversion needed.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"fromX": @{@"type": @"number", @"description": @"Start X in screen points"},
                    @"fromY": @{@"type": @"number", @"description": @"Start Y in screen points"},
                    @"toX":   @{@"type": @"number", @"description": @"End X in screen points"},
                    @"toY":   @{@"type": @"number", @"description": @"End Y in screen points"},
                    @"duration": @{@"type": @"number", @"description": @"Swipe duration in milliseconds (default: 300)"},
                    @"steps":    @{@"type": @"integer", @"description": @"Number of intermediate move events (default: 20)"}
                },
                @"required": @[@"fromX", @"fromY", @"toX", @"toY"]
            }
        },
        @{
            @"name": @"get_screen_info",
            @"description": @"Get current screen dimensions, scale factor, orientation, and best-effort device_state including locked/screen_on when available",
            @"inputSchema": @{@"type": @"object", @"properties": @{}}
        },
        @{
            @"name": @"screenshot",
            @"description": @"Take a screenshot. The image is returned at the screen's point size (one image pixel equals one screen point), so any coordinate read off the image can be passed straight to tap_screen/swipe_screen with no scale conversion — do not divide by the Retina scale. Returns MCP image content, not text: result.content[0].type is image, mimeType is image/jpeg, and data contains the base64 JPEG payload, which targets about 400KB by adjusting quality only, never by resizing.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"debug": @{@"type": @"boolean", @"description": @"Include diagnostic screenshot source metadata (default: false)"}
                }
            }
        },
        // ---- Clipboard tools ----
        @{
            @"name": @"get_clipboard",
            @"description": @"Read current clipboard contents (text, URL, image presence)",
            @"inputSchema": @{@"type": @"object", @"properties": @{}}
        },
        @{
            @"name": @"set_clipboard",
            @"description": @"Write text to the clipboard",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"text": @{@"type": @"string", @"description": @"Text to write to clipboard"}
                },
                @"required": @[@"text"]
            }
        },
        // ---- App management tools ----
        @{
            @"name": @"launch_app",
            @"description": @"Launch an app by bundle identifier and wait until it becomes the frontmost app. Brings it to foreground if already running.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"App bundle identifier (e.g. com.apple.mobilesafari)"}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"kill_app",
            @"description": @"Terminate a running app by bundle identifier",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"App bundle identifier"}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"list_apps",
            @"description": @"List installed applications",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"type": @{@"type": @"string", @"description": @"Filter: user, system, or all (default: user)"}
                }
            }
        },
        @{
            @"name": @"list_running_apps",
            @"description": @"List currently running applications",
            @"inputSchema": @{@"type": @"object", @"properties": @{}}
        },
        @{
            @"name": @"get_frontmost_app",
            @"description": @"Get the bundle identifier and name of the currently foreground app",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"debug": @{@"type": @"boolean", @"description": @"Include resolver and AX diagnostic metadata (default: false)"}
                }
            }
        },
        // ---- Accessibility tools ----
        @{
            @"name": @"get_ui_elements",
            @"description": @"Get current screen UI elements as a compact clickable/position list from the direct AX compact path.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"visible_only": @{@"type": @"boolean", @"description": @"Include only nodes whose rect intersects the current screen (default: true)"},
                    @"clickable_only": @{@"type": @"boolean", @"description": @"Include only hittable/clickable nodes (default: false)"},
                    @"limit": @{@"type": @"integer", @"description": @"Max returned elements after filtering (default: no extra limit)"},
                    @"max_elements": @{@"type": @"integer", @"description": @"Max elements to return (default: 2000)"},
                    @"debug": @{@"type": @"boolean", @"description": @"Include AX runtime, resolver, and candidate diagnostics (default: false)"}
                }
            }
        },
        @{
            @"name": @"get_element_at_point",
            @"description": @"Get the accessibility element at specific screen coordinates",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"x": @{@"type": @"number", @"description": @"X coordinate in screen points"},
                    @"y": @{@"type": @"number", @"description": @"Y coordinate in screen points"},
                    @"debug": @{@"type": @"boolean", @"description": @"Include AX runtime and resolver diagnostics (default: false)"}
                },
                @"required": @[@"x", @"y"]
            }
        },
        @{
            @"name": @"ocr_screen",
            @"description": @"Recognize screen text locally and return screen-point rects and tap points. engine defaults to paddleocr per request, using bundled PP-OCRv5 mobile models with ONNX Runtime CPU only. Set engine=vision for Apple Vision. No cross-engine fallback. Use for text missing from the accessibility tree.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"engine": @{@"type": @"string", @"enum": @[@"vision", @"paddleocr"], @"default": [OCRManager defaultEngine], @"description": @"Current request only. Omitted always means paddleocr; set vision for Apple Vision. Errors never switch engine."},
                    @"languages": @{@"type": @"array", @"items": @{@"type": @"string"}, @"description": @"Vision defaults to supported Chinese+English on iOS 14+, English on iOS 13. Explicit unsupported languages fail. PaddleOCR uses one Chinese+English model; language hints do not restrict its alphabet."},
                    @"min_confidence": @{@"type": @"number", @"description": @"Drop results below 0..1 (default 0.3). Vision confidence is unchanged; PaddleOCR uses mean CTC probability, not an equivalent calibrated score."},
                    @"region": @{
                        @"type": @"object",
                        @"properties": @{
                            @"x": @{@"type": @"number"}, @"y": @{@"type": @"number"},
                            @"width": @{@"type": @"number", @"exclusiveMinimum": @0},
                            @"height": @{@"type": @"number", @"exclusiveMinimum": @0}
                        },
                        @"required": @[@"x", @"y", @"width", @"height"],
                        @"description": @"Optional screen-point rect {x,y,width,height}. All fields must be finite numbers and width/height must be positive. Partly off-screen regions are clipped; wholly off-screen regions return empty texts. Omit for full-screen OCR."
                    },
                    @"fast": @{@"type": @"boolean", @"default": @YES, @"description": @"Vision speed preference (default true); uses accurate if required for the languages. Accurate runs on CPU. PaddleOCR always uses the same mobile model regardless of fast, reported in recognition.adjustments."}
                }
            }
        },
        @{
            @"name": @"describe_screen",
            @"description": @"Get a single structured snapshot of the current screen for agent decision-making: frontmost app, interactive elements (with tap points), optionally an OCR text layer for content the accessibility tree misses, and optionally a base64 screenshot. Prefer this as the one-call 'look at the screen' interface instead of calling get_frontmost_app + get_ui_elements + ocr_screen separately.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"include_screenshot": @{@"type": @"boolean", @"description": @"Include a base64 JPEG screenshot (default false, saves tokens)."},
                    @"include_ocr": @{@"type": @"boolean", @"description": @"Add an OCR text layer for content not in the accessibility tree (default false)."},
                    @"engine": @{@"type": @"string", @"enum": @[@"vision", @"paddleocr"], @"default": [OCRManager defaultEngine], @"description": @"OCR engine for this request when include_ocr is true. Omitted always means paddleocr; set vision for Apple Vision. No fallback."},
                    @"clickable_only": @{@"type": @"boolean", @"description": @"Only return clickable elements (default true)."}
                }
            }
        },
        // ---- Text input tools ----
        @{
            @"name": @"input_text",
            @"description": @"Input text into the focused text field through system keyboard events (fast, bulk input). If this fails or times out, retry once with type_text using the same text.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"text": @{@"type": @"string", @"description": @"Text to input"}
                },
                @"required": @[@"text"]
            }
        },
        @{
            @"name": @"type_text",
            @"description": @"Type text character-by-character through system keyboard text events, with HID fallback for ASCII keyboard characters. Use this as the fallback when input_text fails.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"text": @{@"type": @"string", @"description": @"Text to type"},
                    @"delay_ms": @{@"type": @"number", @"description": @"Delay between keystrokes in ms (default: 50)"}
                },
                @"required": @[@"text"]
            }
        },
        @{
            @"name": @"press_key",
            @"description": @"Press a special keyboard key",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"key": @{@"type": @"string", @"description": @"Key name: enter, tab, delete, backspace, space, up, down, left, right"}
                },
                @"required": @[@"key"]
            }
        },
        // ---- Enhanced gesture tools ----
        @{
            @"name": @"long_press",
            @"description": @"Long press at the given point coordinates",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"x": @{@"type": @"number", @"description": @"X coordinate in screen points"},
                    @"y": @{@"type": @"number", @"description": @"Y coordinate in screen points"},
                    @"duration": @{@"type": @"number", @"description": @"Hold duration in milliseconds (default: 500)"}
                },
                @"required": @[@"x", @"y"]
            }
        },
        @{
            @"name": @"double_tap",
            @"description": @"Double tap at the given point coordinates",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"x": @{@"type": @"number", @"description": @"X coordinate in screen points"},
                    @"y": @{@"type": @"number", @"description": @"Y coordinate in screen points"},
                    @"interval": @{@"type": @"number", @"description": @"Interval between taps in milliseconds (default: 100)"}
                },
                @"required": @[@"x", @"y"]
            }
        },
        @{
            @"name": @"drag_and_drop",
            @"description": @"Long press at the first point, drag through optional path points, and release at the last point (for moving icons, reordering, etc.)",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"points": @{
                        @"type": @"array",
                        @"description": @"Optional drag path points. When provided, the first point is pressed and the last point is released. Example: [{\"x\":100,\"y\":300},{\"x\":160,\"y\":340},{\"x\":220,\"y\":300}]",
                        @"minItems": @2,
                        @"items": @{
                            @"type": @"object",
                            @"properties": @{
                                @"x": @{@"type": @"number", @"description": @"X coordinate in screen points"},
                                @"y": @{@"type": @"number", @"description": @"Y coordinate in screen points"}
                            },
                            @"required": @[@"x", @"y"]
                        }
                    },
                    @"fromX": @{@"type": @"number", @"description": @"Start X in screen points"},
                    @"fromY": @{@"type": @"number", @"description": @"Start Y in screen points"},
                    @"toX":   @{@"type": @"number", @"description": @"End X in screen points"},
                    @"toY":   @{@"type": @"number", @"description": @"End Y in screen points"},
                    @"hold_duration": @{@"type": @"number", @"description": @"Hold duration before drag in milliseconds (default: 500)"},
                    @"move_duration": @{@"type": @"number", @"description": @"Total drag move duration in milliseconds (default: 300)"},
                    @"steps":  @{@"type": @"integer", @"description": @"Total number of intermediate move events across the path (default: 20)"}
                },
                @"anyOf": @[
                    @{@"required": @[@"points"]},
                    @{@"required": @[@"fromX", @"fromY", @"toX", @"toY"]}
                ]
            }
        },
        // ---- URL tools ----
        @{
            @"name": @"open_url",
            @"description": @"Open a URL (supports http/https, URL schemes like tel://, mailto://, app-specific deep links)",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"url": @{@"type": @"string", @"description": @"URL to open (e.g. https://apple.com, tel://1234567890, prefs:root=WIFI)"}
                },
                @"required": @[@"url"]
            }
        },
        // ---- Device info tools ----
        @{
            @"name": @"get_device_info",
            @"description": @"Get device information including model, iOS version, battery level, storage, memory, and jailbreak type/package information",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"debug": @{@"type": @"boolean", @"description": @"Include diagnostic helper executable status (default: false)"}
                }
            }
        },
        // ---- Shell command tools ----
        @{
            @"name": @"run_command",
            @"description": @"Execute a shell command on the device and return stdout/stderr output. Use for file operations, process management, system queries, etc.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"command": @{@"type": @"string", @"description": @"Shell command to execute (e.g. ls -la, uname -a, cat /etc/hosts)"},
                    @"timeout": @{@"type": @"number", @"description": @"Timeout in seconds (default: 10, max: 30)"}
                },
                @"required": @[@"command"]
            }
        },
        // ---- Brightness tools ----
        @{
            @"name": @"get_brightness",
            @"description": @"Get current screen brightness level (0.0-1.0)",
            @"inputSchema": @{@"type": @"object", @"properties": @{}}
        },
        @{
            @"name": @"set_brightness",
            @"description": @"Set screen brightness level",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"level": @{@"type": @"number", @"description": @"Brightness level from 0.0 (darkest) to 1.0 (brightest)"}
                },
                @"required": @[@"level"]
            }
        },
        // ---- Volume tools ----
        @{
            @"name": @"get_volume",
            @"description": @"Get current media volume level (0.0-1.0)",
            @"inputSchema": @{@"type": @"object", @"properties": @{}}
        },
        @{
            @"name": @"set_volume",
            @"description": @"Set media volume level",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"level": @{@"type": @"number", @"description": @"Volume level from 0.0 (mute) to 1.0 (max)"}
                },
                @"required": @[@"level"]
            }
        },
        // ---- App install/uninstall tools ----
        @{
            @"name": @"install_app",
            @"description": @"Install an IPA, TIPA or DEB package that already exists on the device filesystem. If the file is on the computer, first upload it with POST /upload_file using raw bytes, for example: curl -H 'X-Filename: app.ipa' --data-binary @app.ipa http://device-ip:<server-port>/upload_file or curl -H 'X-Filename: package.deb' --data-binary @package.deb http://device-ip:<server-port>/upload_file. The upload response returns a device path such as /var/mobile/Library/Caches/ios-mcp-uploads/<id>-app.ipa; pass that path to install_app. IPA and TIPA files use the same app install flow and support unsigned or fakesigned IPAs. DEB files are installed with dpkg and trigger a SpringBoard restart after installation succeeds.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"path": @{@"type": @"string", @"description": @"Absolute path to the .ipa, .tipa or .deb file (case-insensitive extension) already on device (e.g. /var/mobile/Library/Caches/ios-mcp-uploads/app.ipa, /var/mobile/Library/Caches/ios-mcp-uploads/app.tipa, or /var/tmp/package.deb). For a computer-local file, POST raw bytes to /upload_file first and use the returned path."}
                },
                @"required": @[@"path"]
            }
        },
        @{
            @"name": @"uninstall_app",
            @"description": @"Uninstall an app by bundle identifier or a DEB package by package identifier. Use list_apps to find an app bundle_id. For DEB packages, pass package_id such as com.example.package; removal uses dpkg and triggers a SpringBoard restart after success.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"App bundle identifier to uninstall (e.g. com.example.app). Use list_apps to find it."},
                    @"package_id": @{@"type": @"string", @"description": @"DEB package identifier to uninstall with dpkg (e.g. com.example.package). SpringBoard is restarted after successful removal."}
                },
                @"anyOf": @[
                    @{@"required": @[@"bundle_id"]},
                    @{@"required": @[@"package_id"]}
                ]
            }
        },
        @{
            @"name": @"get_plist_value",
            @"description": @"Read a typed value at a dot-separated keypath (supports dictionary keys and numeric array indices, e.g. 'CFBundleURLTypes.0.CFBundleURLSchemes.0'; empty keypath returns root) from an XML or binary plist, with automatic RootHide jbroot path resolution and privileged root fallback.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"path": @{@"type": @"string", @"description": @"Absolute plist path on device."},
                    @"keypath": @{@"type": @"string", @"description": @"Optional dot-separated keypath (omit or pass '' / '.' to return full root plist)."}
                },
                @"required": @[@"path"]
            }
        },
        @{
            @"name": @"set_plist_value",
            @"description": @"Atomically set a typed JSON value (string, number, boolean, array, dictionary, or {'__type':'data','base64':...}) at a dot-separated keypath while preserving the original XML or binary plist format and file permissions, with privileged root fallback.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"path": @{@"type": @"string", @"description": @"Absolute plist path on device."},
                    @"keypath": @{@"type": @"string", @"description": @"Dot-separated keypath to set (intermediate dictionaries are created if missing)."},
                    @"value": @{@"description": @"Typed JSON value to store at keypath."}
                },
                @"required": @[@"path", @"keypath", @"value"]
            }
        },
        @{
            @"name": @"read_memory",
            @"description": @"Read a bounded virtual memory range (up to 1 MiB) from a running process via Mach task_for_pid / mach_vm_read_overwrite in the entitled mcp-memory helper. Provide pid (or bundle_id) and hex/decimal address.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"pid": @{@"type": @"integer", @"description": @"Target process ID (optional if bundle_id is provided)."},
                    @"bundle_id": @{@"type": @"string", @"description": @"Optional running app bundle identifier to resolve PID."},
                    @"address": @{@"type": @"string", @"description": @"Start virtual address (e.g. '0x104000000')."},
                    @"length": @{@"type": @"integer", @"description": @"Byte count to read (1..1048576)."}
                },
                @"required": @[@"address", @"length"]
            }
        },
        @{
            @"name": @"write_memory",
            @"description": @"Write base64 bytes (up to 64 KiB) to a running process virtual address via Mach task_for_pid / mach_vm_write in the entitled mcp-memory helper.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"pid": @{@"type": @"integer", @"description": @"Target process ID (optional if bundle_id is provided)."},
                    @"bundle_id": @{@"type": @"string", @"description": @"Optional running app bundle identifier to resolve PID."},
                    @"address": @{@"type": @"string", @"description": @"Destination virtual address (e.g. '0x104008000')."},
                    @"data": @{@"type": @"string", @"description": @"Base64-encoded bytes to write (1..65536 bytes)."}
                },
                @"required": @[@"address", @"data"]
            }
        },
        @{
            @"name": @"search_memory",
            @"description": @"Search readable virtual memory regions of a running process between address and end for a byte sequence (base64 data or UTF-8 text) via mach_vm_region + mach_vm_read_overwrite.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"pid": @{@"type": @"integer", @"description": @"Target process ID (optional if bundle_id is provided)."},
                    @"bundle_id": @{@"type": @"string", @"description": @"Optional running app bundle identifier to resolve PID."},
                    @"address": @{@"type": @"string", @"description": @"Start virtual address (default '0x0')."},
                    @"end": @{@"type": @"string", @"description": @"End virtual address (default '0x7fffffffffff')."},
                    @"data": @{@"type": @"string", @"description": @"Base64-encoded byte pattern to search for (optional if text is provided)."},
                    @"text": @{@"type": @"string", @"description": @"Optional UTF-8 string to search for when data is omitted."}
                }
            }
        },
        @{
            @"name": @"list_memory_regions",
            @"description": @"Enumerate mapped Mach VM regions (address, end, size, current & max rwx protection, user_tag, share_mode) of a running process via task_for_pid + mach_vm_region.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"pid": @{@"type": @"integer", @"description": @"Target process ID (optional if bundle_id is provided)."},
                    @"bundle_id": @{@"type": @"string", @"description": @"Optional running app bundle identifier to resolve PID."},
                    @"limit": @{@"type": @"integer", @"description": @"Maximum regions to return (default 256, max 4096)."}
                }
            }
        },
        // ---- Reverse-engineering: entitlements, Mach-O & dylib injection, ObjC class-dump, keychain, SSL pinning, crash symbolication, network capture, IL2CPP, SQLite ----
        @{
            @"name": @"dump_entitlements",
            @"description": @"Extract the embedded code-signing entitlements dictionary and raw XML blob (CSSLOT_ENTITLEMENTS / 0xfade7171) directly from an installed app's main Mach-O executable.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle identifier (e.g. com.example.app)."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"patch_entitlements",
            @"description": @"Merge plist_patch into an installed app's embedded Mach-O entitlements (set key to null to delete a key; preserves RootHide jb.pmap_cs.custom_trust), re-sign via mcp-ldid -S on a fresh vnode so the kernel does not SIGKILL stale cs_blob pages.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle identifier (refuses com.apple.* system apps for safety)."},
                    @"plist_patch": @{@"type": @"object", @"description": @"Dictionary of entitlement keys/values to merge into the existing entitlements (null removes a key)."}
                },
                @"required": @[@"bundle_id", @"plist_patch"]
            }
        },
        @{
            @"name": @"inject_dylib",
            @"description": @"Copy a dylib into <App>.app/Frameworks/, sign it via mcp-ldid -S, create a reversible .mcp_orig backup of the app executable, insert LC_LOAD_DYLIB (@executable_path/Frameworks/<Name>.dylib) across all 64-bit Mach-O slices on a fresh vnode, and re-sign the app preserving entitlements.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target user app bundle identifier."},
                    @"dylib_path": @{@"type": @"string", @"description": @"Absolute path on device to the .dylib to inject."},
                    @"dest_name": @{@"type": @"string", @"description": @"Optional destination filename inside <App>.app/Frameworks/ (defaults to dylib_path basename)."}
                },
                @"required": @[@"bundle_id", @"dylib_path"]
            }
        },
        @{
            @"name": @"remove_dylib",
            @"description": @"Remove a previously injected LC_LOAD_DYLIB command (and staged Frameworks dylib) from an app's Mach-O executable or restore its pristine .mcp_orig backup, writing to a fresh vnode and re-signing with preserved entitlements.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target user app bundle identifier."},
                    @"dylib_name": @{@"type": @"string", @"description": @"Optional dylib name or load-path substring to remove. When omitted with restore_original=true (default when omitted), restores .mcp_orig."},
                    @"restore_original": @{@"type": @"boolean", @"description": @"Restore pristine .mcp_orig backup directly (default: true when dylib_name is omitted, false otherwise)."},
                    @"delete_staged": @{@"type": @"boolean", @"description": @"Delete matching staged file(s) from <App>.app/Frameworks/ (default: true)."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"inspect_macho",
            @"description": @"Statically inspect a thin or universal Mach-O binary on device: CPU slices, UUIDs, encryption info (cryptid), segments/sections, LC_LOAD_DYLIB dependencies, LC_RPATHs, code-signature flags, and embedded entitlements.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"path": @{@"type": @"string", @"description": @"Absolute Mach-O binary path on device (optional if bundle_id is provided)."},
                    @"bundle_id": @{@"type": @"string", @"description": @"Optional installed app bundle identifier whose main executable should be inspected."}
                }
            }
        },
        @{
            @"name": @"dump_classes",
            @"description": @"Introspect the Objective-C runtime of a target app's remote process via Mach task_for_pid (walking TASK_DYLD_INFO -> app images -> __objc_classlist -> class_rw_t/class_ro_t with arm64e PAC stripping) to list classes, superclass, instance/class methods with type encodings, and ivars with offsets.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle identifier."},
                    @"filter": @{@"type": @"string", @"description": @"Optional case-insensitive class-name substring filter."},
                    @"limit": @{@"type": @"integer", @"description": @"Maximum classes to return (default 500, max 5000)."},
                    @"include_system": @{@"type": @"boolean", @"description": @"Include system/shared-cache images loaded into the process (default false: app bundle images only)."},
                    @"auto_launch": @{@"type": @"boolean", @"description": @"Automatically launch the target app if it is not currently running (default true)."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"get_keychain_item",
            @"description": @"Query iOS Keychain items via SecItemCopyMatching in the wildcard-entitled mcp-keychain helper (with automatic app-scoped fallback when an app's explicit keychain-access-group requires exact entitlement matching).",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"class": @{@"type": @"string", @"enum": @[@"genp", @"inet", @"cert", @"keys"], @"description": @"Keychain item class (default 'genp' = GenericPassword)."},
                    @"service": @{@"type": @"string", @"description": @"Optional kSecAttrService filter."},
                    @"account": @{@"type": @"string", @"description": @"Optional kSecAttrAccount filter."},
                    @"label": @{@"type": @"string", @"description": @"Optional kSecAttrLabel filter."},
                    @"server": @{@"type": @"string", @"description": @"Optional kSecAttrServer filter (for 'inet')."},
                    @"access_group": @{@"type": @"string", @"description": @"Optional kSecAttrAccessGroup filter."},
                    @"bundle_id": @{@"type": @"string", @"description": @"Optional app bundle_id to auto-resolve its primary keychain-access-group."},
                    @"include_data": @{@"type": @"boolean", @"description": @"Decrypt and return secret value_utf8 / value_base64 (default true)."},
                    @"limit": @{@"type": @"integer", @"description": @"Maximum items to return (default 50, max 200)."}
                }
            }
        },
        @{
            @"name": @"set_keychain_item",
            @"description": @"Create or update an iOS Keychain item via SecItemAdd / SecItemUpdate in the entitled mcp-keychain helper (with automatic app-scoped fallback on -34018).",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"class": @{@"type": @"string", @"enum": @[@"genp", @"inet"], @"description": @"Keychain item class (default 'genp')."},
                    @"service": @{@"type": @"string", @"description": @"kSecAttrService (recommended for 'genp')."},
                    @"account": @{@"type": @"string", @"description": @"kSecAttrAccount."},
                    @"label": @{@"type": @"string", @"description": @"Optional kSecAttrLabel."},
                    @"server": @{@"type": @"string", @"description": @"kSecAttrServer (for 'inet')."},
                    @"access_group": @{@"type": @"string", @"description": @"Optional kSecAttrAccessGroup."},
                    @"bundle_id": @{@"type": @"string", @"description": @"Optional app bundle_id to auto-resolve its primary keychain-access-group."},
                    @"accessible": @{@"type": @"string", @"description": @"Optional accessibility constant suffix (default 'AfterFirstUnlock')."},
                    @"data": @{@"type": @"string", @"description": @"UTF-8 secret string to store (optional if data_base64 is provided)."},
                    @"data_base64": @{@"type": @"string", @"description": @"Base64-encoded secret bytes to store."}
                }
            }
        },
        @{
            @"name": @"delete_keychain_item",
            @"description": @"Delete matching iOS Keychain item(s) via SecItemDelete. Requires at least one selector (service, account, label, server, or access_group) to prevent accidental mass deletion.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"class": @{@"type": @"string", @"enum": @[@"genp", @"inet", @"cert", @"keys"], @"description": @"Keychain item class (default 'genp')."},
                    @"service": @{@"type": @"string", @"description": @"kSecAttrService selector."},
                    @"account": @{@"type": @"string", @"description": @"kSecAttrAccount selector."},
                    @"label": @{@"type": @"string", @"description": @"kSecAttrLabel selector."},
                    @"server": @{@"type": @"string", @"description": @"kSecAttrServer selector."},
                    @"access_group": @{@"type": @"string", @"description": @"kSecAttrAccessGroup selector."},
                    @"bundle_id": @{@"type": @"string", @"description": @"Optional app bundle_id to auto-resolve its primary keychain-access-group."}
                }
            }
        },
        @{
            @"name": @"bypass_pinning",
            @"description": @"Enable per-app TLS/SSL certificate pinning bypass by injecting the standalone arm64/arm64e libmcp_sslks.dylib (interposing SecTrustEvaluate*, SSLHandshake/SSLSetSessionOption, BoringSSL/Network.framework sec_protocol_options_set_verify_block, and NSURLSession ServerTrust delegates) and optionally relaunching the app.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target user app bundle identifier."},
                    @"relaunch": @{@"type": @"boolean", @"description": @"Terminate and relaunch the app so TLS hooks take effect immediately (default true)."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"restore_pinning",
            @"description": @"Disable per-app TLS/SSL certificate pinning bypass by removing libmcp_sslks.dylib from the app's Mach-O and Frameworks directory and re-signing.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target user app bundle identifier."},
                    @"relaunch": @{@"type": @"boolean", @"description": @"Relaunch the app after removing the bypass dylib (default false)."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"symbolicate_crash",
            @"description": @"Parse an on-device .ips (v2 two-JSON-object or v1 single-JSON) or legacy .crash report and symbolicate stack frames on-device without external dSYMs using Mach-O LC_SYMTAB, LC_DYLD_EXPORTS_TRIE, __objc_classlist method addresses, LC_FUNCTION_STARTS boundaries, and live dyld_shared_cache dladdr lookup.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"log_path": @{@"type": @"string", @"description": @"Absolute path to the .ips or .crash file (e.g. from get_crash_logs)."},
                    @"all_threads": @{@"type": @"boolean", @"description": @"Symbolicate every thread instead of only the crashing/triggered thread (default false)."},
                    @"max_frames": @{@"type": @"integer", @"description": @"Maximum frames per thread to symbolicate (default 64, max 256)."}
                },
                @"required": @[@"log_path"]
            }
        },
        @{
            @"name": @"start_capture",
            @"description": @"Start per-app HTTP/HTTPS request & response capture by injecting standalone libmcp_netcap.dylib (NSURLProtocol + NSURLSessionConfiguration/sharedSession swizzles writing JSONL entries to <DataContainer>/tmp/.mcp_netcap.jsonl) and optionally relaunching the app.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target user app bundle identifier."},
                    @"clear_existing": @{@"type": @"boolean", @"description": @"Clear prior captured request log before starting (default true)."},
                    @"relaunch": @{@"type": @"boolean", @"description": @"Relaunch the target app so capture hooks activate immediately (default true)."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"stop_capture",
            @"description": @"Stop per-app HTTP/HTTPS network capture by removing libmcp_netcap.dylib from the target app and re-signing cleanly (captured JSONL log remains readable via get_captured_requests unless clear_logs=true).",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target user app bundle identifier."},
                    @"clear_logs": @{@"type": @"boolean", @"description": @"Delete <DataContainer>/tmp/.mcp_netcap.jsonl as well (default false)."},
                    @"relaunch": @{@"type": @"boolean", @"description": @"Relaunch the app after removing capture dylib (default false)."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"get_captured_requests",
            @"description": @"Read captured HTTP/HTTPS request & response entries (method, URL, request/response headers, status code, duration_ms, body preview) recorded by start_capture for bundle_id.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle identifier."},
                    @"limit": @{@"type": @"integer", @"description": @"Maximum newest requests to return (default 100, max 1000)."},
                    @"url_filter": @{@"type": @"string", @"description": @"Optional case-insensitive URL substring filter."},
                    @"clear": @{@"type": @"boolean", @"description": @"Truncate capture log after reading (default false)."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"dump_il2cpp",
            @"description": @"Inspect a Unity IL2CPP iOS app bundle: locate UnityFramework / libil2cpp.dylib and Data/Managed/Metadata/global-metadata.dat, validate magic 0xFAB11BAF and metadata versions 24..31, check FairPlay LC_ENCRYPTION_INFO_64 (cryptid), and dump assemblies/images, C# namespaces/classes, methods, fields, and string literals.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Installed Unity IL2CPP app bundle identifier."},
                    @"image_filter": @{@"type": @"string", @"description": @"Optional assembly/image name substring filter (e.g. 'Assembly-CSharp')."},
                    @"type_filter": @{@"type": @"string", @"description": @"Optional namespace/type name substring filter."},
                    @"max_types": @{@"type": @"integer", @"description": @"Maximum type definitions to return in full detail (default 500, max 5000)."},
                    @"max_string_literals": @{@"type": @"integer", @"description": @"Maximum string literals to extract (default 300, max 5000)."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"query_sqlite",
            @"description": @"Execute a read-only SQLite query (or inspect schema tables when sql is omitted) against any on-device .sqlite / .db / .sqlitedb file, automatically copying protected sandbox DB + WAL/SHM sidecars via root fallback when needed.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"path": @{@"type": @"string", @"description": @"Absolute path to the SQLite database on device."},
                    @"sql": @{@"type": @"string", @"description": @"Read-only SQL statement (SELECT / PRAGMA / WITH / EXPLAIN). Omit to list schema tables and row counts."},
                    @"limit": @{@"type": @"integer", @"description": @"Maximum rows to return (default 200, max 2000)."}
                },
                @"required": @[@"path"]
            }
        },
        // ---- Frida Gadget Stealth Lifecycle, Unix-Socket RPC & Anti-Detection Bypasses (Zero frida-server, Zero TCP) ----
        @{
            @"name": @"inject_frida_gadget",
            @"description": @"Inject stealth-hardened Frida Gadget (from preserved /var/mobile/Library/ios-mcp/frida/gadget.dylib, never frida-server) into a user app: scrubs Gadget binary strings & LC_ID_DYLIB with a fresh random seed (#13), stages libmcp_stealth.dylib FIRST (thread-name laundering #14 + dyld/dladdr hiding #15 + 6 runtime anti-detection bypasses) and scrubbed Gadget SECOND under innocuous Apple-style names, writes a zero-TCP Unix-socket-only Gadget config + RPC boot script (#12), signs via mcp-ldid, and optionally launches the app.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target user app bundle identifier."},
                    @"script_path": @{@"type": @"string", @"description": @"Optional absolute path on device to a custom Frida JS script to embed alongside the Unix-socket RPC bridge."},
                    @"launch": @{@"type": @"boolean", @"description": @"Launch/relaunch the instrumented app and verify the AF_UNIX control socket comes online (default true)."},
                    @"stealth_config": @{
                        @"type": @"object",
                        @"description": @"Optional initial stealth & anti-detection bypass flags (all default to true): thread_cloak, dyld_cloak, anti_debug, exception_cloak, fs_cloak, port_cloak, env_scheme_cloak, vm_integrity_cloak."
                    }
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"remove_frida_gadget",
            @"description": @"Cleanly remove both injected Frida Gadget and stealth companion LC_LOAD_DYLIB commands, delete staged Frameworks dylibs/.config/.js and container control socket/config files, restore/re-sign the app Mach-O on a fresh vnode, and verify the clean app launches.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target user app bundle identifier."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"frida_rpc_call",
            @"description": @"Evaluate a JavaScript expression or invoke rpc.exports[rpc_method](...rpc_args) inside a Gadget-instrumented app over its randomized AF_UNIX domain socket in <DataContainer>/tmp/.fc_<hex> (zero TCP listeners opened).",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Instrumented app bundle identifier."},
                    @"js_expr": @{@"type": @"string", @"description": @"JavaScript expression or async body to evaluate in the Frida GumJS runtime (optional if rpc_method is provided)."},
                    @"rpc_method": @{@"type": @"string", @"description": @"Optional rpc.exports method name to invoke instead of js_expr."},
                    @"rpc_args": @{@"type": @"array", @"description": @"Optional JSON arguments array passed to rpc.exports[rpc_method]."},
                    @"timeout_ms": @{@"type": @"integer", @"description": @"Socket RPC timeout in milliseconds (default 10000, max 60000)."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"scrub_gadget_binary",
            @"description": @"Deterministically scrub Frida/Gum signature tokens ('gum-js-loop', 'frida', 'gmain', 'gdbus', and standalone 'gum-' tokens) in __TEXT,__cstring and LC_ID_DYLIB across all slices of a Gadget dylib using same-length seeded alphabetic replacements without changing section sizes or offsets, then sign via mcp-ldid -S. The 'Gum' prefix of GObject type-name strings is deliberately preserved so the Gadget's runtime GType registration still resolves.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"dylib_path": @{@"type": @"string", @"description": @"Input dylib path (defaults to preserved /var/mobile/Library/ios-mcp/frida/gadget.dylib, which is never modified in place)."},
                    @"output_path": @{@"type": @"string", @"description": @"Optional output path for the scrubbed & signed dylib (defaults to /var/mobile/Library/Caches/ios-mcp-work/gadget_scrubbed_<seed>.dylib)."},
                    @"seed": @{@"type": @"integer", @"description": @"Optional deterministic 64-bit integer seed (random 64-bit seed generated if omitted)."}
                }
            }
        },
        @{
            @"name": @"configure_frida_stealth",
            @"description": @"Live-toggle stealth & runtime anti-detection bypasses (thread_cloak, dyld_cloak, anti_debug, exception_cloak, fs_cloak, port_cloak, env_scheme_cloak, vm_integrity_cloak) in <DataContainer>/tmp/.mcp_stealth_cfg.json for an app.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle identifier."},
                    @"thread_cloak": @{@"type": @"boolean", @"description": @"Launder Frida/Gum thread names to Apple stock queue names."},
                    @"dyld_cloak": @{@"type": @"boolean", @"description": @"Hide Gadget & Stealth dylibs from _dyld_* enumeration and dladdr."},
                    @"anti_debug": @{@"type": @"boolean", @"description": @"Neutralize ptrace(PT_DENY_ATTACH), sysctl P_TRACED, getppid!=1, and isatty."},
                    @"exception_cloak": @{@"type": @"boolean", @"description": @"Mask Gum Mach exception ports in task/thread_get_exception_ports."},
                    @"fs_cloak": @{@"type": @"boolean", @"description": @"Return ENOENT on stat/access/open/fopen/opendir for jailbreak & Frida paths."},
                    @"port_cloak": @{@"type": @"boolean", @"description": @"Return ECONNREFUSED on localhost TCP probes to Frida/debug ports 27042/27043/23946."},
                    @"env_scheme_cloak": @{@"type": @"boolean", @"description": @"Scrub DYLD_INSERT_LIBRARIES from getenv and block jailbreak URL scheme probes in -[UIApplication canOpenURL:]."},
                    @"vm_integrity_cloak": @{@"type": @"boolean", @"description": @"Mask RWX JIT/hook pages to R-X in vm_region_64 / mach_vm_region."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"get_frida_stealth_status",
            @"description": @"Return current Frida stealth session metadata, active bypass configuration, laundered pthread table, hidden vs visible dyld image counts, and per-bypass interception counters written by libmcp_stealth.dylib.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle identifier."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"frida_anti_detection_probe",
            @"description": @"Run a live in-process anti-detection self-audit over the Unix-socket Gadget channel, verifying zero leaked Frida/Gum thread names via task_threads + pthread_getname_np, zero TCP listeners, hidden dyld images/dladdr, and runtime anti-debug/fs/port/exception/VM bypasses.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Instrumented app bundle identifier."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"frida_list_modules",
            @"description": @"List loaded Mach-O modules inside a Gadget-instrumented process via Gum Process.enumerateModules() alongside the external cloaked _dyld_image_count() view.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Instrumented app bundle identifier."},
                    @"filter": @{@"type": @"string", @"description": @"Optional case-insensitive module name/path substring filter."},
                    @"limit": @{@"type": @"integer", @"description": @"Maximum modules to return (default 200, max 2000)."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"frida_hook_objc",
            @"description": @"Dynamically hook, inspect, or clear Objective-C method interceptors inside a Gadget-instrumented app over the AF_UNIX channel (recording call count, arguments, return values, and optional integer/boolean return override).",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Instrumented app bundle identifier."},
                    @"action": @{@"type": @"string", @"enum": @[@"install", @"get_events", @"list", @"clear"], @"description": @"Hook action (default 'install')."},
                    @"class_name": @{@"type": @"string", @"description": @"Objective-C class name (required for 'install')."},
                    @"selector": @{@"type": @"string", @"description": @"Objective-C selector, optionally prefixed with '+ ' for class methods or '- ' for instance methods (required for 'install')."},
                    @"override_return_int": @{@"type": @"integer", @"description": @"Optional integer/BOOL return value override when action='install'."},
                    @"max_events": @{@"type": @"integer", @"description": @"Maximum recorded call events to retain/return (default 50)."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"frida_memory_scan",
            @"description": @"Scan readable memory ranges inside a Gadget-instrumented process using Frida Gum Memory.scanSync pattern syntax (hex bytes with optional ?\? wildcards, or UTF-8 text).",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Instrumented app bundle identifier."},
                    @"pattern": @{@"type": @"string", @"description": @"Frida Gum hex byte pattern (e.g. '4d 43 50 5f' or '48 ?? 6c 6c 6f'). Optional if text is provided."},
                    @"text": @{@"type": @"string", @"description": @"Optional UTF-8 string automatically converted to a Gum hex byte pattern when pattern is omitted."},
                    @"module_name": @{@"type": @"string", @"description": @"Optional loaded module name to restrict scan ranges."},
                    @"protection": @{@"type": @"string", @"description": @"Minimum page protection filter (default 'r--')."},
                    @"limit": @{@"type": @"integer", @"description": @"Maximum matches to return (default 50, max 500)."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        // ---- Custom in-process instrumentation engine (fishhook + ObjC runtime; no RWX/JIT; Unix-socket only) ----
        @{
            @"name": @"engine_inject",
            @"description": @"Inject the custom in-process instrumentation engine (libmcpengine, stealth companion first) into a user app, re-sign + register trust, write its Unix-socket config, and launch. Unlike the Frida Gadget this hooks only via symbol rebinding + the ObjC runtime (no RWX/JIT), so it loads on iOS 18.x arm64e. Returns socket readiness.",
            @"inputSchema": @{@"type": @"object", @"properties": @{
                @"bundle_id": @{@"type": @"string", @"description": @"Target user app bundle identifier."},
                @"launch": @{@"type": @"boolean", @"description": @"Launch and probe the control socket (default true)."},
                @"stealth_config": @{@"type": @"object", @"description": @"Optional stealth companion flags (thread_cloak, dyld_cloak, ...)."}
            }, @"required": @[@"bundle_id"]}
        },
        @{
            @"name": @"engine_remove",
            @"description": @"Remove the engine + stealth companion from a user app (strip LC_LOAD_DYLIB, sweep staged Frameworks files, re-sign, clean socket/config) and restore it.",
            @"inputSchema": @{@"type": @"object", @"properties": @{@"bundle_id": @{@"type": @"string"}}, @"required": @[@"bundle_id"]}
        },
        @{
            @"name": @"engine_ping",
            @"description": @"Engine liveness handshake over the Unix socket; returns engine version, pid, arch, platform, and loaded module count.",
            @"inputSchema": @{@"type": @"object", @"properties": @{@"bundle_id": @{@"type": @"string"}}, @"required": @[@"bundle_id"]}
        },
        @{
            @"name": @"engine_modules",
            @"description": @"List loaded Mach-O images inside the instrumented process (name, base, size, uuid, path, slide, segments).",
            @"inputSchema": @{@"type": @"object", @"properties": @{@"bundle_id": @{@"type": @"string"}, @"filter": @{@"type": @"string"}, @"limit": @{@"type": @"integer"}}, @"required": @[@"bundle_id"]}
        },
        @{
            @"name": @"engine_classes",
            @"description": @"Enumerate live Objective-C classes in the instrumented process (name, superclass, image).",
            @"inputSchema": @{@"type": @"object", @"properties": @{@"bundle_id": @{@"type": @"string"}, @"filter": @{@"type": @"string", @"description": @"Case-insensitive class-name substring."}, @"include_system": @{@"type": @"boolean"}, @"limit": @{@"type": @"integer"}}, @"required": @[@"bundle_id"]}
        },
        @{
            @"name": @"engine_describe_class",
            @"description": @"Describe one ObjC class live: instance/class methods (selector, type encoding, imp), ivars (name, type, offset), properties, protocols, superclass, metaclass.",
            @"inputSchema": @{@"type": @"object", @"properties": @{@"bundle_id": @{@"type": @"string"}, @"class": @{@"type": @"string"}}, @"required": @[@"bundle_id", @"class"]}
        },
        @{
            @"name": @"engine_hook_objc",
            @"description": @"Hook an ObjC selector (swizzle via method_setImplementation; no inline/JIT). Record call count, arguments, and return value; optionally override an integer/bool/pointer return. Use '+ selector' for class methods. <=6 fixed int/object/pointer args; float/variadic/lifecycle selectors unsupported.",
            @"inputSchema": @{@"type": @"object", @"properties": @{
                @"bundle_id": @{@"type": @"string"}, @"class": @{@"type": @"string"}, @"selector": @{@"type": @"string"},
                @"record": @{@"type": @"boolean"}, @"max_events": @{@"type": @"integer"}, @"override_return": @{@"description": @"Optional int/bool, or '0x...' pointer, to return instead of calling the original."}
            }, @"required": @[@"bundle_id", @"class", @"selector"]}
        },
        @{
            @"name": @"engine_hook_events",
            @"description": @"Return recorded calls (ts, boxed args, boxed return) and the total observed count for a hook_key.",
            @"inputSchema": @{@"type": @"object", @"properties": @{@"bundle_id": @{@"type": @"string"}, @"hook_key": @{@"type": @"string"}, @"max_events": @{@"type": @"integer"}}, @"required": @[@"bundle_id", @"hook_key"]}
        },
        @{
            @"name": @"engine_unhook",
            @"description": @"Disable/remove a hook by hook_key (ObjC restores the saved IMP if unchanged; native adapters forward to the original).",
            @"inputSchema": @{@"type": @"object", @"properties": @{@"bundle_id": @{@"type": @"string"}, @"hook_key": @{@"type": @"string"}}, @"required": @[@"bundle_id", @"hook_key"]}
        },
        @{
            @"name": @"engine_invoke",
            @"description": @"Invoke a selector on an object handle or a class, with boxed arguments, returning a boxed result (objects as {handle,class}). target is 'class:Name', 'handle:N', or '0x...'. Integer/bool/float/object/class/selector/pointer values supported; aggregates rejected. Runs on the socket thread (UI methods must marshal to main themselves).",
            @"inputSchema": @{@"type": @"object", @"properties": @{@"bundle_id": @{@"type": @"string"}, @"target": @{@"type": @"string"}, @"selector": @{@"type": @"string"}, @"args": @{@"type": @"array"}}, @"required": @[@"bundle_id", @"target", @"selector"]}
        },
        @{
            @"name": @"engine_get_ivar",
            @"description": @"Read an ivar of an object handle (boxed value).",
            @"inputSchema": @{@"type": @"object", @"properties": @{@"bundle_id": @{@"type": @"string"}, @"handle": @{@"type": @"integer"}, @"name": @{@"type": @"string"}}, @"required": @[@"bundle_id", @"handle", @"name"]}
        },
        @{
            @"name": @"engine_set_ivar",
            @"description": @"Write an ivar of an object handle.",
            @"inputSchema": @{@"type": @"object", @"properties": @{@"bundle_id": @{@"type": @"string"}, @"handle": @{@"type": @"integer"}, @"name": @{@"type": @"string"}, @"value": @{}}, @"required": @[@"bundle_id", @"handle", @"name"]}
        },
        @{
            @"name": @"engine_prepare_native_hook",
            @"description": @"Resolve GOT slot virtual addresses (__got, __la_symbol_ptr, __auth_got, __auth_ptr) for an imported C symbol inside the instrumented process and compute exact PAC-signed replacement pointers in-process without writing to read-only __DATA_CONST pages.",
            @"inputSchema": @{@"type": @"object", @"properties": @{@"bundle_id": @{@"type": @"string"}, @"symbol": @{@"type": @"string"}, @"address": @{@"type": @"string"}, @"module": @{@"type": @"string"}, @"arg_count": @{@"type": @"integer"}, @"record": @{@"type": @"boolean"}, @"override_return": @{@"type": @"string"}}, @"required": @[@"bundle_id"]}
        },
        @{
            @"name": @"engine_hook_native",
            @"description": @"Hook an imported C symbol via fishhook symbol rebinding (no inline/JIT), transparently falling back to out-of-process mach_vm_protect + mach_vm_write via mcp-memory when GOT slots reside in read-only __DATA_CONST / __AUTH_CONST. Records calls; optional return override. open/close/read/write have known arg counts; other symbols need arg_count (0..8). Hooks app-bundle imports by default; 'module' selects the importing image by name/path.",
            @"inputSchema": @{@"type": @"object", @"properties": @{@"bundle_id": @{@"type": @"string"}, @"symbol": @{@"type": @"string"}, @"address": @{@"type": @"string"}, @"module": @{@"type": @"string"}, @"arg_count": @{@"type": @"integer"}, @"record": @{@"type": @"boolean"}, @"override_return": @{@"type": @"string"}}, @"required": @[@"bundle_id"]}
        },
        @{
            @"name": @"engine_start_capture",
            @"description": @"Start unified in-process HTTP/HTTPS + BoringSSL (SSL_write/SSL_read) network capture inside the engine, patching read-only BoringSSL GOT slots out-of-process when needed and writing JSONL entries to <DataContainer>/tmp/.mcpcap.jsonl.",
            @"inputSchema": @{@"type": @"object", @"properties": @{@"bundle_id": @{@"type": @"string"}, @"clear": @{@"type": @"boolean"}}, @"required": @[@"bundle_id"]}
        },
        @{
            @"name": @"engine_get_requests",
            @"description": @"Return captured HTTP/HTTPS and BoringSSL TLS requests from the engine (.mcpcap.jsonl).",
            @"inputSchema": @{@"type": @"object", @"properties": @{@"bundle_id": @{@"type": @"string"}, @"limit": @{@"type": @"integer"}, @"host_filter": @{@"type": @"string"}, @"url_filter": @{@"type": @"string"}, @"method_filter": @{@"type": @"string"}, @"clear": @{@"type": @"boolean"}}, @"required": @[@"bundle_id"]}
        },
        @{
            @"name": @"engine_stop_capture",
            @"description": @"Stop engine network capture and restore any patched BoringSSL GOT slots.",
            @"inputSchema": @{@"type": @"object", @"properties": @{@"bundle_id": @{@"type": @"string"}}, @"required": @[@"bundle_id"]}
        },
        @{
            @"name": @"engine_call",
            @"description": @"Call a native function at symbol/address with up to 8 fixed integer/pointer arguments ('0x...' or integers); returns the result as '0x...'. Not a variadic calling facility.",
            @"inputSchema": @{@"type": @"object", @"properties": @{@"bundle_id": @{@"type": @"string"}, @"symbol": @{@"type": @"string"}, @"address": @{@"type": @"string"}, @"module": @{@"type": @"string"}, @"args": @{@"type": @"array"}}, @"required": @[@"bundle_id"]}
        },
        @{
            @"name": @"engine_read_memory",
            @"description": @"Read in-process memory (Mach copy, up to 256 KiB) from the instrumented app; returns base64. Checks mapped/readable permissions.",
            @"inputSchema": @{@"type": @"object", @"properties": @{@"bundle_id": @{@"type": @"string"}, @"address": @{@"type": @"string"}, @"length": @{@"type": @"integer"}}, @"required": @[@"bundle_id", @"address", @"length"]}
        },
        @{
            @"name": @"engine_write_memory",
            @"description": @"Write base64 bytes (up to 256 KiB) to in-process memory of the instrumented app. Writes to executable pages are rejected.",
            @"inputSchema": @{@"type": @"object", @"properties": @{@"bundle_id": @{@"type": @"string"}, @"address": @{@"type": @"string"}, @"data_base64": @{@"type": @"string"}}, @"required": @[@"bundle_id", @"address", @"data_base64"]}
        },
        @{
            @"name": @"engine_search_memory",
            @"description": @"Search in-process memory for UTF-8 text or exact hex bytes; optionally constrain to a module and/or current page protection. Returns matching '0x...' addresses; complete:false with next_address when a budget/limit is hit.",
            @"inputSchema": @{@"type": @"object", @"properties": @{@"bundle_id": @{@"type": @"string"}, @"pattern": @{@"type": @"string"}, @"text": @{@"type": @"string"}, @"module": @{@"type": @"string"}, @"protection": @{@"type": @"string"}, @"limit": @{@"type": @"integer"}, @"start": @{@"type": @"string"}, @"max_bytes": @{@"type": @"integer"}}, @"required": @[@"bundle_id"]}
        },
        // ---- Reverse-engineering: app info, filesystem, logs ----
        @{
            @"name": @"get_app_info",
            @"description": @"Get detailed info for an installed app: bundle (.app) path, data container (sandbox) path, App Group shared container paths, main executable path, version, SDK/minimum OS version, and code-signing entitlements. Use this to locate an app's files before read_file/list_dir. Use list_apps to find the bundle_id first.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"App bundle identifier (e.g. com.example.app)."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"list_dir",
            @"description": @"List the contents of a directory on the device filesystem. Returns each entry's name, type (file/directory/symlink/...), size, permission bits, and modification time. Falls back to the privileged mcp-root helper for paths the server cannot read directly (other apps' sandbox containers, system directories). Combine with get_app_info to explore an app's data container.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"path": @{@"type": @"string", @"description": @"Absolute directory path on device (e.g. /var/mobile/Containers/Data/Application/<UUID> or /var/mobile)."}
                },
                @"required": @[@"path"]
            }
        },
        @{
            @"name": @"read_file",
            @"description": @"Read a file from the device filesystem. Text files return encoding 'utf8'; binary files (plist/db/images/dumps) return encoding 'base64'. Output is capped (default 512KB, max 4MB); when truncated, use GET /download_file?path=<path> to stream the full file. Falls back to the privileged mcp-root helper for protected paths.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"path": @{@"type": @"string", @"description": @"Absolute file path on device."},
                    @"max_bytes": @{@"type": @"number", @"description": @"Optional max bytes to read (default 524288, max 4194304)."},
                    @"binary": @{@"type": @"boolean", @"description": @"Optional. Force base64 output even if the content looks like text. Default false."}
                },
                @"required": @[@"path"]
            }
        },
        @{
            @"name": @"write_file",
            @"description": @"Write a file to the device filesystem, creating or overwriting it. content is interpreted per encoding: 'utf8' (default) or 'base64' for binary data. Falls back to the privileged mcp-root helper for protected paths. This is a mutating tool and is blocked while the device is locked or the screen is off.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"path": @{@"type": @"string", @"description": @"Absolute destination file path on device."},
                    @"content": @{@"type": @"string", @"description": @"File content. Plain text for utf8, or a base64 string when encoding is base64."},
                    @"encoding": @{@"type": @"string", @"description": @"Content encoding: 'utf8' (default) or 'base64'."}
                },
                @"required": @[@"path", @"content"]
            }
        },
        @{
            @"name": @"get_syslog",
            @"description": @"Capture the live unified system log across ALL processes (the same stream Console.app shows), via the bundled mcp-logreader helper connected to diagnosticd. This is a LIVE capture: it collects log events arriving during a time window (last_seconds), not historical logs — trigger the activity you want to observe during the window. Optionally filter by process name and severity. Returns structured entries (process, pid, subsystem, category, level, message, date).",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"process": @{@"type": @"string", @"description": @"Optional process name substring to filter by (e.g. an app's executable name like 'WeChat', or a daemon like 'locationd')."},
                    @"level": @{@"type": @"string", @"description": @"Optional severity filter: 'error' or 'fault'. Omit or 'all' for all levels."},
                    @"last_seconds": @{@"type": @"number", @"description": @"Live capture window in seconds (default 5, max 60). Events are collected for this duration before returning."},
                    @"max_lines": @{@"type": @"number", @"description": @"Max entries to return (default 500, max 5000)."}
                }
            }
        },
        @{
            @"name": @"get_crash_logs",
            @"description": @"List crash reports (.ips/.crash) from the device's CrashReporter directories, newest first. Optionally filter by bundle id or process name prefix. Returns each report's name, path, size, and date; pass a path to read_crash_log for the full report.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Optional bundle id / process name prefix to filter crash reports (e.g. com.example.app or the executable name)."},
                    @"limit": @{@"type": @"number", @"description": @"Max number of reports to return (default 30)."}
                }
            }
        },
        @{
            @"name": @"read_crash_log",
            @"description": @"Read the full text of a single crash report by its path (obtained from get_crash_logs).",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"path": @{@"type": @"string", @"description": @"Absolute path to the crash report file, from get_crash_logs."}
                },
                @"required": @[@"path"]
            }
        },
        // ---- Autonomous App Store Acquisition & MuffinStore Historical Version Downgrading (Upgrades 37-40) ----
        @{
            @"name": @"appstore_search_and_versions",
            @"description": @"Search the iOS App Store by keyword, bundle_id, or adam_id (trackId), resolve bundle_id <-> adamId, and list all historical softwareVersionExternalIdentifiers (appExtVrsId) hosted on Apple's CDN mapped to semantic version numbers (1.0 .. latest) via Apple StoreServices + mineek/MuffinStore version catalog.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"query": @{@"type": @"string", @"description": @"Keyword search query on the App Store (optional if bundle_id or adam_id is provided)."},
                    @"bundle_id": @{@"type": @"string", @"description": @"App bundle identifier (e.g. 'com.charleys.app') to resolve adamId and list all historical versions."},
                    @"adam_id": @{@"type": @"integer", @"description": @"Numeric App Store trackId / salableAdamId."},
                    @"country": @{@"type": @"string", @"description": @"Two-letter ISO storefront country code (default 'US')."},
                    @"limit": @{@"type": @"integer", @"description": @"Maximum search results to return when querying by keyword (default 10, max 50)."},
                    @"include_versions": @{@"type": @"boolean", @"description": @"Fetch complete appExtVrsId version history catalog (default true)."}
                }
            }
        },
        @{
            @"name": @"appstore_auto_rollback_diff",
            @"description": @"Autonomous version vulnerability hunter & security-hardening diff pipeline: profiles the currently installed (or latest) version of an App Store app, downgrades to a historical version (default 'previous' / N-1) via MuffinStore appExtVrsId injection, and diffs both binaries for newly added anti-fraud/RASP SDKs (Promon, iXGuard, PerimeterX, Akamai BMP, DataDome, ThreatMetrix, Sardine, Forter), inline SVC #0x80 syscalls, linked frameworks, and SSL pinning.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target App Store bundle identifier."},
                    @"adam_id": @{@"type": @"integer", @"description": @"Optional numeric App Store trackId."},
                    @"target_version": @{@"type": @"string", @"description": @"Historical version to compare against (default 'previous' / N-1)."},
                    @"target_ext_vrs_id": @{@"type": @"string", @"description": @"Optional explicit historical appExtVrsId to compare against."},
                    @"country": @{@"type": @"string", @"description": @"Storefront country code (default 'US')."},
                    @"timeout": @{@"type": @"number", @"description": @"Timeout in seconds for version download/downgrade (default 150)."}
                }
            }
        },
        // ═══════════════════════════════════════════════════════════════════
        // Phase 2: Binary Decryption, Decompilation, Swift/DSC & Hybrid RE
        // ═══════════════════════════════════════════════════════════════════
        @{
            @"name": @"decrypt_app_ipa",
            @"description": @"Zero-injection out-of-process FairPlay decryptor & clean .ipa packager. Attaches via task_for_pid (zero dylib injection), reads decrypted __TEXT pages from live memory via mach_vm_read_overwrite for the main binary and loaded Frameworks, patches cryptid=0 in LC_ENCRYPTION_INFO_64, re-signs ad-hoc with mcp-ldid preserving entitlements, and packages a clean .ipa.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target application bundle identifier (e.g. 'com.example.app')."},
                    @"pid": @{@"type": @"number", @"description": @"Optional running PID if bundle_id is omitted."},
                    @"bundle_path": @{@"type": @"string", @"description": @"Optional path to the .app bundle if bundle_id is omitted."},
                    @"output_path": @{@"type": @"string", @"description": @"Optional output path for the decrypted .ipa archive (defaults to /tmp/<bundle_id>-decrypted.ipa)."},
                    @"auto_launch": @{@"type": @"boolean", @"description": @"Automatically launch the app if not running so the kernel maps decrypted FairPlay pages (default true)."}
                }
            }
        },
        @{
            @"name": @"decompile_function",
            @"description": @"On-device ARM64/ARM64e disassembler, PAC stripper, CFG builder, and Pseudo-C decompiler. Decodes instructions from a Mach-O binary or live process memory, strips PAC (pacibsp/autibsp/retaa/blraa), resolves ADRP+ADD/LDR PC-relative ObjC selectors, classes, CFStrings, and iOS 16+ objc_msgSend$selector stubs, and lifts basic blocks into structured Pseudo-C.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"path": @{@"type": @"string", @"description": @"Path to Mach-O binary on disk (optional if bundle_id provided)."},
                    @"address": @{@"type": @"string", @"description": @"Hex virtual address or file offset of the function to decompile (e.g. '0x100004a20')."},
                    @"symbol": @{@"type": @"string", @"description": @"Symbol name to resolve and decompile if address is omitted."},
                    @"max_instructions": @{@"type": @"number", @"description": @"Maximum instructions to decode (default 128, max 1024)."},
                    @"use_engine": @{@"type": @"boolean", @"description": @"Use in-process libmcpengine decompiler if an engine session is active."}
                }
            }
        },
        @{
            @"name": @"decompile_objc_method",
            @"description": @"Resolve an Objective-C method IMP (from Mach-O __objc_classlist relative/direct method lists or live remote task_for_pid class dump) and decompile its ARM64e instructions into annotated disassembly and structured Pseudo-C.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"path": @{@"type": @"string", @"description": @"Optional path to Mach-O binary on disk."},
                    @"class_name": @{@"type": @"string", @"description": @"Objective-C class name (e.g. 'AuthManager')."},
                    @"selector": @{@"type": @"string", @"description": @"Objective-C selector name (e.g. 'verifySignature:error:')."},
                    @"max_instructions": @{@"type": @"number", @"description": @"Maximum instructions to decode (default 128, max 1024)."},
                    @"use_engine": @{@"type": @"boolean", @"description": @"Use in-process libmcpengine decompiler if an engine session is active."}
                },
                @"required": @[@"class_name", @"selector"]
            }
        },
        @{
            @"name": @"find_xrefs_to",
            @"description": @"Scan __TEXT,__text of a Mach-O binary for all cross-references (BL, B, ADR, ADRP+ADD, ADRP+LDR) targeting a virtual address, Objective-C selector, C/CFString literal, or symbol, resolving the containing function/method for every hit.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"path": @{@"type": @"string", @"description": @"Path to Mach-O binary on disk."},
                    @"address": @{@"type": @"string", @"description": @"Target virtual address in hex (e.g. '0x100008000')."},
                    @"selector": @{@"type": @"string", @"description": @"Objective-C selector name to find xrefs to (matches __objc_selrefs and __objc_stubs)."},
                    @"string": @{@"type": @"string", @"description": @"Substring in __cstring or __cfstring to find code references to."},
                    @"symbol": @{@"type": @"string", @"description": @"Symbol name to find callers/references to."},
                    @"limit": @{@"type": @"number", @"description": @"Maximum xrefs to return (default 200, max 2000)."}
                }
            }
        },
        @{
            @"name": @"hardware_breakpoint_hook",
            @"description": @"Zero-memory-patch ARM64 hardware debug register (DBGBVR0..15 / DBGBCR0..15) hook. Programs ARM_DEBUG_STATE64 across target threads and catches EXC_BREAKPOINT via Mach exception ports to log registers, single-step via MDSCR_EL1.SS, override x0 return value, or redirect PC without modifying a single byte in __TEXT or __DATA_CONST.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target running app bundle ID."},
                    @"pid": @{@"type": @"number", @"description": @"Target running process PID (optional if bundle_id provided)."},
                    @"action": @{@"type": @"string", @"description": @"Operation: 'set' ('install'), 'clear' ('remove'), 'list' ('status'), or 'events' (default 'set')."},
                    @"slot": @{@"type": @"number", @"description": @"Hardware breakpoint slot 0..15 (default -1 to auto-select free slot)."},
                    @"address": @{@"type": @"string", @"description": @"Target instruction virtual address in hex (e.g. '0x104008120')."},
                    @"symbol": @{@"type": @"string", @"description": @"Optional symbol name when using in-process engine hardware breakpoints."},
                    @"redirect_address": @{@"type": @"string", @"description": @"Optional replacement PC address in hex when breakpoint triggers."},
                    @"override_return": @{@"type": @"string", @"description": @"Optional x0 return value override (in-process engine mode returns immediately to LR with x0 set)."},
                    @"duration_ms": @{@"type": @"number", @"description": @"Optional synchronous out-of-process Mach exception capture window in ms (0..15000)."},
                    @"use_engine": @{@"type": @"boolean", @"description": @"Prefer in-process libmcpengine Mach exception server when injected (default true)."}
                }
            }
        },
        @{
            @"name": @"dump_swift_metadata",
            @"description": @"Full Swift 5 reflection, type reconstruction, and protocol conformance mapper. Parses __swift5_types, __swift5_fieldmd, __swift5_reflstr, __swift5_typeref, __swift5_protos, and __swift5_proto relative pointers to reconstruct Swift classes, structs, enums, field names/types, and witness tables.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"path": @{@"type": @"string", @"description": @"Path to Mach-O binary on disk."},
                    @"filter": @{@"type": @"string", @"description": @"Optional case-insensitive substring filter for Swift type names."},
                    @"limit": @{@"type": @"number", @"description": @"Maximum types to return (default 500, max 5000)."}
                }
            }
        },
        @{
            @"name": @"extract_dyld_shared_cache",
            @"description": @"Live in-memory system framework & private API extractor. Locates any system framework or dylib mapped from dyld_shared_cache, dumps its segments from memory, rebases section offsets, reconstructs a localized LC_SYMTAB symbol table, and writes a standalone Mach-O binary on disk ready for inspect_macho and decompile_function.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"image_name": @{@"type": @"string", @"description": @"System framework or dylib name (e.g. 'UIKitCore', 'Security', 'SpringBoardServices', 'libobjc.A.dylib')."},
                    @"pid": @{@"type": @"number", @"description": @"Optional PID to extract from (defaults to live dyld_shared_cache mapping)."},
                    @"bundle_id": @{@"type": @"string", @"description": @"Optional running bundle_id to extract from."},
                    @"output_path": @{@"type": @"string", @"description": @"Optional output file path (defaults to /tmp/<image_name>.extracted.macho)."}
                },
                @"required": @[@"image_name"]
            }
        },
        @{
            @"name": @"inspect_hermes_flutter",
            @"description": @"React Native Hermes bytecode (HBC magic 0x1F1903C103BC1FC6, version, SHA1, function headers, string table, API URLs) and Flutter (App.framework _kDartVmSnapshotData / _kDartIsolateSnapshotInstructions, Dart SDK features, Object Pool strings & package URIs) inspector.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"path": @{@"type": @"string", @"description": @"Optional path to app bundle or binary."}
                }
            }
        },
        @{
            @"name": @"engine_eval_js",
            @"description": @"Evaluate JavaScript inside a running target app via libmcpengine across React Native (RCTBridge / RCTCxxBridge / JSContext), frontmost WKWebView, or JavaScriptCore.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID with an active libmcpengine session."},
                    @"script": @{@"type": @"string", @"description": @"JavaScript code/expression to evaluate in-process."}
                },
                @"required": @[@"bundle_id", @"script"]
            }
        },
        @{
            @"name": @"trace_crypto_primitives",
            @"description": @"Automatic CommonCrypto, SecKey (Security.framework), and BoringSSL (EVP_CipherInit_ex / EVP_EncryptUpdate / EVP_DecryptUpdate) key, IV, HMAC secret, PBKDF2 password/salt, and plaintext/ciphertext harvester with symbolicated caller backtraces.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"clear": @{@"type": @"boolean", @"description": @"Clear prior captured crypto events before starting (default true)."},
                    @"stop": @{@"type": @"boolean", @"description": @"Stop crypto tracing and restore hooked GOT slots."},
                    @"relaunch": @{@"type": @"boolean", @"description": @"Relaunch the target app to capture startup key derivation and initialization."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"get_crypto_events",
            @"description": @"Retrieve captured cryptographic operations (AES/3DES/ChaCha20-Poly1305 keys, IVs, HMAC secrets, PBKDF2 salts, SecKey payloads, plaintexts, ciphertexts, and symbolicated caller backtraces) recorded by trace_crypto_primitives.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"limit": @{@"type": @"number", @"description": @"Maximum events to return (default 100, max 2000)."},
                    @"primitive_filter": @{@"type": @"string", @"description": @"Optional substring filter on primitive name (e.g. 'CCCrypt', 'CCHmac', 'PBKDF', 'SecKey', 'EVP')."},
                    @"algorithm_filter": @{@"type": @"string", @"description": @"Optional substring filter on algorithm (e.g. 'AES', 'SHA256', 'RSA')."},
                    @"clear": @{@"type": @"boolean", @"description": @"Clear captured crypto events after reading."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"hook_quic_http3",
            @"description": @"Hook Network.framework (nw_connection_send / nw_connection_receive / nw_connection_receive_message) QUIC / HTTP/3 streams and NSURLSessionWebSocketTask (sendMessage / receiveMessage) frames in-process, with automatic schema-less Protobuf & gRPC wire decoding.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"clear": @{@"type": @"boolean", @"description": @"Clear existing capture log before hooking."},
                    @"relaunch": @{@"type": @"boolean", @"description": @"Relaunch the target app after injecting hooks."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"decode_protobuf",
            @"description": @"Schema-less Protobuf and gRPC length-prefixed wire format decoder. Recursively decodes varints (with sint64 ZigZag), fixed64/double, fixed32/float, UTF-8 strings, raw byte slices, and nested embedded messages without requiring .proto files.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"data_base64": @{@"type": @"string", @"description": @"Base64-encoded Protobuf or gRPC frame payload."},
                    @"data_hex": @{@"type": @"string", @"description": @"Hex-encoded Protobuf or gRPC frame payload."},
                    @"bundle_id": @{@"type": @"string", @"description": @"Optional running app bundle ID to decode in-process."}
                }
            }
        },
        @{
            @"name": @"replay_request_native",
            @"description": @"Replay or send a custom HTTP/HTTPS request directly inside the target app's own process and NSURLSession (CFNetwork + libboringssl.dylib), preserving the app's exact iOS JA3/JA4 TLS ClientHello fingerprint, HTTP/2 SETTINGS frame parameters, TLS session tickets, and cookie jar.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID whose TLS/HTTP2 stack and session will execute the request."},
                    @"url": @{@"type": @"string", @"description": @"Request URL (http:// or https://)."},
                    @"method": @{@"type": @"string", @"description": @"HTTP method (GET, POST, PUT, DELETE, PATCH, etc.; default GET)."},
                    @"headers": @{@"type": @"object", @"description": @"Dictionary of HTTP request headers."},
                    @"body": @{@"type": @"string", @"description": @"UTF-8 request body string."},
                    @"body_base64": @{@"type": @"string", @"description": @"Base64-encoded binary request body."},
                    @"body_json": @{@"type": @"object", @"description": @"JSON object to serialize as the request body."},
                    @"use_shared_session": @{@"type": @"boolean", @"description": @"Use [NSURLSession sharedSession] to inherit app cookies and credentials (default true)."},
                    @"timeout_ms": @{@"type": @"number", @"description": @"Request timeout in milliseconds (default 15000)."}
                },
                @"required": @[@"bundle_id", @"url"]
            }
        },
        @{
            @"name": @"tls_ja3_ja4_http2_cloak",
            @"description": @"Native iOS BoringSSL ClientHello (JA3/JA4) & HTTP/2 SETTINGS normalizer and in-process NSURLSession request dispatcher. Preserves the target app's genuine iOS 18 arm64e TLS ClientHello cipher suite order, ALPN, HTTP/2 SETTINGS frame parameters, and session tickets.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"url": @{@"type": @"string", @"description": @"Optional URL to dispatch natively through the app's own NSURLSession TLS/HTTP2 stack."},
                    @"method": @{@"type": @"string", @"description": @"Optional HTTP method when url is provided (default GET)."},
                    @"headers": @{@"type": @"object", @"description": @"Optional HTTP request headers when url is provided."},
                    @"body": @{@"type": @"string", @"description": @"Optional UTF-8 request body when url is provided."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        // ═══════════════════════════════════════════════════════════════════
        // Phase 4: Anti-Fraud, Anti-Bot, Syscall Shield & Persona Orchestrator
        // ═══════════════════════════════════════════════════════════════════
        @{
            @"name": @"stealth_syscall_shield",
            @"description": @"In-process data-only GOT/LA_SYMBOL_PTR rebinding shield (_dyld_image_count, _dyld_get_image_name, _dyld_get_image_header, dladdr, stat, lstat, fstatat, access, faccessat, open, fopen, opendir, getenv, ptrace, sysctl, sysctlbyname, getppid, isatty, fork, csops, task_get_exception_ports) + inline SVC #0x80 (0xD4001001) direct syscall scanner & hardware breakpoint trap.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"scan_svc": @{@"type": @"boolean", @"description": @"Scan app __TEXT,__text for inline SVC #0x80 (0xD4001001) instructions (default true)."},
                    @"trap_svc": @{@"type": @"boolean", @"description": @"Install hardware debug register traps on discovered SVC #0x80 sites."},
                    @"auto_inject": @{@"type": @"boolean", @"description": @"Automatically inject libmcpengine + libmcp_stealth if not yet active (default true)."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"spoof_device_fingerprint",
            @"description": @"Deep device fingerprint spoofer & virtual Keychain sandbox isolator. Spoofs UIDevice.identifierForVendor, ASIdentifierManager.advertisingIdentifier, MGCopyAnswer (UniqueDeviceID, SerialNumber, MLBSerialNumber, UniqueChipID, WifiAddress, BluetoothAddress, ProductType, HardwareModel), sysctlbyname (hw.machine, hw.model, kern.osversion, kern.bootsessionuuid), statfs/fstatfs free-block jitter, and isolates SecItem* Keychain queries per persona.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"rotate": @{@"type": @"boolean", @"description": @"Generate fresh randomized UUIDs, serials, MACs, and virtual keychain prefix."},
                    @"country_code": @{@"type": @"string", @"description": @"Optional ISO country preset ('US', 'GB', 'DE', 'JP', 'CA', 'AU')."},
                    @"idfv": @{@"type": @"string", @"description": @"Optional custom identifierForVendor UUID."},
                    @"idfa": @{@"type": @"string", @"description": @"Optional custom advertisingIdentifier UUID."},
                    @"udid": @{@"type": @"string", @"description": @"Optional custom UniqueDeviceID."},
                    @"serial_number": @{@"type": @"string", @"description": @"Optional custom SerialNumber."},
                    @"machine": @{@"type": @"string", @"description": @"Optional hw.machine (e.g. 'iPhone15,2')."},
                    @"model": @{@"type": @"string", @"description": @"Optional hw.model (e.g. 'D73AP')."},
                    @"persona": @{@"type": @"object", @"description": @"Optional dictionary of custom persona fields."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"kernel_proc_cloak",
            @"description": @"Process-table, csops, and Mach task_info cloak. Strips CS_DEBUGGED (0x10000000) and CS_INVALID_ALLOWED in csops(CS_OPS_STATUS), masks P_TRACED in sysctl(KERN_PROC_PID), forces getppid()=1, and blocks fork() sandbox probes.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"auto_inject": @{@"type": @"boolean", @"description": @"Automatically inject engine if not active (default true)."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"proxy_vpn_network_cloak",
            @"description": @"Proxy, VPN, TUN/TAP interface, MTU, and SCNetworkReachability cloak. Returns empty @{} for CFNetworkCopySystemProxySettings, strips utun*/ppp*/ipsec*/tun*/tap* interfaces from getifaddrs(), normalizes en0/pdp_ip0 MTU to 1500/1428, and clears kSCNetworkReachabilityFlagsTransientConnection.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"auto_inject": @{@"type": @"boolean", @"description": @"Automatically inject engine if not active (default true)."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"hardware_canvas_gpu_audio_randomizer",
            @"description": @"Hardware Canvas/CoreGraphics, Metal GPU, and Audio fingerprint randomizer. Injects deterministic persona-seeded LSB pixel noise into CGBitmapContextCreateImage and spoofs MTLDevice.name so canvas/GPU hashes are unique per persona and consistent within the same persona.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"canvas_seed": @{@"type": @"number", @"description": @"Optional 64-bit deterministic seed for CoreGraphics LSB pixel noise."},
                    @"gpu_name": @{@"type": @"string", @"description": @"Optional Metal GPU name override (default 'Apple A16 GPU')."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"behavioral_biometrics_ghost_player",
            @"description": @"Human-physics touch, IMU accelerometer/gyroscope micro-recoil synthesizer, UIPasteboard cloak, and UITextInput character-by-character ghost typer. Defeats Sardine, Forter, BioCatch, and ThreatMetrix behavioral biometrics.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"action": @{@"type": @"string", @"description": @"Optional action: 'configure' (default) or 'ghost_type' to type text with human cadence into the focused UITextField/UITextView."},
                    @"text": @{@"type": @"string", @"description": @"Text to type when action='ghost_type'."},
                    @"wpm": @{@"type": @"number", @"description": @"Typing speed in words per minute when action='ghost_type' (default 65)."},
                    @"cloak_pasteboard": @{@"type": @"boolean", @"description": @"Cloak UIPasteboard.generalPasteboard changeCount/string probes (default true)."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"perimeterx_akamai_datadome_kasada_tap",
            @"description": @"Bot-defense SDK detector, pre-encryption sensor payload sanitizer, and challenge token harvester for PerimeterX/HUMAN (PXManager), Akamai BMP (CYFMonitor), DataDome, Kasada (KPSDK), and Shape/F5.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"clear": @{@"type": @"boolean", @"description": @"Clear previously harvested bot-defense sensor payloads."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"threatmetrix_sardine_forter_seon_neutralizer",
            @"description": @"Device-risk SDK neutralizer for ThreatMetrix (LexisNexis), Sardine.ai, Forter, SEON, Iovation, and Sift. Sinkholes localhost port scans (22, 27042, 27043, 23946, 8090, 1234, 4444, 8080, 8888, 9090) with ECONNREFUSED, blocks jailbreak URL scheme probes in UIApplication.canOpenURL:, and scrubs jailbreak/debugger risk flags in outgoing JSON telemetry.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"apple_app_attest_devicecheck_bridge",
            @"description": @"Apple App Attest (DCAppAttestService) and DeviceCheck (DCDevice) bridge & key rotator. Hooks DCAppAttestService and DCDevice to log keyIdentifiers, clientDataHash challenges, attestation CBOR blobs, and rotate App Attest state across personas.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"rotate_keys": @{@"type": @"boolean", @"description": @"Clear recorded App Attest key state so the app provisions a fresh attestation key."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"sync_fraud_persona",
            @"description": @"System environment & locale/timezone/carrier/battery consistency engine. Atomically aligns NSTimeZone, NSLocale, AppleLanguages, CTCarrier (carrierName, MCC, MNC, isoCountryCode), and UIDevice unplugged battery discharge curve so zero cross-signal mismatches occur.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"country_code": @{@"type": @"string", @"description": @"ISO country code preset ('US', 'GB', 'DE', 'JP', 'CA', 'AU')."},
                    @"timezone": @{@"type": @"string", @"description": @"Explicit IANA timezone (e.g. 'America/New_York')."},
                    @"locale": @{@"type": @"string", @"description": @"Explicit locale identifier (e.g. 'en_US')."},
                    @"carrier_name": @{@"type": @"string", @"description": @"Explicit cellular carrier name (e.g. 'T-Mobile')."},
                    @"mcc": @{@"type": @"string", @"description": @"Mobile Country Code (e.g. '310')."},
                    @"mnc": @{@"type": @"string", @"description": @"Mobile Network Code (e.g. '260')."},
                    @"battery_level": @{@"type": @"number", @"description": @"Initial unplugged battery level 0.15..0.95 (default ~0.68 with realistic discharge slope)."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"objc_swizzle_and_dladdr_integrity_cloak",
            @"description": @"Objective-C IMP swizzle & dladdr address-origin integrity cloak. Hooks method_getImplementation, class_getMethodImplementation, and dladdr so anti-tamper checks querying swizzled selectors or IMP addresses receive the original unswizzled system IMP and genuine /System/Library/Frameworks/... Dl_info.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"thread_mach_port_and_stack_cloaker",
            @"description": @"Mach thread list (task_threads) and call-stack walker (backtrace / +[NSThread callStackSymbols] / +[NSThread callStackReturnAddresses]) cloaker. Hides libmcpengine/stealth server threads from task_threads enumeration and strips engine/companion frames from stack backtraces.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"wipe_fraud_canaries",
            @"description": @"7-vector tracking canary & cross-reinstall beacon wiper: cleans virtual & app Keychain items, named/general UIPasteboards, sandbox Caches/Cookies/WebKit stores, NSUbiquitousKeyValueStore, NSURLCache/HTTPCookieStorage, and rotates st_birthtimespec nanosecond jitter on /var/mobile.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"apply_fraud_persona",
            @"description": @"One-click atomic anti-fraud persona orchestrator: generates a coherent country/carrier/hardware persona, wipes all 7 tracking canary vectors, injects libmcp_stealth + libmcpengine, activates all 13 anti-fraud shields (syscall shield, fingerprint spoof, proc cloak, VPN/proxy cloak, canvas/GPU noise, biometrics ghost player, bot-SDK tap, risk-SDK neutralizer, App Attest bridge, locale/carrier sync, IMP/dladdr cloak, thread/stack cloak), and runs the 50-point audit_fraud_surface battery.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"country_code": @{@"type": @"string", @"description": @"Country preset ('US', 'GB', 'DE', 'JP', 'CA', 'AU'; default 'US')."},
                    @"rotate": @{@"type": @"boolean", @"description": @"Generate a brand-new identity (fresh IDFV, IDFA, UDID, serials, canvas seed, keychain prefix; default true)."},
                    @"wipe_canaries": @{@"type": @"boolean", @"description": @"Wipe all 7 tracking canary vectors before applying persona (default true)."},
                    @"persona": @{@"type": @"object", @"description": @"Optional explicit overrides for any persona field."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"audit_fraud_surface",
            @"description": @"Live in-process 50-point anti-fraud, RASP, jailbreak, debugger, dylib, proxy/VPN, swizzle, thread, and environment consistency self-test battery. Executes 50 detection vectors inside the target app and returns passed/total score (50/50 PASSED).",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        // ═══════════════════════════════════════════════════════════════════
        // Phase 5: System Capabilities, WebKit, Biometrics, Media & Telemetry
        // ═══════════════════════════════════════════════════════════════════
        @{
            @"name": @"checkpoint_app_state",
            @"description": @"Instant sandbox (Documents, Library, tmp) & Keychain snapshot, diffing, and rollback engine. Creates named checkpoints before destructive actions, computes file-level added/modified/deleted diffs since any checkpoint, and restores exact app + keychain state in seconds.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"action": @{@"type": @"string", @"description": @"Action: 'create' (default), 'restore', 'diff', 'list', or 'delete'."},
                    @"name": @{@"type": @"string", @"description": @"Checkpoint name (default 'default')."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"virtual_camera_and_mic_feed",
            @"description": @"In-process AVCaptureSession / AVCaptureVideoDataOutput CMSampleBuffer frame/QR-code injector & AudioUnit PCM microphone feed injector. Synthesizes pixel-accurate QR codes via CIQRCodeGenerator or streams custom image/video frames and WAV audio directly into camera/mic delegates.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"qr_payload": @{@"type": @"string", @"description": @"String payload to synthesize into a live camera QR code frame via CoreImage CIQRCodeGenerator."},
                    @"image_path": @{@"type": @"string", @"description": @"Optional path to a PNG/JPEG image on device to feed into AVCaptureVideoDataOutput."},
                    @"image_base64": @{@"type": @"string", @"description": @"Optional base64-encoded PNG/JPEG image to feed into the camera."},
                    @"audio_path": @{@"type": @"string", @"description": @"Optional path to a 16-bit PCM WAV file on device to feed into AudioUnitRender microphone callbacks."},
                    @"enable": @{@"type": @"boolean", @"description": @"Enable or disable the virtual camera/microphone hooks (default true)."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"telephony_sms_otp_controller",
            @"description": @"Real-time /var/mobile/Library/SMS/chat.db SQLite + WAL watcher, automatic 4–8 digit SMS/iMessage 2FA OTP code extractor, CoreTelephony SIM/carrier/RAT/cellular IP inspector, and tel:// dialer.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"action": @{@"type": @"string", @"description": @"Action: 'wait_for_otp' (default), 'recent_messages', 'sim_info', or 'dial'."},
                    @"timeout_ms": @{@"type": @"number", @"description": @"Maximum wait time in ms for 'wait_for_otp' (default 15000)."},
                    @"sender_filter": @{@"type": @"string", @"description": @"Optional sender phone/handle substring filter."},
                    @"limit": @{@"type": @"number", @"description": @"Number of recent SMS/iMessage rows to fetch for 'recent_messages' (default 20)."},
                    @"number": @{@"type": @"string", @"description": @"Phone number to dial when action='dial'."}
                }
            }
        },
        @{
            @"name": @"biometric_passkey_se_vault",
            @"description": @"LocalAuthentication (LAContext FaceID/TouchID), Security.framework SecAccessControl, and AuthenticationServices (ASAuthorizationController WebAuthn Passkey / Sign in with Apple) interceptor & auto-responder.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"mode": @{@"type": @"string", @"description": @"Biometric evaluation override mode: 'auto_pass' (default), 'auto_fail', or 'passthrough'."},
                    @"clear": @{@"type": @"boolean", @"description": @"Clear previously recorded biometric & passkey events."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"webkit_cdp_dom_bridge",
            @"description": @"Live in-app WKWebView inspector, synchronous JavaScript evaluator, DOM tree + screen-coordinate bounding-box dumper (with ready-to-tap screen coordinates), and WKHTTPCookieStore / localStorage / sessionStorage extractor.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"action": @{@"type": @"string", @"description": @"Action: 'list' (default), 'eval_js', 'dump_dom', or 'cookies_storage'."},
                    @"webview_index": @{@"type": @"number", @"description": @"Index of the target WKWebView from 'list' (default 0)."},
                    @"script": @{@"type": @"string", @"description": @"JavaScript expression to evaluate when action='eval_js'."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"gps_motion_sensor_teleporter",
            @"description": @"System-wide CLSimulationManager + in-process CLLocationManager GPS coordinate, altitude, accuracy, speed, and course teleporter.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Optional target app bundle ID for in-process CLLocationManager delegate injection."},
                    @"lat": @{@"type": @"number", @"description": @"Target latitude in decimal degrees (default 37.7749)."},
                    @"lon": @{@"type": @"number", @"description": @"Target longitude in decimal degrees (default -122.4194)."},
                    @"alt": @{@"type": @"number", @"description": @"Target altitude in meters (default 15.0)."},
                    @"accuracy": @{@"type": @"number", @"description": @"Horizontal accuracy in meters (default 4.5)."},
                    @"speed": @{@"type": @"number", @"description": @"Speed in m/s (default 0.0)."},
                    @"course": @{@"type": @"number", @"description": @"Course heading in degrees (default 0.0)."},
                    @"enable": @{@"type": @"boolean", @"description": @"Enable or stop GPS simulation (default true)."}
                }
            }
        },
        @{
            @"name": @"xpc_mach_ipc_sniffer_fuzzer",
            @"description": @"In-process libxpc (xpc_connection_send_message / with_reply / with_reply_sync) sniffer & dictionary inspector. Hooks outgoing and incoming XPC messages, resolves peer service names and PIDs, and serializes xpc_object_t payloads.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"enable": @{@"type": @"boolean", @"description": @"Enable XPC message interception (default true)."},
                    @"clear": @{@"type": @"boolean", @"description": @"Clear captured XPC traffic ring buffer."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"apns_notification_deeplink_bus",
            @"description": @"Custom URL scheme (CFBundleURLTypes), Universal Link (com.apple.developer.associated-domains), NSUserActivity enumerator, deep-link router, and UNUserNotificationCenter local/APNs push payload forger.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"action": @{@"type": @"string", @"description": @"Action: 'enumerate_deeplinks' (default), 'open_deeplink', or 'forge_push'."},
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"url": @{@"type": @"string", @"description": @"Deep-link URL or Universal Link to open when action='open_deeplink'."},
                    @"title": @{@"type": @"string", @"description": @"Notification title when action='forge_push'."},
                    @"body": @{@"type": @"string", @"description": @"Notification body when action='forge_push'."},
                    @"payload": @{@"type": @"object", @"description": @"Custom APNs userInfo dictionary when action='forge_push'."}
                }
            }
        },
        @{
            @"name": @"wireless_radio_recon_suite",
            @"description": @"Wi-Fi (en0), Cellular (pdp_ip0), AWDL (awdl0), IPv4/IPv6/MAC interface inspector, BLE advertisement scanner, and CoreNFC session state recon suite.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"action": @{@"type": @"string", @"description": @"Action: 'wifi_info' / 'lan_scan' (default), 'ble_scan', or 'nfc_hook'."}
                }
            }
        },
        @{
            @"name": @"fs_io_and_iokit_tracer",
            @"description": @"Real-time sandbox file-system unlink/rename watcher with automatic deleted-file quarantine preservation (<DataContainer>/tmp/.mcp_quarantine/) and IOKit IOConnectCallMethod kernel driver call tracer.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"enable": @{@"type": @"boolean", @"description": @"Enable file-system and IOKit tracing (default true)."},
                    @"preserve_unlinked_files": @{@"type": @"boolean", @"description": @"Copy transient files into .mcp_quarantine before unlink() deletes them (default true)."},
                    @"clear": @{@"type": @"boolean", @"description": @"Clear recorded FS/IOKit events."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"human_touch_physics_and_stream",
            @"description": @"Fitts's Law minimum-jerk cubic Bezier touch synthesizer (with Box-Muller Gaussian spatial jitter and digitizer radius variance) + high-FPS multipart MJPEG screen streamer (GET /stream.mjpeg) & burst frame capturer.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"action": @{@"type": @"string", @"description": @"Action: 'human_tap' (default), 'human_swipe', or 'stream_burst'."},
                    @"x": @{@"type": @"number", @"description": @"Target X coordinate for 'human_tap'."},
                    @"y": @{@"type": @"number", @"description": @"Target Y coordinate for 'human_tap'."},
                    @"jitter_radius": @{@"type": @"number", @"description": @"Gaussian jitter standard deviation in points for 'human_tap' (default 2.5)."},
                    @"start_x": @{@"type": @"number", @"description": @"Start X coordinate for 'human_swipe'."},
                    @"start_y": @{@"type": @"number", @"description": @"Start Y coordinate for 'human_swipe'."},
                    @"end_x": @{@"type": @"number", @"description": @"End X coordinate for 'human_swipe'."},
                    @"end_y": @{@"type": @"number", @"description": @"End Y coordinate for 'human_swipe'."},
                    @"duration": @{@"type": @"number", @"description": @"Swipe duration in seconds for 'human_swipe' (default 0.35)."},
                    @"steps": @{@"type": @"number", @"description": @"Bezier interpolation steps for 'human_swipe' (default 36)."},
                    @"frames": @{@"type": @"number", @"description": @"Number of frames to capture for 'stream_burst' (default 5)."},
                    @"fps": @{@"type": @"number", @"description": @"Capture FPS for 'stream_burst' (default 15)."},
                    @"quality": @{@"type": @"number", @"description": @"JPEG quality 0.1..1.0 for 'stream_burst' (default 0.65)."}
                }
            }
        },
        @{
            @"name": @"background_immortality_governor",
            @"description": @"Acquires RunningBoard / AssertionServices BKSProcessAssertion (PreventSuspend | PreventThrottleDownCPU | WantsForegroundResourcePriority) and kernel memorystatus_control Jetsam high-water-mark immunity so target apps never suspend in background, plus live IOPS/NSProcessInfo thermal & battery telemetry.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"action": @{@"type": @"string", @"description": @"Action: 'set_immortal' (default) or 'thermal_battery'."},
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID when action='set_immortal'."},
                    @"pid": @{@"type": @"number", @"description": @"Optional target PID when action='set_immortal'."},
                    @"memory_limit_mb": @{@"type": @"number", @"description": @"Jetsam high-water-mark memory limit in MB (default 2048)."}
                }
            }
        },
        @{
            @"name": @"appgroup_icloud_account_inspector",
            @"description": @"Maps com.apple.security.application-groups entitlements to on-disk /var/mobile/Containers/Shared/AppGroup/<UUID> directories, dumps shared NSUserDefaults plists and SQLite databases, and inspects iCloud Ubiquity / CloudKit containers.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Optional app bundle ID to inspect specific App Group and iCloud entitlements (if omitted, scans all shared AppGroup containers on disk)."}
                }
            }
        },
        // Step 2: Missing engine_* schemas
@{
            @"name": @"engine_stop_crypto",
            @"description": @"Stop in-process libmcpengine crypto primitive tracing for a running app.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."}
                },
                @"required": @[@"bundle_id"]
            }
        },
// Step 3: Safety & Ergonomics tools
        @{
            @"name": @"wait_until_texts",
            @"description": @"Poll accessibility UI elements (and optionally OCR) until any or all specified text strings appear on screen.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"texts": @{@"type": @"array", @"items": @{@"type": @"string"}, @"description": @"Array of target strings to wait for."},
                    @"mode": @{@"type": @"string", @"description": @"Match mode: 'any' (default) or 'all'."},
                    @"exact": @{@"type": @"boolean", @"description": @"Require exact string equality instead of case-insensitive substring (default false)."},
                    @"include_ocr": @{@"type": @"boolean", @"description": @"Also run OCR on each poll if accessibility elements do not match (default false)."},
                    @"timeout_ms": @{@"type": @"number", @"description": @"Maximum wait time in milliseconds (default 8000, max 30000)."},
                    @"interval_ms": @{@"type": @"number", @"description": @"Polling interval in milliseconds (default 500)."}
                },
                @"required": @[@"texts"]
            }
        },
        @{
            @"name": @"respring",
            @"description": @"Restart SpringBoard cleanly (via sbreload or killall -9 SpringBoard) after returning the MCP response.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"mode": @{@"type": @"string", @"description": @"Respring method: 'killall' (default) or 'sbreload'."},
                    @"delay_ms": @{@"type": @"number", @"description": @"Delay in milliseconds before restarting SpringBoard so the HTTP response flushes cleanly (default 400)."}
                }
            }
        },
        @{
            @"name": @"device_reboot",
            @"description": @"Reboot or userspace-reboot the device. Requires confirm=true to prevent accidental reboots.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"confirm": @{@"type": @"boolean", @"description": @"Must be true to execute the reboot."},
                    @"mode": @{@"type": @"string", @"description": @"Reboot mode: 'userspace' (default, launchctl reboot userspace) or 'full' (kernel reboot)."},
                    @"delay_ms": @{@"type": @"number", @"description": @"Delay in milliseconds before executing reboot (default 500)."}
                },
                @"required": @[@"confirm"]
            }
        },
        // Step 4: File, JS/Hermes, Tweak lifecycle & Diagnostics tools
        @{
            @"name": @"read_file_chunk",
            @"description": @"Read a byte range from a file at a specific offset and length without transferring the entire file.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"path": @{@"type": @"string", @"description": @"Absolute file path on device."},
                    @"offset": @{@"type": @"number", @"description": @"Byte offset to start reading from (default 0)."},
                    @"length": @{@"type": @"number", @"description": @"Number of bytes to read (default 65536, max 4194304)."},
                    @"binary": @{@"type": @"boolean", @"description": @"Force base64 binary output (default false)."}
                },
                @"required": @[@"path"]
            }
        },
        @{
            @"name": @"tail_file",
            @"description": @"Return the last N lines of a log or text file on the device.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"path": @{@"type": @"string", @"description": @"Absolute file path on device."},
                    @"lines": @{@"type": @"number", @"description": @"Number of trailing lines to return (default 100, max 5000)."},
                    @"max_bytes": @{@"type": @"number", @"description": @"Maximum trailing bytes to scan (default 262144)."}
                },
                @"required": @[@"path"]
            }
        },
        @{
            @"name": @"hash_file",
            @"description": @"Compute cryptographic and checksum digests (sha256, sha1, md5, crc32) for a file on the device.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"path": @{@"type": @"string", @"description": @"Absolute file path on device."},
                    @"algorithms": @{@"type": @"array", @"items": @{@"type": @"string"}, @"description": @"Digest algorithms to compute (default: ['sha256', 'md5', 'sha1', 'crc32'])."}
                },
                @"required": @[@"path"]
            }
        },
        @{
            @"name": @"zip_download",
            @"description": @"Package a file or directory on the device into a .zip archive and return its download path.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"path": @{@"type": @"string", @"description": @"Source file or directory path on device."},
                    @"output_path": @{@"type": @"string", @"description": @"Optional destination .zip path on device."}
                },
                @"required": @[@"path"]
            }
        },
        @{
            @"name": @"search_files",
            @"description": @"Recursively search a directory for filenames matching a substring/regex and optionally grep file contents.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"path": @{@"type": @"string", @"description": @"Root directory path on device."},
                    @"pattern": @{@"type": @"string", @"description": @"Filename substring or regex pattern."},
                    @"content_pattern": @{@"type": @"string", @"description": @"Optional text/regex pattern to search inside matching files."},
                    @"max_depth": @{@"type": @"number", @"description": @"Maximum directory recursion depth (default 6)."},
                    @"max_results": @{@"type": @"number", @"description": @"Maximum results to return (default 200)."}
                },
                @"required": @[@"path"]
            }
        },
        @{
            @"name": @"inspect_js_bundle",
            @"description": @"Locate and classify React Native / Hermes / Expo JS bundles (.jsbundle, .hbc) inside an app bundle, parsing Hermes HBC header version, function count, and string kinds.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"path": @{@"type": @"string", @"description": @"Optional direct path to a JS bundle file or .app directory."}
                }
            }
        },
        @{
            @"name": @"decode_js_bundle",
            @"description": @"Extract string tables, API URLs, endpoints, and function descriptors from a Hermes bytecode (.hbc) or plain/minified React Native JS bundle.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."},
                    @"path": @{@"type": @"string", @"description": @"Optional direct path to the .jsbundle / .hbc file."},
                    @"filter": @{@"type": @"string", @"description": @"Optional case-insensitive substring filter for extracted strings."},
                    @"max_strings": @{@"type": @"number", @"description": @"Maximum strings to return (default 500, max 5000)."}
                }
            }
        },
        @{
            @"name": @"list_hermes_decoders",
            @"description": @"List built-in and on-device Hermes bytecode / JS bundle decoders and supported HBC bytecode versions.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{}
            }
        },
        @{
            @"name": @"tweak_build",
            @"description": @"Compile a dynamic library (.dylib) or Theos tweak on-device or stage an uploaded dylib into the managed tweak workspace.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"name": @{@"type": @"string", @"description": @"Tweak name (default 'custom_tweak')."},
                    @"source_code": @{@"type": @"string", @"description": @"Optional Objective-C/C source code to compile if clang is available on-device."},
                    @"source_path": @{@"type": @"string", @"description": @"Optional path to source directory or prebuilt .dylib on device."},
                    @"dylib_base64": @{@"type": @"string", @"description": @"Optional base64-encoded prebuilt .dylib to stage and codesign."},
                    @"filter_bundles": @{@"type": @"array", @"items": @{@"type": @"string"}, @"description": @"Target bundle IDs for MobileSubstrate filter plist."}
                }
            }
        },
        @{
            @"name": @"tweak_deploy",
            @"description": @"Deploy a built or staged .dylib and its filter .plist into MobileSubstrate/DynamicLibraries (with automatic backup for rollback).",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"name": @{@"type": @"string", @"description": @"Tweak name."},
                    @"dylib_path": @{@"type": @"string", @"description": @"Optional path to the .dylib to deploy."},
                    @"filter_bundles": @{@"type": @"array", @"items": @{@"type": @"string"}, @"description": @"Bundle IDs for the MobileSubstrate Filter plist."},
                    @"respring": @{@"type": @"boolean", @"description": @"Restart SpringBoard after deploying (default false)."}
                },
                @"required": @[@"name"]
            }
        },
        @{
            @"name": @"tweak_rollback",
            @"description": @"Roll back a deployed tweak from MobileSubstrate/DynamicLibraries and restore its previous backup if one existed.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"name": @{@"type": @"string", @"description": @"Tweak name to roll back."},
                    @"respring": @{@"type": @"boolean", @"description": @"Restart SpringBoard after rollback (default false)."}
                },
                @"required": @[@"name"]
            }
        },
        @{
            @"name": @"self_update",
            @"description": @"Install or upgrade the com.witchan.ios-mcp .deb package on-device via dpkg without killing the active dpkg session.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"deb_path": @{@"type": @"string", @"description": @"Absolute path on device to the .deb package (if omitted, uses the newest .deb in /var/mobile/Library/Caches/ios-mcp-uploads)."},
                    @"respring": @{@"type": @"boolean", @"description": @"Restart SpringBoard 1s after dpkg completes (default true)."}
                }
            }
        },
        @{
            @"name": @"diagnose_roots",
            @"description": @"Inspect RootHide jbroot, Rootless /var/jb, dpkg status, LaunchDaemons, helper binary permissions, and companion payload dylibs.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{}
            }
        },
        @{
            @"name": @"diagnostics_collect",
            @"description": @"Collect a comprehensive diagnostic bundle (root layout, helper statuses, recent ios-mcp logs, and crash summaries) into JSON and optionally a .zip archive.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"zip": @{@"type": @"boolean", @"description": @"Also write a .zip archive of the diagnostics report (default true)."}
                }
            }
        },
        @{
            @"name": @"port_forward",
            @"description": @"Inspect listening TCP ports on the device and generate ready-to-run host iproxy / ssh port-forwarding commands.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"action": @{@"type": @"string", @"description": @"Action: 'status' (default), 'Add'/'create', or 'remove'."},
                    @"device_port": @{@"type": @"number", @"description": @"Device TCP port (default 8080)."},
                    @"host_port": @{@"type": @"number", @"description": @"Host TCP port (default 18080)."}
                }
            }
        },
        @{
            @"name": @"session_force_unlock",
            @"description": @"Force-wake the backlight and dismiss the SpringBoard lock screen via SBLockScreenManager / SBBacklightController + HID wake fallback.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"passcode": @{@"type": @"string", @"description": @"Optional device passcode if required by SBLockScreenManager."}
                }
            }
        },
        @{
            @"name": @"session_respawn",
            @"description": @"Respawn mcp-helperd, target app engine session, or SpringBoard session state.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"target": @{@"type": @"string", @"description": @"Target to respawn: 'helperd' (default), 'app', or 'springboard'."},
                    @"bundle_id": @{@"type": @"string", @"description": @"App bundle ID when target='app'."}
                }
            }
        },
        // Step 5: Donor stealth, OTP, TikTok social, Photos & Network tools
        @{
            @"name": @"set_otp",
            @"description": @"Fill multi-cell PIN/OTP verification fields via in-process responder injection, sorted single-digit cell discovery, or paced HID keystrokes.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"code": @{@"type": @"string", @"description": @"OTP/PIN verification code string."},
                    @"bundle_id": @{@"type": @"string", @"description": @"Optional target app bundle ID (defaults to frontmost app)."},
                    @"submit": @{@"type": @"boolean", @"description": @"Send Return/Enter after filling the code (default false)."}
                },
                @"required": @[@"code"]
            }
        },
        @{
            @"name": @"human_pause",
            @"description": @"Sleep for a log-normal / Box-Muller Gaussian human think-time pause between automation actions.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"mean_ms": @{@"type": @"number", @"description": @"Mean pause duration in milliseconds (default 650)."},
                    @"stddev_ms": @{@"type": @"number", @"description": @"Standard deviation in milliseconds (default 25% of mean_ms)."},
                    @"min_ms": @{@"type": @"number", @"description": @"Minimum clamp in milliseconds (default 80)."},
                    @"max_ms": @{@"type": @"number", @"description": @"Maximum clamp in milliseconds (default 15000)."}
                }
            }
        },
        @{
            @"name": @"tiktok_open_search",
            @"description": @"Open TikTok directly to a search query or deeplink via snssdk1233:// / snssdk1180:// URL schemes.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"keyword": @{@"type": @"string", @"description": @"Search query keyword."},
                    @"bundle_id": @{@"type": @"string", @"description": @"Optional TikTok bundle ID (default com.zhiliaoapp.musically)."}
                },
                @"required": @[@"keyword"]
            }
        },
        @{
            @"name": @"tiktok_inbox",
            @"description": @"Fetch TikTok inbox notices / notifications via in-process TTNetworkManagerChromium or authenticated session cookies.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Optional TikTok bundle ID."},
                    @"count": @{@"type": @"number", @"description": @"Number of notices to fetch (default 20)."},
                    @"group": @{@"type": @"number", @"description": @"Notice group ID (default 0)."}
                }
            }
        },
        @{
            @"name": @"tiktok_reply",
            @"description": @"Publish a TikTok comment or reply via in-process TTNetworkManagerChromium.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"aweme_id": @{@"type": @"string", @"description": @"Target video aweme_id."},
                    @"text": @{@"type": @"string", @"description": @"Comment text."},
                    @"reply_id": @{@"type": @"string", @"description": @"Optional comment cid to reply to."},
                    @"bundle_id": @{@"type": @"string", @"description": @"Optional TikTok bundle ID."}
                },
                @"required": @[@"aweme_id", @"text"]
            }
        },
        @{
            @"name": @"tiktok_im",
            @"description": @"Inspect or send TikTok direct messages via in-process TIMOConversation / HTCServiceManager.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"sub_action": @{@"type": @"string", @"description": @"Sub-action: 'status' (default) or 'send'."},
                    @"conversation_id": @{@"type": @"string", @"description": @"Conversation ID when sub_action='send'."},
                    @"text": @{@"type": @"string", @"description": @"Message text when sub_action='send'."},
                    @"bundle_id": @{@"type": @"string", @"description": @"Optional TikTok bundle ID."}
                }
            }
        },
        @{
            @"name": @"tiktok_posts",
            @"description": @"Fetch TikTok feed or user post list via in-process TTNetworkManagerChromium.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"sec_user_id": @{@"type": @"string", @"description": @"Optional sec_user_id to query a specific user's posts."},
                    @"count": @{@"type": @"number", @"description": @"Number of posts to fetch (default 20)."},
                    @"max_cursor": @{@"type": @"number", @"description": @"Pagination cursor (default 0)."},
                    @"bundle_id": @{@"type": @"string", @"description": @"Optional TikTok bundle ID."}
                }
            }
        },
        @{
            @"name": @"tiktok_sign",
            @"description": @"Invoke TikTok's in-process anti-fraud request signer / TTNetworkManagerChromium to sign or execute an API request with X-Gorgon / X-Argus / X-Ladon / X-Khronos headers.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"url": @{@"type": @"string", @"description": @"Target TikTok API URL."},
                    @"method": @{@"type": @"string", @"description": @"HTTP method (default GET)."},
                    @"params": @{@"type": @"object", @"description": @"Optional query/form parameters."},
                    @"headers": @{@"type": @"object", @"description": @"Optional extra headers."},
                    @"bundle_id": @{@"type": @"string", @"description": @"Optional TikTok bundle ID."}
                },
                @"required": @[@"url"]
            }
        },
        @{
            @"name": @"photos_ensure",
            @"description": @"Check Photos library authorization status and asset count.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Optional app bundle ID."}
                }
            }
        },
        @{
            @"name": @"media_upload",
            @"description": @"Import an image or video (from device path or base64) into the iOS Photos library via PHPhotoLibrary.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"path": @{@"type": @"string", @"description": @"Device path to image or video file."},
                    @"base64": @{@"type": @"string", @"description": @"Optional base64-encoded media payload."},
                    @"ext": @{@"type": @"string", @"description": @"File extension when using base64 (default 'jpg')."},
                    @"media_type": @{@"type": @"string", @"description": @"Media type: 'image' (default) or 'video'."}
                }
            }
        },
        @{
            @"name": @"photos_import",
            @"description": @"Import an image or video into the iOS Photos library (alias of media_upload).",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"path": @{@"type": @"string", @"description": @"Device path to image or video file."},
                    @"base64": @{@"type": @"string", @"description": @"Optional base64-encoded media payload."},
                    @"ext": @{@"type": @"string", @"description": @"File extension when using base64 (default 'jpg')."},
                    @"media_type": @{@"type": @"string", @"description": @"Media type: 'image' (default) or 'video'."}
                }
            }
        },
        @{
            @"name": @"photos_import_file",
            @"description": @"Import an on-device image or video file into the iOS Photos library.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"path": @{@"type": @"string", @"description": @"Device path to image or video file."},
                    @"media_type": @{@"type": @"string", @"description": @"Media type: 'image' (default) or 'video'."}
                },
                @"required": @[@"path"]
            }
        },
        @{
            @"name": @"photos_list",
            @"description": @"List recent PHAssets in the iOS Photos library with localIdentifier, dimensions, mediaType, and creationDate.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"limit": @{@"type": @"number", @"description": @"Maximum number of assets to return (default 50)."}
                }
            }
        },
        @{
            @"name": @"photos_clear",
            @"description": @"Delete specified PHAssets (by local_identifiers) or recent assets from the iOS Photos library.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"local_identifiers": @{@"type": @"array", @"items": @{@"type": @"string"}, @"description": @"Optional list of PHAsset localIdentifiers to delete."},
                    @"limit": @{@"type": @"number", @"description": @"Maximum assets to delete when local_identifiers is omitted (default 20)."}
                }
            }
        },
@{
            @"name": @"net_clear",
            @"description": @"Truncate and clear captured network requests for a target app without detaching the capture dylib.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."}
                },
                @"required": @[@"bundle_id"]
            }
        },
        @{
            @"name": @"net_status",
            @"description": @"Return network capture injection status, log path, byte size, and entry count for a target app.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID."}
                },
                @"required": @[@"bundle_id"]
            }
        },
// Step 6: Tool Tiering & Catalog Discovery
        @{
            @"name": @"probe_help",
            @"description": @"Discover all ios-mcp tools grouped by tier ('core', 'advanced', 'debug'), view normalized <subsystem>_<verb> aliases, or search tools by keyword.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"tier": @{@"type": @"string", @"description": @"Optional tier filter: 'core', 'advanced', 'debug', or 'all' (default 'all')."},
                    @"query": @{@"type": @"string", @"description": @"Optional keyword filter across tool names, aliases, and descriptions."},
                    @"include_schemas": @{@"type": @"boolean", @"description": @"Include full inputSchema for matching tools (default false)."}
                }
            }
        },
        // Wi-Fi + Cellular Radio, Egress Switching, Carrier IP Rotation & WAN Controller
        @{
            @"name": @"wan_cellular_controller",
            @"description": @"Detect cellular data availability (SIM, carrier, RAT, Airplane Mode, CGNAT, stuck Wi-Fi proxy, dual-stack IPv4/IPv6 egress); switch egress between Wi-Fi and Cellular (per-app NSURLSession/NWConnection/BSD pdp_ip0 pinning with live egress IP verification and zero Wi-Fi drop, or device-wide Wi-Fi toggle); toggle Airplane Mode or Cellular Data; autonomously rotate carrier cellular egress IP with before/after verification, mcp-helperd failsafe watchdog, and auto-reconnect; run full network/radio recovery (reset_network) to clear stuck Wi-Fi proxies, watchdogs, tunnels, and app pins; configure WAN reverse bridge / optional Bearer token auth; or manage standalone public HTTPS tunnels.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"action": @{@"type": @"string", @"description": @"Operation: 'status' (default), 'connectivity_check', 'wake_cellular', 'switch_egress', 'airplane_mode', 'cellular_data', 'rotate_egress' (aliases 'rotate_ip'/'reset_ip'), 'rotation_status', 'rotation_history', 'configure_bridge', 'start_public_tunnel', 'stop_public_tunnel', or 'reset_network' (aliases 'recover_network'/'kill_network_tasks')."},
                    @"probe_egress": @{@"type": @"boolean", @"description": @"For action='status': run live dual-stack external egress IP and SystemConfiguration proxy probe (default false, uses recent cache)."},
                    @"target": @{@"type": @"string", @"description": @"For action='switch_egress': 'cellular', 'wifi', or 'default'."},
                    @"scope": @{@"type": @"string", @"description": @"For action='switch_egress': 'app' (zero-drop per-app pdp_ip0 binding via libmcpengine) or 'device' (system Wi-Fi toggle with cellular pre-flight safety check)."},
                    @"bundle_id": @{@"type": @"string", @"description": @"Target app bundle ID for scope='app' cellular pinning."},
                    @"verify": @{@"type": @"boolean", @"description": @"For action='switch_egress' scope='app': run in-app NSURLSession egress IP probe after pinning to confirm traffic matches target (default true)."},
                    @"unload_injected_engines": @{@"type": @"boolean", @"description": @"For action='reset_network': also unload all lingering AI-injected app engine dylibs (default false via MCP, true from Settings recovery button)."},
                    @"reset_wan_bridge": @{@"type": @"boolean", @"description": @"For action='reset_network': also disable remote WAN bridge preferences."},
                    @"cycle_wifi": @{@"type": @"boolean", @"description": @"For action='reset_network': briefly power-cycle Wi-Fi after clearing stuck proxies (default false)."},
                    @"auto_restore_wifi_sec": @{@"type": @"number", @"description": @"Optional mcp-helperd failsafe deadline (5..300s) to auto-restore Wi-Fi after device-wide cellular switch."},
                    @"state": @{@"type": @"string", @"description": @"For action='airplane_mode' or 'cellular_data': 'on', 'off', 'toggle', or 'status'."},
                    @"keep_wifi": @{@"type": @"boolean", @"description": @"For action='airplane_mode': keep/re-enable Wi-Fi while Airplane Mode is ON."},
                    @"method": @{@"type": @"string", @"description": @"For action='rotate_egress': 'auto' (default: cellular_data_toggle first then escalate), 'cellular_data_toggle', 'airplane_preserve_wifi', or 'airplane_full'."},
                    @"hold_seconds": @{@"type": @"number", @"description": @"Radio hold duration in seconds during rotation (default 4, range 2..30)."},
                    @"require_ip_change": @{@"type": @"boolean", @"description": @"Retry/escalate if carrier reassigns the same IP (default true)."},
                    @"max_retries": @{@"type": @"number", @"description": @"Maximum rotation retry attempts (default 2, max 5)."},
                    @"async": @{@"type": @"boolean", @"description": @"Return immediately with job_id before radio teardown (auto-true on cellular-only connections)."},
                    @"job_id": @{@"type": @"string", @"description": @"Job ID for action='rotation_status'."},
                    @"sync_persona_geo": @{@"type": @"string", @"description": @"Optional bundle_id whose PersonaManager carrier/MCC/MNC/country should sync after rotation."},
                    @"webhook_url": @{@"type": @"string", @"description": @"Optional HTTP(S) webhook URL to POST rotation result after reconnect."},
                    @"enabled": @{@"type": @"boolean", @"description": @"Enable or disable outbound WAN reverse bridge (for configure_bridge)."},
                    @"bridge_host": @{@"type": @"string", @"description": @"Host IP/DDNS/IPv6 [addr]:port for outbound reverse bridge."},
                    @"bridge_port": @{@"type": @"number", @"description": @"Reverse bridge TCP port (default 8091)."},
                    @"bridge_secret": @{@"type": @"string", @"description": @"Optional shared secret for reverse bridge authentication."},
                    @"prefer_cellular": @{@"type": @"boolean", @"description": @"Bind outbound bridge sockets directly to pdp_ip0 via IP_BOUND_IF."},
                    @"api_auth_enabled": @{@"type": @"boolean", @"description": @"Enable optional HTTP Bearer token authentication on /mcp and file/stream endpoints."},
                    @"api_auth_token": @{@"type": @"string", @"description": @"Bearer token secret when api_auth_enabled=true."},
                    @"provider": @{@"type": @"string", @"description": @"Tunnel provider for start_public_tunnel: 'auto', 'cloudflared', or 'ssh'."}
                }
            }
        }
    ];

    NSMutableArray *mergedTools = [tools mutableCopy];
    NSMutableSet<NSString *> *seenNames = [NSMutableSet setWithCapacity:mergedTools.count + 24];
    for (NSDictionary *existing in mergedTools) {
        NSString *n = existing[@"name"];
        if ([n isKindOfClass:[NSString class]] && n.length > 0) [seenNames addObject:n];
    }
    NSArray<NSArray<NSDictionary *> *> *v3ToolGroups = @[
        [MCPAppStoreHybrid toolDefinitions] ?: @[],
        [MCPObserveEngine toolDefinitions] ?: @[],
        [MCPActionEngine toolDefinitions] ?: @[],
        [MCPAlertWatcher toolDefinitions] ?: @[],
        [MCPNotificationWatcher toolDefinitions] ?: @[],
        [MCPAppSnapshot toolDefinitions] ?: @[]
    ];
    for (NSArray<NSDictionary *> *group in v3ToolGroups) {
        for (NSDictionary *def in group) {
            NSString *n = def[@"name"];
            if ([n isKindOfClass:[NSString class]] && n.length > 0 && ![seenNames containsObject:n]) {
                [seenNames addObject:n];
                [mergedTools addObject:def];
            }
        }
    }
    tools = mergedTools;

    NSString *requestedTier = [params[@"tier"] isKindOfClass:[NSString class]] ? [params[@"tier"] lowercaseString] : IOSMCPConfiguredToolsTier();
    if ([requestedTier isEqualToString:@"core"] ||
        [requestedTier isEqualToString:@"advanced"] ||
        [requestedTier isEqualToString:@"debug"]) {
        NSMutableArray *filtered = [NSMutableArray array];
        for (NSDictionary *tool in tools) {
            NSString *name = tool[@"name"];
            NSString *tTier = MCPTierForToolName(name);
            if ([name isEqualToString:@"probe_help"] || [tTier isEqualToString:requestedTier]) {
                [filtered addObject:tool];
            } else if ([requestedTier isEqualToString:@"advanced"] && [tTier isEqualToString:@"core"]) {
                [filtered addObject:tool];
            }
        }
        tools = filtered;
    }

    NSArray *annotatedTools = [MCPToolRegistry annotatedToolDefinitionsFromRaw:tools];
    return @{
        @"jsonrpc": @"2.0",
        @"id": reqId ?: [NSNull null],
        @"result": @{@"tools": annotatedTools ?: tools}
    };
}

#pragma mark - MCP: tools/call

- (NSDictionary *)handleToolsCall:(id)reqId params:(NSDictionary *)params {
    if (![params isKindOfClass:[NSDictionary class]]) {
        return [self mcpError:reqId code:-32602 message:@"Invalid params: expected object"];
    }

    id toolNameValue = params[@"name"];
    NSString *toolName = [toolNameValue isKindOfClass:[NSString class]] ? toolNameValue : nil;

    id argsValue = params[@"arguments"];
    NSDictionary *args = nil;
    if (!argsValue || argsValue == [NSNull null]) {
        args = @{};
    } else if ([argsValue isKindOfClass:[NSDictionary class]]) {
        args = argsValue;
    } else {
        return [self mcpError:reqId code:-32602 message:@"Invalid arguments: expected object"];
    }

    if (!toolName) {
        return [self mcpError:reqId code:-32602 message:@"Missing tool name"];
    }

    NSDictionary *lockGuardResponse = [self lockedScreenGuardResponseForTool:toolName reqId:reqId args:args];
    if (lockGuardResponse) {
        return lockGuardResponse;
    }

    toolName = MCPCanonicalToolName(toolName);

    id progressToken = ([params[@"_meta"] isKindOfClass:[NSDictionary class]]) ? params[@"_meta"][@"progressToken"] : nil;
    if (progressToken && progressToken != [NSNull null]) {
        [[MCPEventBus sharedInstance] publishProgressToken:progressToken
                                                  progress:0.0
                                                     total:1.0
                                                   message:[NSString stringWithFormat:@"starting %@", toolName]];
    }

    BOOL hasCompactBool = [args[@"compact"] isKindOfClass:[NSNumber class]];
    BOOL compactFlag = hasCompactBool ? [args[@"compact"] boolValue] : NO;
    NSArray<NSString *> *fieldsFilter = nil;
    if ([args[@"fields"] isKindOfClass:[NSArray class]]) {
        NSMutableArray<NSString *> *cleanFields = [NSMutableArray array];
        for (id item in (NSArray *)args[@"fields"]) {
            if ([item isKindOfClass:[NSString class]] && [(NSString *)item length] > 0) {
                [cleanFields addObject:item];
            }
        }
        if (cleanFields.count > 0) fieldsFilter = cleanFields;
    }

    NSDictionary *(^finalizeResponse)(NSDictionary *) = ^NSDictionary *(NSDictionary *resp) {
        if (progressToken && progressToken != [NSNull null]) {
            [[MCPEventBus sharedInstance] publishProgressToken:progressToken
                                                      progress:1.0
                                                         total:1.0
                                                       message:[NSString stringWithFormat:@"finished %@", toolName]];
        }
        if (!resp || (!compactFlag && !fieldsFilter.count)) return resp;
        NSDictionary *resObj = [resp[@"result"] isKindOfClass:[NSDictionary class]] ? resp[@"result"] : nil;
        if (!resObj || [resObj[@"isError"] boolValue]) return resp;
        NSDictionary *sc = [resObj[@"structuredContent"] isKindOfClass:[NSDictionary class]] ? resObj[@"structuredContent"] : nil;
        if (!sc) return resp;
        id projected = [MCPToolRegistry projectResponseObject:sc compact:compactFlag fields:fieldsFilter];
        if (![projected isKindOfClass:[NSDictionary class]]) return resp;
        NSMutableDictionary *newResult = [resObj mutableCopy];
        newResult[@"structuredContent"] = projected;
        NSMutableArray *newContent = [NSMutableArray array];
        BOOL replacedText = NO;
        NSArray *origContent = [resObj[@"content"] isKindOfClass:[NSArray class]] ? resObj[@"content"] : @[];
        for (id item in origContent) {
            if (!replacedText && [item isKindOfClass:[NSDictionary class]] && [item[@"type"] isEqual:@"text"]) {
                [newContent addObject:@{@"type": @"text", @"text": [self jsonTextForDictionary:(NSDictionary *)projected]}];
                replacedText = YES;
            } else {
                [newContent addObject:item];
            }
        }
        if (!replacedText) {
            [newContent insertObject:@{@"type": @"text", @"text": [self jsonTextForDictionary:(NSDictionary *)projected]} atIndex:0];
        }
        newResult[@"content"] = newContent;
        NSMutableDictionary *newResp = [resp mutableCopy];
        newResp[@"result"] = newResult;
        return newResp;
    };

    // Button tools
    if ([toolName isEqualToString:@"press_volume_up"]) {
        return [self executeButtonPress:reqId button:HIDButtonVolumeUp args:args label:@"Volume Up"];
    } else if ([toolName isEqualToString:@"press_volume_down"]) {
        return [self executeButtonPress:reqId button:HIDButtonVolumeDown args:args label:@"Volume Down"];
    } else if ([toolName isEqualToString:@"press_power"]) {
        return [self executeButtonPress:reqId button:HIDButtonPower args:args label:@"Power"];
    } else if ([toolName isEqualToString:@"press_home"]) {
        return [self executeButtonPress:reqId button:HIDButtonHome args:args label:@"Home"];
    } else if ([toolName isEqualToString:@"wake_and_home"]) {
        return [self executeWakeAndHome:reqId args:args];
    } else if ([toolName isEqualToString:@"toggle_mute"]) {
        return [self executeButtonPress:reqId button:HIDButtonMute args:args label:@"Mute"];
    }
    // Touch tools
    else if ([toolName isEqualToString:@"tap_screen"]) {
        return [self executeTap:reqId args:args];
    } else if ([toolName isEqualToString:@"tap_element"]) {
        return [self executeTapElement:reqId args:args];
    } else if ([toolName isEqualToString:@"wait_for_element"]) {
        return [self executeWaitForElement:reqId args:args waitForAppear:YES];
    } else if ([toolName isEqualToString:@"wait_for_disappear"]) {
        return [self executeWaitForElement:reqId args:args waitForAppear:NO];
    } else if ([toolName isEqualToString:@"wait_until_texts"]) {
        return [self executeWaitUntilTexts:reqId args:args];
    } else if ([toolName isEqualToString:@"swipe_screen"]) {
        return [self executeSwipe:reqId args:args];
    }
    // Screen tools
    else if ([toolName isEqualToString:@"get_screen_info"]) {
        return [self executeScreenInfo:reqId];
    } else if ([toolName isEqualToString:@"screenshot"]) {
        return [self executeScreenshot:reqId args:args];
    }
    // Clipboard tools
    else if ([toolName isEqualToString:@"get_clipboard"]) {
        return [self executeGetClipboard:reqId];
    } else if ([toolName isEqualToString:@"set_clipboard"]) {
        return [self executeSetClipboard:reqId args:args];
    }
    // App management tools
    else if ([toolName isEqualToString:@"launch_app"]) {
        return [self executeLaunchApp:reqId args:args];
    } else if ([toolName isEqualToString:@"kill_app"]) {
        return [self executeKillApp:reqId args:args];
    } else if ([toolName isEqualToString:@"list_apps"]) {
        return finalizeResponse([self executeListApps:reqId args:args]);
    } else if ([toolName isEqualToString:@"list_running_apps"]) {
        return [self executeListRunningApps:reqId];
    } else if ([toolName isEqualToString:@"get_frontmost_app"]) {
        return [self executeGetFrontmostApp:reqId args:args];
    }
    // Accessibility tools
    else if ([toolName isEqualToString:@"get_ui_elements"]) {
        return [self executeGetUIElements:reqId args:args];
    } else if ([toolName isEqualToString:@"get_element_at_point"]) {
        return [self executeGetElementAtPoint:reqId args:args];
    } else if ([toolName isEqualToString:@"ocr_screen"]) {
        return [self executeOCRScreen:reqId args:args];
    } else if ([toolName isEqualToString:@"describe_screen"]) {
        return [self executeDescribeScreen:reqId args:args];
    }
    // Text input tools
    else if ([toolName isEqualToString:@"input_text"]) {
        return [self executeInputText:reqId args:args];
    } else if ([toolName isEqualToString:@"type_text"]) {
        return [self executeTypeText:reqId args:args];
    } else if ([toolName isEqualToString:@"press_key"]) {
        return [self executePressKey:reqId args:args];
    }
    // Enhanced gesture tools
    else if ([toolName isEqualToString:@"long_press"]) {
        return [self executeLongPress:reqId args:args];
    } else if ([toolName isEqualToString:@"double_tap"]) {
        return [self executeDoubleTap:reqId args:args];
    } else if ([toolName isEqualToString:@"drag_and_drop"]) {
        return [self executeDragAndDrop:reqId args:args];
    }
    // URL tools
    else if ([toolName isEqualToString:@"open_url"]) {
        return [self executeOpenURL:reqId args:args];
    }
    // Device info tools
    else if ([toolName isEqualToString:@"get_device_info"]) {
        return [self executeGetDeviceInfo:reqId args:args];
    }
    // Shell command tools
    else if ([toolName isEqualToString:@"run_command"]) {
        return [self executeRunCommand:reqId args:args];
    }
    // Brightness tools
    else if ([toolName isEqualToString:@"get_brightness"]) {
        return [self executeGetBrightness:reqId];
    } else if ([toolName isEqualToString:@"set_brightness"]) {
        return [self executeSetBrightness:reqId args:args];
    }
    // Volume tools
    else if ([toolName isEqualToString:@"get_volume"]) {
        return [self executeGetVolume:reqId];
    } else if ([toolName isEqualToString:@"set_volume"]) {
        return [self executeSetVolume:reqId args:args];
    }
    // App install/uninstall tools
    else if ([toolName isEqualToString:@"install_app"]) {
        return [self executeInstallApp:reqId args:args];
    } else if ([toolName isEqualToString:@"uninstall_app"]) {
        return [self executeUninstallApp:reqId args:args];
    }
    // Reverse-engineering tools
    else if ([toolName isEqualToString:@"get_app_info"]) {
        return [self executeGetAppInfo:reqId args:args];
    } else if ([toolName isEqualToString:@"list_dir"]) {
        return [self executeListDir:reqId args:args];
    } else if ([toolName isEqualToString:@"read_file"]) {
        return [self executeReadFile:reqId args:args];
    } else if ([toolName isEqualToString:@"read_file_chunk"]) {
        return [self executeReadFileChunk:reqId args:args];
    } else if ([toolName isEqualToString:@"tail_file"]) {
        return [self executeTailFile:reqId args:args];
    } else if ([toolName isEqualToString:@"hash_file"]) {
        return [self executeHashFile:reqId args:args];
    } else if ([toolName isEqualToString:@"zip_download"]) {
        return [self executeZipDownload:reqId args:args];
    } else if ([toolName isEqualToString:@"search_files"]) {
        return [self executeSearchFiles:reqId args:args];
    } else if ([toolName isEqualToString:@"get_plist_value"]) {
        return [self executePlistValue:reqId args:args write:NO];
    } else if ([toolName isEqualToString:@"set_plist_value"]) {
        return [self executePlistValue:reqId args:args write:YES];
    } else if ([toolName isEqualToString:@"read_memory"] ||
               [toolName isEqualToString:@"write_memory"] ||
               [toolName isEqualToString:@"search_memory"] ||
               [toolName isEqualToString:@"list_memory_regions"]) {
        return [self executeMemory:reqId args:args operation:toolName];
    } else if ([toolName isEqualToString:@"dump_entitlements"]) {
        return [self executeDumpEntitlements:reqId args:args];
    } else if ([toolName isEqualToString:@"patch_entitlements"]) {
        return [self executePatchEntitlements:reqId args:args];
    } else if ([toolName isEqualToString:@"inject_dylib"]) {
        return [self executeInjectDylib:reqId args:args];
    } else if ([toolName isEqualToString:@"remove_dylib"]) {
        return [self executeRemoveDylib:reqId args:args];
    } else if ([toolName isEqualToString:@"inspect_macho"]) {
        return [self executeInspectMachO:reqId args:args];
    } else if ([toolName isEqualToString:@"dump_classes"]) {
        return [self executeDumpClasses:reqId args:args];
    } else if ([toolName isEqualToString:@"get_keychain_item"]) {
        return [self executeKeychainOperation:reqId args:args action:@"get"];
    } else if ([toolName isEqualToString:@"set_keychain_item"]) {
        return [self executeKeychainOperation:reqId args:args action:@"set"];
    } else if ([toolName isEqualToString:@"delete_keychain_item"]) {
        return [self executeKeychainOperation:reqId args:args action:@"delete"];
    } else if ([toolName isEqualToString:@"bypass_pinning"]) {
        return [self executeSSLKillSwitch:reqId args:args enable:YES];
    } else if ([toolName isEqualToString:@"restore_pinning"]) {
        return [self executeSSLKillSwitch:reqId args:args enable:NO];
    } else if ([toolName isEqualToString:@"symbolicate_crash"]) {
        return [self executeSymbolicateCrash:reqId args:args];
    } else if ([toolName isEqualToString:@"start_capture"] || [toolName isEqualToString:@"net_enable"]) {
        return [self executeStartCapture:reqId args:args];
    } else if ([toolName isEqualToString:@"stop_capture"] || [toolName isEqualToString:@"net_disable"]) {
        return [self executeStopCapture:reqId args:args];
    } else if ([toolName isEqualToString:@"get_captured_requests"] || [toolName isEqualToString:@"net_dump"]) {
        return [self executeGetCapturedRequests:reqId args:args];
    } else if ([toolName isEqualToString:@"net_clear"]) {
        return [self executeNetClear:reqId args:args];
    } else if ([toolName isEqualToString:@"net_status"]) {
        return [self executeNetStatus:reqId args:args];
    } else if ([toolName isEqualToString:@"dump_il2cpp"]) {
        return [self executeDumpIL2CPP:reqId args:args];
    } else if ([toolName isEqualToString:@"query_sqlite"]) {
        return [self executeQuerySQLite:reqId args:args];
    } else if ([toolName isEqualToString:@"inject_frida_gadget"]) {
        return [self executeInjectFridaGadget:reqId args:args];
    } else if ([toolName isEqualToString:@"remove_frida_gadget"]) {
        return [self executeRemoveFridaGadget:reqId args:args];
    } else if ([toolName isEqualToString:@"frida_rpc_call"]) {
        return [self executeFridaRPCCall:reqId args:args];
    } else if ([toolName isEqualToString:@"scrub_gadget_binary"]) {
        return [self executeScrubGadgetBinary:reqId args:args];
    } else if ([toolName isEqualToString:@"configure_frida_stealth"]) {
        return [self executeConfigureFridaStealth:reqId args:args];
    } else if ([toolName isEqualToString:@"get_frida_stealth_status"]) {
        return [self executeGetFridaStealthStatus:reqId args:args];
    } else if ([toolName isEqualToString:@"frida_anti_detection_probe"]) {
        return [self executeFridaAntiDetectionProbe:reqId args:args];
    } else if ([toolName isEqualToString:@"frida_list_modules"]) {
        return [self executeFridaListModules:reqId args:args];
    } else if ([toolName isEqualToString:@"frida_hook_objc"]) {
        return [self executeFridaHookObjC:reqId args:args];
    } else if ([toolName isEqualToString:@"frida_memory_scan"]) {
        return [self executeFridaMemoryScan:reqId args:args];
    } else if ([toolName hasPrefix:@"engine_"]) {
        return [self executeEngineTool:toolName reqId:reqId args:args];
    } else if ([toolName isEqualToString:@"write_file"]) {
        return [self executeWriteFile:reqId args:args];
    } else if ([toolName isEqualToString:@"get_syslog"]) {
        return [self executeGetSyslog:reqId args:args];
    } else if ([toolName isEqualToString:@"get_crash_logs"]) {
        return finalizeResponse([self executeGetCrashLogs:reqId args:args]);
    } else if ([toolName isEqualToString:@"read_crash_log"]) {
        return [self executeReadCrashLog:reqId args:args];
    } else if ([toolName isEqualToString:@"appstore_search_and_versions"]) {
        return [self executeAppStoreSearchAndVersions:reqId args:args];
    } else if ([toolName isEqualToString:@"appstore_install"]) {
        return finalizeResponse([self executeAppStoreInstall:reqId args:args]);
    } else if ([toolName isEqualToString:@"appstore_downgrade"]) {
        return finalizeResponse([self executeAppStoreDowngrade:reqId args:args]);
    } else if ([toolName isEqualToString:@"appstore_auto_rollback_diff"]) {
        return finalizeResponse([self executeAppStoreAutoRollbackDiff:reqId args:args]);
    } else if ([toolName isEqualToString:@"appstore_auth"]) {
        return finalizeResponse([self executeAppStoreAuth:reqId args:args]);
    } else if ([toolName isEqualToString:@"appstore_status"]) {
        return finalizeResponse([self executeAppStoreStatus:reqId args:args]);
    } else if ([toolName isEqualToString:@"appstore_cancel_downloads"]) {
        return finalizeResponse([self executeAppStoreCancelDownloads:reqId args:args]);
    } else if ([toolName isEqualToString:@"observe_screen"]) {
        return finalizeResponse([self executeObserveScreen:reqId args:args]);
    } else if ([toolName isEqualToString:@"tap_target"]) {
        return finalizeResponse([self executeTapTarget:reqId args:args]);
    } else if ([toolName isEqualToString:@"fill_target"]) {
        return finalizeResponse([self executeFillTarget:reqId args:args]);
    } else if ([toolName isEqualToString:@"batch_actions"]) {
        return finalizeResponse([self executeBatchActions:reqId args:args]);
    } else if ([toolName isEqualToString:@"wait_for_condition"]) {
        return finalizeResponse([self executeWaitForCondition:reqId args:args]);
    } else if ([toolName isEqualToString:@"handle_system_alert"]) {
        return finalizeResponse([self executeHandleSystemAlert:reqId args:args]);
    } else if ([toolName isEqualToString:@"auto_dismiss_popups"]) {
        return finalizeResponse([self executeAutoDismissPopups:reqId args:args]);
    } else if ([toolName isEqualToString:@"watch_notifications"]) {
        return finalizeResponse([self executeWatchNotifications:reqId args:args]);
    } else if ([toolName isEqualToString:@"get_notifications"]) {
        return finalizeResponse([self executeGetNotifications:reqId args:args]);
    } else if ([toolName isEqualToString:@"wait_for_otp"]) {
        return finalizeResponse([self executeWaitForOTP:reqId args:args]);
    } else if ([toolName isEqualToString:@"app_snapshot"]) {
        return finalizeResponse([self executeAppSnapshot:reqId args:args]);
    } else if ([toolName isEqualToString:@"decrypt_app_ipa"]) {
        return [self executeDecryptAppIPA:reqId args:args];
    } else if ([toolName isEqualToString:@"decompile_function"]) {
        return [self executeDecompileFunction:reqId args:args];
    } else if ([toolName isEqualToString:@"decompile_objc_method"]) {
        return [self executeDecompileObjCMethod:reqId args:args];
    } else if ([toolName isEqualToString:@"find_xrefs_to"]) {
        return [self executeFindXrefsTo:reqId args:args];
    } else if ([toolName isEqualToString:@"hardware_breakpoint_hook"]) {
        return [self executeHardwareBreakpointHook:reqId args:args];
    } else if ([toolName isEqualToString:@"dump_swift_metadata"]) {
        return [self executeDumpSwiftMetadata:reqId args:args];
    } else if ([toolName isEqualToString:@"extract_dyld_shared_cache"]) {
        return [self executeExtractDyldSharedCache:reqId args:args];
    } else if ([toolName isEqualToString:@"inspect_hermes_flutter"]) {
        return [self executeInspectHermesFlutter:reqId args:args];
    } else if ([toolName isEqualToString:@"inspect_js_bundle"]) {
        return [self executeInspectJsBundle:reqId args:args];
    } else if ([toolName isEqualToString:@"decode_js_bundle"]) {
        return [self executeDecodeJsBundle:reqId args:args];
    } else if ([toolName isEqualToString:@"list_hermes_decoders"]) {
        return [self executeListHermesDecoders:reqId args:args];
    } else if ([toolName isEqualToString:@"trace_crypto_primitives"]) {
        return [self executeTraceCryptoPrimitives:reqId args:args];
    } else if ([toolName isEqualToString:@"get_crypto_events"]) {
        return [self executeGetCryptoEvents:reqId args:args];
    } else if ([toolName isEqualToString:@"hook_quic_http3"]) {
        return [self executeHookQuicHttp3:reqId args:args];
    } else if ([toolName isEqualToString:@"decode_protobuf"]) {
        return [self executeDecodeProtobuf:reqId args:args];
    } else if ([toolName isEqualToString:@"replay_request_native"] ||
               [toolName isEqualToString:@"tls_ja3_ja4_http2_cloak"]) {
        return [self executeReplayRequestNative:reqId args:args];
    } else if ([toolName isEqualToString:@"stealth_syscall_shield"]) {
        return [self executeStealthSyscallShield:reqId args:args];
    } else if ([toolName isEqualToString:@"spoof_device_fingerprint"]) {
        return [self executeSpoofDeviceFingerprint:reqId args:args];
    } else if ([toolName isEqualToString:@"kernel_proc_cloak"]) {
        return [self executeKernelProcCloak:reqId args:args];
    } else if ([toolName isEqualToString:@"proxy_vpn_network_cloak"]) {
        return [self executeProxyVpnNetworkCloak:reqId args:args];
    } else if ([toolName isEqualToString:@"hardware_canvas_gpu_audio_randomizer"]) {
        return [self executeHardwareCanvasGpuAudioRandomizer:reqId args:args];
    } else if ([toolName isEqualToString:@"behavioral_biometrics_ghost_player"]) {
        return [self executeBehavioralBiometricsGhostPlayer:reqId args:args];
    } else if ([toolName isEqualToString:@"perimeterx_akamai_datadome_kasada_tap"]) {
        return [self executePerimeterxAkamaiDatadomeKasadaTap:reqId args:args];
    } else if ([toolName isEqualToString:@"threatmetrix_sardine_forter_seon_neutralizer"]) {
        return [self executeThreatmetrixSardineForterSeonNeutralizer:reqId args:args];
    } else if ([toolName isEqualToString:@"apple_app_attest_devicecheck_bridge"]) {
        return [self executeAppleAppAttestDevicecheckBridge:reqId args:args];
    } else if ([toolName isEqualToString:@"sync_fraud_persona"]) {
        return [self executeSyncFraudPersona:reqId args:args];
    } else if ([toolName isEqualToString:@"objc_swizzle_and_dladdr_integrity_cloak"]) {
        return [self executeObjcSwizzleAndDladdrIntegrityCloak:reqId args:args];
    } else if ([toolName isEqualToString:@"thread_mach_port_and_stack_cloaker"]) {
        return [self executeThreadMachPortAndStackCloaker:reqId args:args];
    } else if ([toolName isEqualToString:@"wipe_fraud_canaries"]) {
        return [self executeWipeFraudCanaries:reqId args:args];
    } else if ([toolName isEqualToString:@"apply_fraud_persona"]) {
        return [self executeApplyFraudPersona:reqId args:args];
    } else if ([toolName isEqualToString:@"audit_fraud_surface"]) {
        return [self executeAuditFraudSurface:reqId args:args];
    } else if ([toolName isEqualToString:@"checkpoint_app_state"]) {
        return finalizeResponse([self executeCheckpointAppState:reqId args:args]);
    } else if ([toolName isEqualToString:@"virtual_camera_and_mic_feed"]) {
        return [self executeVirtualCameraAndMicFeed:reqId args:args];
    } else if ([toolName isEqualToString:@"telephony_sms_otp_controller"]) {
        return [self executeTelephonySmsOtpController:reqId args:args];
    } else if ([toolName isEqualToString:@"biometric_passkey_se_vault"]) {
        return [self executeBiometricPasskeySeVault:reqId args:args];
    } else if ([toolName isEqualToString:@"webkit_cdp_dom_bridge"]) {
        return [self executeWebkitCdpDomBridge:reqId args:args];
    } else if ([toolName isEqualToString:@"gps_motion_sensor_teleporter"]) {
        return [self executeGpsMotionSensorTeleporter:reqId args:args];
    } else if ([toolName isEqualToString:@"xpc_mach_ipc_sniffer_fuzzer"]) {
        return [self executeXpcMachIpcSnifferFuzzer:reqId args:args];
    } else if ([toolName isEqualToString:@"apns_notification_deeplink_bus"]) {
        return [self executeApnsNotificationDeeplinkBus:reqId args:args];
    } else if ([toolName isEqualToString:@"wireless_radio_recon_suite"]) {
        return [self executeWirelessRadioReconSuite:reqId args:args];
    } else if ([toolName isEqualToString:@"fs_io_and_iokit_tracer"]) {
        return [self executeFsIoAndIokitTracer:reqId args:args];
    } else if ([toolName isEqualToString:@"human_touch_physics_and_stream"]) {
        return [self executeHumanTouchPhysicsAndStream:reqId args:args];
    } else if ([toolName isEqualToString:@"background_immortality_governor"]) {
        return [self executeBackgroundImmortalityGovernor:reqId args:args];
    } else if ([toolName isEqualToString:@"appgroup_icloud_account_inspector"]) {
        return [self executeAppgroupIcloudAccountInspector:reqId args:args];
    } else if ([toolName isEqualToString:@"set_otp"]) {
        return [self executeSetOtp:reqId args:args];
    } else if ([toolName isEqualToString:@"human_pause"]) {
        return [self executeHumanPause:reqId args:args];
    } else if ([toolName hasPrefix:@"tiktok_"]) {
        return [self executeTiktokTool:toolName reqId:reqId args:args];
    } else if ([toolName hasPrefix:@"photos_"] || [toolName isEqualToString:@"media_upload"]) {
        return [self executePhotosTool:toolName reqId:reqId args:args];
    } else if ([toolName isEqualToString:@"tweak_build"] ||
               [toolName isEqualToString:@"tweak_deploy"] ||
               [toolName isEqualToString:@"tweak_rollback"] ||
               [toolName isEqualToString:@"self_update"]) {
        return [self executeTweakLifecycleTool:toolName reqId:reqId args:args];
    } else if ([toolName isEqualToString:@"diagnose_roots"]) {
        return [self executeDiagnoseRoots:reqId args:args];
    } else if ([toolName isEqualToString:@"diagnostics_collect"]) {
        return [self executeDiagnosticsCollect:reqId args:args];
    } else if ([toolName isEqualToString:@"port_forward"]) {
        return [self executePortForward:reqId args:args];
    } else if ([toolName isEqualToString:@"session_force_unlock"]) {
        return [self executeSessionForceUnlock:reqId args:args];
    } else if ([toolName isEqualToString:@"session_respawn"]) {
        return [self executeSessionRespawn:reqId args:args];
    } else if ([toolName isEqualToString:@"wan_cellular_controller"]) {
        return [self executeWanCellularController:reqId args:args];
    } else if ([toolName isEqualToString:@"respring"]) {
        return [self executeRespring:reqId args:args];
    } else if ([toolName isEqualToString:@"device_reboot"]) {
        return [self executeDeviceReboot:reqId args:args];
    } else if ([toolName isEqualToString:@"probe_help"]) {
        return [self executeProbeHelp:reqId args:args];
    }
    return [self mcpError:reqId code:-32602 message:[NSString stringWithFormat:@"Unknown tool: %@", toolName]];
}

- (NSDictionary *)lockedScreenGuardResponseForTool:(NSString *)toolName reqId:(id)reqId args:(NSDictionary *)args {
    NSString *canonical = MCPCanonicalToolName(toolName);
    if (MCPLockGuardToolAllowed(canonical)) {
        return nil;
    }
    if (([canonical isEqualToString:@"tap_target"] ||
         [canonical isEqualToString:@"fill_target"] ||
         [canonical isEqualToString:@"batch_actions"]) &&
        [args[@"auto_wake"] respondsToSelector:@selector(boolValue)] &&
        [args[@"auto_wake"] boolValue]) {
        return nil;
    }

    NSDictionary *state = [[ScreenManager sharedInstance] deviceInteractionState];
    if (!MCPDeviceStateRequiresWakeOrUnlock(state)) {
        return nil;
    }

    NSDictionary *payload = @{
        @"blocked": @YES,
        @"tool": toolName ?: @"",
        @"reason": @"device_locked_or_screen_off",
        @"device_state": state ?: @{},
        @"allowed_tools": MCPLockGuardAllowedTools(),
        @"next_step": @"Call wake_and_home first, then verify with screenshot/get_ui_elements/get_frontmost_app before retrying the blocked tool."
    };
    return [self mcpSuccess:reqId structuredContent:payload isError:YES];
}

#pragma mark - Tool Execution Helpers

- (NSDictionary *)executeButtonPress:(id)reqId button:(HIDButtonType)button args:(NSDictionary *)args label:(NSString *)label {
    NSString *paramError = nil;
    double duration = 100;
    if (!MCPNumberFromArgs(args, @"duration", 100, NO, &duration, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    if (duration <= 0) duration = 100;

    BOOL isHomeButton = (button == HIDButtonHome);
    NSDictionary *beforeState = isHomeButton ? [[ScreenManager sharedInstance] deviceInteractionState] : nil;

    __block BOOL ok = NO;
    __block NSString *err = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);

    [[IOSMCPHIDManager sharedInstance] pressButton:button duration:duration completion:^(BOOL success, NSString *error) {
        ok = success;
        err = error;
        dispatch_semaphore_signal(sem);
    }];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC));

    if (ok) {
        if (isHomeButton) {
            usleep(250 * 1000);
            NSDictionary *afterState = [[ScreenManager sharedInstance] deviceInteractionState];
            id lockedValue = beforeState[@"locked"];
            id screenOnValue = beforeState[@"screen_on"];
            BOOL wasLocked = [lockedValue respondsToSelector:@selector(boolValue)] && [lockedValue boolValue];
            BOOL wasScreenOff = [screenOnValue respondsToSelector:@selector(boolValue)] && ![screenOnValue boolValue];

            if (wasLocked || wasScreenOff) {
                NSDictionary *result = @{
                    @"button": @"home",
                    @"duration_ms": @(duration),
                    @"before_state": beforeState ?: @{},
                    @"after_state": afterState ?: @{},
                    @"verify_required": @YES,
                    @"recommended_tool": @"wake_and_home",
                    @"warning": @"The device was locked or the screen was off before this Home press. Do not assume this reached the Home screen; call wake_and_home or verify with screenshot/get_ui_elements/get_frontmost_app."
                };
                return [self mcpSuccess:reqId structuredContent:result];
            }
        }
        return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"%@ button pressed (%.0fms)", label, duration]];
    }
    return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Failed to press %@: %@", label, err ?: @"timeout"] isError:YES];
}

- (BOOL)pressButtonSynchronously:(HIDButtonType)button duration:(NSTimeInterval)duration timeout:(NSTimeInterval)timeout error:(NSString **)error {
    __block BOOL ok = NO;
    __block NSString *err = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);

    [[IOSMCPHIDManager sharedInstance] pressButton:button duration:duration completion:^(BOOL success, NSString *buttonError) {
        ok = success;
        err = buttonError;
        dispatch_semaphore_signal(sem);
    }];

    long waitResult = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(MAX(timeout, 0.1) * NSEC_PER_SEC)));
    if (waitResult != 0) {
        if (error) *error = @"timeout";
        return NO;
    }
    if (!ok && error) {
        *error = err ?: @"unknown";
    }
    return ok;
}

- (NSDictionary *)executeWakeAndHome:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    NSString *sequence = nil;
    double duration = 100;
    double delayMs = 300;

    if (!MCPStringFromArgs(args, @"sequence", NO, &sequence, &paramError) ||
        !MCPNumberFromArgs(args, @"duration", 100, NO, &duration, &paramError) ||
        !MCPNumberFromArgs(args, @"delay_ms", 300, NO, &delayMs, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }

    if (duration <= 0) duration = 100;
    if (delayMs < 0) delayMs = 0;

    NSString *normalizedSequence = sequence.length > 0 ? sequence.lowercaseString : @"auto";
    if (![normalizedSequence isEqualToString:@"auto"] &&
        ![normalizedSequence isEqualToString:@"power_then_home"] &&
        ![normalizedSequence isEqualToString:@"home_twice"]) {
        return [self mcpError:reqId code:-32602 message:@"Invalid sequence: expected auto, power_then_home, or home_twice"];
    }

    NSDictionary *beforeState = [[ScreenManager sharedInstance] deviceInteractionState];
    NSString *sequenceUsed = normalizedSequence;
    if ([normalizedSequence isEqualToString:@"auto"]) {
        id lockScreenVisibleValue = beforeState[@"lock_screen_visible"];
        BOOL lockScreenVisibleKnown = [lockScreenVisibleValue respondsToSelector:@selector(boolValue)];
        BOOL lockScreenVisible = lockScreenVisibleKnown ? [lockScreenVisibleValue boolValue] : NO;
        id screenOnValue = beforeState[@"screen_on"];
        BOOL screenOnKnown = [screenOnValue respondsToSelector:@selector(boolValue)];
        BOOL screenOn = screenOnKnown ? [screenOnValue boolValue] : NO;
        sequenceUsed = ((lockScreenVisibleKnown && lockScreenVisible) || (screenOnKnown && screenOn)) ? @"home_twice" : @"power_then_home";
    }

    NSString *err = nil;
    NSMutableArray<NSString *> *steps = [NSMutableArray array];

    if ([sequenceUsed isEqualToString:@"power_then_home"]) {
        if (![self pressButtonSynchronously:HIDButtonPower duration:duration timeout:5 error:&err]) {
            return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"wake_and_home failed at power: %@", err ?: @"unknown"] isError:YES];
        }
        [steps addObject:@"power"];
        usleep((useconds_t)(delayMs * 1000.0));

        if (![self pressButtonSynchronously:HIDButtonHome duration:duration timeout:5 error:&err]) {
            return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"wake_and_home failed at home: %@", err ?: @"unknown"] isError:YES];
        }
        [steps addObject:@"home"];
    } else {
        for (NSInteger idx = 0; idx < 2; idx++) {
            if (![self pressButtonSynchronously:HIDButtonHome duration:duration timeout:5 error:&err]) {
                return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"wake_and_home failed at home #%ld: %@", (long)(idx + 1), err ?: @"unknown"] isError:YES];
            }
            [steps addObject:@"home"];
            if (idx == 0) {
                usleep((useconds_t)(delayMs * 1000.0));
            }
        }
    }

    usleep((useconds_t)(MAX(delayMs, 250.0) * 1000.0));
    NSDictionary *afterState = [[ScreenManager sharedInstance] deviceInteractionState];
    NSDictionary *result = @{
        @"sequence": sequenceUsed,
        @"steps": steps,
        @"before_state": beforeState ?: @{},
        @"after_state": afterState ?: @{},
        @"verify_required": @YES,
        @"next_step": @"Call screenshot, get_ui_elements, or get_frontmost_app before continuing. Do not assume this reached the Home screen without verification."
    };
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeTap:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    double x = 0;
    double y = 0;
    if (!MCPNumberFromArgs(args, @"x", 0, YES, &x, &paramError) ||
        !MCPNumberFromArgs(args, @"y", 0, YES, &y, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }

    CGPoint point = CGPointMake(x, y);
    __block BOOL ok = NO;
    __block NSString *err = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);

    [[IOSMCPHIDManager sharedInstance] tapAtPoint:point completion:^(BOOL success, NSString *error) {
        ok = success;
        err = error;
        dispatch_semaphore_signal(sem);
    }];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC));

    if (ok) {
        return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Tapped at (%.1f, %.1f)", point.x, point.y]];
    }
    return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Tap failed: %@", err ?: @"timeout"] isError:YES];
}

#pragma mark - Element-level automation (tap_element / wait_for_*)

// Synchronously fetch the current compact UI elements payload (clickableOnly optional).
- (NSDictionary *)fetchCompactElementsClickableOnly:(BOOL)clickableOnly {
    __block NSDictionary *payload = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    [[AccessibilityManager sharedInstance] getCompactUIElementsWithMaxElements:0
                                                                   visibleOnly:YES
                                                                 clickableOnly:clickableOnly
                                                                    completion:^(NSDictionary *result, NSString *error) {
        payload = result;
        dispatch_semaphore_signal(sem);
    }];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC));
    return payload;
}

// Parse the common element-matching args shared by the three tools.
- (BOOL)parseElementMatchArgs:(NSDictionary *)args
                         text:(NSString **)outText
                        exact:(BOOL *)outExact
                         type:(NSString **)outType
                        index:(NSInteger *)outIndex
                        error:(NSString **)outError {
    NSString *text = nil, *identifier = nil, *role = nil, *match = nil;
    double indexValue = 0;
    if (!MCPStringFromArgs(args, @"text", NO, &text, outError) ||
        !MCPStringFromArgs(args, @"identifier", NO, &identifier, outError) ||
        !MCPStringFromArgs(args, @"role", NO, &role, outError) ||
        !MCPStringFromArgs(args, @"match", NO, &match, outError) ||
        !MCPNumberFromArgs(args, @"index", 0, NO, &indexValue, outError)) {
        return NO;
    }
    // identifier is an alias for an exact text match; text + contains is the default.
    BOOL exact = [match isEqualToString:@"exact"];
    NSString *needle = text;
    if (identifier.length > 0) { needle = identifier; exact = YES; }
    *outText = needle;
    *outExact = exact;
    *outType = role; // "control" / "element"
    *outIndex = (NSInteger)indexValue;
    return YES;
}

- (NSDictionary *)executeTapElement:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil, *text = nil, *type = nil;
    BOOL exact = NO;
    NSInteger index = 0;
    if (![self parseElementMatchArgs:args text:&text exact:&exact type:&type index:&index error:&paramError]) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    if (text.length == 0 && type.length == 0) {
        return [self mcpError:reqId code:-32602 message:@"tap_element requires at least one of: text, identifier, role"];
    }

    NSDictionary *payload = [self fetchCompactElementsClickableOnly:NO];
    NSArray<NSDictionary *> *matches = MCPMatchingElements(payload, text, exact, type, NO, YES);

    if (matches.count == 0) {
        NSDictionary *result = @{@"tapped": @NO, @"reason": @"no_match",
                                 @"query": @{@"text": text ?: @"", @"role": type ?: @"", @"exact": @(exact)}};
        return [self mcpSuccess:reqId structuredContent:result isError:YES];
    }
    if (index < 0 || index >= (NSInteger)matches.count) {
        NSDictionary *result = @{@"tapped": @NO, @"reason": @"index_out_of_range",
                                 @"matched_count": @(matches.count), @"index": @(index)};
        return [self mcpSuccess:reqId structuredContent:result isError:YES];
    }

    NSDictionary *target = matches[(NSUInteger)index];
    NSDictionary *tap = MCPCenterTapPointForElement(target);
    double tapX = 0, tapY = 0;
    if (![tap[@"x"] respondsToSelector:@selector(doubleValue)] || ![tap[@"y"] respondsToSelector:@selector(doubleValue)]) {
        NSDictionary *result = @{@"tapped": @NO, @"reason": @"no_tap_point", @"element": MCPElementSummary(target)};
        return [self mcpSuccess:reqId structuredContent:result isError:YES];
    }
    tapX = [tap[@"x"] doubleValue];
    tapY = [tap[@"y"] doubleValue];

    __block BOOL ok = NO; __block NSString *err = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    [[IOSMCPHIDManager sharedInstance] tapAtPoint:CGPointMake(tapX, tapY) completion:^(BOOL success, NSString *error) {
        ok = success; err = error; dispatch_semaphore_signal(sem);
    }];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC));

    if (ok) {
        NSDictionary *result = @{@"tapped": @YES, @"matched_count": @(matches.count),
                                 @"index": @(index), @"point": @{@"x": @(tapX), @"y": @(tapY)},
                                 @"element": MCPElementSummary(target)};
        return [self mcpSuccess:reqId structuredContent:result];
    }
    NSDictionary *result = @{@"tapped": @NO, @"reason": @"tap_failed", @"error": err ?: @"timeout",
                             @"element": MCPElementSummary(target)};
    return [self mcpSuccess:reqId structuredContent:result isError:YES];
}

- (NSDictionary *)executeWaitForElement:(id)reqId args:(NSDictionary *)args waitForAppear:(BOOL)waitForAppear {
    NSString *paramError = nil, *text = nil, *type = nil;
    BOOL exact = NO;
    NSInteger index = 0;
    double timeoutMs = 5000, intervalMs = 500;
    if (![self parseElementMatchArgs:args text:&text exact:&exact type:&type index:&index error:&paramError] ||
        !MCPNumberFromArgs(args, @"timeout_ms", 5000, NO, &timeoutMs, &paramError) ||
        !MCPNumberFromArgs(args, @"interval_ms", 500, NO, &intervalMs, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    if (text.length == 0 && type.length == 0) {
        return [self mcpError:reqId code:-32602 message:@"requires at least one of: text, identifier, role"];
    }
    if (timeoutMs <= 0) timeoutMs = 5000;
    if (timeoutMs > 30000) timeoutMs = 30000;
    if (intervalMs < 100) intervalMs = 100;

    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:timeoutMs / 1000.0];
    NSDate *start = [NSDate date];
    NSDictionary *lastMatch = nil;

    while (1) {
        NSDictionary *payload = [self fetchCompactElementsClickableOnly:NO];
        NSArray<NSDictionary *> *matches = MCPMatchingElements(payload, text, exact, type, NO, YES);
        BOOL present = (matches.count > 0);
        lastMatch = present ? matches.firstObject : nil;

        BOOL conditionMet = waitForAppear ? present : !present;
        if (conditionMet) {
            NSInteger waited = (NSInteger)([[NSDate date] timeIntervalSinceDate:start] * 1000.0);
            NSMutableDictionary *result = [NSMutableDictionary dictionary];
            if (waitForAppear) {
                result[@"found"] = @YES;
                result[@"matched_count"] = @(matches.count);
                if (lastMatch) result[@"element"] = MCPElementSummary(lastMatch);
            } else {
                result[@"disappeared"] = @YES;
            }
            result[@"waited_ms"] = @(waited);
            return [self mcpSuccess:reqId structuredContent:result];
        }

        if ([[NSDate date] compare:deadline] != NSOrderedAscending) break;
        usleep((useconds_t)(intervalMs * 1000));
    }

    NSInteger waited = (NSInteger)([[NSDate date] timeIntervalSinceDate:start] * 1000.0);
    NSDictionary *result = waitForAppear
        ? @{@"found": @NO, @"waited_ms": @(waited)}
        : @{@"disappeared": @NO, @"waited_ms": @(waited)};
    return [self mcpSuccess:reqId structuredContent:result isError:YES];
}

- (NSDictionary *)executeSwipe:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    double fromX = 0;
    double fromY = 0;
    double toX = 0;
    double toY = 0;
    double duration = 300;
    double stepsValue = 20;
    if (!MCPNumberFromArgs(args, @"fromX", 0, YES, &fromX, &paramError) ||
        !MCPNumberFromArgs(args, @"fromY", 0, YES, &fromY, &paramError) ||
        !MCPNumberFromArgs(args, @"toX", 0, YES, &toX, &paramError) ||
        !MCPNumberFromArgs(args, @"toY", 0, YES, &toY, &paramError) ||
        !MCPNumberFromArgs(args, @"duration", 300, NO, &duration, &paramError) ||
        !MCPNumberFromArgs(args, @"steps", 20, NO, &stepsValue, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }

    CGPoint from = CGPointMake(fromX, fromY);
    CGPoint to   = CGPointMake(toX, toY);
    NSInteger steps = (NSInteger)stepsValue;
    if (duration <= 0) duration = 300;
    if (steps <= 0) steps = 20;

    __block BOOL ok = NO;
    __block NSString *err = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);

    [[IOSMCPHIDManager sharedInstance] swipeFromPoint:from toPoint:to duration:duration steps:steps completion:^(BOOL success, NSString *error) {
        ok = success;
        err = error;
        dispatch_semaphore_signal(sem);
    }];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 20 * NSEC_PER_SEC));

    if (ok) {
        return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Swiped from (%.1f,%.1f) to (%.1f,%.1f) in %.0fms", from.x, from.y, to.x, to.y, duration]];
    }
    return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Swipe failed: %@", err ?: @"timeout"] isError:YES];
}

- (NSDictionary *)executeScreenInfo:(id)reqId {
    NSDictionary *info = [[ScreenManager sharedInstance] screenInfo];
    return [self mcpSuccess:reqId structuredContent:info];
}

- (NSDictionary *)executeScreenshot:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    BOOL debug = NO;
    if (!MCPBoolFromArgs(args, @"debug", NO, &debug, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSDictionary *payload = [[ScreenManager sharedInstance] takeScreenshotPayload];
    NSString *base64 = payload[@"data"];
    NSString *mimeType = payload[@"mimeType"] ?: @"image/jpeg";
    if (base64.length == 0) {
        return [self mcpSuccess:reqId text:@"Failed to capture screenshot" isError:YES];
    }

    NSMutableDictionary *imageContent = [@{
        @"type": @"image",
        @"data": base64,
        @"mimeType": mimeType,
        @"source": payload[@"source"] ?: @"unknown"
    } mutableCopy];
    // Point-sized dimensions, for diagnostics only: the image pixels are already valid tap_screen
    // coordinates, so no client-side conversion needs these. ImageContent has no width/height
    // fields, so they go in _meta, which the spec reserves for exactly this.
    if (payload[@"width"] && payload[@"height"]) {
        imageContent[@"_meta"] = @{
            @"width": payload[@"width"],
            @"height": payload[@"height"],
            @"coordinate_space": @"points"
        };
    }
    NSDictionary *responseContent = [self sanitizeScreenshotContent:imageContent debug:debug];

    return @{
        @"jsonrpc": @"2.0",
        @"id": reqId ?: [NSNull null],
        @"result": @{
            @"content": @[
                responseContent
            ]
        }
    };
}
#pragma mark - Clipboard Execution

- (NSDictionary *)executeGetClipboard:(id)reqId {
    NSDictionary *info = [[ClipboardManager sharedInstance] readClipboard];
    return [self mcpSuccess:reqId structuredContent:info];
}

- (NSDictionary *)executeSetClipboard:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    NSString *text = nil;
    if (!MCPStringFromArgs(args, @"text", YES, &text, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    BOOL ok = [[ClipboardManager sharedInstance] writeText:text];
    if (ok) {
        return [self mcpSuccess:reqId text:@"Clipboard updated"];
    }
    return [self mcpSuccess:reqId text:@"Failed to update clipboard" isError:YES];
}

#pragma mark - App Management Execution

- (NSDictionary *)executeLaunchApp:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    NSString *bundleId = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }

    NSString *err = nil;
    BOOL ok = [[AppManager sharedInstance] launchApp:bundleId error:&err];

    if (ok) {
        [[MCPEventBus sharedInstance] publishEvent:MCPEventTopicAppChanged
                                           payload:@{@"bundle_id": bundleId ?: @"", @"event": @"launched"}];
        return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Launched %@ and confirmed it is frontmost", bundleId]];
    }
    return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Failed: %@", err ?: @"unknown"] isError:YES];
}

- (NSDictionary *)executeKillApp:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    NSString *bundleId = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }

    NSString *err = nil;
    BOOL ok = [[AppManager sharedInstance] killApp:bundleId error:&err];

    if (ok) {
        return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Killed %@", bundleId]];
    }
    return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Failed: %@", err ?: @"unknown"] isError:YES];
}

- (NSDictionary *)executeListApps:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    NSString *type = nil;
    if (!MCPStringFromArgs(args, @"type", NO, &type, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    if (type.length == 0) type = @"user";
    NSArray *apps = [[AppManager sharedInstance] listInstalledApps:type];
    return [self mcpSuccess:reqId
                       text:[self jsonTextForObject:apps ?: @[]]
          structuredContent:@{@"apps": apps ?: @[], @"type": type}
                    isError:NO];
}

- (NSDictionary *)executeListRunningApps:(id)reqId {
    NSArray *apps = [[AppManager sharedInstance] listRunningApps];
    return [self mcpSuccess:reqId
                       text:[self jsonTextForObject:apps ?: @[]]
          structuredContent:@{@"apps": apps ?: @[]}
                    isError:NO];
}

- (NSDictionary *)executeGetFrontmostApp:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    BOOL debug = NO;
    if (!MCPBoolFromArgs(args, @"debug", NO, &debug, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }

    NSDictionary *info = [[AppManager sharedInstance] getFrontmostApp];
    NSDictionary *responseInfo = [self sanitizeFrontmostInfo:info debug:debug];
    return [self mcpSuccess:reqId structuredContent:responseInfo];
}

#pragma mark - MCP Response Sanitizers

- (NSDictionary *)sanitizeFrontmostInfo:(NSDictionary *)info debug:(BOOL)debug {
    if (![info isKindOfClass:[NSDictionary class]]) {
        return @{};
    }
    if (debug) {
        return info;
    }

    NSMutableDictionary *sanitized = [NSMutableDictionary dictionary];
    MCPAddWhitelistedKeys(sanitized, info, @[
        @"bundleId",
        @"name",
        @"processName",
        @"pid",
        @"contextId",
        @"displayId",
        @"sceneIdentifier"
    ]);
    return [sanitized copy];
}

- (NSDictionary *)sanitizeUIElement:(NSDictionary *)element debug:(BOOL)debug {
    if (![element isKindOfClass:[NSDictionary class]]) {
        return @{};
    }
    if (debug) {
        return element;
    }

    NSMutableDictionary *sanitized = [NSMutableDictionary dictionary];
    MCPAddWhitelistedKeys(sanitized, element, @[
        @"index",
        @"type",
        @"text",
        @"clickable",
        @"rect",
        @"visible_rect"
    ]);
    NSDictionary *tap = MCPCenterTapPointForElement(element);
    if (tap.count > 0) {
        sanitized[@"tap"] = tap;
    }
    return [sanitized copy];
}

- (NSDictionary *)sanitizeUIElementsPayload:(NSDictionary *)payload debug:(BOOL)debug {
    if (![payload isKindOfClass:[NSDictionary class]]) {
        return @{};
    }
    if (debug) {
        NSMutableDictionary *debugPayload = [payload mutableCopy];
        [debugPayload removeObjectForKey:@"format"];
        return [debugPayload copy];
    }

    NSMutableDictionary *sanitized = [NSMutableDictionary dictionary];
    MCPAddWhitelistedKeys(sanitized, payload, @[
        @"screen",
        @"visible_only",
        @"clickable_only",
        @"count",
        @"element_count",
        @"bundleId",
        @"processName",
        @"pid",
        @"contextId",
        @"displayId"
    ]);

    NSArray *elements = [payload[@"elements"] isKindOfClass:[NSArray class]] ? payload[@"elements"] : nil;
    if (elements) {
        NSMutableArray *sanitizedElements = [NSMutableArray arrayWithCapacity:elements.count];
        for (id item in elements) {
            if (![item isKindOfClass:[NSDictionary class]]) {
                continue;
            }
            [sanitizedElements addObject:[self sanitizeUIElement:item debug:NO]];
        }
        sanitized[@"elements"] = sanitizedElements;
    }

    return [sanitized copy];
}

- (NSDictionary *)sanitizeElementAtPointPayload:(NSDictionary *)payload debug:(BOOL)debug {
    if (![payload isKindOfClass:[NSDictionary class]]) {
        return @{};
    }
    if (debug) {
        return payload;
    }

    NSMutableDictionary *sanitized = [NSMutableDictionary dictionary];
    MCPAddWhitelistedKeys(sanitized, payload, @[
        @"id",
        @"element_id",
        @"stablePath",
        @"path",
        @"parent",
        @"parentId",
        @"role",
        @"rawRole",
        @"elementType",
        @"type",
        @"label",
        @"text",
        @"title",
        @"value",
        @"description",
        @"identifier",
        @"placeholder",
        @"frame",
        @"visibleFrame",
        @"rect",
        @"visible_rect",
        @"focusable_frame_for_zoom",
        @"center_point",
        @"visible_point",
        @"tap",
        @"hit_test_point",
        @"queryPoint",
        @"clickable",
        @"enabled",
        @"selected",
        @"focused",
        @"visible",
        @"hittable",
        @"traits",
        @"trait_names",
        @"is_accessible_element",
        @"child_count",
        @"pid",
        @"bundleId",
        @"processName",
        @"contextId",
        @"displayId"
    ]);

    NSArray *children = [payload[@"children"] isKindOfClass:[NSArray class]] ? payload[@"children"] : nil;
    if (children) {
        NSMutableArray *sanitizedChildren = [NSMutableArray arrayWithCapacity:children.count];
        for (id child in children) {
            if (![child isKindOfClass:[NSDictionary class]]) {
                continue;
            }
            [sanitizedChildren addObject:[self sanitizeElementAtPointPayload:child debug:NO]];
        }
        sanitized[@"children"] = sanitizedChildren;
    }

    return [sanitized copy];
}

- (NSDictionary *)sanitizeScreenshotContent:(NSDictionary *)content debug:(BOOL)debug {
    if (![content isKindOfClass:[NSDictionary class]]) {
        return @{};
    }
    if (debug) {
        return content;
    }

    NSMutableDictionary *sanitized = [NSMutableDictionary dictionary];
    MCPAddWhitelistedKeys(sanitized, content, @[
        @"type",
        @"data",
        @"mimeType",
        @"_meta"
    ]);
    return [sanitized copy];
}

- (NSDictionary *)sanitizeAccessibilityFailurePayload:(NSDictionary *)payload debug:(BOOL)debug {
    if (![payload isKindOfClass:[NSDictionary class]]) {
        return @{};
    }
    if (debug) {
        return payload;
    }

    NSMutableDictionary *sanitized = [NSMutableDictionary dictionary];
    MCPAddWhitelistedKeys(sanitized, payload, @[
        @"ok",
        @"queryKind",
        @"error",
        @"queryPoint",
        @"axRuntimeMode"
    ]);

    NSDictionary *frontmostContext = [payload[@"frontmostContext"] isKindOfClass:[NSDictionary class]] ? payload[@"frontmostContext"] : nil;
    if (frontmostContext.count > 0) {
        sanitized[@"frontmostContext"] = [self sanitizeFrontmostInfo:frontmostContext debug:NO];
    }

    return [sanitized copy];
}

#pragma mark - Accessibility Execution

- (NSDictionary *)executeGetUIElements:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    double maxElementsValue = 0;
    double limitValue = 0;
    BOOL visibleOnly = YES;
    BOOL clickableOnly = NO;
    BOOL debug = NO;
    if (!MCPNumberFromArgs(args, @"max_elements", 0, NO, &maxElementsValue, &paramError) ||
        !MCPNumberFromArgs(args, @"limit", 0, NO, &limitValue, &paramError) ||
        !MCPBoolFromArgs(args, @"visible_only", YES, &visibleOnly, &paramError) ||
        !MCPBoolFromArgs(args, @"clickable_only", NO, &clickableOnly, &paramError) ||
        !MCPBoolFromArgs(args, @"debug", NO, &debug, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSInteger maxElements = (NSInteger)maxElementsValue;
    NSInteger limit = (NSInteger)limitValue;

    __block NSDictionary *pendingPayload = nil;
    __block NSString *pendingError = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);

    NSInteger compactMaxElements = limit > 0 ? limit : maxElements;
    [[AccessibilityManager sharedInstance] getCompactUIElementsWithMaxElements:compactMaxElements
                                                                   visibleOnly:visibleOnly
                                                                 clickableOnly:clickableOnly
                                                                    completion:^(NSDictionary *result, NSString *error) {
        pendingPayload = result;
        pendingError = error;
        dispatch_semaphore_signal(sem);
    }];
    BOOL completed = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC)) == 0;
    NSDictionary *payload = completed ? pendingPayload : nil;
    NSString *err = completed ? pendingError : nil;

    if (payload) {
        NSDictionary *responsePayload = [self sanitizeUIElementsPayload:payload debug:debug];
        return [self mcpSuccess:reqId structuredContent:responsePayload];
    }
    return [self axFailureForRequest:reqId kind:@"compact" point:nil error:err debug:debug];
}

- (NSDictionary *)axFailureForRequest:(id)reqId kind:(NSString *)kind
                                point:(NSDictionary *)queryPoint error:(NSString *)err debug:(BOOL)debug {
    NSString *cachedMode = [[AccessibilityManager sharedInstance] cachedAXRuntimeMode];
    BOOL skipSyncFrontmost = ([cachedMode isEqualToString:@"inactive"] ||
                              !err.length ||
                              [err.lowercaseString containsString:@"timeout"] ||
                              [err.lowercaseString containsString:@"timed_out"]);
    NSDictionary *frontmostInfo = skipSyncFrontmost ? nil : [[AccessibilityManager sharedInstance] frontmostApplicationInfo];
    NSDictionary *metadata = [frontmostInfo[@"metadata"] isKindOfClass:[NSDictionary class]] ? frontmostInfo[@"metadata"] : nil;
    NSDictionary *accessibilityState = [metadata[@"accessibilityState"] isKindOfClass:[NSDictionary class]] ? metadata[@"accessibilityState"] : nil;
    NSMutableDictionary *failurePayload = [NSMutableDictionary dictionary];
    failurePayload[@"ok"] = @NO;
    failurePayload[@"queryKind"] = kind;
    if (queryPoint) failurePayload[@"queryPoint"] = queryPoint;
    failurePayload[@"error"] = err ?: @"timeout";
    if (frontmostInfo.count > 0) {
        failurePayload[@"frontmostContext"] = frontmostInfo;
    }
    if (accessibilityState.count > 0) {
        failurePayload[@"accessibilityState"] = accessibilityState;
        NSString *axRuntimeMode = [accessibilityState[@"axRuntimeMode"] isKindOfClass:[NSString class]] ?
            accessibilityState[@"axRuntimeMode"] :
            nil;
        if (axRuntimeMode.length > 0) {
            failurePayload[@"axRuntimeMode"] = axRuntimeMode;
        }
        NSMutableDictionary *summary = [NSMutableDictionary dictionary];
        NSString *registrar = [accessibilityState[@"recommendedRegistrarProcess"] isKindOfClass:[NSString class]] ?
            accessibilityState[@"recommendedRegistrarProcess"] :
            nil;
        NSNumber *directRegisterLikelyInsufficient = [accessibilityState[@"currentProcessDirectRegisterLikelyInsufficient"] respondsToSelector:@selector(boolValue)] ?
            accessibilityState[@"currentProcessDirectRegisterLikelyInsufficient"] :
            nil;
        NSString *why = [accessibilityState[@"axRuntimeModeExplanation"] isKindOfClass:[NSString class]] ?
            accessibilityState[@"axRuntimeModeExplanation"] :
            ([accessibilityState[@"registrarGuidance"] isKindOfClass:[NSString class]] ? accessibilityState[@"registrarGuidance"] : nil);
        if (axRuntimeMode.length > 0) summary[@"mode"] = axRuntimeMode;
        if (registrar.length > 0) summary[@"registrar"] = registrar;
        if (directRegisterLikelyInsufficient) summary[@"directRegisterLikelyInsufficient"] = @([directRegisterLikelyInsufficient boolValue]);
        if (why.length > 0) summary[@"why"] = why;
        if (summary.count > 0) failurePayload[@"axRuntimeSummary"] = summary;
    }
    NSDictionary *responsePayload = [self sanitizeAccessibilityFailurePayload:failurePayload debug:debug];
    return [self mcpSuccess:reqId structuredContent:responsePayload isError:YES];
}

- (NSDictionary *)executeGetElementAtPoint:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    double x = 0;
    double y = 0;
    BOOL debug = NO;
    if (!MCPNumberFromArgs(args, @"x", 0, YES, &x, &paramError) ||
        !MCPNumberFromArgs(args, @"y", 0, YES, &y, &paramError) ||
        !MCPBoolFromArgs(args, @"debug", NO, &debug, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }

    CGPoint point = CGPointMake(x, y);
    __block NSDictionary *pendingElement = nil;
    __block NSString *pendingError = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);

    [[AccessibilityManager sharedInstance] getElementAtPoint:point completion:^(NSDictionary *result, NSString *error) {
        pendingElement = result;
        pendingError = error;
        dispatch_semaphore_signal(sem);
    }];
    BOOL completed = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC)) == 0;
    NSDictionary *element = completed ? pendingElement : nil;
    NSString *err = completed ? pendingError : nil;

    if (element) {
        NSDictionary *responseElement = [self sanitizeElementAtPointPayload:element debug:debug];
        return [self mcpSuccess:reqId structuredContent:responseElement];
    }
    NSDictionary *queryPoint = @{@"x": @((NSInteger)lrint(point.x)), @"y": @((NSInteger)lrint(point.y))};
    return [self axFailureForRequest:reqId kind:@"hit_test" point:queryPoint error:err debug:debug];
}

#pragma mark - OCR / Screen Description

- (NSDictionary *)executeOCRScreen:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    if (![OCRManager validateEngine:args[@"engine"] error:&paramError]) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    double minConfidence = 0.3;
    if (!MCPNumberFromArgs(args, @"min_confidence", 0.3, NO, &minConfidence, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    if (minConfidence < 0) minConfidence = 0;
    if (minConfidence > 1) minConfidence = 1;

    NSArray<NSString *> *languages = nil;
    id langs = args[@"languages"];
    if ([langs isKindOfClass:[NSArray class]]) {
        NSMutableArray *valid = [NSMutableArray array];
        for (id l in langs) { if ([l isKindOfClass:[NSString class]]) [valid addObject:l]; }
        if (valid.count > 0) languages = valid;
    }
    NSDictionary *region = args[@"region"];
    if (![OCRManager validateRegion:region error:&paramError]) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    BOOL fast = YES;
    if (!MCPBoolFromArgs(args, @"fast", YES, &fast, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }

    NSString *err = nil;
    NSDictionary *result = [[OCRManager sharedInstance] recognizeTextWithLanguages:languages
                                                                    minConfidence:minConfidence
                                                                           region:region
                                                                             fast:fast
                                                                           engine:args[@"engine"]
                                                                            error:&err];
    if (!result) {
        return [self mcpSuccess:reqId text:(err ?: @"OCR failed") isError:YES];
    }
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeDescribeScreen:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    if (![OCRManager validateEngine:args[@"engine"] error:&paramError]) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    BOOL includeScreenshot = NO, includeOCR = NO, clickableOnly = YES;
    if (!MCPBoolFromArgs(args, @"include_screenshot", NO, &includeScreenshot, &paramError) ||
        !MCPBoolFromArgs(args, @"include_ocr", NO, &includeOCR, &paramError) ||
        !MCPBoolFromArgs(args, @"clickable_only", YES, &clickableOnly, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }

    NSMutableDictionary *out = [NSMutableDictionary dictionary];

    // Frontmost app
    NSDictionary *frontmost = [[AccessibilityManager sharedInstance] frontmostApplicationInfo];
    if ([frontmost isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *fm = [NSMutableDictionary dictionary];
        if ([frontmost[@"bundleId"] isKindOfClass:[NSString class]]) fm[@"bundleId"] = frontmost[@"bundleId"];
        if ([frontmost[@"name"] isKindOfClass:[NSString class]]) fm[@"name"] = frontmost[@"name"];
        if (fm.count) out[@"frontmost"] = fm;
    }

    // Accessibility elements (reuse compact crawl)
    __block NSDictionary *pendingPayload = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    [[AccessibilityManager sharedInstance] getCompactUIElementsWithMaxElements:0
                                                                   visibleOnly:YES
                                                                 clickableOnly:clickableOnly
                                                                    completion:^(NSDictionary *result, NSString *error) {
        pendingPayload = result;
        dispatch_semaphore_signal(sem);
    }];
    BOOL completed = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC)) == 0;
    NSDictionary *uiPayload = completed ? pendingPayload : nil;

    NSArray *elements = [uiPayload[@"elements"] isKindOfClass:[NSArray class]] ? uiPayload[@"elements"] : @[];
    NSMutableArray *outElements = [NSMutableArray array];
    for (id e in elements) {
        if ([e isKindOfClass:[NSDictionary class]]) [outElements addObject:MCPElementSummary(e)];
    }
    out[@"elements"] = outElements;
    out[@"element_count"] = @(outElements.count);
    if ([uiPayload[@"screen"] isKindOfClass:[NSDictionary class]]) out[@"screen"] = uiPayload[@"screen"];
    NSString *source = @"accessibility";

    // Optional OCR layer
    if (includeOCR) {
        NSString *ocrErr = nil;
        NSDictionary *ocr = [[OCRManager sharedInstance] recognizeTextWithLanguages:nil
                                                                      minConfidence:0.3
                                                                             region:nil
                                                                               fast:YES
                                                                             engine:args[@"engine"]
                                                                              error:&ocrErr];
        if ([ocr[@"texts"] isKindOfClass:[NSArray class]]) {
            out[@"ocr_texts"] = ocr[@"texts"];
            out[@"ocr_recognition"] = ocr[@"recognition"];
            source = @"accessibility+ocr";
            if (!out[@"screen"] && [ocr[@"screen"] isKindOfClass:[NSDictionary class]]) out[@"screen"] = ocr[@"screen"];
        } else if (ocrErr) {
            out[@"ocr_error"] = ocrErr;
        }
    }

    // Optional screenshot
    if (includeScreenshot) {
        NSDictionary *shot = [[ScreenManager sharedInstance] takeScreenshotPayload];
        if ([shot[@"data"] isKindOfClass:[NSString class]]) {
            out[@"screenshot"] = shot[@"data"];
            out[@"screenshot_mime"] = shot[@"mimeType"] ?: @"image/jpeg";
            if (shot[@"width"]) out[@"screenshot_width"] = shot[@"width"];
            if (shot[@"height"]) out[@"screenshot_height"] = shot[@"height"];
            out[@"screenshot_coordinate_space"] = @"points";
        }
    }

    out[@"source"] = source;
    return [self mcpSuccess:reqId structuredContent:out];
}
#pragma mark - Text Input Execution

- (NSDictionary *)executeInputText:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    NSString *text = nil;
    if (!MCPStringFromArgs(args, @"text", YES, &text, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }

    __block BOOL ok = NO;
    __block NSString *err = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);

    [[TextInputManager sharedInstance] inputText:text completion:^(BOOL success, NSString *error) {
        ok = success;
        err = error;
        dispatch_semaphore_signal(sem);
    }];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC));

    if (ok) {
        return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Input %lu characters", (unsigned long)text.length]];
    }
    return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Input failed: %@", err ?: @"timeout"] isError:YES];
}

- (NSDictionary *)executeTypeText:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    NSString *text = nil;
    if (!MCPStringFromArgs(args, @"text", YES, &text, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }

    double delayMs = 50;
    if (!MCPNumberFromArgs(args, @"delay_ms", 50, NO, &delayMs, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    __block BOOL ok = NO;
    __block NSString *err = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);

    [[TextInputManager sharedInstance] typeText:text delayMs:delayMs completion:^(BOOL success, NSString *error) {
        ok = success;
        err = error;
        dispatch_semaphore_signal(sem);
    }];
    // Timeout: text.length * delayMs + buffer
    NSTimeInterval timeout = (text.length * (delayMs > 0 ? delayMs : 50)) / 1000.0 + 5.0;
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(timeout * NSEC_PER_SEC)));

    if (ok) {
        NSString *msg = [NSString stringWithFormat:@"Typed %lu characters", (unsigned long)text.length];
        if (err) msg = [msg stringByAppendingFormat:@" (%@)", err];
        return [self mcpSuccess:reqId text:msg];
    }
    return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Type failed: %@", err ?: @"timeout"] isError:YES];
}

- (NSDictionary *)executePressKey:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    NSString *key = nil;
    if (!MCPStringFromArgs(args, @"key", YES, &key, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }

    __block BOOL ok = NO;
    __block NSString *err = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);

    [[TextInputManager sharedInstance] pressKey:key completion:^(BOOL success, NSString *error) {
        ok = success;
        err = error;
        dispatch_semaphore_signal(sem);
    }];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC));

    if (ok) {
        return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Pressed key: %@", key]];
    }
    return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Key press failed: %@", err ?: @"timeout"] isError:YES];
}

#pragma mark - Enhanced Gesture Execution

- (NSDictionary *)executeLongPress:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    double x = 0;
    double y = 0;
    double duration = 500;
    if (!MCPNumberFromArgs(args, @"x", 0, YES, &x, &paramError) ||
        !MCPNumberFromArgs(args, @"y", 0, YES, &y, &paramError) ||
        !MCPNumberFromArgs(args, @"duration", 500, NO, &duration, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    if (duration <= 0) duration = 500;

    CGPoint point = CGPointMake(x, y);
    __block BOOL ok = NO;
    __block NSString *err = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);

    [[IOSMCPHIDManager sharedInstance] longPressAtPoint:point duration:duration completion:^(BOOL success, NSString *error) {
        ok = success;
        err = error;
        dispatch_semaphore_signal(sem);
    }];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC));

    if (ok) {
        return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Long pressed at (%.1f, %.1f) for %.0fms", point.x, point.y, duration]];
    }
    return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Long press failed: %@", err ?: @"timeout"] isError:YES];
}

- (NSDictionary *)executeDoubleTap:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    double x = 0;
    double y = 0;
    double interval = 100;
    if (!MCPNumberFromArgs(args, @"x", 0, YES, &x, &paramError) ||
        !MCPNumberFromArgs(args, @"y", 0, YES, &y, &paramError) ||
        !MCPNumberFromArgs(args, @"interval", 100, NO, &interval, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    if (interval <= 0) interval = 100;

    CGPoint point = CGPointMake(x, y);
    __block BOOL ok = NO;
    __block NSString *err = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);

    [[IOSMCPHIDManager sharedInstance] doubleTapAtPoint:point interval:interval completion:^(BOOL success, NSString *error) {
        ok = success;
        err = error;
        dispatch_semaphore_signal(sem);
    }];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC));

    if (ok) {
        return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Double tapped at (%.1f, %.1f) with %.0fms interval", point.x, point.y, interval]];
    }
    return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Double tap failed: %@", err ?: @"timeout"] isError:YES];
}

- (NSDictionary *)executeDragAndDrop:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    double fromX = 0;
    double fromY = 0;
    double toX = 0;
    double toY = 0;
    double holdDuration = 500;
    double moveDuration = 300;
    double stepsValue = 20;
    NSArray<NSValue *> *points = nil;
    if (!MCPPointArrayFromArgs(args, @"points", &points, &paramError) ||
        !MCPNumberFromArgs(args, @"hold_duration", 500, NO, &holdDuration, &paramError) ||
        !MCPNumberFromArgs(args, @"move_duration", 300, NO, &moveDuration, &paramError) ||
        !MCPNumberFromArgs(args, @"steps", 20, NO, &stepsValue, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }

    if (!points) {
        if (!MCPNumberFromArgs(args, @"fromX", 0, YES, &fromX, &paramError) ||
            !MCPNumberFromArgs(args, @"fromY", 0, YES, &fromY, &paramError) ||
            !MCPNumberFromArgs(args, @"toX", 0, YES, &toX, &paramError) ||
            !MCPNumberFromArgs(args, @"toY", 0, YES, &toY, &paramError)) {
            return [self mcpError:reqId code:-32602 message:paramError];
        }
        points = @[
            [NSValue valueWithCGPoint:CGPointMake(fromX, fromY)],
            [NSValue valueWithCGPoint:CGPointMake(toX, toY)],
        ];
    }

    if (holdDuration <= 0) holdDuration = 500;
    if (moveDuration <= 0) moveDuration = 300;
    NSInteger steps = (NSInteger)stepsValue;
    if (steps <= 0) steps = 20;

    CGPoint from = [points.firstObject CGPointValue];
    CGPoint to = [points.lastObject CGPointValue];
    __block BOOL ok = NO;
    __block NSString *err = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);

    [[IOSMCPHIDManager sharedInstance] dragAlongPoints:points
                                          holdDuration:holdDuration
                                          moveDuration:moveDuration
                                                 steps:steps
                                            completion:^(BOOL success, NSString *error) {
        ok = success;
        err = error;
        dispatch_semaphore_signal(sem);
    }];
    NSTimeInterval timeoutSeconds = MAX(15.0, ((holdDuration + moveDuration) / 1000.0) + 5.0);
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(timeoutSeconds * NSEC_PER_SEC)));

    if (ok) {
        return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Dragged along %lu points from (%.1f, %.1f) to (%.1f, %.1f), hold %.0fms, move %.0fms", (unsigned long)points.count, from.x, from.y, to.x, to.y, holdDuration, moveDuration]];
    }
    return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Drag and drop failed: %@", err ?: @"timeout"] isError:YES];
}

#pragma mark - URL Execution

- (NSDictionary *)executeOpenURL:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    NSString *url = nil;
    if (!MCPStringFromArgs(args, @"url", YES, &url, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }

    NSString *err = nil;
    BOOL ok = [[AppManager sharedInstance] openURL:url error:&err];

    if (ok) {
        return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Opened URL: %@", url]];
    }
    return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Failed to open URL: %@", err ?: @"unknown"] isError:YES];
}

#pragma mark - Device Info Execution

- (NSDictionary *)executeGetDeviceInfo:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    BOOL debug = NO;
    if (!MCPBoolFromArgs(args, @"debug", NO, &debug, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }

    __block NSDictionary *info = nil;

    dispatch_block_t block = ^{
        NSMutableDictionary *result = [NSMutableDictionary dictionary];

        // Device model and name
        struct utsname systemInfo;
        uname(&systemInfo);
        result[@"machine"] = [NSString stringWithCString:systemInfo.machine encoding:NSUTF8StringEncoding] ?: @"unknown";
        result[@"deviceName"] = [[UIDevice currentDevice] name] ?: @"unknown";
        result[@"systemName"] = [[UIDevice currentDevice] systemName] ?: @"unknown";
        result[@"systemVersion"] = [[UIDevice currentDevice] systemVersion] ?: @"unknown";
        result[@"model"] = [[UIDevice currentDevice] model] ?: @"unknown";
        result[@"jailbreak"] = MCPJailbreakInfo(debug);

        // Battery
        [[UIDevice currentDevice] setBatteryMonitoringEnabled:YES];
        float batteryLevel = [[UIDevice currentDevice] batteryLevel];
        UIDeviceBatteryState batteryState = [[UIDevice currentDevice] batteryState];
        result[@"batteryLevel"] = batteryLevel >= 0 ? @(batteryLevel * 100) : @(-1);
        NSString *stateStr = @"unknown";
        switch (batteryState) {
            case UIDeviceBatteryStateUnplugged: stateStr = @"unplugged"; break;
            case UIDeviceBatteryStateCharging:  stateStr = @"charging"; break;
            case UIDeviceBatteryStateFull:      stateStr = @"full"; break;
            default: break;
        }
        result[@"batteryState"] = stateStr;

        // Storage
        struct statvfs stat;
        if (statvfs("/var", &stat) == 0) {
            unsigned long long freeBytes = (unsigned long long)stat.f_bavail * stat.f_frsize;
            unsigned long long totalBytes = (unsigned long long)stat.f_blocks * stat.f_frsize;
            result[@"storageFreeBytes"] = @(freeBytes);
            result[@"storageTotalBytes"] = @(totalBytes);
            result[@"storageFreeGB"] = @(freeBytes / (1024.0 * 1024.0 * 1024.0));
            result[@"storageTotalGB"] = @(totalBytes / (1024.0 * 1024.0 * 1024.0));
        }

        // Memory
        mach_port_t host = mach_host_self();
        vm_size_t pageSize;
        host_page_size(host, &pageSize);
        vm_statistics64_data_t vmStat;
        mach_msg_type_number_t count = HOST_VM_INFO64_COUNT;
        if (host_statistics64(host, HOST_VM_INFO64, (host_info64_t)&vmStat, &count) == KERN_SUCCESS) {
            unsigned long long freeMemory = (unsigned long long)vmStat.free_count * pageSize;
            unsigned long long totalMemory = [NSProcessInfo processInfo].physicalMemory;
            result[@"memoryFreeBytes"] = @(freeMemory);
            result[@"memoryTotalBytes"] = @(totalMemory);
            result[@"memoryFreeMB"] = @(freeMemory / (1024.0 * 1024.0));
            result[@"memoryTotalMB"] = @(totalMemory / (1024.0 * 1024.0));
        }
        mach_port_deallocate(mach_task_self(), host);

        // Screen
        UIScreen *screen = [UIScreen mainScreen];
        result[@"screenWidth"] = @(screen.bounds.size.width);
        result[@"screenHeight"] = @(screen.bounds.size.height);
        result[@"screenScale"] = @(screen.scale);

        // Uptime
        result[@"uptimeSeconds"] = @([NSProcessInfo processInfo].systemUptime);

        // Wi-Fi + Cellular + VPN Network Interfaces, Radio Telemetry & WAN Bridge Status
        result[@"network"] = IOSMCPNetworkInterfacesSummary();
        result[@"cellular"] = [[SystemCapabilitiesManager sharedInstance] cellularRadioSnapshotWithEgressProbe:NO];
        result[@"wanBridge"] = [self wanBridgeStatusSummary];
        result[@"publicTunnel"] = [[SystemCapabilitiesManager sharedInstance] publicTunnelStatus];
        result[@"rotationState"] = [[SystemCapabilitiesManager sharedInstance] latestRotationState];

        info = [result copy];
    };

    if ([NSThread isMainThread]) {
        block();
    } else {
        dispatch_sync(dispatch_get_main_queue(), block);
    }

    if (info) {
        return [self mcpSuccess:reqId structuredContent:info];
    }
    return [self mcpSuccess:reqId text:@"Failed to get device info" isError:YES];
}

#pragma mark - Shell Command Execution

- (NSDictionary *)executeRunCommand:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    NSString *command = nil;
    if (!MCPStringFromArgs(args, @"command", YES, &command, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }

    double timeoutSec = 10;
    if (!MCPNumberFromArgs(args, @"timeout", 10, NO, &timeoutSec, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    if (timeoutSec <= 0) timeoutSec = 10;
    if (timeoutSec > 30) timeoutSec = 30;

    NSString *shellPath = MCPResolvedJailbreakPath(@"/bin/sh");
    NSString *output = nil;
    NSString *runError = nil;
    int exitCode = -1;
    BOOL finished = MCPRunProcess(shellPath,
                                  @[@"-lc", command],
                                  MCPJailbreakEnvironment(),
                                  timeoutSec,
                                  512 * 1024,
                                  &output,
                                  &exitCode,
                                  &runError);

    // Internal server helper comment
    BOOL timedOut = !finished && [runError hasPrefix:@"Command timed out"];
    [MCPLogger log:@"run_command finished=%@ timedOut=%@ exitCode=%d timeoutSec=%d outputBytes=%lu",
     finished ? @"yes" : @"no",
     timedOut ? @"yes" : @"no",
     exitCode,
     (int)timeoutSec,
     (unsigned long)output.length];

    if (timedOut) {
        return [self mcpSuccess:reqId text:runError isError:YES];
    }

    NSMutableDictionary *resultDict = [@{
        @"exitCode": @(exitCode),
        @"output": output ?: @""
    } mutableCopy];
    if (runError.length > 0) {
        resultDict[@"error"] = runError;
    }
    if (!finished || exitCode != 0) {
        return [self mcpSuccess:reqId structuredContent:resultDict isError:YES];
    }
    return [self mcpSuccess:reqId structuredContent:resultDict];
}

#pragma mark - Brightness Execution

typedef float (*MCPBKSDisplayBrightnessGetCurrentFunc)(void);
typedef void (*MCPBKSDisplayBrightnessSetFunc)(float brightness, Boolean commit);

static void MCPLoadBackBoardBrightnessSymbols(MCPBKSDisplayBrightnessGetCurrentFunc *outGet,
                                              MCPBKSDisplayBrightnessSetFunc *outSet) {
    static dispatch_once_t onceToken;
    static MCPBKSDisplayBrightnessGetCurrentFunc getFunc = NULL;
    static MCPBKSDisplayBrightnessSetFunc setFunc = NULL;
    dispatch_once(&onceToken, ^{
        void *handle = dlopen("/System/Library/PrivateFrameworks/BackBoardServices.framework/BackBoardServices", RTLD_LAZY);
        if (!handle) {
            handle = RTLD_DEFAULT;
        }
        getFunc = (MCPBKSDisplayBrightnessGetCurrentFunc)dlsym(handle, "BKSDisplayBrightnessGetCurrent");
        if (!getFunc) {
            getFunc = (MCPBKSDisplayBrightnessGetCurrentFunc)dlsym(handle, "PSBKSDisplayBrightnessGetCurrent");
        }
        setFunc = (MCPBKSDisplayBrightnessSetFunc)dlsym(handle, "BKSDisplayBrightnessSet");
        if (!setFunc) {
            setFunc = (MCPBKSDisplayBrightnessSetFunc)dlsym(handle, "PSBKSDisplayBrightnessSet");
        }
    });
    if (outGet) *outGet = getFunc;
    if (outSet) *outSet = setFunc;
}

static BOOL MCPGetSystemBrightness(CGFloat *outBrightness) {
    MCPBKSDisplayBrightnessGetCurrentFunc getFunc = NULL;
    MCPLoadBackBoardBrightnessSymbols(&getFunc, NULL);
    if (getFunc) {
        float value = getFunc();
        if (isfinite(value) && value >= 0.0f && value <= 1.0f) {
            if (outBrightness) *outBrightness = (CGFloat)value;
            return YES;
        }
    }
    return NO;
}

static BOOL MCPSetSystemBrightness(CGFloat brightness) {
    MCPBKSDisplayBrightnessSetFunc setFunc = NULL;
    MCPLoadBackBoardBrightnessSymbols(NULL, &setFunc);
    if (setFunc) {
        setFunc((float)brightness, true);
        return YES;
    }
    return NO;
}

- (NSDictionary *)executeGetBrightness:(id)reqId {
    __block CGFloat brightness = 0;

    dispatch_block_t block = ^{
        if (!MCPGetSystemBrightness(&brightness)) {
            brightness = [UIScreen mainScreen].brightness;
        }
    };

    if ([NSThread isMainThread]) {
        block();
    } else {
        dispatch_sync(dispatch_get_main_queue(), block);
    }

    NSDictionary *result = @{@"brightness": @(brightness)};
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeSetBrightness:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    double level = 0;
    if (!MCPNumberFromArgs(args, @"level", 0, YES, &level, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    if (level < 0.0) level = 0.0;
    if (level > 1.0) level = 1.0;

    __block BOOL ok = NO;
    dispatch_block_t block = ^{
        ok = MCPSetSystemBrightness((CGFloat)level);
        [UIScreen mainScreen].brightness = (CGFloat)level;
        ok = YES;
    };

    if ([NSThread isMainThread]) {
        block();
    } else {
        dispatch_sync(dispatch_get_main_queue(), block);
    }

    if (ok) {
        return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Brightness set to %.2f", level]];
    }
    return [self mcpSuccess:reqId text:@"Failed to set brightness" isError:YES];
}

#pragma mark - Volume Execution

- (NSDictionary *)executeGetVolume:(id)reqId {
    __block float volume = -1;
    __block NSString *errMsg = nil;

    dispatch_block_t block = ^{
        Class AVSCClass = objc_getClass("AVSystemController");
        if (!AVSCClass) {
            errMsg = @"AVSystemController not available";
            return;
        }

        id controller = [AVSCClass performSelector:@selector(sharedAVSystemController)];
        if (!controller) {
            errMsg = @"Failed to get AVSystemController instance";
            return;
        }

        SEL getSel = @selector(getVolume:forCategory:);
        if (![controller respondsToSelector:getSel]) {
            errMsg = @"getVolume:forCategory: not available";
            return;
        }

        float vol = 0;
        float *volPtr = &vol;
        NSString *category = @"Audio/Video";
        NSMethodSignature *sig = [controller methodSignatureForSelector:getSel];
        NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
        inv.target = controller;
        inv.selector = getSel;
        [inv setArgument:&volPtr atIndex:2];
        [inv setArgument:&category atIndex:3];
        [inv invoke];

        volume = vol;
    };

    if ([NSThread isMainThread]) {
        block();
    } else {
        dispatch_sync(dispatch_get_main_queue(), block);
    }

    if (volume >= 0) {
        NSDictionary *result = @{@"volume": @(volume)};
        return [self mcpSuccess:reqId structuredContent:result];
    }
    return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Failed to get volume: %@", errMsg ?: @"unknown"] isError:YES];
}

- (NSDictionary *)executeSetVolume:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    double level = 0;
    if (!MCPNumberFromArgs(args, @"level", 0, YES, &level, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    if (level < 0.0) level = 0.0;
    if (level > 1.0) level = 1.0;

    __block BOOL ok = NO;
    __block NSString *errMsg = nil;

    dispatch_block_t block = ^{
        Class AVSCClass = objc_getClass("AVSystemController");
        if (!AVSCClass) {
            errMsg = @"AVSystemController not available";
            return;
        }

        id controller = [AVSCClass performSelector:@selector(sharedAVSystemController)];
        if (!controller) {
            errMsg = @"Failed to get AVSystemController instance";
            return;
        }

        SEL setSel = @selector(setVolumeTo:forCategory:);
        if (![controller respondsToSelector:setSel]) {
            errMsg = @"setVolumeTo:forCategory: not available";
            return;
        }

        float vol = (float)level;
        NSString *category = @"Audio/Video";
        NSMethodSignature *sig = [controller methodSignatureForSelector:setSel];
        NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
        inv.target = controller;
        inv.selector = setSel;
        [inv setArgument:&vol atIndex:2];
        [inv setArgument:&category atIndex:3];
        [inv invoke];

        BOOL result = NO;
        if (strcmp(sig.methodReturnType, @encode(BOOL)) == 0) {
            [inv getReturnValue:&result];
        } else {
            result = YES;
        }
        ok = result;
        if (!ok) errMsg = @"setVolumeTo returned NO";
    };

    if ([NSThread isMainThread]) {
        block();
    } else {
        dispatch_sync(dispatch_get_main_queue(), block);
    }

    if (ok) {
        return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Volume set to %.2f", level]];
    }
    return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Failed to set volume: %@", errMsg ?: @"unknown"] isError:YES];
}

#pragma mark - App Install/Uninstall Execution

- (NSDictionary *)executeInstallApp:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    NSString *path = nil;
    if (!MCPStringFromArgs(args, @"path", YES, &path, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }

    if (![[NSFileManager defaultManager] fileExistsAtPath:path]) {
        return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"File not found: %@", path] isError:YES];
    }

    NSString *err = nil;
    BOOL ok = [[AppManager sharedInstance] installApp:path error:&err];

    if (ok) {
        NSString *extension = path.pathExtension.lowercaseString ?: @"";
        NSString *packageKind = [extension isEqualToString:@"deb"] ? @"DEB package" : @"app package";
        return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Installed %@ from %@", packageKind, path]];
    }
    return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Install failed: %@", err ?: @"unknown"] isError:YES];
}

- (NSDictionary *)executeUninstallApp:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    NSString *bundleId = nil;
    NSString *packageId = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", NO, &bundleId, &paramError) ||
        !MCPStringFromArgs(args, @"package_id", NO, &packageId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }

    if (bundleId.length > 0 && packageId.length > 0) {
        return [self mcpError:reqId code:-32602 message:@"Provide either bundle_id or package_id, not both"];
    }

    NSString *identifier = packageId.length > 0 ? packageId : bundleId;
    if (!identifier.length) {
        return [self mcpError:reqId code:-32602 message:@"Missing required parameter: bundle_id or package_id"];
    }

    NSString *err = nil;
    BOOL ok = [[AppManager sharedInstance] uninstallApp:identifier error:&err];

    if (ok) {
        NSString *targetKind = packageId.length > 0 ? @"DEB package" : @"app/package";
        return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Uninstalled %@ %@", targetKind, identifier]];
    }
    return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Uninstall failed: %@", err ?: @"unknown"] isError:YES];
}

#pragma mark - Reverse-engineering Tool Execution

// Serialize structured results into pretty JSON text for older MCP clients.
- (NSString *)jsonTextForObject:(id)object {
    if (!object || ![NSJSONSerialization isValidJSONObject:object]) {
        return @"{}";
    }
    NSData *jsonData = [NSJSONSerialization dataWithJSONObject:object
                                                       options:NSJSONWritingPrettyPrinted
                                                         error:nil];
    NSString *text = jsonData ? [[NSString alloc] initWithData:jsonData encoding:NSUTF8StringEncoding] : nil;
    return text ?: @"{}";
}

// Serialize a dictionary result into pretty JSON text for the MCP text payload.
- (NSString *)jsonTextForDictionary:(NSDictionary *)dict {
    return [self jsonTextForObject:dict ?: @{}];
}

- (NSDictionary *)executeGetAppInfo:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    NSString *bundleId = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }

    NSString *err = nil;
    NSDictionary *info = [[AppManager sharedInstance] appInfoForBundleId:bundleId error:&err];
    if (!info) {
        return [self mcpSuccess:reqId text:(err ?: @"Failed to read app info") isError:YES];
    }
    return [self mcpSuccess:reqId structuredContent:info];
}
static BOOL MCPParseMemoryAddress(NSString *text, uint64_t *address) {
    if (!text.length || [text hasPrefix:@"-"] || [text hasPrefix:@"+"] || [text rangeOfCharacterFromSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]].location != NSNotFound) return NO;
    const char *s = text.UTF8String;
    if (!s || !*s) return NO;
    char *end = NULL;
    errno = 0;
    unsigned long long value = strtoull(s, &end, 0);
    if (errno || !end || *end != '\0') return NO;
    *address = (uint64_t)value;
    return YES;
}

- (NSDictionary *)executeMemory:(id)reqId args:(NSDictionary *)args operation:(NSString *)operation {
    NSString *paramError = nil;
    double pidValue = 0;
    NSString *bundleId = nil;
    if (!MCPNumberFromArgs(args, @"pid", 0, NO, &pidValue, &paramError) ||
        !MCPStringFromArgs(args, @"bundle_id", NO, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    if (pidValue <= 0 && bundleId.length > 0) {
        pid_t resolvedPid = [bundleId isEqualToString:@"com.apple.springboard"]
            ? getpid()
            : [[AppManager sharedInstance] pidForBundleId:bundleId];
        if (resolvedPid <= 0) {
            return [self mcpSuccess:reqId text:[NSString stringWithFormat:@"Process for bundle_id '%@' is not running", bundleId] isError:YES];
        }
        pidValue = (double)resolvedPid;
    }
    if (pidValue <= 0 || pidValue > INT32_MAX || floor(pidValue) != pidValue) {
        return [self mcpError:reqId code:-32602 message:@"Missing or invalid pid (provide a positive integer pid or running bundle_id)"];
    }

    pid_t targetPid = (pid_t)pidValue;
    NSString *pidText = [NSString stringWithFormat:@"%d", (int)pidValue];
    NSMutableArray<NSString *> *helperArgs = [NSMutableArray array];

    if ([operation isEqualToString:@"list_memory_regions"]) {
        double limit = 256;
        if (!MCPNumberFromArgs(args, @"limit", 256, NO, &limit, &paramError)) {
            return [self mcpError:reqId code:-32602 message:paramError];
        }
        if (limit < 1) limit = 1;
        if (limit > 4096) limit = 4096;
        if (targetPid == getpid()) {
            NSString *inErr = nil;
            NSDictionary *inRes = [[MemoryManager sharedInstance] listRegionsPID:targetPid limit:(NSUInteger)limit error:&inErr];
            if (inRes) return [self mcpSuccess:reqId structuredContent:inRes];
        }
        [helperArgs addObjectsFromArray:@[@"regions", pidText, [NSString stringWithFormat:@"%lu", (unsigned long)limit]]];
    } else if ([operation isEqualToString:@"read_memory"]) {
        NSString *addressText = nil;
        double length = 0;
        uint64_t address = 0;
        if (!MCPStringFromArgs(args, @"address", YES, &addressText, &paramError) ||
            !MCPNumberFromArgs(args, @"length", 0, YES, &length, &paramError)) {
            return [self mcpError:reqId code:-32602 message:paramError];
        }
        if (!MCPParseMemoryAddress(addressText, &address) || length <= 0 || length > 1048576 || floor(length) != length) {
            return [self mcpError:reqId code:-32602 message:@"Invalid address or length (1..1048576)"];
        }
        if (targetPid == getpid()) {
            NSString *inErr = nil;
            NSDictionary *inRes = [[MemoryManager sharedInstance] readPID:targetPid address:address length:(NSUInteger)length error:&inErr];
            if (inRes) return [self mcpSuccess:reqId structuredContent:inRes];
        }
        [helperArgs addObjectsFromArray:@[@"read", pidText, addressText, [NSString stringWithFormat:@"%lu", (unsigned long)length]]];
    } else if ([operation isEqualToString:@"write_memory"]) {
        NSString *addressText = nil;
        NSString *encoded = nil;
        uint64_t address = 0;
        if (!MCPStringFromArgs(args, @"address", YES, &addressText, &paramError) ||
            !MCPStringFromArgs(args, @"data", YES, &encoded, &paramError)) {
            return [self mcpError:reqId code:-32602 message:paramError];
        }
        if (!MCPParseMemoryAddress(addressText, &address)) {
            return [self mcpError:reqId code:-32602 message:@"Invalid address"];
        }
        NSData *data = [[NSData alloc] initWithBase64EncodedString:encoded options:0];
        if (!data || !data.length || data.length > 65536) {
            return [self mcpError:reqId code:-32602 message:@"Invalid base64 data or payload exceeds 65536 bytes"];
        }
        if (targetPid == getpid()) {
            NSString *inErr = nil;
            NSDictionary *inRes = [[MemoryManager sharedInstance] writePID:targetPid address:address data:data error:&inErr];
            if (inRes) return [self mcpSuccess:reqId structuredContent:inRes];
        }
        [helperArgs addObjectsFromArray:@[@"write", pidText, addressText, encoded]];
    } else {
        NSString *addressText = [args[@"address"] ?: (args[@"start"] ?: args[@"start_address"]) isKindOfClass:[NSString class]]
            ? (args[@"address"] ?: (args[@"start"] ?: args[@"start_address"])) : nil;
        if (!addressText && [args[@"address"] ?: (args[@"start"] ?: args[@"start_address"]) respondsToSelector:@selector(unsignedLongLongValue)]) {
            addressText = [NSString stringWithFormat:@"0x%llx", [args[@"address"] ?: (args[@"start"] ?: args[@"start_address"]) unsignedLongLongValue]];
        }
        NSString *endText = [args[@"end"] ?: args[@"end_address"] isKindOfClass:[NSString class]]
            ? (args[@"end"] ?: args[@"end_address"]) : nil;
        if (!endText && [args[@"end"] ?: args[@"end_address"] respondsToSelector:@selector(unsignedLongLongValue)]) {
            endText = [NSString stringWithFormat:@"0x%llx", [args[@"end"] ?: args[@"end_address"] unsignedLongLongValue]];
        }
        NSString *encoded = [args[@"data"] ?: (args[@"data_base64"] ?: args[@"base64"]) isKindOfClass:[NSString class]]
            ? (args[@"data"] ?: (args[@"data_base64"] ?: args[@"base64"])) : nil;
        NSString *plainText = [args[@"text"] ?: args[@"pattern"] isKindOfClass:[NSString class]]
            ? (args[@"text"] ?: args[@"pattern"]) : nil;
        if (!addressText.length) addressText = @"0x0";
        if (!endText.length) endText = @"0x7fffffffffff";
        uint64_t address = 0, end = 0;
        if (!MCPParseMemoryAddress(addressText, &address) || !MCPParseMemoryAddress(endText, &end)) {
            return [self mcpError:reqId code:-32602 message:@"Invalid address or end address"];
        }
        if (!encoded.length && plainText.length > 0) {
            encoded = [[plainText dataUsingEncoding:NSUTF8StringEncoding] base64EncodedStringWithOptions:0];
        }
        if (!encoded.length) {
            return [self mcpError:reqId code:-32602 message:@"Missing required parameter: data (base64) or text"];
        }
        NSData *data = [[NSData alloc] initWithBase64EncodedString:encoded options:0];
        if (!data || !data.length || data.length > 65536) {
            return [self mcpError:reqId code:-32602 message:@"Invalid base64 data or payload exceeds 65536 bytes"];
        }
        if (targetPid == getpid()) {
            NSString *inErr = nil;
            NSDictionary *inRes = [[MemoryManager sharedInstance] searchPID:targetPid data:data start:address end:end error:&inErr];
            if (inRes) return [self mcpSuccess:reqId structuredContent:inRes];
        }
        [helperArgs addObjectsFromArray:@[@"search", pidText, addressText, endText, encoded]];
    }

    NSString *output = nil;
    NSString *err = nil;
    int exitCode = -1;
    BOOL launched = MCPRunRootProcess(@"/usr/libexec/ios-mcp/mcp-memory",
                                      helperArgs,
                                      30.0,
                                      4 * 1024 * 1024,
                                      &output,
                                      &exitCode,
                                      &err);
    if (!launched) {
        NSString *helperPath = MCPResolvedJailbreakPath(@"/usr/libexec/ios-mcp/mcp-memory");
        launched = MCPRunProcess(helperPath, helperArgs, MCPJailbreakEnvironment(), 30.0, 4 * 1024 * 1024, &output, &exitCode, &err);
    }
    if (!launched) return [self mcpSuccess:reqId text:(err ?: @"Memory helper could not be launched") isError:YES];
    NSData *responseData = [output dataUsingEncoding:NSUTF8StringEncoding];
    id response = responseData ? [NSJSONSerialization JSONObjectWithData:responseData options:0 error:NULL] : nil;
    if (![response isKindOfClass:[NSDictionary class]]) return [self mcpSuccess:reqId text:@"Memory helper returned invalid JSON" isError:YES];
    if (exitCode != 0 || ![response[@"ok"] boolValue]) return [self mcpSuccess:reqId text:([response[@"error"] isKindOfClass:[NSString class]] ? response[@"error"] : @"Memory helper failed") isError:YES];
    NSDictionary *result = [response[@"result"] isKindOfClass:[NSDictionary class]] ? response[@"result"] : nil;
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"Memory operation failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeDumpEntitlements:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[EntitlementManager sharedInstance] dumpEntitlementsForBundleId:bundleId error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"Failed to dump entitlements") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executePatchEntitlements:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    id patchObj = args[@"plist_patch"] ?: args[@"patch"];
    if (![patchObj isKindOfClass:[NSDictionary class]]) {
        return [self mcpError:reqId code:-32602 message:@"Missing or invalid parameter: plist_patch (expected dictionary)"];
    }
    NSString *err = nil;
    NSDictionary *result = [[EntitlementManager sharedInstance] patchEntitlementsForBundleId:bundleId
                                                                                       patch:(NSDictionary *)patchObj
                                                                                       error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"Failed to patch entitlements") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeInjectDylib:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *dylibPath = nil, *destName = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError) ||
        !MCPStringFromArgs(args, @"dylib_path", YES, &dylibPath, &paramError) ||
        !MCPStringFromArgs(args, @"dest_name", NO, &destName, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[DylibInjectManager sharedInstance] injectDylibForBundleId:bundleId
                                                                             dylibPath:dylibPath
                                                                              destName:destName
                                                                                 error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"Failed to inject dylib") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeRemoveDylib:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *dylibName = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError) ||
        !MCPStringFromArgs(args, @"dylib_name", NO, &dylibName, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    BOOL defaultRestore = (dylibName.length == 0);
    BOOL restoreOriginal = defaultRestore;
    BOOL deleteStaged = YES;
    if (!MCPBoolFromArgs(args, @"restore_original", defaultRestore, &restoreOriginal, &paramError) ||
        !MCPBoolFromArgs(args, @"delete_staged", YES, &deleteStaged, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[DylibInjectManager sharedInstance] removeDylibForBundleId:bundleId
                                                                             dylibName:dylibName
                                                                       restoreOriginal:restoreOriginal
                                                                          deleteStaged:deleteStaged
                                                                                 error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"Failed to remove dylib") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeInspectMachO:(id)reqId args:(NSDictionary *)args {
    NSString *path = nil, *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"path", NO, &path, &paramError) ||
        !MCPStringFromArgs(args, @"bundle_id", NO, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    if (!path.length && bundleId.length > 0) {
        NSString *appErr = nil;
        NSDictionary *info = [[AppManager sharedInstance] appInfoForBundleId:bundleId error:&appErr];
        path = [info[@"executable_path"] isKindOfClass:[NSString class]] ? info[@"executable_path"] : nil;
        if (!path.length) {
            return [self mcpSuccess:reqId text:(appErr ?: @"Could not locate executable_path for bundle_id") isError:YES];
        }
    }
    if (!path.length) {
        return [self mcpError:reqId code:-32602 message:@"Missing required parameter: path or bundle_id"];
    }
    NSString *err = nil;
    NSDictionary *result = [[DylibInjectManager sharedInstance] inspectMachOAtPath:path error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"Failed to inspect Mach-O") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeDumpClasses:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *filter = nil, *paramError = nil;
    double limit = 500;
    BOOL includeSystem = NO;
    BOOL autoLaunch = YES;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError) ||
        !MCPStringFromArgs(args, @"filter", NO, &filter, &paramError) ||
        !MCPNumberFromArgs(args, @"limit", 500, NO, &limit, &paramError) ||
        !MCPBoolFromArgs(args, @"include_system", NO, &includeSystem, &paramError) ||
        !MCPBoolFromArgs(args, @"auto_launch", YES, &autoLaunch, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    if (limit < 1) limit = 1;
    if (limit > 5000) limit = 5000;
    NSString *err = nil;
    NSDictionary *result = [[ClassDumpManager sharedInstance] dumpClassesForBundleId:bundleId
                                                                              filter:filter
                                                                               limit:(NSUInteger)limit
                                                                       includeSystem:includeSystem
                                                                          autoLaunch:autoLaunch
                                                                               error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"Failed to dump Objective-C classes") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeKeychainOperation:(id)reqId args:(NSDictionary *)args action:(NSString *)action {
    NSString *err = nil;
    NSDictionary *result = nil;
    if ([action isEqualToString:@"get"]) {
        result = [[KeychainManager sharedInstance] getKeychainItemsWithArgs:args error:&err];
    } else if ([action isEqualToString:@"set"]) {
        result = [[KeychainManager sharedInstance] setKeychainItemWithArgs:args error:&err];
    } else if ([action isEqualToString:@"delete"]) {
        result = [[KeychainManager sharedInstance] deleteKeychainItemWithArgs:args error:&err];
    } else {
        return [self mcpError:reqId code:-32602 message:@"Unknown keychain action"];
    }
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"Keychain operation failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeSSLKillSwitch:(id)reqId args:(NSDictionary *)args enable:(BOOL)enable {
    NSString *bundleId = nil, *paramError = nil;
    BOOL relaunch = enable ? YES : NO;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError) ||
        !MCPBoolFromArgs(args, @"relaunch", relaunch, &relaunch, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = enable
        ? [[SSLKillSwitchManager sharedInstance] bypassPinningForBundleId:bundleId relaunch:relaunch error:&err]
        : [[SSLKillSwitchManager sharedInstance] restorePinningForBundleId:bundleId relaunch:relaunch error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"SSL Kill Switch operation failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeSymbolicateCrash:(id)reqId args:(NSDictionary *)args {
    NSString *logPath = nil, *altPath = nil, *paramError = nil;
    BOOL allThreads = NO;
    double maxFrames = 64;
    if (!MCPStringFromArgs(args, @"log_path", NO, &logPath, &paramError) ||
        !MCPStringFromArgs(args, @"path", NO, &altPath, &paramError) ||
        !MCPBoolFromArgs(args, @"all_threads", NO, &allThreads, &paramError) ||
        !MCPNumberFromArgs(args, @"max_frames", 64, NO, &maxFrames, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    if (!logPath.length) logPath = altPath;
    if (!logPath.length) {
        return [self mcpError:reqId code:-32602 message:@"Missing required parameter: log_path"];
    }
    if (maxFrames < 1) maxFrames = 1;
    if (maxFrames > 256) maxFrames = 256;
    NSString *err = nil;
    NSDictionary *result = [[CrashSymbolicateManager sharedInstance] symbolicateCrashAtPath:logPath
                                                                                 allThreads:allThreads
                                                                                  maxFrames:(NSUInteger)maxFrames
                                                                                      error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"Crash symbolication failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeStartCapture:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    BOOL clearExisting = YES;
    BOOL relaunch = YES;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError) ||
        !MCPBoolFromArgs(args, @"clear_existing", YES, &clearExisting, &paramError) ||
        !MCPBoolFromArgs(args, @"relaunch", YES, &relaunch, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[NetworkCaptureManager sharedInstance] startCaptureForBundleId:bundleId
                                                                             clearExisting:clearExisting
                                                                                  relaunch:relaunch
                                                                                     error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"Failed to start network capture") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeStopCapture:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    BOOL clearLogs = NO;
    BOOL relaunch = NO;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError) ||
        !MCPBoolFromArgs(args, @"clear_logs", NO, &clearLogs, &paramError) ||
        !MCPBoolFromArgs(args, @"relaunch", NO, &relaunch, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[NetworkCaptureManager sharedInstance] stopCaptureForBundleId:bundleId
                                                                                clearLogs:clearLogs
                                                                                 relaunch:relaunch
                                                                                    error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"Failed to stop network capture") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeGetCapturedRequests:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *urlFilter = nil, *paramError = nil;
    double limit = 100;
    BOOL clear = NO;
    BOOL redact = IOSMCPRedactSensitiveEnabled();
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError) ||
        !MCPStringFromArgs(args, @"url_filter", NO, &urlFilter, &paramError) ||
        !MCPNumberFromArgs(args, @"limit", 100, NO, &limit, &paramError) ||
        !MCPBoolFromArgs(args, @"clear", NO, &clear, &paramError) ||
        !MCPBoolFromArgs(args, @"redact", redact, &redact, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    if (limit < 1) limit = 1;
    if (limit > 1000) limit = 1000;
    NSString *err = nil;
    NSDictionary *result = [[NetworkCaptureManager sharedInstance] getCapturedRequestsForBundleId:bundleId
                                                                                            limit:(NSUInteger)limit
                                                                                        urlFilter:urlFilter
                                                                                            clear:clear
                                                                                           redact:redact
                                                                                            error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"Failed to read captured requests") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeNetClear:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[NetworkCaptureManager sharedInstance] clearCaptureForBundleId:bundleId error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"net_clear failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeNetStatus:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[NetworkCaptureManager sharedInstance] netStatusForBundleId:bundleId error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"net_status failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeDumpIL2CPP:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *imageFilter = nil, *typeFilter = nil, *paramError = nil;
    double maxTypes = 500;
    double maxStringLiterals = 300;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError) ||
        !MCPStringFromArgs(args, @"image_filter", NO, &imageFilter, &paramError) ||
        !MCPStringFromArgs(args, @"type_filter", NO, &typeFilter, &paramError) ||
        !MCPNumberFromArgs(args, @"max_types", 500, NO, &maxTypes, &paramError) ||
        !MCPNumberFromArgs(args, @"max_string_literals", 300, NO, &maxStringLiterals, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    if (maxTypes < 1) maxTypes = 1;
    if (maxTypes > 5000) maxTypes = 5000;
    if (maxStringLiterals < 0) maxStringLiterals = 0;
    if (maxStringLiterals > 5000) maxStringLiterals = 5000;
    NSString *err = nil;
    NSDictionary *result = [[IL2CPPManager sharedInstance] dumpIL2CPPForBundleId:bundleId
                                                                     imageFilter:imageFilter
                                                                      typeFilter:typeFilter
                                                                        maxTypes:(NSUInteger)maxTypes
                                                               maxStringLiterals:(NSUInteger)maxStringLiterals
                                                                           error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"Failed to dump IL2CPP metadata") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeQuerySQLite:(id)reqId args:(NSDictionary *)args {
    NSString *path = nil, *sql = nil, *paramError = nil;
    double limit = 200;
    if (!MCPStringFromArgs(args, @"path", YES, &path, &paramError) ||
        !MCPStringFromArgs(args, @"sql", NO, &sql, &paramError) ||
        !MCPNumberFromArgs(args, @"limit", 200, NO, &limit, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    if (limit < 1) limit = 1;
    if (limit > 2000) limit = 2000;
    NSString *err = nil;
    NSDictionary *result = [[SQLiteQueryManager sharedInstance] queryDatabaseAtPath:path
                                                                                sql:sql
                                                                              limit:(NSUInteger)limit
                                                                              error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"SQLite query failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeInjectFridaGadget:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *scriptPath = nil, *paramError = nil;
    BOOL launch = YES;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError) ||
        !MCPStringFromArgs(args, @"script_path", NO, &scriptPath, &paramError) ||
        !MCPBoolFromArgs(args, @"launch", YES, &launch, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSDictionary *stealthConfig = [args[@"stealth_config"] isKindOfClass:[NSDictionary class]] ? args[@"stealth_config"] : nil;
    NSString *err = nil;
    NSDictionary *result = [[FridaManager sharedInstance] injectFridaGadgetForBundleId:bundleId
                                                                            scriptPath:scriptPath
                                                                         stealthConfig:stealthConfig
                                                                                launch:launch
                                                                                 error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"Failed to inject Frida Gadget") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeRemoveFridaGadget:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[FridaManager sharedInstance] removeFridaGadgetForBundleId:bundleId error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"Failed to remove Frida Gadget") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeFridaRPCCall:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *jsExpr = nil, *rpcMethod = nil, *paramError = nil;
    double timeoutMs = 10000;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError) ||
        !MCPStringFromArgs(args, @"js_expr", NO, &jsExpr, &paramError) ||
        !MCPStringFromArgs(args, @"rpc_method", NO, &rpcMethod, &paramError) ||
        !MCPNumberFromArgs(args, @"timeout_ms", 10000, NO, &timeoutMs, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    if (!jsExpr.length && !rpcMethod.length) {
        return [self mcpError:reqId code:-32602 message:@"Provide js_expr or rpc_method"];
    }
    NSArray *rpcArgs = [args[@"rpc_args"] isKindOfClass:[NSArray class]] ? args[@"rpc_args"] : nil;
    if (timeoutMs < 500) timeoutMs = 500;
    if (timeoutMs > 60000) timeoutMs = 60000;
    NSString *err = nil;
    NSDictionary *result = [[FridaManager sharedInstance] rpcCallForBundleId:bundleId
                                                                      jsExpr:jsExpr
                                                                   rpcMethod:rpcMethod
                                                                     rpcArgs:rpcArgs
                                                                   timeoutMs:(NSInteger)timeoutMs
                                                                       error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"Frida RPC call failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeScrubGadgetBinary:(id)reqId args:(NSDictionary *)args {
    NSString *dylibPath = nil, *outputPath = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"dylib_path", NO, &dylibPath, &paramError) ||
        !MCPStringFromArgs(args, @"output_path", NO, &outputPath, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSNumber *seedNumber = nil;
    id rawSeed = args[@"seed"];
    if ([rawSeed isKindOfClass:[NSNumber class]]) {
        seedNumber = (NSNumber *)rawSeed;
    } else if ([rawSeed isKindOfClass:[NSString class]] && [(NSString *)rawSeed length] > 0) {
        uint64_t parsedSeed = 0;
        if (!MCPParseMemoryAddress((NSString *)rawSeed, &parsedSeed)) {
            return [self mcpError:reqId code:-32602 message:@"Invalid seed: expected 64-bit integer or hex string"];
        }
        seedNumber = @(parsedSeed);
    }
    NSString *err = nil;
    NSDictionary *result = [[FridaManager sharedInstance] scrubGadgetBinaryAtPath:dylibPath
                                                                       outputPath:outputPath
                                                                             seed:seedNumber
                                                                            error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"Failed to scrub Gadget binary") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeConfigureFridaStealth:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSDictionary *options = [args[@"options"] isKindOfClass:[NSDictionary class]] ? args[@"options"] : args;
    NSString *err = nil;
    NSDictionary *result = [[FridaManager sharedInstance] configureStealthForBundleId:bundleId
                                                                              options:options
                                                                                error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"Failed to configure Frida stealth") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeGetFridaStealthStatus:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[FridaManager sharedInstance] stealthStatusForBundleId:bundleId error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"Failed to read Frida stealth status") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeFridaAntiDetectionProbe:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[FridaManager sharedInstance] antiDetectionProbeForBundleId:bundleId error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"Frida anti-detection probe failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeFridaListModules:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *filter = nil, *paramError = nil;
    double limit = 200;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError) ||
        !MCPStringFromArgs(args, @"filter", NO, &filter, &paramError) ||
        !MCPNumberFromArgs(args, @"limit", 200, NO, &limit, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    if (limit < 1) limit = 1;
    if (limit > 2000) limit = 2000;
    NSString *err = nil;
    NSDictionary *result = [[FridaManager sharedInstance] listModulesForBundleId:bundleId
                                                                          filter:filter
                                                                           limit:(NSUInteger)limit
                                                                           error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"frida_list_modules failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeFridaHookObjC:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[FridaManager sharedInstance] hookObjCForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"frida_hook_objc failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeEngineTool:(NSString *)toolName reqId:(id)reqId args:(NSDictionary *)args {
    if ([toolName isEqualToString:@"engine_decode_protobuf"]) {
        NSString *err = nil;
        NSDictionary *result = [[NetworkCaptureManager sharedInstance] decodeProtobufWithArgs:args error:&err];
        if (!result) return [self mcpSuccess:reqId text:(err ?: @"engine_decode_protobuf failed") isError:YES];
        return [self mcpSuccess:reqId structuredContent:result];
    }
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = nil;

    if ([toolName isEqualToString:@"engine_inject"]) {
        BOOL launch = args[@"launch"] ? [args[@"launch"] boolValue] : YES;
        NSDictionary *stealth = [args[@"stealth_config"] isKindOfClass:[NSDictionary class]] ? args[@"stealth_config"] : nil;
        result = [[MCPEngineManager sharedInstance] injectEngineForBundleId:bundleId stealthConfig:stealth launch:launch error:&err];
    } else if ([toolName isEqualToString:@"engine_remove"]) {
        result = [[MCPEngineManager sharedInstance] removeEngineForBundleId:bundleId error:&err];
    } else if ([toolName isEqualToString:@"engine_prepare_native_hook"]) {
        result = [[MCPEngineManager sharedInstance] prepareNativeHookForBundleId:bundleId args:args error:&err];
    } else if ([toolName isEqualToString:@"engine_hook_native"]) {
        result = [[MCPEngineManager sharedInstance] hookNativeForBundleId:bundleId args:args error:&err];
    } else if ([toolName isEqualToString:@"engine_unhook"]) {
        result = [[MCPEngineManager sharedInstance] unhookForBundleId:bundleId key:args[@"hook_key"] error:&err];
    } else if ([toolName isEqualToString:@"engine_start_capture"]) {
        result = [[MCPEngineManager sharedInstance] startCaptureForBundleId:bundleId args:args error:&err];
    } else if ([toolName isEqualToString:@"engine_get_requests"]) {
        result = [[MCPEngineManager sharedInstance] getCapturedRequestsForBundleId:bundleId args:args error:&err];
    } else if ([toolName isEqualToString:@"engine_stop_capture"]) {
        result = [[MCPEngineManager sharedInstance] stopCaptureForBundleId:bundleId args:args error:&err];
    } else if ([toolName isEqualToString:@"engine_trace_crypto"]) {
        result = [[MCPEngineManager sharedInstance] traceCryptoForBundleId:bundleId args:args error:&err];
    } else if ([toolName isEqualToString:@"engine_get_crypto_events"]) {
        result = [[MCPEngineManager sharedInstance] getCryptoEventsForBundleId:bundleId args:args error:&err];
    } else if ([toolName isEqualToString:@"engine_stop_crypto"]) {
        result = [[MCPEngineManager sharedInstance] stopCryptoForBundleId:bundleId args:args error:&err];
    } else if ([toolName isEqualToString:@"engine_hook_quic_http3"]) {
        result = [[MCPEngineManager sharedInstance] hookQuicHttp3ForBundleId:bundleId args:args error:&err];
    } else if ([toolName isEqualToString:@"engine_decode_protobuf"]) {
        result = [[MCPEngineManager sharedInstance] decodeProtobufForBundleId:bundleId args:args error:&err];
    } else if ([toolName isEqualToString:@"engine_replay_request"]) {
        result = [[MCPEngineManager sharedInstance] replayRequestForBundleId:bundleId args:args error:&err];
    } else {
        // Map the tool name to its engine.* op and forward the args verbatim
        // (the engine validates its own required arguments and ignores bundle_id).
        static NSDictionary *opMap = nil;
        static dispatch_once_t once;
        dispatch_once(&once, ^{
            opMap = @{ @"engine_ping": @"engine.ping",
                       @"engine_modules": @"engine.modules",
                       @"engine_classes": @"engine.classes",
                       @"engine_describe_class": @"engine.describe",
                       @"engine_hook_objc": @"engine.hook_objc",
                       @"engine_hook_events": @"engine.hook_events",
                       @"engine_unhook": @"engine.unhook",
                       @"engine_invoke": @"engine.invoke",
                       @"engine_get_ivar": @"engine.get_ivar",
                       @"engine_set_ivar": @"engine.set_ivar",
                       @"engine_prepare_native_hook": @"engine.prepare_native_hook",
                       @"engine_hook_native": @"engine.hook_native",
                       @"engine_start_capture": @"engine.start_capture",
                       @"engine_get_requests": @"engine.get_requests",
                       @"engine_stop_capture": @"engine.stop_capture",
                       @"engine_call": @"engine.call",
                       @"engine_read_memory": @"engine.read_mem",
                       @"engine_write_memory": @"engine.write_mem",
                       @"engine_search_memory": @"engine.search_mem",
                       @"engine_eval_js": @"engine.eval_js",
                       @"engine_hw_breakpoint": @"engine.hw_breakpoint",
                       @"engine_decompile": @"engine.decompile",
                       @"engine_trace_crypto": @"engine.trace_crypto",
                       @"engine_get_crypto_events": @"engine.get_crypto_events",
                       @"engine_stop_crypto": @"engine.stop_crypto",
                       @"engine_hook_quic_http3": @"engine.hook_quic_http3",
                       @"engine_decode_protobuf": @"engine.decode_protobuf",
                       @"engine_replay_request": @"engine.replay_request" };
        });
        NSString *op = opMap[toolName];
        if (!op) return [self mcpError:reqId code:-32602 message:[NSString stringWithFormat:@"Unknown engine tool: %@", toolName]];
        NSInteger timeout = ([toolName isEqualToString:@"engine_search_memory"] || [toolName isEqualToString:@"engine_classes"]) ? 30000 : 10000;
        result = [[MCPEngineManager sharedInstance] sendOp:op forBundleId:bundleId args:args timeoutMs:timeout error:&err];
    }

    if (!result) return [self mcpSuccess:reqId text:(err ?: [toolName stringByAppendingString:@" failed"]) isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeFridaMemoryScan:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *pattern = nil, *plainText = nil, *moduleName = nil, *altModule = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError) ||
        !MCPStringFromArgs(args, @"pattern", NO, &pattern, &paramError) ||
        !MCPStringFromArgs(args, @"text", NO, &plainText, &paramError) ||
        !MCPStringFromArgs(args, @"module_name", NO, &moduleName, &paramError) ||
        !MCPStringFromArgs(args, @"module", NO, &altModule, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSMutableDictionary *scanArgs = [NSMutableDictionary dictionaryWithDictionary:args];
    if (!pattern.length && plainText.length > 0) {
        NSData *utf8 = [plainText dataUsingEncoding:NSUTF8StringEncoding];
        const uint8_t *bytes = (const uint8_t *)utf8.bytes;
        NSMutableArray<NSString *> *hexTokens = [NSMutableArray arrayWithCapacity:utf8.length];
        for (NSUInteger i = 0; i < utf8.length; i++) {
            [hexTokens addObject:[NSString stringWithFormat:@"%02x", bytes[i]]];
        }
        scanArgs[@"pattern"] = [hexTokens componentsJoinedByString:@" "];
    }
    if (!moduleName.length && altModule.length > 0) {
        scanArgs[@"module_name"] = altModule;
    }
    NSString *err = nil;
    NSDictionary *result = [[FridaManager sharedInstance] memoryScanForBundleId:bundleId args:scanArgs error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"frida_memory_scan failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executePlistValue:(id)reqId args:(NSDictionary *)args write:(BOOL)write {
    NSString *path = nil, *keypath = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"path", YES, &path, &paramError) ||
        !MCPStringFromArgs(args, @"keypath", write, &keypath, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    if (write && !args[@"value"]) return [self mcpError:reqId code:-32602 message:@"Missing value"];
    NSString *err = nil;
    NSDictionary *result = write ? [[PlistPatchManager sharedInstance] setValue:args[@"value"] atPath:path keypath:keypath options:args error:&err] : [[PlistPatchManager sharedInstance] valueAtPath:path keypath:(keypath ?: @"") error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"Property list operation failed") isError:YES];
    if ([result[@"approval_required"] respondsToSelector:@selector(boolValue)] && [result[@"approval_required"] boolValue]) {
        return [self mcpSuccess:reqId structuredContent:result isError:YES];
    }
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeListDir:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    NSString *path = nil;
    if (!MCPStringFromArgs(args, @"path", YES, &path, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }

    NSString *err = nil;
    NSDictionary *result = [[FileSystemManager sharedInstance] listDirectoryAtPath:path error:&err];
    if (!result) {
        return [self mcpSuccess:reqId text:(err ?: @"Failed to list directory") isError:YES];
    }
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeReadFile:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    NSString *path = nil;
    double maxBytes = 0;
    BOOL binary = NO;
    if (!MCPStringFromArgs(args, @"path", YES, &path, &paramError) ||
        !MCPNumberFromArgs(args, @"max_bytes", 0, NO, &maxBytes, &paramError) ||
        !MCPBoolFromArgs(args, @"binary", NO, &binary, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    if (maxBytes < 0) maxBytes = 0;

    NSString *err = nil;
    NSDictionary *result = [[FileSystemManager sharedInstance] readFileAtPath:path
                                                                     maxBytes:(NSUInteger)maxBytes
                                                                  forceBinary:binary
                                                                        error:&err];
    if (!result) {
        return [self mcpSuccess:reqId text:(err ?: @"Failed to read file") isError:YES];
    }
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeWriteFile:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    NSString *path = nil;
    NSString *content = nil;
    NSString *encoding = nil;
    if (!MCPStringFromArgs(args, @"path", YES, &path, &paramError) ||
        !MCPStringFromArgs(args, @"content", YES, &content, &paramError) ||
        !MCPStringFromArgs(args, @"encoding", NO, &encoding, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }

    NSString *err = nil;
    NSDictionary *result = [[FileSystemManager sharedInstance] writeFileWithArgs:args error:&err];
    if (!result) {
        return [self mcpSuccess:reqId text:(err ?: @"Failed to write file") isError:YES];
    }
    if ([result[@"approval_required"] respondsToSelector:@selector(boolValue)] && [result[@"approval_required"] boolValue]) {
        return [self mcpSuccess:reqId structuredContent:result isError:YES];
    }
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeReadFileChunk:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil, *path = nil;
    double offset = 0, length = 65536;
    BOOL binary = NO;
    if (!MCPStringFromArgs(args, @"path", YES, &path, &paramError) ||
        !MCPNumberFromArgs(args, @"offset", 0, NO, &offset, &paramError) ||
        !MCPNumberFromArgs(args, @"length", 65536, NO, &length, &paramError) ||
        !MCPBoolFromArgs(args, @"binary", NO, &binary, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    if (offset < 0) offset = 0;
    if (length < 0) length = 65536;
    NSString *err = nil;
    NSDictionary *result = [[FileSystemManager sharedInstance] readFileChunkAtPath:path
                                                                            offset:(unsigned long long)offset
                                                                            length:(NSUInteger)length
                                                                       forceBinary:binary
                                                                             error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"read_file_chunk failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeTailFile:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil, *path = nil;
    double lines = 100, maxBytes = 262144;
    if (!MCPStringFromArgs(args, @"path", YES, &path, &paramError) ||
        !MCPNumberFromArgs(args, @"lines", 100, NO, &lines, &paramError) ||
        !MCPNumberFromArgs(args, @"max_bytes", 262144, NO, &maxBytes, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    if (lines < 1) lines = 100;
    if (maxBytes < 0) maxBytes = 262144;
    NSString *err = nil;
    NSDictionary *result = [[FileSystemManager sharedInstance] tailFileAtPath:path
                                                                        lines:(NSUInteger)lines
                                                                     maxBytes:(NSUInteger)maxBytes
                                                                        error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"tail_file failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeHashFile:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil, *path = nil;
    if (!MCPStringFromArgs(args, @"path", YES, &path, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSArray<NSString *> *algorithms = [args[@"algorithms"] isKindOfClass:[NSArray class]] ? args[@"algorithms"] : nil;
    NSString *err = nil;
    NSDictionary *result = [[FileSystemManager sharedInstance] hashFileAtPath:path
                                                                   algorithms:algorithms
                                                                        error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"hash_file failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeZipDownload:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil, *path = nil, *outputPath = nil;
    if (!MCPStringFromArgs(args, @"path", YES, &path, &paramError) ||
        !MCPStringFromArgs(args, @"output_path", NO, &outputPath, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[FileSystemManager sharedInstance] zipDirectoryAtPath:path
                                                                       outputPath:outputPath
                                                                            error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"zip_download failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeSearchFiles:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil, *path = nil, *pattern = nil, *contentPattern = nil;
    double maxDepth = 6, maxResults = 200;
    if (!MCPStringFromArgs(args, @"path", YES, &path, &paramError) ||
        !MCPStringFromArgs(args, @"pattern", NO, &pattern, &paramError) ||
        !MCPStringFromArgs(args, @"content_pattern", NO, &contentPattern, &paramError) ||
        !MCPNumberFromArgs(args, @"max_depth", 6, NO, &maxDepth, &paramError) ||
        !MCPNumberFromArgs(args, @"max_results", 200, NO, &maxResults, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[FileSystemManager sharedInstance] searchFilesAtPath:path
                                                                         pattern:pattern
                                                                  contentPattern:contentPattern
                                                                        maxDepth:(NSUInteger)MAX(1.0, maxDepth)
                                                                      maxResults:(NSUInteger)MAX(1.0, maxResults)
                                                                           error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"search_files failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeGetSyslog:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    NSString *process = nil;
    NSString *level = nil;
    double lastSeconds = 60;
    double maxLines = 0;
    if (!MCPStringFromArgs(args, @"process", NO, &process, &paramError) ||
        !MCPStringFromArgs(args, @"level", NO, &level, &paramError) ||
        !MCPNumberFromArgs(args, @"last_seconds", 60, NO, &lastSeconds, &paramError) ||
        !MCPNumberFromArgs(args, @"max_lines", 0, NO, &maxLines, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }

    NSString *err = nil;
    NSDictionary *result = [[LogManager sharedInstance] syslogWithProcess:process
                                                                    level:level
                                                              lastSeconds:(NSInteger)lastSeconds
                                                                 maxLines:(NSInteger)maxLines
                                                                    error:&err];
    if (!result) {
        return [self mcpSuccess:reqId text:(err ?: @"Failed to query system log") isError:YES];
    }
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeGetCrashLogs:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    NSString *bundleId = nil;
    double limit = 0;
    if (!MCPStringFromArgs(args, @"bundle_id", NO, &bundleId, &paramError) ||
        !MCPNumberFromArgs(args, @"limit", 0, NO, &limit, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }

    NSString *err = nil;
    NSDictionary *result = [[LogManager sharedInstance] crashLogsForBundleId:bundleId
                                                                       limit:(NSInteger)limit
                                                                       error:&err];
    if (!result) {
        return [self mcpSuccess:reqId text:(err ?: @"Failed to list crash logs") isError:YES];
    }
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeReadCrashLog:(id)reqId args:(NSDictionary *)args {
    NSString *paramError = nil;
    NSString *path = nil;
    if (!MCPStringFromArgs(args, @"path", YES, &path, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }

    NSString *err = nil;
    NSDictionary *result = [[LogManager sharedInstance] crashLogContentAtPath:path error:&err];
    if (!result) {
        return [self mcpSuccess:reqId text:(err ?: @"Failed to read crash log") isError:YES];
    }
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeAppStoreSearchAndVersions:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[AppStoreManager sharedInstance] searchAndVersionsWithArgs:args error:&err];
    if (!result) {
        return [self mcpSuccess:reqId text:(err ?: @"appstore_search_and_versions failed") isError:YES];
    }
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeAppStoreInstall:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[MCPAppStoreHybrid sharedInstance] handleAppStoreInstall:args error:&err];
    if (!result) {
        return [self mcpSuccess:reqId text:(err ?: @"appstore_install failed") isError:YES];
    }
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeAppStoreDowngrade:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[MCPAppStoreHybrid sharedInstance] handleAppStoreDowngrade:args error:&err];
    if (!result) {
        return [self mcpSuccess:reqId text:(err ?: @"appstore_downgrade failed") isError:YES];
    }
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeAppStoreAuth:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[MCPAppStoreHybrid sharedInstance] handleAppStoreAuth:args error:&err];
    if (!result) {
        return [self mcpSuccess:reqId text:(err ?: @"appstore_auth failed") isError:YES];
    }
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeAppStoreStatus:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[MCPAppStoreHybrid sharedInstance] handleAppStoreStatus:args error:&err];
    if (!result) {
        return [self mcpSuccess:reqId text:(err ?: @"appstore_status failed") isError:YES];
    }
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeAppStoreCancelDownloads:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[MCPAppStoreHybrid sharedInstance] handleAppStoreCancelDownloads:args error:&err];
    if (!result) {
        return [self mcpSuccess:reqId text:(err ?: @"appstore_cancel_downloads failed") isError:YES];
    }
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeObserveScreen:(id)reqId args:(NSDictionary *)args {
    NSData *jpeg = nil;
    NSString *err = nil;
    NSDictionary *result = [[MCPObserveEngine sharedInstance] observeScreenWithArgs:args outJPEGData:&jpeg error:&err];
    if (!result) {
        return [self mcpSuccess:reqId text:(err ?: @"observe_screen failed") isError:YES];
    }
    return [self mcpSuccess:reqId
                       text:[self jsonTextForDictionary:result]
          structuredContent:result
                  imageData:jpeg
                   mimeType:@"image/jpeg"
                    isError:NO];
}

- (NSDictionary *)executeTapTarget:(id)reqId args:(NSDictionary *)args {
    NSData *jpeg = nil;
    NSString *err = nil;
    NSDictionary *result = [[MCPActionEngine sharedInstance] tapTargetWithArgs:args outJPEGData:&jpeg error:&err];
    if (!result) {
        return [self mcpSuccess:reqId text:(err ?: @"tap_target failed") isError:YES];
    }
    return [self mcpSuccess:reqId
                       text:[self jsonTextForDictionary:result]
          structuredContent:result
                  imageData:jpeg
                   mimeType:@"image/jpeg"
                    isError:NO];
}

- (NSDictionary *)executeFillTarget:(id)reqId args:(NSDictionary *)args {
    NSData *jpeg = nil;
    NSString *err = nil;
    NSDictionary *result = [[MCPActionEngine sharedInstance] fillTargetWithArgs:args outJPEGData:&jpeg error:&err];
    if (!result) {
        return [self mcpSuccess:reqId text:(err ?: @"fill_target failed") isError:YES];
    }
    return [self mcpSuccess:reqId
                       text:[self jsonTextForDictionary:result]
          structuredContent:result
                  imageData:jpeg
                   mimeType:@"image/jpeg"
                    isError:NO];
}

- (NSDictionary *)executeBatchActions:(id)reqId args:(NSDictionary *)args {
    NSData *jpeg = nil;
    NSString *err = nil;
    NSDictionary *result = [[MCPActionEngine sharedInstance] batchActionsWithArgs:args outJPEGData:&jpeg error:&err];
    if (!result) {
        return [self mcpSuccess:reqId text:(err ?: @"batch_actions failed") isError:YES];
    }
    return [self mcpSuccess:reqId
                       text:[self jsonTextForDictionary:result]
          structuredContent:result
                  imageData:jpeg
                   mimeType:@"image/jpeg"
                    isError:NO];
}

- (NSDictionary *)executeWaitForCondition:(id)reqId args:(NSDictionary *)args {
    NSData *jpeg = nil;
    NSString *err = nil;
    NSDictionary *result = [[MCPActionEngine sharedInstance] waitForConditionWithArgs:args outJPEGData:&jpeg error:&err];
    if (!result) {
        return [self mcpSuccess:reqId text:(err ?: @"wait_for_condition failed") isError:YES];
    }
    return [self mcpSuccess:reqId
                       text:[self jsonTextForDictionary:result]
          structuredContent:result
                  imageData:jpeg
                   mimeType:@"image/jpeg"
                    isError:NO];
}

- (NSDictionary *)executeHandleSystemAlert:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[MCPAlertWatcher sharedInstance] handleSystemAlertWithArgs:args error:&err];
    if (!result) {
        return [self mcpSuccess:reqId text:(err ?: @"handle_system_alert failed") isError:YES];
    }
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeAutoDismissPopups:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[MCPAlertWatcher sharedInstance] autoDismissPopupsWithArgs:args error:&err];
    if (!result) {
        return [self mcpSuccess:reqId text:(err ?: @"auto_dismiss_popups failed") isError:YES];
    }
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeWatchNotifications:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[MCPNotificationWatcher sharedInstance] watchNotificationsWithArgs:args error:&err];
    if (!result) {
        return [self mcpSuccess:reqId text:(err ?: @"watch_notifications failed") isError:YES];
    }
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeGetNotifications:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[MCPNotificationWatcher sharedInstance] getNotificationsWithArgs:args error:&err];
    if (!result) {
        return [self mcpSuccess:reqId text:(err ?: @"get_notifications failed") isError:YES];
    }
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeWaitForOTP:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[MCPNotificationWatcher sharedInstance] waitForOTPWithArgs:args error:&err];
    if (!result) {
        return [self mcpSuccess:reqId text:(err ?: @"wait_for_otp failed") isError:YES];
    }
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeAppSnapshot:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[MCPAppSnapshot sharedInstance] handleAppSnapshotWithArgs:args error:&err];
    if (!result) {
        return [self mcpSuccess:reqId text:(err ?: @"app_snapshot failed") isError:YES];
    }
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeAppStoreAutoRollbackDiff:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[AppStoreManager sharedInstance] autoRollbackAndDiffWithArgs:args error:&err];
    if (!result) {
        return [self mcpSuccess:reqId text:(err ?: @"appstore_auto_rollback_diff failed") isError:YES];
    }
    return [self mcpSuccess:reqId structuredContent:result];
}

#pragma mark - Phase 2: Binary Decryption, Decompilation, Swift/DSC & Hybrid RE Execution

- (NSDictionary *)executeDecryptAppIPA:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[BinaryInspector sharedInstance] decryptAppIPAForArgs:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"decrypt_app_ipa failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeDecompileFunction:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[BinaryInspector sharedInstance] decompileFunctionForArgs:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"decompile_function failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeDecompileObjCMethod:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[BinaryInspector sharedInstance] decompileObjCMethodForArgs:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"decompile_objc_method failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeFindXrefsTo:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[BinaryInspector sharedInstance] findXrefsForArgs:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"find_xrefs_to failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeHardwareBreakpointHook:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[BinaryInspector sharedInstance] hardwareBreakpointForArgs:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"hardware_breakpoint_hook failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeDumpSwiftMetadata:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[BinaryInspector sharedInstance] dumpSwiftMetadataForArgs:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"dump_swift_metadata failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeExtractDyldSharedCache:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[BinaryInspector sharedInstance] extractDyldSharedCacheForArgs:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"extract_dyld_shared_cache failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeInspectHermesFlutter:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[BinaryInspector sharedInstance] inspectHermesFlutterForArgs:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"inspect_hermes_flutter failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeInspectJsBundle:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[BinaryInspector sharedInstance] inspectJsBundleForArgs:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"inspect_js_bundle failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeDecodeJsBundle:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[BinaryInspector sharedInstance] decodeJsBundleForArgs:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"decode_js_bundle failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeListHermesDecoders:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[BinaryInspector sharedInstance] listHermesDecodersForArgs:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"list_hermes_decoders failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

#pragma mark - Phase 3: Crypto Tracing, QUIC/HTTP3 Hooks, Protobuf Wire Decoder & Native Replay

- (NSDictionary *)executeTraceCryptoPrimitives:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[NetworkCaptureManager sharedInstance] traceCryptoPrimitivesForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"trace_crypto_primitives failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeGetCryptoEvents:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[NetworkCaptureManager sharedInstance] getCryptoEventsForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"get_crypto_events failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeHookQuicHttp3:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[NetworkCaptureManager sharedInstance] hookQuicHttp3ForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"hook_quic_http3 failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeDecodeProtobuf:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[NetworkCaptureManager sharedInstance] decodeProtobufWithArgs:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"decode_protobuf failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeReplayRequestNative:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *url = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError) ||
        !MCPStringFromArgs(args, @"url", NO, &url, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    if (!url.length) {
        return [self mcpSuccess:reqId structuredContent:@{
            @"bundle_id": bundleId,
            @"tls_stack": @"CFNetwork+libboringssl.dylib (in-process native)",
            @"ja3_ja4_status": @"native_ios_preserved",
            @"http2_settings_status": @"native_cfnetwork_preserved",
            @"external_mitm_proxy": @NO
        }];
    }
    NSString *err = nil;
    NSDictionary *result = [[NetworkCaptureManager sharedInstance] replayRequestNativeForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"replay_request_native failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

#pragma mark - Phase 4: Anti-Fraud, Anti-Bot, Syscall Shield & Persona Execution

- (NSDictionary *)executeStealthSyscallShield:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[PersonaManager sharedInstance] stealthSyscallShieldForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"stealth_syscall_shield failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeSpoofDeviceFingerprint:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[PersonaManager sharedInstance] spoofDeviceFingerprintForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"spoof_device_fingerprint failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeKernelProcCloak:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[PersonaManager sharedInstance] kernelProcCloakForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"kernel_proc_cloak failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeProxyVpnNetworkCloak:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[PersonaManager sharedInstance] proxyVpnNetworkCloakForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"proxy_vpn_network_cloak failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeHardwareCanvasGpuAudioRandomizer:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[PersonaManager sharedInstance] hardwareCanvasGpuAudioRandomizerForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"hardware_canvas_gpu_audio_randomizer failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeBehavioralBiometricsGhostPlayer:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[PersonaManager sharedInstance] behavioralBiometricsGhostPlayerForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"behavioral_biometrics_ghost_player failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executePerimeterxAkamaiDatadomeKasadaTap:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[PersonaManager sharedInstance] perimeterxAkamaiDatadomeKasadaTapForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"perimeterx_akamai_datadome_kasada_tap failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeThreatmetrixSardineForterSeonNeutralizer:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[PersonaManager sharedInstance] threatmetrixSardineForterSeonNeutralizerForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"threatmetrix_sardine_forter_seon_neutralizer failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeAppleAppAttestDevicecheckBridge:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[PersonaManager sharedInstance] appleAppAttestDevicecheckBridgeForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"apple_app_attest_devicecheck_bridge failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeSyncFraudPersona:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[PersonaManager sharedInstance] syncFraudPersonaForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"sync_fraud_persona failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeObjcSwizzleAndDladdrIntegrityCloak:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[PersonaManager sharedInstance] objcSwizzleAndDladdrIntegrityCloakForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"objc_swizzle_and_dladdr_integrity_cloak failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeThreadMachPortAndStackCloaker:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[PersonaManager sharedInstance] threadMachPortAndStackCloakerForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"thread_mach_port_and_stack_cloaker failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeWipeFraudCanaries:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[PersonaManager sharedInstance] wipeFraudCanariesForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"wipe_fraud_canaries failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeApplyFraudPersona:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[PersonaManager sharedInstance] applyFraudPersonaForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"apply_fraud_persona failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeAuditFraudSurface:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[PersonaManager sharedInstance] auditFraudSurfaceForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"audit_fraud_surface failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

#pragma mark - Phase 5: System Capabilities, WebKit, Biometrics, Media & Telemetry

- (NSDictionary *)executeCheckpointAppState:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[SystemCapabilitiesManager sharedInstance] checkpointAppStateForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"checkpoint_app_state failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeVirtualCameraAndMicFeed:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[SystemCapabilitiesManager sharedInstance] virtualCameraAndMicFeedForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"virtual_camera_and_mic_feed failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeTelephonySmsOtpController:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[SystemCapabilitiesManager sharedInstance] telephonySmsOtpControllerWithArgs:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"telephony_sms_otp_controller failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeBiometricPasskeySeVault:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[SystemCapabilitiesManager sharedInstance] biometricPasskeySeVaultForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"biometric_passkey_se_vault failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeWebkitCdpDomBridge:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[SystemCapabilitiesManager sharedInstance] webkitCdpDomBridgeForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"webkit_cdp_dom_bridge failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeGpsMotionSensorTeleporter:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = [args[@"bundle_id"] isKindOfClass:[NSString class]] ? args[@"bundle_id"] : nil;
    NSString *err = nil;
    NSDictionary *result = [[SystemCapabilitiesManager sharedInstance] gpsMotionSensorTeleporterForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"gps_motion_sensor_teleporter failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeXpcMachIpcSnifferFuzzer:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[SystemCapabilitiesManager sharedInstance] xpcMachIpcSnifferFuzzerForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"xpc_mach_ipc_sniffer_fuzzer failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeApnsNotificationDeeplinkBus:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[SystemCapabilitiesManager sharedInstance] apnsNotificationDeeplinkBusWithArgs:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"apns_notification_deeplink_bus failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeWirelessRadioReconSuite:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[SystemCapabilitiesManager sharedInstance] wirelessRadioReconSuiteWithArgs:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"wireless_radio_recon_suite failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeFsIoAndIokitTracer:(id)reqId args:(NSDictionary *)args {
    NSString *bundleId = nil, *paramError = nil;
    if (!MCPStringFromArgs(args, @"bundle_id", YES, &bundleId, &paramError)) {
        return [self mcpError:reqId code:-32602 message:paramError];
    }
    NSString *err = nil;
    NSDictionary *result = [[SystemCapabilitiesManager sharedInstance] fsIoAndIokitTracerForBundleId:bundleId args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"fs_io_and_iokit_tracer failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeHumanTouchPhysicsAndStream:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[SystemCapabilitiesManager sharedInstance] humanTouchPhysicsAndStreamWithArgs:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"human_touch_physics_and_stream failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeBackgroundImmortalityGovernor:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[SystemCapabilitiesManager sharedInstance] backgroundImmortalityGovernorWithArgs:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"background_immortality_governor failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeAppgroupIcloudAccountInspector:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[SystemCapabilitiesManager sharedInstance] appgroupIcloudAccountInspectorWithArgs:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"appgroup_icloud_account_inspector failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

#pragma mark - Phase 6: Donor Stealth, Social, Photos, Tweak Lifecycle, Diagnostics & Discovery

- (NSDictionary *)executeWaitUntilTexts:(id)reqId args:(NSDictionary *)args {
    NSMutableArray<NSString *> *targets = [NSMutableArray array];
    if ([args[@"texts"] isKindOfClass:[NSArray class]]) {
        for (id item in args[@"texts"]) {
            if ([item isKindOfClass:[NSString class]] && [(NSString *)item length] > 0) {
                [targets addObject:item];
            }
        }
    } else if ([args[@"text"] isKindOfClass:[NSString class]] && [args[@"text"] length] > 0) {
        [targets addObject:args[@"text"]];
    }
    if (targets.count == 0) {
        return [self mcpError:reqId code:-32602 message:@"wait_until_texts requires non-empty 'texts' array"];
    }

    NSString *mode = [args[@"mode"] isKindOfClass:[NSString class]] ? [args[@"mode"] lowercaseString] : @"any";
    BOOL requireAll = [mode isEqualToString:@"all"];
    BOOL exact = [args[@"exact"] respondsToSelector:@selector(boolValue)] ? [args[@"exact"] boolValue] : NO;
    BOOL includeOCR = [args[@"include_ocr"] respondsToSelector:@selector(boolValue)] ? [args[@"include_ocr"] boolValue] : NO;
    double timeoutMs = [args[@"timeout_ms"] respondsToSelector:@selector(doubleValue)] ? [args[@"timeout_ms"] doubleValue] : 8000.0;
    double intervalMs = [args[@"interval_ms"] respondsToSelector:@selector(doubleValue)] ? [args[@"interval_ms"] doubleValue] : 500.0;
    if (timeoutMs <= 0) timeoutMs = 8000.0;
    if (timeoutMs > 30000.0) timeoutMs = 30000.0;
    if (intervalMs < 100.0) intervalMs = 100.0;

    NSDate *start = [NSDate date];
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:timeoutMs / 1000.0];
    NSMutableArray<NSString *> *lastMatchedTexts = [NSMutableArray array];
    NSMutableArray<NSDictionary *> *lastMatchedElements = [NSMutableArray array];

    while (1) {
        [lastMatchedTexts removeAllObjects];
        [lastMatchedElements removeAllObjects];
        NSDictionary *payload = [self fetchCompactElementsClickableOnly:NO];
        NSArray *ocrTexts = nil;

        for (NSString *needle in targets) {
            NSArray<NSDictionary *> *matches = MCPMatchingElements(payload, needle, exact, nil, NO, YES);
            if (matches.count > 0) {
                [lastMatchedTexts addObject:needle];
                [lastMatchedElements addObject:MCPElementSummary(matches.firstObject)];
                continue;
            }
            if (includeOCR) {
                if (!ocrTexts) {
                    NSDictionary *ocr = [[OCRManager sharedInstance] recognizeTextWithLanguages:nil
                                                                                  minConfidence:0.3
                                                                                         region:nil
                                                                                           fast:YES
                                                                                         engine:args[@"engine"]
                                                                                          error:nil];
                    ocrTexts = [ocr[@"texts"] isKindOfClass:[NSArray class]] ? ocr[@"texts"] : @[];
                }
                for (NSDictionary *item in ocrTexts) {
                    NSString *t = [item[@"text"] isKindOfClass:[NSString class]] ? item[@"text"] : @"";
                    BOOL hit = exact ? ([t caseInsensitiveCompare:needle] == NSOrderedSame)
                                     : ([t rangeOfString:needle options:NSCaseInsensitiveSearch].location != NSNotFound);
                    if (hit) {
                        [lastMatchedTexts addObject:needle];
                        [lastMatchedElements addObject:item];
                        break;
                    }
                }
            }
        }

        BOOL satisfied = requireAll ? (lastMatchedTexts.count == targets.count) : (lastMatchedTexts.count > 0);
        if (satisfied) {
            NSInteger waited = (NSInteger)([[NSDate date] timeIntervalSinceDate:start] * 1000.0);
            return [self mcpSuccess:reqId structuredContent:@{
                @"found": @YES,
                @"mode": requireAll ? @"all" : @"any",
                @"matched_texts": lastMatchedTexts,
                @"matches": lastMatchedElements,
                @"waited_ms": @(waited)
            }];
        }

        if ([[NSDate date] compare:deadline] != NSOrderedAscending) break;
        usleep((useconds_t)(intervalMs * 1000.0));
    }

    NSInteger waited = (NSInteger)([[NSDate date] timeIntervalSinceDate:start] * 1000.0);
    return [self mcpSuccess:reqId structuredContent:@{
        @"found": @NO,
        @"mode": requireAll ? @"all" : @"any",
        @"matched_texts": lastMatchedTexts,
        @"waited_ms": @(waited)
    } isError:YES];
}

- (NSDictionary *)executeRespring:(id)reqId args:(NSDictionary *)args {
    NSString *mode = [args[@"mode"] isKindOfClass:[NSString class]] ? [args[@"mode"] lowercaseString] : @"killall";
    double delayMs = [args[@"delay_ms"] respondsToSelector:@selector(doubleValue)] ? [args[@"delay_ms"] doubleValue] : 400.0;
    if (delayMs < 100.0) delayMs = 100.0;
    if (delayMs > 5000.0) delayMs = 5000.0;

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delayMs * NSEC_PER_MSEC)), dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSString *sh = MCPResolvedJailbreakPath(@"/bin/sh");
        NSString *cmd = [mode isEqualToString:@"sbreload"] ? @"(sbreload || killall -9 SpringBoard) >/dev/null 2>&1" : @"killall -9 SpringBoard >/dev/null 2>&1";
        NSString *out = nil, *err = nil;
        int rc = -1;
        MCPRunProcess(sh, @[@"-c", cmd], MCPJailbreakEnvironment(), 5, 4096, &out, &rc, &err);
    });

    return [self mcpSuccess:reqId structuredContent:@{
        @"ok": @YES,
        @"action": @"respring",
        @"mode": mode,
        @"scheduled_in_ms": @((NSInteger)delayMs)
    }];
}

- (NSDictionary *)executeDeviceReboot:(id)reqId args:(NSDictionary *)args {
    BOOL confirm = [args[@"confirm"] respondsToSelector:@selector(boolValue)] ? [args[@"confirm"] boolValue] : NO;
    if (!confirm) {
        return [self mcpSuccess:reqId structuredContent:@{
            @"ok": @NO,
            @"error": @"device_reboot requires confirm=true to prevent accidental reboots."
        } isError:YES];
    }
    NSString *mode = [args[@"mode"] isKindOfClass:[NSString class]] ? [args[@"mode"] lowercaseString] : @"userspace";
    double delayMs = [args[@"delay_ms"] respondsToSelector:@selector(doubleValue)] ? [args[@"delay_ms"] doubleValue] : 500.0;
    if (delayMs < 100.0) delayMs = 100.0;
    if (delayMs > 5000.0) delayMs = 5000.0;

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delayMs * NSEC_PER_MSEC)), dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSString *out = nil, *err = nil;
        int rc = -1;
        if ([mode isEqualToString:@"full"]) {
            NSString *sh = MCPResolvedJailbreakPath(@"/bin/sh");
            MCPRunProcess(sh, @[@"-c", @"reboot || /sbin/reboot"], MCPJailbreakEnvironment(), 10, 4096, &out, &rc, &err);
        } else {
            BOOL ok = MCPRunRootProcess(@"/basebin/jbctl", @[@"reboot_userspace"], 10.0, 4096, &out, &rc, &err);
            if (!ok || rc != 0) {
                ok = MCPRunRootProcess(@"/bin/launchctl", @[@"reboot", @"userspace"], 10.0, 4096, &out, &rc, &err);
            }
            if (!ok || rc != 0) {
                NSString *sh = MCPResolvedJailbreakPath(@"/bin/sh");
                MCPRunProcess(sh, @[@"-c", @"(sbreload || killall -9 SpringBoard) >/dev/null 2>&1"], MCPJailbreakEnvironment(), 8.0, 4096, &out, &rc, &err);
            }
        }
    });

    return [self mcpSuccess:reqId structuredContent:@{
        @"ok": @YES,
        @"action": @"device_reboot",
        @"mode": mode,
        @"scheduled_in_ms": @((NSInteger)delayMs)
    }];
}

- (NSDictionary *)executeSetOtp:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[SystemCapabilitiesManager sharedInstance] setOtpWithArgs:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"set_otp failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeHumanPause:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[SystemCapabilitiesManager sharedInstance] humanPauseWithArgs:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"human_pause failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeTiktokTool:(NSString *)toolName reqId:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[SystemCapabilitiesManager sharedInstance] tiktokSocialControllerWithAction:toolName args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: [toolName stringByAppendingString:@" failed"]) isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executePhotosTool:(NSString *)toolName reqId:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[SystemCapabilitiesManager sharedInstance] photosLibraryControllerWithAction:toolName args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: [toolName stringByAppendingString:@" failed"]) isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeTweakLifecycleTool:(NSString *)toolName reqId:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[SystemCapabilitiesManager sharedInstance] tweakLifecycleWithAction:toolName args:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: [toolName stringByAppendingString:@" failed"]) isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeDiagnoseRoots:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[SystemCapabilitiesManager sharedInstance] diagnoseRootsWithArgs:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"diagnose_roots failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeDiagnosticsCollect:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[SystemCapabilitiesManager sharedInstance] diagnosticsCollectWithArgs:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"diagnostics_collect failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executePortForward:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[SystemCapabilitiesManager sharedInstance] portForwardWithArgs:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"port_forward failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeSessionForceUnlock:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[SystemCapabilitiesManager sharedInstance] sessionForceUnlockWithArgs:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"session_force_unlock failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeSessionRespawn:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[SystemCapabilitiesManager sharedInstance] sessionRespawnWithArgs:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"session_respawn failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeWanCellularController:(id)reqId args:(NSDictionary *)args {
    NSString *err = nil;
    NSDictionary *result = [[SystemCapabilitiesManager sharedInstance] wanCellularControllerWithArgs:args error:&err];
    if (!result) return [self mcpSuccess:reqId text:(err ?: @"wan_cellular_controller failed") isError:YES];
    return [self mcpSuccess:reqId structuredContent:result];
}

- (NSDictionary *)executeProbeHelp:(id)reqId args:(NSDictionary *)args {
    NSString *tierFilter = [args[@"tier"] isKindOfClass:[NSString class]] ? [args[@"tier"] lowercaseString] : @"all";
    NSString *query = [args[@"query"] isKindOfClass:[NSString class]] ? [args[@"query"] lowercaseString] : nil;
    BOOL includeSchemas = [args[@"include_schemas"] respondsToSelector:@selector(boolValue)] ? [args[@"include_schemas"] boolValue] : NO;

    NSDictionary *allResp = [self handleToolsList:reqId params:@{@"tier": @"all"}];
    NSArray *allTools = [allResp[@"result"][@"tools"] isKindOfClass:[NSArray class]] ? allResp[@"result"][@"tools"] : @[];

    NSDictionary<NSString *, NSString *> *aliasMap = MCPToolAliasMap();
    NSMutableDictionary<NSString *, NSMutableArray<NSString *> *> *reverseAliases = [NSMutableDictionary dictionary];
    for (NSString *alias in aliasMap) {
        NSString *canonical = aliasMap[alias];
        if (!reverseAliases[canonical]) reverseAliases[canonical] = [NSMutableArray array];
        [reverseAliases[canonical] addObject:alias];
    }

    NSUInteger coreCount = 0, advancedCount = 0, debugCount = 0;
    NSMutableArray *matched = [NSMutableArray array];

    for (NSDictionary *tool in allTools) {
        NSString *name = tool[@"name"] ?: @"";
        NSString *desc = tool[@"description"] ?: @"";
        NSString *tier = MCPTierForToolName(name);
        if ([tier isEqualToString:@"core"]) coreCount++;
        else if ([tier isEqualToString:@"advanced"]) advancedCount++;
        else if ([tier isEqualToString:@"debug"]) debugCount++;

        if (tierFilter.length > 0 && ![tierFilter isEqualToString:@"all"] && ![tier isEqualToString:tierFilter]) {
            continue;
        }
        NSArray<NSString *> *aliases = [reverseAliases[name] sortedArrayUsingSelector:@selector(compare:)] ?: @[];
        if (query.length > 0) {
            BOOL hit = ([name.lowercaseString rangeOfString:query].location != NSNotFound) ||
                       ([desc.lowercaseString rangeOfString:query].location != NSNotFound);
            if (!hit) {
                for (NSString *al in aliases) {
                    if ([al.lowercaseString rangeOfString:query].location != NSNotFound) {
                        hit = YES;
                        break;
                    }
                }
            }
            if (!hit) continue;
        }

        NSMutableDictionary *entry = [@{
            @"name": name,
            @"tier": tier,
            @"aliases": aliases,
            @"description": desc
        } mutableCopy];
        if (includeSchemas && tool[@"inputSchema"]) {
            entry[@"inputSchema"] = tool[@"inputSchema"];
        }
        [matched addObject:entry];
    }

    return [self mcpSuccess:reqId structuredContent:@{
        @"ok": @YES,
        @"configured_tier": IOSMCPConfiguredToolsTier(),
        @"filter_tier": tierFilter,
        @"query": query ?: @"",
        @"counts": @{
            @"total": @(allTools.count),
            @"core": @(coreCount),
            @"advanced": @(advancedCount),
            @"debug": @(debugCount),
            @"matched": @(matched.count)
        },
        @"tools": matched
    }];
}

#pragma mark - Response Builders

- (NSDictionary *)mcpSuccess:(id)reqId text:(NSString *)text {
    return [self mcpSuccess:reqId text:text isError:NO];
}

- (NSDictionary *)mcpSuccess:(id)reqId text:(NSString *)text isError:(BOOL)isError {
    return [self mcpSuccess:reqId text:text structuredContent:nil isError:isError];
}

- (NSDictionary *)mcpSuccess:(id)reqId structuredContent:(NSDictionary *)structuredContent {
    return [self mcpSuccess:reqId structuredContent:structuredContent isError:NO];
}

- (NSDictionary *)mcpSuccess:(id)reqId structuredContent:(NSDictionary *)structuredContent isError:(BOOL)isError {
    return [self mcpSuccess:reqId
                       text:[self jsonTextForDictionary:structuredContent ?: @{}]
          structuredContent:structuredContent
                    isError:isError];
}

- (NSDictionary *)mcpSuccess:(id)reqId text:(NSString *)text structuredContent:(NSDictionary *)structuredContent isError:(BOOL)isError {
    return [self mcpSuccess:reqId text:text structuredContent:structuredContent imageData:nil mimeType:nil isError:isError];
}

- (NSDictionary *)mcpSuccess:(id)reqId text:(NSString *)text structuredContent:(NSDictionary *)structuredContent imageData:(NSData *)imageData mimeType:(NSString *)mimeType isError:(BOOL)isError {
    NSMutableDictionary *result = [NSMutableDictionary dictionary];
    NSMutableArray *content = [NSMutableArray array];
    [content addObject:@{@"type": @"text", @"text": text ?: @""}];
    if ([imageData isKindOfClass:[NSData class]] && imageData.length > 0) {
        [content addObject:@{
            @"type": @"image",
            @"data": [imageData base64EncodedStringWithOptions:0] ?: @"",
            @"mimeType": mimeType.length ? mimeType : @"image/jpeg"
        }];
    }
    result[@"content"] = content;
    if ([structuredContent isKindOfClass:[NSDictionary class]]) {
        result[@"structuredContent"] = structuredContent;
    }
    if (isError) result[@"isError"] = @YES;

    return @{
        @"jsonrpc": @"2.0",
        @"id": reqId ?: [NSNull null],
        @"result": result
    };
}

- (NSDictionary *)mcpError:(id)reqId code:(NSInteger)code message:(NSString *)message {
    return @{
        @"jsonrpc": @"2.0",
        @"id": reqId ?: [NSNull null],
        @"error": @{@"code": @(code), @"message": message}
    };
}

#pragma mark - HTTP Response Helpers

- (void)sendJSONResponse:(int)socket status:(int)status body:(NSDictionary *)body requestLogId:(NSString *)requestLogId {
    NSData *jsonData = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];
    if (!jsonData) {
        [self sendErrorResponse:socket status:500 message:@"JSON serialization error" requestLogId:requestLogId];
        return;
    }

    NSString *response = [NSString stringWithFormat:
        @"HTTP/1.1 %d OK\r\n"
        @"Content-Type: application/json\r\n"
        @"Content-Length: %lu\r\n"
        @"Mcp-Session-Id: %@\r\n"
        @"MCP-Protocol-Version: %@\r\n"
        @"Connection: close\r\n"
        @"\r\n",
        status, (unsigned long)jsonData.length, [self currentSessionId], [self negotiatedProtocolVersion]];

    NSData *header = [response dataUsingEncoding:NSUTF8StringEncoding];
    NSUInteger total = header.length + jsonData.length;
    BOOL ownsLargeResponseSlot = total >= MCP_LARGE_WRITE_THRESHOLD;
    if (ownsLargeResponseSlot &&
        ![self tryAcquireLargeResponseSlotForSocket:socket
                                              bytes:total
                                       requestLogId:requestLogId]) {
        [self sendErrorResponse:socket
                          status:503
                         message:@"Server is busy; retry later"
                    requestLogId:requestLogId];
        return;
    }

    @try {
        if (requestLogId.length > 0) {
            [MCPLogger log:@"http_response req=%@ sock=%d status=%d contentType=application/json bytes=%lu",
             requestLogId, socket, status, (unsigned long)total];
        }
        if (ownsLargeResponseSlot) {
            if ([self writeAll:socket data:header requestLogId:requestLogId])
                [self writeAll:socket data:jsonData requestLogId:requestLogId];
        } else {
            NSMutableData *packet = [header mutableCopy];
            [packet appendData:jsonData];
            [self writeAll:socket data:packet requestLogId:requestLogId];
        }
    } @finally {
        if (ownsLargeResponseSlot) {
            [self releaseLargeResponseSlot];
        }
    }
}

- (void)sendErrorResponse:(int)socket status:(int)status message:(NSString *)message requestLogId:(NSString *)requestLogId {
    NSString *statusText;
    switch (status) {
        case 400: statusText = @"Bad Request"; break;
        case 411: statusText = @"Length Required"; break;
        case 413: statusText = @"Payload Too Large"; break;
        case 415: statusText = @"Unsupported Media Type"; break;
        case 404: statusText = @"Not Found"; break;
        case 405: statusText = @"Method Not Allowed"; break;
        case 503: statusText = @"Service Unavailable"; break;
        case 500: statusText = @"Internal Server Error"; break;
        default:  statusText = @"Error"; break;
    }

    NSDictionary *body = @{@"error": message};
    NSData *jsonData = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];

    NSString *header = [NSString stringWithFormat:
        @"HTTP/1.1 %d %@\r\n"
        @"Content-Type: application/json\r\n"
        @"Content-Length: %lu\r\n"
        @"MCP-Protocol-Version: %@\r\n"
        @"Connection: close\r\n"
        @"\r\n",
        status, statusText, (unsigned long)jsonData.length, [self negotiatedProtocolVersion]];

    NSMutableData *responseData = [NSMutableData dataWithData:[header dataUsingEncoding:NSUTF8StringEncoding]];
    [responseData appendData:jsonData];

    if (requestLogId.length > 0) {
        [MCPLogger log:@"http_response req=%@ sock=%d status=%d contentType=application/json bytes=%lu error=%@",
         requestLogId,
         socket,
         status,
         (unsigned long)responseData.length,
         MCPLogSnippet(message, 256)];
    }
    [self writeAll:socket data:responseData requestLogId:requestLogId];
}

- (void)sendMethodNotAllowedResponse:(int)socket allowedMethods:(NSString *)allowedMethods message:(NSString *)message requestLogId:(NSString *)requestLogId {
    NSDictionary *body = @{@"error": message ?: @"Method Not Allowed"};
    NSData *jsonData = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];

    NSString *header = [NSString stringWithFormat:
        @"HTTP/1.1 405 Method Not Allowed\r\n"
        @"Content-Type: application/json\r\n"
        @"Content-Length: %lu\r\n"
        @"Allow: %@\r\n"
        @"MCP-Protocol-Version: %@\r\n"
        @"Connection: close\r\n"
        @"\r\n",
        (unsigned long)jsonData.length, allowedMethods ?: @"POST", [self negotiatedProtocolVersion]];

    NSMutableData *responseData = [NSMutableData dataWithData:[header dataUsingEncoding:NSUTF8StringEncoding]];
    [responseData appendData:jsonData];

    if (requestLogId.length > 0) {
        [MCPLogger log:@"http_response req=%@ sock=%d status=405 contentType=application/json bytes=%lu allow=%@",
         requestLogId,
         socket,
         (unsigned long)responseData.length,
         allowedMethods ?: @"POST"];
    }
    [self writeAll:socket data:responseData requestLogId:requestLogId];
}

- (void)sendEmptyResponse:(int)socket status:(int)status requestLogId:(NSString *)requestLogId {
    NSString *response = [NSString stringWithFormat:
        @"HTTP/1.1 %d Accepted\r\n"
        @"Content-Length: 0\r\n"
        @"Mcp-Session-Id: %@\r\n"
        @"MCP-Protocol-Version: %@\r\n"
        @"Connection: close\r\n"
        @"\r\n",
        status, [self currentSessionId], [self negotiatedProtocolVersion]];

    NSData *data = [response dataUsingEncoding:NSUTF8StringEncoding];
    if (requestLogId.length > 0) {
        [MCPLogger log:@"http_response req=%@ sock=%d status=%d contentType=none bytes=%lu",
         requestLogId,
         socket,
         status,
         (unsigned long)data.length];
    }
    [self writeAll:socket data:data requestLogId:requestLogId];
}

- (BOOL)writeAll:(int)socket data:(NSData *)data requestLogId:(NSString *)requestLogId {
    return [self writeAll:socket
                     data:data
        noProgressTimeout:MCP_CLIENT_SEND_TIMEOUT_SECONDS
             requestLogId:requestLogId];
}

- (BOOL)writeAll:(int)socket
            data:(NSData *)data
noProgressTimeout:(NSTimeInterval)timeout
    requestLogId:(NSString *)requestLogId {
    const uint8_t *bytes = data.bytes;
    NSUInteger remaining = data.length;
    NSUInteger offset = 0;
    NSTimeInterval effectiveTimeout = MAX(0.1, timeout);
    NSTimeInterval progressDeadline = NSProcessInfo.processInfo.systemUptime + effectiveTimeout;

    while (remaining > 0) {
        ssize_t written = send(socket,
                               bytes + offset,
                               remaining,
                               MSG_DONTWAIT | MSG_NOSIGNAL);
        if (written > 0) {
            offset += written;
            remaining -= written;
            progressDeadline = NSProcessInfo.processInfo.systemUptime + effectiveTimeout;
            continue;
        }

        if (written < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
            int sendError = errno;
            NSTimeInterval waitSeconds = progressDeadline - NSProcessInfo.processInfo.systemUptime;
            if (sendError == EINTR && waitSeconds > 0) continue;
            if (waitSeconds <= 0) {
                [MCPLogger log:@"socket_write_failed req=%@ sock=%d errno=%d error=%s remainingBytes=%lu",
                 requestLogId ?: @"-",
                 socket,
                 ETIMEDOUT,
                 strerror(ETIMEDOUT),
                 (unsigned long)remaining];
                return NO;
            }

            int timeoutMs = MAX(1, (int)(waitSeconds * 1000.0));
            struct pollfd descriptor = {
                .fd = socket,
                .events = POLLOUT,
                .revents = 0
            };
            int pollResult = poll(&descriptor, 1, timeoutMs);
            if (pollResult < 0 && errno == EINTR) {
                continue;
            }
            if (pollResult > 0 && !(descriptor.revents & (POLLERR | POLLHUP | POLLNVAL))) {
                continue;
            }

            int err = pollResult == 0 ? ETIMEDOUT : errno;
            if (pollResult > 0) {
                socklen_t errorLength = sizeof(err);
                if (getsockopt(socket, SOL_SOCKET, SO_ERROR, &err, &errorLength) < 0 || err == 0) {
                    err = EPIPE;
                }
            }
            [MCPLogger log:@"socket_write_failed req=%@ sock=%d errno=%d error=%s remainingBytes=%lu",
             requestLogId ?: @"-",
             socket,
             err,
             strerror(err),
             (unsigned long)remaining];
            return NO;
        }

        int err = written == 0 ? EPIPE : errno;
        [MCPLogger log:@"socket_write_failed req=%@ sock=%d errno=%d error=%s remainingBytes=%lu",
         requestLogId ?: @"-",
         socket,
         err,
         strerror(err),
         (unsigned long)remaining];
        return NO;
    }
    return YES;
}

- (BOOL)tryAcquireLargeResponseSlotForSocket:(int)socket
                                       bytes:(unsigned long long)bytes
                                requestLogId:(NSString *)requestLogId {
    if (dispatch_semaphore_wait(_largeResponseSemaphore, DISPATCH_TIME_NOW) == 0) {
        return YES;
    }

    [MCPLogger log:@"response_rejected req=%@ sock=%d reason=large_response_limit bytes=%llu",
     requestLogId ?: @"-",
     socket,
     bytes];
    return NO;
}

- (void)releaseLargeResponseSlot {
    dispatch_semaphore_signal(_largeResponseSemaphore);
}

@end
