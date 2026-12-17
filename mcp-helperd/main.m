#import <Foundation/Foundation.h>
#ifdef MCP_ROOTHIDE
#include <roothide.h>
#endif
#import <arpa/inet.h>
#import <dispatch/dispatch.h>
#import <dlfcn.h>
#import <errno.h>
#import <fcntl.h>
#import <math.h>
#import <mach-o/dyld.h>
#import <netinet/in.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <poll.h>
#import <signal.h>
#import <spawn.h>
#import <stdlib.h>
#import <string.h>
#import <sys/socket.h>
#import <sys/stat.h>
#import <sys/un.h>
#import <sys/time.h>
#import <sys/wait.h>
#import <unistd.h>

extern char **environ;

#define MCP_HELPERD_WORK_DIR  "/var/mobile/Library/Caches/ios-mcp-work"
#define MCP_HELPERD_SOCK_REL  "/var/tmp/.mcp-helperd.sock"
#define MCP_HELPERD_PID_REL   "/var/mobile/Library/Caches/ios-mcp-work/.helperd.pid"
#define MCP_HELPERD_TCP_PORT  48091
#define MCP_HELPERD_OCR_MAGIC 0x4F435231U

static BOOL MCPKeepFDAboveStdio(int *fd) {
    if (!fd || *fd < 0) return NO;
    if (*fd >= 3) return YES;
    int moved = fcntl(*fd, F_DUPFD_CLOEXEC, 3);
    if (moved < 0) return NO;
    close(*fd);
    *fd = moved;
    return YES;
}

static BOOL MCPWriteAll(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return NO;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return YES;
}

static BOOL MCPReadExact(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    while (len > 0) {
        ssize_t n = read(fd, p, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return NO;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return YES;
}

static char **MCPCreateCStringArray(NSArray<NSString *> *strings) {
    NSUInteger count = strings.count;
    char **array = calloc(count + 1, sizeof(char *));
    if (!array) return NULL;
    for (NSUInteger i = 0; i < count; i++) {
        const char *utf8 = [strings[i] UTF8String];
        array[i] = strdup(utf8 ?: "");
        if (!array[i]) {
            for (NSUInteger j = 0; j < i; j++) free(array[j]);
            free(array);
            return NULL;
        }
    }
    array[count] = NULL;
    return array;
}

static void MCPFreeCStringArray(char **array, NSUInteger count) {
    if (!array) return;
    for (NSUInteger i = 0; i < count; i++) {
        free(array[i]);
    }
    free(array);
}

static NSString *MCPResolveJBPath(NSString *path) {
    if (!path.length) return @"";
#ifdef MCP_ROOTHIDE
    if ([path rangeOfString:@"/.jbroot-"].location != NSNotFound) {
        return path;
    }
    NSString *resolved = jbroot(path);
    if (resolved.length && [[NSFileManager defaultManager] fileExistsAtPath:resolved]) {
        return resolved;
    }
    return resolved.length ? resolved : path;
#else
    if ([path hasPrefix:@"/"] && ![path hasPrefix:@"/var/jb/"]) {
        NSString *cand = [@"/var/jb" stringByAppendingString:path];
        if ([[NSFileManager defaultManager] fileExistsAtPath:cand]) return cand;
    }
    return path;
#endif
}

static void MCPHandleOCRStreamSession(int clientFD) {
    NSString *workerPath = MCPResolveJBPath(@"/usr/libexec/ios-mcp/mcp-ocr-worker");
    NSString *resourcesPath = MCPResolveJBPath(@"/usr/share/ios-mcp/paddleocr");

    int pair[2] = {-1, -1};
    int diag[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) {
        uint32_t zero = 0;
        MCPWriteAll(clientFD, &zero, sizeof(zero));
        close(clientFD);
        return;
    }
    if (pipe(diag) != 0) {
        close(pair[0]);
        close(pair[1]);
        uint32_t zero = 0;
        MCPWriteAll(clientFD, &zero, sizeof(zero));
        close(clientFD);
        return;
    }
    if (!MCPKeepFDAboveStdio(&pair[0]) || !MCPKeepFDAboveStdio(&pair[1]) ||
        !MCPKeepFDAboveStdio(&diag[0]) || !MCPKeepFDAboveStdio(&diag[1])) {
        close(pair[0]);
        close(pair[1]);
        close(diag[0]);
        close(diag[1]);
        uint32_t zero = 0;
        MCPWriteAll(clientFD, &zero, sizeof(zero));
        close(clientFD);
        return;
    }

    int yes = 1;
    int flags = fcntl(pair[0], F_GETFL);
    int peerFlags = fcntl(clientFD, F_GETFL);
    if (flags < 0 || peerFlags < 0 ||
        setsockopt(pair[0], SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes)) != 0 ||
        fcntl(diag[0], F_SETFL, O_NONBLOCK) < 0 ||
        fcntl(pair[0], F_SETFL, flags | O_NONBLOCK) < 0) {
        close(pair[0]); close(pair[1]); close(diag[0]); close(diag[1]);
        uint32_t zero = 0;
        MCPWriteAll(clientFD, &zero, sizeof(zero));
        close(clientFD);
        return;
    }
    fcntl(diag[0], F_SETFD, FD_CLOEXEC);
    fcntl(diag[1], F_SETFD, FD_CLOEXEC);
    fcntl(pair[0], F_SETFD, FD_CLOEXEC);
    fcntl(pair[1], F_SETFD, FD_CLOEXEC);

    posix_spawn_file_actions_t actions;
    int actionError = posix_spawn_file_actions_init(&actions);
    BOOL haveActions = actionError == 0;
    if (!actionError) actionError = posix_spawn_file_actions_adddup2(&actions, pair[1], STDIN_FILENO);
    if (!actionError) actionError = posix_spawn_file_actions_adddup2(&actions, pair[1], STDOUT_FILENO);
    if (!actionError) actionError = posix_spawn_file_actions_adddup2(&actions, diag[1], STDERR_FILENO);
    if (!actionError) actionError = posix_spawn_file_actions_addclose(&actions, diag[0]);
    if (!actionError) actionError = posix_spawn_file_actions_addclose(&actions, diag[1]);
    if (!actionError) actionError = posix_spawn_file_actions_addclose(&actions, pair[0]);
    if (!actionError) actionError = posix_spawn_file_actions_addclose(&actions, pair[1]);
    if (actionError) {
        if (haveActions) posix_spawn_file_actions_destroy(&actions);
        close(pair[0]); close(pair[1]); close(diag[0]); close(diag[1]);
        uint32_t zero = 0;
        MCPWriteAll(clientFD, &zero, sizeof(zero));
        close(clientFD);
        return;
    }

    posix_spawnattr_t attr;
    int status = posix_spawnattr_init(&attr);
    BOOL haveAttr = status == 0;
#ifdef POSIX_SPAWN_CLOEXEC_DEFAULT
    if (!status) status = posix_spawnattr_setflags(&attr, (short)POSIX_SPAWN_CLOEXEC_DEFAULT);
#endif

    char *argv[] = {
        (char *)workerPath.fileSystemRepresentation,
        "--resources",
        (char *)resourcesPath.fileSystemRepresentation,
        NULL
    };
    char *env[] = {"PATH=/usr/bin:/bin", "LANG=en_US.UTF-8", NULL};
    pid_t workerPid = -1;
    if (!status) status = posix_spawn(&workerPid, workerPath.fileSystemRepresentation, &actions, &attr, argv, env);
    if (haveAttr) posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&actions);
    close(pair[1]);
    close(diag[1]);

    if (status != 0 || workerPid <= 0) {
        close(pair[0]);
        close(diag[0]);
        uint32_t zero = 0;
        MCPWriteAll(clientFD, &zero, sizeof(zero));
        close(clientFD);
        return;
    }

    uint32_t netPid = htonl((uint32_t)workerPid);
    if (!MCPWriteAll(clientFD, &netPid, sizeof(netPid)) ||
        fcntl(clientFD, F_SETFL, peerFlags | O_NONBLOCK) < 0) {
        close(pair[0]);
        close(diag[0]);
        close(clientFD);
        kill(workerPid, SIGKILL);
        int st = 0;
        while (waitpid(workerPid, &st, 0) < 0 && errno == EINTR) {}
        return;
    }

    int fd[2] = {clientFD, pair[0]};
    uint8_t buf[2][16384], discard[4096];
    size_t used[2] = {0, 0}, off[2] = {0, 0};
    NSTimeInterval until[2] = {0, 0};
    NSProcessInfo *timer = [NSProcessInfo processInfo];
    BOOL running = YES, diagnostics = YES;
    while (running) {
        struct pollfd f[3] = {{0}};
        for (int i = 0; i < 2; ++i) {
            if (!used[i]) f[i].events |= POLLIN;
            if (used[1-i]) f[i].events |= POLLOUT;
            f[i].fd = f[i].events ? fd[i] : -1;
            if (used[i] && timer.systemUptime >= until[i]) running = NO;
        }
        if (!running) break;
        f[2].fd = diagnostics ? diag[0] : -1;
        f[2].events = POLLIN;
        int ready = poll(f, 3, 1000);
        if (ready < 0 && errno == EINTR) continue;
        if (ready < 0) break;
        if (f[2].revents) {
            ssize_t n = read(diag[0], discard, sizeof(discard));
            if (!n || (n < 0 && errno != EINTR && errno != EAGAIN)) diagnostics = NO;
        }
        for (int i = 0; running && i < 2; ++i) {
            int j = 1-i;
            short events = f[i].revents;
            if (events & (POLLERR | POLLNVAL)) { running = NO; break; }
            if ((events & POLLOUT) && used[j]) {
                ssize_t n = write(fd[i], buf[j] + off[j], used[j]);
                if (n > 0) {
                    off[j] += (size_t)n;
                    used[j] -= (size_t)n;
                    until[j] = timer.systemUptime + 30.0;
                } else if (!n || (errno != EINTR && errno != EAGAIN)) running = NO;
            }
            if ((events & (POLLIN | POLLHUP)) && !used[i]) {
                ssize_t n = read(fd[i], buf[i], sizeof(buf[i]));
                if (n > 0) {
                    off[i] = 0;
                    used[i] = (size_t)n;
                    until[i] = timer.systemUptime + 30.0;
                } else if (!n || (errno != EINTR && errno != EAGAIN)) running = NO;
            } else if (events & POLLHUP) running = NO;
        }
    }

    close(pair[0]);
    close(diag[0]);
    close(clientFD);

    int st = 0;
    pid_t w = 0;
    do { w = waitpid(workerPid, &st, WNOHANG); } while (w < 0 && errno == EINTR);
    if (w == 0) {
        kill(workerPid, SIGKILL);
        while (waitpid(workerPid, &st, 0) < 0 && errno == EINTR) {}
    }
}

static NSDictionary *MCPRunSyncProcessRequest(NSDictionary *req) {
    NSString *launchPath = [req[@"launch_path"] isKindOfClass:[NSString class]] ? req[@"launch_path"] : @"";
    NSArray<NSString *> *arguments = [req[@"arguments"] isKindOfClass:[NSArray class]] ? req[@"arguments"] : @[];
    NSDictionary<NSString *, NSString *> *envOverrides = [req[@"environment"] isKindOfClass:[NSDictionary class]] ? req[@"environment"] : nil;
    NSTimeInterval timeout = [req[@"timeout"] respondsToSelector:@selector(doubleValue)] ? [req[@"timeout"] doubleValue] : 15.0;
    NSUInteger maxOutputBytes = [req[@"max_output_bytes"] respondsToSelector:@selector(unsignedIntegerValue)] ? [req[@"max_output_bytes"] unsignedIntegerValue] : (512 * 1024);

    if (!launchPath.length) {
        return @{@"ok": @NO, @"exit_code": @(-1), @"error": @"Empty launch path"};
    }
    if (!isfinite(timeout) || timeout <= 0) timeout = 15.0;
    if (maxOutputBytes == 0) maxOutputBytes = 512 * 1024;
    if (maxOutputBytes > 16 * 1024 * 1024) maxOutputBytes = 16 * 1024 * 1024;

    int pipeFDs[2] = {-1, -1};
    if (pipe(pipeFDs) != 0) {
        return @{@"ok": @NO, @"exit_code": @(-1), @"error": [NSString stringWithFormat:@"pipe failed: %s", strerror(errno)]};
    }
    if (!MCPKeepFDAboveStdio(&pipeFDs[0]) || !MCPKeepFDAboveStdio(&pipeFDs[1])) {
        if (pipeFDs[0] >= 0) close(pipeFDs[0]);
        if (pipeFDs[1] >= 0) close(pipeFDs[1]);
        return @{@"ok": @NO, @"exit_code": @(-1), @"error": @"Failed to reserve process pipe descriptors"};
    }

    int flagsRead = fcntl(pipeFDs[0], F_GETFL);
    if (flagsRead < 0 || fcntl(pipeFDs[0], F_SETFL, flagsRead | O_NONBLOCK) < 0 ||
        fcntl(pipeFDs[0], F_SETFD, FD_CLOEXEC) < 0 ||
        fcntl(pipeFDs[1], F_SETFD, FD_CLOEXEC) < 0) {
        close(pipeFDs[0]);
        close(pipeFDs[1]);
        return @{@"ok": @NO, @"exit_code": @(-1), @"error": @"Cannot configure capture pipe"};
    }

    posix_spawn_file_actions_t actions;
    int actionError = posix_spawn_file_actions_init(&actions);
    BOOL haveActions = actionError == 0;
    if (!actionError) actionError = posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    if (!actionError) actionError = posix_spawn_file_actions_adddup2(&actions, pipeFDs[1], STDOUT_FILENO);
    if (!actionError) actionError = posix_spawn_file_actions_adddup2(&actions, pipeFDs[1], STDERR_FILENO);
    if (!actionError) actionError = posix_spawn_file_actions_addclose(&actions, pipeFDs[0]);
    if (!actionError) actionError = posix_spawn_file_actions_addclose(&actions, pipeFDs[1]);
    if (actionError) {
        if (haveActions) posix_spawn_file_actions_destroy(&actions);
        close(pipeFDs[0]); close(pipeFDs[1]);
        return @{@"ok": @NO, @"exit_code": @(-1), @"error": @"Cannot configure process I/O"};
    }

    NSMutableArray<NSString *> *argvStrings = [NSMutableArray arrayWithObject:launchPath.lastPathComponent ?: launchPath];
    for (id item in arguments) {
        if ([item isKindOfClass:[NSString class]]) {
            [argvStrings addObject:item];
        } else if ([item respondsToSelector:@selector(description)]) {
            [argvStrings addObject:[item description]];
        }
    }

    char **argv = MCPCreateCStringArray(argvStrings);
    if (!argv) {
        close(pipeFDs[0]);
        close(pipeFDs[1]);
        posix_spawn_file_actions_destroy(&actions);
        return @{@"ok": @NO, @"exit_code": @(-1), @"error": @"Failed to allocate argv"};
    }

    char **envp = environ;
    NSUInteger envCount = 0;
    NSDictionary<NSString *, NSString *> *baseEnv = [[NSProcessInfo processInfo] environment] ?: @{};
    if ([envOverrides isKindOfClass:[NSDictionary class]] && envOverrides.count > 0) {
        NSMutableDictionary<NSString *, NSString *> *merged = [NSMutableDictionary dictionaryWithDictionary:baseEnv];
        [envOverrides enumerateKeysAndObjectsUsingBlock:^(id key, id obj, BOOL *stop) {
            if ([key isKindOfClass:[NSString class]] && [obj isKindOfClass:[NSString class]]) {
                merged[key] = obj;
            }
        }];
        NSMutableArray<NSString *> *envStrings = [NSMutableArray arrayWithCapacity:merged.count];
        [merged enumerateKeysAndObjectsUsingBlock:^(NSString *key, NSString *val, BOOL *stop) {
            [envStrings addObject:[NSString stringWithFormat:@"%@=%@", key, val ?: @""]];
        }];
        envCount = envStrings.count;
        envp = MCPCreateCStringArray(envStrings);
        if (!envp) {
            MCPFreeCStringArray(argv, argvStrings.count);
            close(pipeFDs[0]);
            close(pipeFDs[1]);
            posix_spawn_file_actions_destroy(&actions);
            return @{@"ok": @NO, @"exit_code": @(-1), @"error": @"Failed to allocate environment"};
        }
    }

    pid_t pid = 0;
    posix_spawnattr_t attr;
    int spawnStatus = posix_spawnattr_init(&attr);
    BOOL haveAttr = spawnStatus == 0;
#ifdef POSIX_SPAWN_CLOEXEC_DEFAULT
    if (!spawnStatus) spawnStatus = posix_spawnattr_setflags(&attr, (short)POSIX_SPAWN_CLOEXEC_DEFAULT);
#endif

    if (!spawnStatus) spawnStatus = posix_spawn(&pid, launchPath.fileSystemRepresentation, &actions, &attr, argv, envp);
    if (haveAttr) posix_spawnattr_destroy(&attr);
    MCPFreeCStringArray(argv, argvStrings.count);
    if (envCount > 0) {
        MCPFreeCStringArray(envp, envCount);
    }
    posix_spawn_file_actions_destroy(&actions);
    close(pipeFDs[1]);

    if (spawnStatus != 0) {
        close(pipeFDs[0]);
        return @{
            @"ok": @NO,
            @"exit_code": @(-1),
            @"error": [NSString stringWithFormat:@"posix_spawn failed for %@: %s", launchPath, strerror(spawnStatus)]
        };
    }

    NSMutableData *captured = [NSMutableData data];
    BOOL truncated = NO, eof = NO, failed = NO;
    NSProcessInfo *clockInfo = [NSProcessInfo processInfo];
    NSTimeInterval end = clockInfo.systemUptime + MAX(timeout, 0.1);
    int status = 0;
    pid_t w = 0;
    for (;;) {
        NSTimeInterval left = end - clockInfo.systemUptime;
        if (left <= 0) break;
        if (eof) {
            w = waitpid(pid, &status, WNOHANG);
            if (w == pid) break;
            if (w < 0) {
                if (errno == EINTR) continue;
                failed = YES;
                break;
            }
        }
        struct pollfd p = {.fd = pipeFDs[0], .events = POLLIN};
        int ms = (int)ceil(MIN(left, eof ? 0.010 : 0.100) * 1000.0);
        int ready = eof ? poll(NULL, 0, ms) : poll(&p, 1, ms);
        if (ready < 0 && errno == EINTR) continue;
        if (ready < 0 || (p.revents & POLLNVAL)) { failed = YES; break; }
        if (!ready || eof) continue;
        char buf[16384];
        ssize_t n = read(pipeFDs[0], buf, sizeof(buf));
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (n < 0) { failed = YES; break; }
        if (!n) { eof = YES; continue; }
        NSUInteger keep = MIN((NSUInteger)n, maxOutputBytes - captured.length);
        if (keep) [captured appendBytes:buf length:keep];
        if (keep < (NSUInteger)n) truncated = YES;
    }
    close(pipeFDs[0]);
    if (w != pid) {
        if (w == 0) {
            do { w = waitpid(pid, &status, WNOHANG); } while (w < 0 && errno == EINTR);
            if (w == 0) {
                kill(pid, SIGKILL);
                while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
            }
        }
        if (failed) return @{@"ok": @NO, @"exit_code": @(-1), @"error": @"Capture failed"};
        return @{
            @"ok": @NO,
            @"timed_out": @YES,
            @"exit_code": @(-1),
            @"error": [NSString stringWithFormat:@"Command timed out after %.0fs", timeout]
        };
    }

    int localExitCode = WIFEXITED(status) ? WEXITSTATUS(status)
        : (WIFSIGNALED(status) ? 128 + WTERMSIG(status) : -1);
    return @{
        @"ok": @YES,
        @"exit_code": @(localExitCode),
        @"truncated": @(truncated),
        @"output_base64": [captured base64EncodedStringWithOptions:0] ?: @""
    };
}

static NSLock *gWatchdogLock = nil;
static NSMutableDictionary<NSString *, NSDictionary *> *gArmedWatchdogs = nil;
static NSMutableDictionary<NSString *, NSNumber *> *gDetachedPids = nil;

static void MCPEnsureHelperdStateInit(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        gWatchdogLock = [[NSLock alloc] init];
        gArmedWatchdogs = [NSMutableDictionary dictionary];
        gDetachedPids = [NSMutableDictionary dictionary];
    });
}

static BOOL MCPHelperdSetAirplaneModeOff(void) {
    dlopen("/System/Library/PrivateFrameworks/AppSupport.framework/AppSupport", RTLD_LAZY);
    Class rpCls = objc_getClass("RadiosPreferences");
    if (!rpCls) return NO;
    id rp = [[rpCls alloc] init];
    if (!rp) return NO;
    SEL setSel = NSSelectorFromString(@"setAirplaneMode:");
    SEL syncSel = NSSelectorFromString(@"synchronize");
    if ([rp respondsToSelector:setSel]) {
        ((void (*)(id, SEL, BOOL))objc_msgSend)(rp, setSel, NO);
        if ([rp respondsToSelector:syncSel]) {
            ((void (*)(id, SEL))objc_msgSend)(rp, syncSel);
        }
        return YES;
    }
    return NO;
}

static BOOL MCPHelperdSetWiFiPowerOn(void) {
    void *mw = dlopen("/System/Library/PrivateFrameworks/MobileWiFi.framework/MobileWiFi", RTLD_LAZY);
    if (!mw) return NO;
    typedef void *(*WiFiClientCreateFn)(CFAllocatorRef);
    typedef void (*WiFiClientSetPropFn)(void *, CFStringRef, CFTypeRef);
    WiFiClientCreateFn createFn = (WiFiClientCreateFn)dlsym(mw, "WiFiManagerClientCreate");
    WiFiClientSetPropFn setPropFn = (WiFiClientSetPropFn)dlsym(mw, "WiFiManagerClientSetProperty");
    if (!createFn || !setPropFn) return NO;
    void *client = createFn(kCFAllocatorDefault);
    if (!client) return NO;
    setPropFn(client, CFSTR("AllowEnable"), kCFBooleanTrue);
    CFRelease(client);
    return YES;
}

static NSDictionary *MCPWatchdogArm(NSDictionary *req) {
    MCPEnsureHelperdStateInit();
    NSString *token = [req[@"token"] isKindOfClass:[NSString class]] && [req[@"token"] length] > 0
        ? req[@"token"]
        : [[NSUUID UUID] UUIDString];
    NSString *action = [req[@"action"] isKindOfClass:[NSString class]] && [req[@"action"] length] > 0
        ? [req[@"action"] lowercaseString]
        : @"airplane_off";
    double deadlineSec = [req[@"deadline_sec"] respondsToSelector:@selector(doubleValue)]
        ? [req[@"deadline_sec"] doubleValue]
        : 25.0;
    if (deadlineSec < 5.0) deadlineSec = 5.0;
    if (deadlineSec > 300.0) deadlineSec = 300.0;
    BOOL restoreWifi = [req[@"restore_wifi"] respondsToSelector:@selector(boolValue)]
        ? [req[@"restore_wifi"] boolValue]
        : NO;

    NSTimeInterval now = [[NSDate date] timeIntervalSince1970];
    NSDictionary *entry = @{
        @"token": token,
        @"action": action,
        @"restore_wifi": @(restoreWifi),
        @"armed_at": @(now),
        @"deadline_at": @(now + deadlineSec),
        @"deadline_sec": @(deadlineSec)
    };

    [gWatchdogLock lock];
    gArmedWatchdogs[token] = entry;
    [gWatchdogLock unlock];

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(deadlineSec * NSEC_PER_SEC)),
                   dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        [gWatchdogLock lock];
        BOOL claimed = gArmedWatchdogs[token] == entry;
        if (claimed) {
            [gArmedWatchdogs removeObjectForKey:token];
        }
        [gWatchdogLock unlock];

        if (!claimed) return;
        if ([action isEqualToString:@"airplane_off"] || [action isEqualToString:@"radio_recover"]) {
            MCPHelperdSetAirplaneModeOff();
        }
        if (restoreWifi || [action isEqualToString:@"wifi_on"] || [action isEqualToString:@"radio_recover"]) {
            MCPHelperdSetWiFiPowerOn();
        }
    });

    return @{
        @"ok": @YES,
        @"helperd_op": @"watchdog_arm",
        @"token": token,
        @"action": action,
        @"deadline_sec": @(deadlineSec)
    };
}

static NSDictionary *MCPWatchdogDisarm(NSDictionary *req) {
    MCPEnsureHelperdStateInit();
    NSString *token = [req[@"token"] isKindOfClass:[NSString class]] ? req[@"token"] : @"";
    BOOL wasArmed = NO;
    NSUInteger clearedCount = 0;
    [gWatchdogLock lock];
    if (token.length > 0 && ![token isEqualToString:@"*"]) {
        wasArmed = (gArmedWatchdogs[token] != nil);
        if (wasArmed) {
            clearedCount = 1;
            [gArmedWatchdogs removeObjectForKey:token];
        }
    } else {
        clearedCount = gArmedWatchdogs.count;
        wasArmed = (clearedCount > 0);
        [gArmedWatchdogs removeAllObjects];
    }
    [gWatchdogLock unlock];
    return @{
        @"ok": @YES,
        @"helperd_op": @"watchdog_disarm",
        @"token": token,
        @"was_armed": wasArmed ? @YES : @NO,
        @"cleared_count": @(clearedCount)
    };
}

static NSDictionary *MCPWatchdogStatus(void) {
    MCPEnsureHelperdStateInit();
    [gWatchdogLock lock];
    NSArray *items = [gArmedWatchdogs.allValues copy];
    [gWatchdogLock unlock];
    return @{
        @"ok": @YES,
        @"helperd_op": @"watchdog_status",
        @"armed_count": @(items.count),
        @"watchdogs": items ?: @[]
    };
}

// All callers hold the detached registry monitor.
static pid_t MCPDetachedWait(pid_t pid, int options) {
    pid_t w;
    do { w = waitpid(pid, NULL, options); } while (w < 0 && errno == EINTR);
    return w;
}

static void MCPObserveDetached(NSString *tag, pid_t pid) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(500 * NSEC_PER_MSEC)),
                   dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        @synchronized (gDetachedPids) {
            if (gDetachedPids[tag].intValue != pid) return;
            if (MCPDetachedWait(pid, WNOHANG) == 0) MCPObserveDetached(tag, pid);
            else [gDetachedPids removeObjectForKey:tag];
        }
    });
}

static BOOL MCPStopRegistered(NSString *tag, useconds_t grace) {
    pid_t pid = (pid_t)gDetachedPids[tag].intValue;
    if (pid <= 1) return NO;
    [gDetachedPids removeObjectForKey:tag];
    if (MCPDetachedWait(pid, WNOHANG) != 0) return NO;
    BOOL sent = kill(pid, SIGTERM) == 0;
    if (sent) usleep(grace);
    if (MCPDetachedWait(pid, WNOHANG) == 0) {
        if (kill(pid, SIGKILL) == 0) {
            sent = YES;
            (void)MCPDetachedWait(pid, 0);
        } else {
            sent = NO;
            gDetachedPids[tag] = @(pid); // the existing observer still owns it
        }
    }
    return sent;
}

static NSDictionary *MCPSpawnDetachedLocked(NSDictionary *req) {
    NSString *launchPath = [req[@"launch_path"] isKindOfClass:[NSString class]] ? req[@"launch_path"] : @"";
    NSArray *arguments = [req[@"arguments"] isKindOfClass:[NSArray class]] ? req[@"arguments"] : @[];
    NSDictionary *envOverrides = [req[@"environment"] isKindOfClass:[NSDictionary class]] ? req[@"environment"] : nil;
    NSString *logPath = [req[@"log_path"] isKindOfClass:[NSString class]] ? req[@"log_path"] : @"/dev/null";
    NSString *tag = [req[@"tag"] isKindOfClass:[NSString class]] && [req[@"tag"] length] > 0 ? req[@"tag"] : @"detached";

    if (!launchPath.length) {
        return @{@"ok": @NO, @"error": @"Empty launch_path"};
    }

    (void)MCPStopRegistered(tag, 120000);
    if (gDetachedPids[tag]) return @{@"ok": @NO, @"error": @"Previous child still active"};

    int logFD = open(logPath.fileSystemRepresentation, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (logFD < 0) logFD = open("/dev/null", O_WRONLY);
    if (logFD < 0 || !MCPKeepFDAboveStdio(&logFD) || fcntl(logFD, F_SETFD, FD_CLOEXEC) < 0) {
        if (logFD >= 0) close(logFD);
        return @{@"ok": @NO, @"error": @"Cannot reserve child log descriptor"};
    }

    posix_spawn_file_actions_t actions;
    int actionError = posix_spawn_file_actions_init(&actions);
    BOOL haveActions = actionError == 0;
    if (!actionError) actionError = posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    if (logFD >= 0) {
        if (!actionError) actionError = posix_spawn_file_actions_adddup2(&actions, logFD, STDOUT_FILENO);
        if (!actionError) actionError = posix_spawn_file_actions_adddup2(&actions, logFD, STDERR_FILENO);
        if (!actionError) actionError = posix_spawn_file_actions_addclose(&actions, logFD);
    }
    if (actionError) {
        if (haveActions) posix_spawn_file_actions_destroy(&actions);
        if (logFD >= 0) close(logFD);
        return @{@"ok": @NO, @"error": @"Cannot configure detached I/O"};
    }

    NSMutableArray<NSString *> *argvStrings = [NSMutableArray arrayWithObject:launchPath.lastPathComponent ?: launchPath];
    for (id item in arguments) {
        if ([item isKindOfClass:[NSString class]]) [argvStrings addObject:item];
        else if ([item respondsToSelector:@selector(description)]) [argvStrings addObject:[item description]];
    }
    char **argv = MCPCreateCStringArray(argvStrings);
    if (!argv) {
        if (logFD >= 0) close(logFD);
        posix_spawn_file_actions_destroy(&actions);
        return @{@"ok": @NO, @"error": @"Failed to allocate argv"};
    }

    char **envp = environ;
    NSUInteger envCount = 0;
    NSDictionary<NSString *, NSString *> *baseEnv = [[NSProcessInfo processInfo] environment] ?: @{};
    if ([envOverrides isKindOfClass:[NSDictionary class]] && envOverrides.count > 0) {
        NSMutableDictionary<NSString *, NSString *> *merged = [NSMutableDictionary dictionaryWithDictionary:baseEnv];
        [envOverrides enumerateKeysAndObjectsUsingBlock:^(id key, id obj, BOOL *stop) {
            if ([key isKindOfClass:[NSString class]] && [obj isKindOfClass:[NSString class]]) {
                merged[key] = obj;
            }
        }];
        NSMutableArray<NSString *> *envStrings = [NSMutableArray arrayWithCapacity:merged.count];
        [merged enumerateKeysAndObjectsUsingBlock:^(NSString *key, NSString *val, BOOL *stop) {
            [envStrings addObject:[NSString stringWithFormat:@"%@=%@", key, val ?: @""]];
        }];
        envCount = envStrings.count;
        envp = MCPCreateCStringArray(envStrings);
        if (!envp) {
            MCPFreeCStringArray(argv, argvStrings.count);
            close(logFD);
            posix_spawn_file_actions_destroy(&actions);
            return @{@"ok": @NO, @"error": @"Environment allocation failed"};
        }
    }

    pid_t pid = 0;
    posix_spawnattr_t attr;
    int spawnStatus = posix_spawnattr_init(&attr);
    BOOL haveAttr = spawnStatus == 0;
#ifdef POSIX_SPAWN_CLOEXEC_DEFAULT
    if (!spawnStatus) spawnStatus = posix_spawnattr_setflags(&attr, (short)POSIX_SPAWN_CLOEXEC_DEFAULT);
#endif
    if (!spawnStatus) spawnStatus = posix_spawn(&pid, launchPath.fileSystemRepresentation, &actions, &attr, argv, envp);
    if (haveAttr) posix_spawnattr_destroy(&attr);
    MCPFreeCStringArray(argv, argvStrings.count);
    if (envCount > 0 && envp != environ) MCPFreeCStringArray(envp, envCount);
    posix_spawn_file_actions_destroy(&actions);
    if (logFD >= 0) close(logFD);

    if (spawnStatus != 0 || pid <= 0) {
        return @{
            @"ok": @NO,
            @"error": [NSString stringWithFormat:@"posix_spawn detached failed for %@: %s", launchPath, strerror(spawnStatus)]
        };
    }

    gDetachedPids[tag] = @(pid);
    MCPObserveDetached(tag, pid);

    return @{
        @"ok": @YES,
        @"helperd_op": @"spawn_detached",
        @"tag": tag,
        @"pid": @(pid),
        @"log_path": logPath
    };
}

static NSDictionary *MCPSpawnDetachedProcessRequest(NSDictionary *req) {
    MCPEnsureHelperdStateInit();
    @synchronized (gDetachedPids) {
        return MCPSpawnDetachedLocked(req);
    }
}

static NSDictionary *MCPStopDetachedLocked(NSDictionary *req) {
    NSString *tag = [req[@"tag"] isKindOfClass:[NSString class]] ? req[@"tag"] : @"";
    pid_t pid = [req[@"pid"] respondsToSelector:@selector(intValue)] ? (pid_t)[req[@"pid"] intValue] : 0;

    if (pid <= 1 && (tag.length == 0 || [tag isEqualToString:@"*"])) {
        NSUInteger stoppedCount = 0;
        for (NSString *key in gDetachedPids.allKeys) {
            if (MCPStopRegistered(key, 80000)) ++stoppedCount;
        }
        return @{
            @"ok": @(gDetachedPids.count == 0),
            @"helperd_op": @"stop_detached",
            @"tag": tag.length ? tag : @"*",
            @"stopped_count": @(stoppedCount),
            @"stopped": stoppedCount > 0 ? @YES : @NO
        };
    }

    NSString *key = tag;
    if (pid > 1 && (!tag.length || [tag isEqualToString:@"*"])) {
        key = [gDetachedPids allKeysForObject:@(pid)].firstObject;
    }
    pid_t known = key ? (pid_t)gDetachedPids[key].intValue : 0;
    if (pid <= 1) pid = known;
    BOOL stopped = known > 1 && pid == known && MCPStopRegistered(key, 120000);
    return @{
        @"ok": @(!key || gDetachedPids[key] == nil),
        @"helperd_op": @"stop_detached",
        @"tag": tag,
        @"pid": @(pid),
        @"stopped": stopped ? @YES : @NO
    };
}

static NSDictionary *MCPStopDetachedProcessRequest(NSDictionary *req) {
    MCPEnsureHelperdStateInit();
    @synchronized (gDetachedPids) {
        return MCPStopDetachedLocked(req);
    }
}

static void MCPHandleClientConnection(int clientFD) {
    @autoreleasepool {
        int yes = 1;
        struct timeval tv = {.tv_sec = 30, .tv_usec = 0};
        if (setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes)) != 0 ||
            setsockopt(clientFD, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0 ||
            setsockopt(clientFD, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0) {
            close(clientFD);
            return;
        }

        uint32_t netHeader = 0;
        if (!MCPReadExact(clientFD, &netHeader, sizeof(netHeader))) {
            close(clientFD);
            return;
        }
        uint32_t header = ntohl(netHeader);
        if (header == MCP_HELPERD_OCR_MAGIC) {
            MCPHandleOCRStreamSession(clientFD);
            return;
        }
        if (header == 0 || header > 4 * 1024 * 1024) {
            close(clientFD);
            return;
        }

        NSMutableData *reqData = [NSMutableData dataWithLength:header];
        if (!reqData || !MCPReadExact(clientFD, reqData.mutableBytes, header)) {
            close(clientFD);
            return;
        }

        NSDictionary *req = [NSJSONSerialization JSONObjectWithData:reqData options:0 error:nil];
        NSDictionary *resp = nil;
        if ([req isKindOfClass:[NSDictionary class]]) {
            NSString *op = [req[@"helperd_op"] isKindOfClass:[NSString class]] ? req[@"helperd_op"] : nil;
            if ([op isEqualToString:@"watchdog_arm"]) {
                resp = MCPWatchdogArm(req);
            } else if ([op isEqualToString:@"watchdog_disarm"]) {
                resp = MCPWatchdogDisarm(req);
            } else if ([op isEqualToString:@"watchdog_status"]) {
                resp = MCPWatchdogStatus();
            } else if ([op isEqualToString:@"spawn_detached"]) {
                resp = MCPSpawnDetachedProcessRequest(req);
            } else if ([op isEqualToString:@"stop_detached"]) {
                resp = MCPStopDetachedProcessRequest(req);
            } else {
                resp = MCPRunSyncProcessRequest(req);
            }
        } else {
            resp = @{@"ok": @NO, @"exit_code": @(-1), @"error": @"Malformed helperd request JSON"};
        }

        NSData *respData = [NSJSONSerialization dataWithJSONObject:resp options:0 error:nil];
        if (respData.length > 0 && respData.length <= 32 * 1024 * 1024) {
            uint32_t netRespLen = htonl((uint32_t)respData.length);
            if (MCPWriteAll(clientFD, &netRespLen, sizeof(netRespLen))) {
                MCPWriteAll(clientFD, respData.bytes, respData.length);
            }
        }
        close(clientFD);
    }
}

static int MCPCreateUnixListener(const char *sockPath) {
    unlink(sockPath);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    fcntl(fd, F_SETFD, FD_CLOEXEC);

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strlcpy(addr.sun_path, sockPath, sizeof(addr.sun_path));

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    chmod(sockPath, 0666);
    if (listen(fd, 64) != 0) {
        close(fd);
        unlink(sockPath);
        return -1;
    }
    return fd;
}

static int MCPCreateTCPListener(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    fcntl(fd, F_SETFD, FD_CLOEXEC);

    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    if (listen(fd, 64) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void MCPKillPreviousHelperDaemon(void) {
    NSString *pidPath = MCPResolveJBPath(@MCP_HELPERD_PID_REL);
    const char *fsPid = pidPath.fileSystemRepresentation;
    if (!fsPid || !*fsPid) return;
    FILE *f = fopen(fsPid, "r");
    if (!f) return;
    int oldPid = 0;
    if (fscanf(f, "%d", &oldPid) == 1 && oldPid > 1 && oldPid != (int)getpid()) {
        kill((pid_t)oldPid, SIGKILL);
        usleep(50000);
    }
    fclose(f);
    unlink(fsPid);
}

static void MCPWritePidFile(void) {
    NSString *pidPath = MCPResolveJBPath(@MCP_HELPERD_PID_REL);
    const char *fsPid = pidPath.fileSystemRepresentation;
    if (!fsPid || !*fsPid) return;
    FILE *f = fopen(fsPid, "w");
    if (!f) return;
    fprintf(f, "%d\n", (int)getpid());
    fclose(f);
    chmod(fsPid, 0644);
}

static int MCPSpawnDetachedDaemon(const char *arg0) {
    char exePath[1024];
    uint32_t size = sizeof(exePath);
    const char *spawnPath = arg0;
    if (_NSGetExecutablePath(exePath, &size) == 0 && exePath[0] != '\0') {
        spawnPath = exePath;
    }

    for (int fd = 3; fd < 1024; fd++) {
        close(fd);
    }

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);

    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
#ifdef POSIX_SPAWN_CLOEXEC_DEFAULT
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT);
#endif

    char *argv[] = {(char *)spawnPath, NULL};
    pid_t pid = 0;
    int rc = posix_spawn(&pid, spawnPath, &actions, &attr, argv, environ);
    posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&actions);
    return rc == 0 ? 0 : 1;
}

int main(int argc, char *argv[]) {
    @autoreleasepool {
        signal(SIGPIPE, SIG_IGN);

        NSString *workDir = MCPResolveJBPath(@MCP_HELPERD_WORK_DIR);
        NSString *tmpDir = MCPResolveJBPath(@"/var/tmp");
        const char *fsWorkDir = workDir.fileSystemRepresentation;
        const char *fsTmpDir = tmpDir.fileSystemRepresentation;
        if (fsWorkDir && *fsWorkDir) {
            [[NSFileManager defaultManager] createDirectoryAtPath:workDir withIntermediateDirectories:YES attributes:nil error:nil];
            chmod(fsWorkDir, 0777);
            chown(fsWorkDir, 501, 501);
        }
        if (fsTmpDir && *fsTmpDir) {
            [[NSFileManager defaultManager] createDirectoryAtPath:tmpDir withIntermediateDirectories:YES attributes:nil error:nil];
            chmod(fsTmpDir, 01777);
        }

        if (argc > 1 && strcmp(argv[1], "--daemon") == 0) {
            return MCPSpawnDetachedDaemon(argv[0]);
        }

        setsid();
        usleep(150000);
        MCPKillPreviousHelperDaemon();

        if (getuid() == 0 || geteuid() == 0) {
            setgid(501);
            setegid(501);
            setuid(501);
            seteuid(501);
        }

        if (fsWorkDir && *fsWorkDir) {
            mkdir(fsWorkDir, 0777);
            chmod(fsWorkDir, 0777);
        }
        MCPWritePidFile();

        NSString *sockPath = MCPResolveJBPath(@MCP_HELPERD_SOCK_REL);
        int unixFD = sockPath.length ? MCPCreateUnixListener(sockPath.fileSystemRepresentation) : -1;
        int tcpFD = MCPCreateTCPListener(MCP_HELPERD_TCP_PORT);
        if (unixFD < 0 && tcpFD < 0) {
            return 1;
        }

        static NSMutableArray *activeSources;
        activeSources = [NSMutableArray array];
        dispatch_queue_t acceptQueue = dispatch_queue_create("com.witchan.mcp-helperd.accept", DISPATCH_QUEUE_CONCURRENT);
        void (^registerListener)(int) = ^(int listenFD) {
            if (listenFD < 0) return;
            int flags = fcntl(listenFD, F_GETFL);
            if (flags < 0 || fcntl(listenFD, F_SETFL, flags | O_NONBLOCK) < 0) {
                close(listenFD);
                return;
            }
            dispatch_source_t src = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)listenFD, 0, acceptQueue);
            if (!src) { close(listenFD); return; }
            [activeSources addObject:src];
            dispatch_source_set_event_handler(src, ^{
                int clientFD = accept(listenFD, NULL, NULL);
                if (clientFD >= 0) {
                    int clientFlags = fcntl(clientFD, F_GETFL);
                    if (clientFlags < 0 || fcntl(clientFD, F_SETFL, clientFlags & ~O_NONBLOCK) < 0 ||
                        fcntl(clientFD, F_SETFD, FD_CLOEXEC) < 0) {
                        close(clientFD);
                        return;
                    }
                    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
                        MCPHandleClientConnection(clientFD);
                    });
                }
            });
            dispatch_resume(src);
        };

        registerListener(unixFD);
        registerListener(tcpFD);

        if (activeSources.count == 0) return 1;
        dispatch_main();
    }
    return 0;
}
