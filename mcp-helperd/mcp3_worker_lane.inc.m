/*
 * mcp3_worker_lane.inc.m — Persistent Framed "MCP3" Hot-Path Worker Lane for mcp-helperd
 *
 * Wave 3 Integration (inside mcp-helperd/main.m):
 *   1. Move the #import/#include lines below to the top of mcp-helperd/main.m (outside class impl bodies),
 *      OR keep `#include "mcp3_worker_lane.inc.m"` at file scope after MCPReadExact / MCPWriteAll / MCPResolveJBPath.
 *   2. Inside MCPHandleClientConnection(int clientFD), right after `uint32_t header = ntohl(netHeader);`:
 *        if (header == MCP3_PROTOCOL_MAGIC) {
 *            MCP3HandlePersistentSession(clientFD);
 *            return;
 *        }
 *
 * Protocol:
 *   12-byte big-endian header: [uint32 magic=0x4D435033][uint32 req_id][uint32 payload_len]
 *   UTF-8 JSON payload: 1 .. 16 MiB
 *   Serves multiple requests over one persistent FD without posix_spawn overhead.
 */

#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonDigest.h>
#import <arpa/inet.h>
#import <dlfcn.h>
#import <errno.h>
#import <fcntl.h>
#include <math.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <poll.h>
#import <sqlite3.h>
#import <stdlib.h>
#import <string.h>
#import <sys/socket.h>
#import <sys/stat.h>
#import <sys/time.h>
#import <unistd.h>

#ifndef MCP3_PROTOCOL_MAGIC
#define MCP3_PROTOCOL_MAGIC      0x4D435033U /* "MCP3" */
#endif
#define MCP3_MAX_PAYLOAD_BYTES   (16U * 1024U * 1024U)
#define MCP3_HEADER_BYTES        12U
#define MCP3_SESSION_IDLE_SEC    120.0
#define MCP3_MAX_REQS_PER_CONN   10000U

static BOOL MCP3LaneReadExactWithDeadline(int fd, void *buf, size_t len, NSTimeInterval deadline) {
    uint8_t *p = (uint8_t *)buf;
    NSProcessInfo *clock = [NSProcessInfo processInfo];
    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    while (len > 0) {
        NSTimeInterval left = deadline - clock.systemUptime;
        if (left <= 0.0) return NO;
        int ms = (int)ceil(MIN(left, 30.0) * 1000.0);
        if (ms < 1) ms = 1;
        int rc = poll(&pfd, 1, ms);
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0) return NO;
        if (pfd.revents & (POLLERR | POLLNVAL)) return NO;
        ssize_t n = recv(fd, p, len, MSG_DONTWAIT);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0) return NO;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return YES;
}

static BOOL MCP3LaneWriteExactWithDeadline(int fd, const void *buf, size_t len, NSTimeInterval deadline) {
    const uint8_t *p = (const uint8_t *)buf;
    NSProcessInfo *clock = [NSProcessInfo processInfo];
    struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
    while (len > 0) {
        NSTimeInterval left = deadline - clock.systemUptime;
        if (left <= 0.0) return NO;
        int ms = (int)ceil(MIN(left, 30.0) * 1000.0);
        if (ms < 1) ms = 1;
        int rc = poll(&pfd, 1, ms);
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0) return NO;
        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) return NO;
        ssize_t n = send(fd, p, len, MSG_DONTWAIT);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0) return NO;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return YES;
}

static void MCP3LanePumpRunLoopWait(dispatch_semaphore_t sem, NSTimeInterval timeoutSec) {
    if (!sem) return;
    NSProcessInfo *clock = [NSProcessInfo processInfo];
    NSTimeInterval deadline = clock.systemUptime + MAX(0.1, timeoutSec);
    while (clock.systemUptime < deadline) {
        if (dispatch_semaphore_wait(sem, DISPATCH_TIME_NOW) == 0) return;
        NSTimeInterval left = deadline - clock.systemUptime;
        if (left <= 0.0) break;
        if ([NSThread isMainThread]) {
            CFRunLoopRunResult r = CFRunLoopRunInMode(kCFRunLoopDefaultMode, MIN(0.05, left), true);
            if (r == kCFRunLoopRunFinished || r == kCFRunLoopRunStopped) {
                usleep(10000);
            }
        } else {
            if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(MIN(0.05, left) * NSEC_PER_SEC))) == 0) {
                return;
            }
        }
    }
}

static NSString *MCP3LaneHexString(const unsigned char *bytes, size_t len) {
    static const char kHex[] = "0123456789abcdef";
    char *out = malloc(len * 2 + 1);
    if (!out) return @"";
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = kHex[(bytes[i] >> 4) & 0x0F];
        out[i * 2 + 1] = kHex[bytes[i] & 0x0F];
    }
    out[len * 2] = '\0';
    NSString *s = [NSString stringWithUTF8String:out];
    free(out);
    return s ?: @"";
}

static NSString *MCP3LaneFileTypeString(mode_t mode) {
    if (S_ISREG(mode)) return @"file";
    if (S_ISDIR(mode)) return @"dir";
    if (S_ISLNK(mode)) return @"symlink";
    if (S_ISFIFO(mode)) return @"fifo";
    if (S_ISSOCK(mode)) return @"socket";
    if (S_ISCHR(mode)) return @"char";
    if (S_ISBLK(mode)) return @"block";
    return @"other";
}

static id MCP3LaneJSONSafeObject(id obj, NSUInteger depth) {
    if (depth > 24 || !obj || obj == [NSNull null]) return [NSNull null];
    if ([obj isKindOfClass:[NSString class]]) return obj;
    if ([obj isKindOfClass:[NSNumber class]]) {
        double d = [obj doubleValue];
        if (!isfinite(d)) return [obj description];
        return obj;
    }
    if ([obj isKindOfClass:[NSData class]]) {
        NSData *data = (NSData *)obj;
        if (data.length > 512U * 1024U) {
            return @{@"_type": @"data_truncated", @"length": @(data.length)};
        }
        return @{@"_type": @"data_base64", @"base64": [data base64EncodedStringWithOptions:0] ?: @""};
    }
    if ([obj isKindOfClass:[NSDate class]]) {
        return @{@"_type": @"date_epoch", @"epoch": @([(NSDate *)obj timeIntervalSince1970])};
    }
    if ([obj isKindOfClass:[NSArray class]]) {
        NSArray *arr = (NSArray *)obj;
        NSMutableArray *out = [NSMutableArray arrayWithCapacity:arr.count];
        for (id elem in arr) {
            [out addObject:MCP3LaneJSONSafeObject(elem, depth + 1)];
        }
        return out;
    }
    if ([obj isKindOfClass:[NSDictionary class]]) {
        NSDictionary *dict = (NSDictionary *)obj;
        NSMutableDictionary *out = [NSMutableDictionary dictionaryWithCapacity:dict.count];
        [dict enumerateKeysAndObjectsUsingBlock:^(id key, id val, BOOL *stop) {
            out[[key description]] = MCP3LaneJSONSafeObject(val, depth + 1);
        }];
        return out;
    }
    return [obj description] ?: [NSNull null];
}

static id MCP3LaneDecodePlistValue(id val) {
    if ([val isKindOfClass:[NSDictionary class]]) {
        NSDictionary *d = (NSDictionary *)val;
        NSString *tag = [d[@"_type"] isKindOfClass:[NSString class]] ? d[@"_type"] : nil;
        if ([tag isEqualToString:@"data_base64"] && [d[@"base64"] isKindOfClass:[NSString class]]) {
            NSData *decoded = [[NSData alloc] initWithBase64EncodedString:d[@"base64"] options:0];
            if (decoded) return decoded;
        } else if ([tag isEqualToString:@"date_epoch"] && [d[@"epoch"] respondsToSelector:@selector(doubleValue)]) {
            return [NSDate dateWithTimeIntervalSince1970:[d[@"epoch"] doubleValue]];
        }
    }
    return val;
}

static id MCP3LaneGetKeyPath(id root, NSString *keyPath) {
    if (!keyPath.length) return root;
    NSArray<NSString *> *parts = [keyPath componentsSeparatedByString:@"."];
    id cur = root;
    for (NSString *part in parts) {
        if (!part.length) continue;
        if ([cur isKindOfClass:[NSDictionary class]]) {
            cur = ((NSDictionary *)cur)[part];
        } else if ([cur isKindOfClass:[NSArray class]]) {
            char *end = NULL;
            long idx = strtol(part.UTF8String ?: "", &end, 10);
            if (!end || *end != '\0' || idx < 0 || (NSUInteger)idx >= ((NSArray *)cur).count) return nil;
            cur = ((NSArray *)cur)[(NSUInteger)idx];
        } else {
            return nil;
        }
        if (!cur) return nil;
    }
    return cur;
}

static BOOL MCP3LaneSetKeyPath(id root, NSString *keyPath, id value) {
    NSArray<NSString *> *rawParts = [keyPath componentsSeparatedByString:@"."];
    NSMutableArray<NSString *> *parts = [NSMutableArray array];
    for (NSString *p in rawParts) {
        if (p.length) [parts addObject:p];
    }
    if (parts.count == 0) return NO;

    id cur = root;
    for (NSUInteger i = 0; i + 1 < parts.count; i++) {
        NSString *part = parts[i];
        if (![cur isKindOfClass:[NSMutableDictionary class]]) return NO;
        NSMutableDictionary *dict = (NSMutableDictionary *)cur;
        id next = dict[part];
        if ([next isKindOfClass:[NSDictionary class]] && ![next isKindOfClass:[NSMutableDictionary class]]) {
            next = [next mutableCopy];
            dict[part] = next;
        } else if (![next isKindOfClass:[NSMutableDictionary class]]) {
            next = [NSMutableDictionary dictionary];
            dict[part] = next;
        }
        cur = next;
    }
    if (![cur isKindOfClass:[NSMutableDictionary class]]) return NO;
    NSString *leaf = parts.lastObject;
    if (value == nil || value == [NSNull null]) {
        [(NSMutableDictionary *)cur removeObjectForKey:leaf];
    } else {
        ((NSMutableDictionary *)cur)[leaf] = MCP3LaneDecodePlistValue(value);
    }
    return YES;
}

#pragma mark - MCP3 Hot-Path Handlers

static NSDictionary *MCP3OpStat(NSDictionary *req) {
    NSString *path = [req[@"path"] isKindOfClass:[NSString class]] ? req[@"path"] : @"";
    if (!path.length) return @{@"ok": @NO, @"error": @"path is required"};
    struct stat st;
    if (lstat(path.fileSystemRepresentation, &st) != 0) {
        return @{@"ok": @NO, @"errno": @(errno), @"error": [NSString stringWithUTF8String:strerror(errno)] ?: @"stat failed"};
    }
    NSMutableDictionary *res = [NSMutableDictionary dictionary];
    res[@"ok"] = @YES;
    res[@"exists"] = @YES;
    res[@"path"] = path;
    res[@"type"] = MCP3LaneFileTypeString(st.st_mode);
    res[@"mode"] = [NSString stringWithFormat:@"%04o", (unsigned int)(st.st_mode & 07777)];
    res[@"uid"] = @(st.st_uid);
    res[@"gid"] = @(st.st_gid);
    res[@"size"] = @((unsigned long long)st.st_size);
    res[@"mtime"] = @((double)st.st_mtimespec.tv_sec + (double)st.st_mtimespec.tv_nsec / 1e9);
    res[@"ctime"] = @((double)st.st_ctimespec.tv_sec + (double)st.st_ctimespec.tv_nsec / 1e9);
    res[@"inode"] = @((unsigned long long)st.st_ino);
    if (S_ISLNK(st.st_mode)) {
        char linkBuf[1024];
        ssize_t n = readlink(path.fileSystemRepresentation, linkBuf, sizeof(linkBuf) - 1);
        if (n >= 0) {
            linkBuf[n] = '\0';
            res[@"symlink_target"] = [NSString stringWithUTF8String:linkBuf] ?: @"";
        }
    }
    return res;
}

static NSDictionary *MCP3OpReadFile(NSDictionary *req) {
    NSString *path = [req[@"path"] isKindOfClass:[NSString class]] ? req[@"path"] : @"";
    if (!path.length) return @{@"ok": @NO, @"error": @"path is required"};
    uint64_t offset = [req[@"offset"] respondsToSelector:@selector(unsignedLongLongValue)]
        ? [req[@"offset"] unsignedLongLongValue] : 0;
    NSUInteger maxBytes = [req[@"max_bytes"] respondsToSelector:@selector(unsignedIntegerValue)]
        ? [req[@"max_bytes"] unsignedIntegerValue] : (1024U * 1024U);
    if (maxBytes == 0) maxBytes = 1024U * 1024U;
    if (maxBytes > 8U * 1024U * 1024U) maxBytes = 8U * 1024U * 1024U;

    int fd = open(path.fileSystemRepresentation, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return @{@"ok": @NO, @"errno": @(errno), @"error": [NSString stringWithUTF8String:strerror(errno)] ?: @"open failed"};
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int e = errno;
        close(fd);
        return @{@"ok": @NO, @"errno": @(e), @"error": [NSString stringWithUTF8String:strerror(e)] ?: @"fstat failed"};
    }
    if (S_ISDIR(st.st_mode)) {
        close(fd);
        return @{@"ok": @NO, @"error": @"Path is a directory"};
    }

    uint64_t fileSize = (st.st_size > 0) ? (uint64_t)st.st_size : 0;
    if (offset > 0 && lseek(fd, (off_t)offset, SEEK_SET) < 0) {
        int e = errno;
        close(fd);
        return @{@"ok": @NO, @"errno": @(e), @"error": [NSString stringWithUTF8String:strerror(e)] ?: @"lseek failed"};
    }

    NSMutableData *buf = [NSMutableData dataWithCapacity:MIN(maxBytes, (NSUInteger)(fileSize > offset ? fileSize - offset : 4096))];
    uint8_t scratch[32768];
    BOOL truncated = NO;
    while (buf.length < maxBytes) {
        size_t want = MIN(sizeof(scratch), maxBytes - buf.length);
        ssize_t n = read(fd, scratch, want);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            int e = errno;
            close(fd);
            return @{@"ok": @NO, @"errno": @(e), @"error": [NSString stringWithUTF8String:strerror(e)] ?: @"read failed"};
        }
        if (n == 0) break;
        [buf appendBytes:scratch length:(size_t)n];
    }
    if (buf.length == maxBytes) {
        uint8_t probe = 0;
        ssize_t more = read(fd, &probe, 1);
        if (more > 0) truncated = YES;
    }
    close(fd);

    return @{
        @"ok": @YES,
        @"path": path,
        @"size": @(fileSize),
        @"offset": @(offset),
        @"bytes_read": @(buf.length),
        @"truncated": @(truncated),
        @"data_base64": [buf base64EncodedStringWithOptions:0] ?: @""
    };
}

static NSDictionary *MCP3OpHashFile(NSDictionary *req) {
    NSString *path = [req[@"path"] isKindOfClass:[NSString class]] ? req[@"path"] : @"";
    if (!path.length) return @{@"ok": @NO, @"error": @"path is required"};
    NSString *alg = [req[@"algorithm"] isKindOfClass:[NSString class]] ? [req[@"algorithm"] lowercaseString] : @"sha256";

    int fd = open(path.fileSystemRepresentation, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return @{@"ok": @NO, @"errno": @(errno), @"error": [NSString stringWithUTF8String:strerror(errno)] ?: @"open failed"};
    }
    struct stat st;
    uint64_t totalBytes = 0;
    if (fstat(fd, &st) == 0 && S_ISDIR(st.st_mode)) {
        close(fd);
        return @{@"ok": @NO, @"error": @"Cannot hash directory"};
    }

    uint8_t buf[65536];
    NSString *digestHex = nil;
    if ([alg isEqualToString:@"sha512"]) {
        CC_SHA512_CTX ctx;
        CC_SHA512_Init(&ctx);
        for (;;) {
            ssize_t n = read(fd, buf, sizeof(buf));
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) { close(fd); return @{@"ok": @NO, @"error": @"read error during hash"}; }
            if (n == 0) break;
            CC_SHA512_Update(&ctx, buf, (CC_LONG)n);
            totalBytes += (uint64_t)n;
        }
        unsigned char digest[CC_SHA512_DIGEST_LENGTH];
        CC_SHA512_Final(digest, &ctx);
        digestHex = MCP3LaneHexString(digest, sizeof(digest));
    } else if ([alg isEqualToString:@"sha1"]) {
        CC_SHA1_CTX ctx;
        CC_SHA1_Init(&ctx);
        for (;;) {
            ssize_t n = read(fd, buf, sizeof(buf));
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) { close(fd); return @{@"ok": @NO, @"error": @"read error during hash"}; }
            if (n == 0) break;
            CC_SHA1_Update(&ctx, buf, (CC_LONG)n);
            totalBytes += (uint64_t)n;
        }
        unsigned char digest[CC_SHA1_DIGEST_LENGTH];
        CC_SHA1_Final(digest, &ctx);
        digestHex = MCP3LaneHexString(digest, sizeof(digest));
    } else {
        alg = @"sha256";
        CC_SHA256_CTX ctx;
        CC_SHA256_Init(&ctx);
        for (;;) {
            ssize_t n = read(fd, buf, sizeof(buf));
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) { close(fd); return @{@"ok": @NO, @"error": @"read error during hash"}; }
            if (n == 0) break;
            CC_SHA256_Update(&ctx, buf, (CC_LONG)n);
            totalBytes += (uint64_t)n;
        }
        unsigned char digest[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256_Final(digest, &ctx);
        digestHex = MCP3LaneHexString(digest, sizeof(digest));
    }
    close(fd);

    return @{
        @"ok": @YES,
        @"path": path,
        @"algorithm": alg,
        @"size": @(totalBytes),
        @"hash": digestHex ?: @""
    };
}

static NSDictionary *MCP3OpPlistGet(NSDictionary *req) {
    NSString *path = [req[@"path"] isKindOfClass:[NSString class]] ? req[@"path"] : @"";
    if (!path.length) return @{@"ok": @NO, @"error": @"path is required"};
    NSString *keyPath = [req[@"key_path"] isKindOfClass:[NSString class]] ? req[@"key_path"] : nil;

    NSError *err = nil;
    NSData *data = [NSData dataWithContentsOfFile:path options:0 error:&err];
    if (!data) {
        return @{@"ok": @NO, @"error": err.localizedDescription ?: @"Failed to read plist"};
    }
    NSPropertyListFormat fmt = NSPropertyListXMLFormat_v1_0;
    id plist = [NSPropertyListSerialization propertyListWithData:data
                                                         options:NSPropertyListImmutable
                                                          format:&fmt
                                                           error:&err];
    if (!plist) {
        return @{@"ok": @NO, @"error": err.localizedDescription ?: @"Invalid plist format"};
    }

    id val = keyPath.length ? MCP3LaneGetKeyPath(plist, keyPath) : plist;
    NSString *fmtName = (fmt == NSPropertyListBinaryFormat_v1_0) ? @"binary"
        : ((fmt == NSPropertyListOpenStepFormat) ? @"openstep" : @"xml");
    return @{
        @"ok": @YES,
        @"path": path,
        @"key_path": keyPath ?: @"",
        @"found": @(val != nil),
        @"format": fmtName,
        @"value": MCP3LaneJSONSafeObject(val, 0)
    };
}

static NSDictionary *MCP3OpPlistSet(NSDictionary *req) {
    NSString *path = [req[@"path"] isKindOfClass:[NSString class]] ? req[@"path"] : @"";
    NSString *keyPath = [req[@"key_path"] isKindOfClass:[NSString class]] ? req[@"key_path"] : @"";
    if (!path.length || !keyPath.length) {
        return @{@"ok": @NO, @"error": @"path and key_path are required"};
    }
    NSString *reqFmt = [req[@"format"] isKindOfClass:[NSString class]] ? [req[@"format"] lowercaseString] : nil;
    NSError *err = nil;
    NSPropertyListFormat fmt = NSPropertyListXMLFormat_v1_0;
    NSMutableDictionary *root = nil;

    NSData *existing = [NSData dataWithContentsOfFile:path options:0 error:nil];
    if (existing.length > 0) {
        id parsed = [NSPropertyListSerialization propertyListWithData:existing
                                                              options:NSPropertyListMutableContainersAndLeaves
                                                               format:&fmt
                                                                error:&err];
        if (!parsed) {
            return @{@"ok": @NO, @"error": err.localizedDescription ?: @"Existing plist is corrupt"};
        }
        if ([parsed isKindOfClass:[NSMutableDictionary class]]) {
            root = parsed;
        } else if ([parsed isKindOfClass:[NSDictionary class]]) {
            root = [parsed mutableCopy];
        } else {
            return @{@"ok": @NO, @"error": @"Root plist object is not a dictionary"};
        }
    } else {
        root = [NSMutableDictionary dictionary];
    }

    if (!MCP3LaneSetKeyPath(root, keyPath, req[@"value"])) {
        return @{@"ok": @NO, @"error": @"Failed to assign key_path"};
    }

    if ([reqFmt isEqualToString:@"binary"]) fmt = NSPropertyListBinaryFormat_v1_0;
    else if ([reqFmt isEqualToString:@"xml"]) fmt = NSPropertyListXMLFormat_v1_0;

    NSData *outData = [NSPropertyListSerialization dataWithPropertyList:root format:fmt options:0 error:&err];
    if (!outData) {
        return @{@"ok": @NO, @"error": err.localizedDescription ?: @"Failed to serialize plist"};
    }

    struct stat origStat;
    BOOL hadOrig = (stat(path.fileSystemRepresentation, &origStat) == 0);
    NSString *tmpPath = [NSString stringWithFormat:@"%@.mcp3.%u.tmp", path, arc4random()];
    if (![outData writeToFile:tmpPath options:0 error:&err]) {
        return @{@"ok": @NO, @"error": err.localizedDescription ?: @"Failed to write temp plist"};
    }
    if (hadOrig) {
        chmod(tmpPath.fileSystemRepresentation, origStat.st_mode & 07777);
        chown(tmpPath.fileSystemRepresentation, origStat.st_uid, origStat.st_gid);
    }
    if (rename(tmpPath.fileSystemRepresentation, path.fileSystemRepresentation) != 0) {
        int e = errno;
        unlink(tmpPath.fileSystemRepresentation);
        return @{@"ok": @NO, @"errno": @(e), @"error": [NSString stringWithUTF8String:strerror(e)] ?: @"Atomic rename failed"};
    }
    return @{@"ok": @YES, @"path": path, @"key_path": keyPath, @"bytes_written": @(outData.length)};
}

typedef int (*MCP3SqliteOpenV2Fn)(const char *, sqlite3 **, int, const char *);
typedef int (*MCP3SqliteCloseFn)(sqlite3 *);
typedef int (*MCP3SqliteBusyTimeoutFn)(sqlite3 *, int);
typedef int (*MCP3SqlitePrepareV2Fn)(sqlite3 *, const char *, int, sqlite3_stmt **, const char **);
typedef int (*MCP3SqliteStepFn)(sqlite3_stmt *);
typedef int (*MCP3SqliteFinalizeFn)(sqlite3_stmt *);
typedef int (*MCP3SqliteColCountFn)(sqlite3_stmt *);
typedef const char *(*MCP3SqliteColNameFn)(sqlite3_stmt *, int);
typedef int (*MCP3SqliteColTypeFn)(sqlite3_stmt *, int);
typedef int64_t (*MCP3SqliteColInt64Fn)(sqlite3_stmt *, int);
typedef double (*MCP3SqliteColDoubleFn)(sqlite3_stmt *, int);
typedef const unsigned char *(*MCP3SqliteColTextFn)(sqlite3_stmt *, int);
typedef const void *(*MCP3SqliteColBlobFn)(sqlite3_stmt *, int);
typedef int (*MCP3SqliteColBytesFn)(sqlite3_stmt *, int);
typedef const char *(*MCP3SqliteErrMsgFn)(sqlite3 *);

static NSDictionary *MCP3OpSqliteQuery(NSDictionary *req) {
    NSString *dbPath = [req[@"path"] isKindOfClass:[NSString class]] ? req[@"path"] : @"";
    NSString *sql = [req[@"sql"] isKindOfClass:[NSString class]] ? [req[@"sql"] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] : @"";
    if (!dbPath.length || !sql.length) {
        return @{@"ok": @NO, @"error": @"path and sql are required"};
    }
    NSUInteger limit = [req[@"limit"] respondsToSelector:@selector(unsignedIntegerValue)]
        ? [req[@"limit"] unsignedIntegerValue] : 200;
    if (limit == 0) limit = 200;
    if (limit > 5000) limit = 5000;

    NSString *upper = [sql uppercaseString];
    BOOL allowed = [upper hasPrefix:@"SELECT "] || [upper hasPrefix:@"SELECT\n"] ||
                   [upper hasPrefix:@"WITH "] || [upper hasPrefix:@"PRAGMA "] ||
                   [upper hasPrefix:@"EXPLAIN "];
    if (!allowed) {
        return @{@"ok": @NO, @"error": @"MCP3 sqlite_query allows read-only SELECT/WITH/PRAGMA/EXPLAIN only"};
    }

    static void *sLib = NULL;
    static MCP3SqliteOpenV2Fn fnOpen = NULL;
    static MCP3SqliteCloseFn fnClose = NULL;
    static MCP3SqliteBusyTimeoutFn fnBusy = NULL;
    static MCP3SqlitePrepareV2Fn fnPrep = NULL;
    static MCP3SqliteStepFn fnStep = NULL;
    static MCP3SqliteFinalizeFn fnFin = NULL;
    static MCP3SqliteColCountFn fnColCount = NULL;
    static MCP3SqliteColNameFn fnColName = NULL;
    static MCP3SqliteColTypeFn fnColType = NULL;
    static MCP3SqliteColInt64Fn fnColInt64 = NULL;
    static MCP3SqliteColDoubleFn fnColDouble = NULL;
    static MCP3SqliteColTextFn fnColText = NULL;
    static MCP3SqliteColBlobFn fnColBlob = NULL;
    static MCP3SqliteColBytesFn fnColBytes = NULL;
    static MCP3SqliteErrMsgFn fnErrMsg = NULL;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        sLib = dlopen("/usr/lib/libsqlite3.dylib", RTLD_LAZY);
        if (sLib) {
            fnOpen = (MCP3SqliteOpenV2Fn)dlsym(sLib, "sqlite3_open_v2");
            fnClose = (MCP3SqliteCloseFn)dlsym(sLib, "sqlite3_close");
            fnBusy = (MCP3SqliteBusyTimeoutFn)dlsym(sLib, "sqlite3_busy_timeout");
            fnPrep = (MCP3SqlitePrepareV2Fn)dlsym(sLib, "sqlite3_prepare_v2");
            fnStep = (MCP3SqliteStepFn)dlsym(sLib, "sqlite3_step");
            fnFin = (MCP3SqliteFinalizeFn)dlsym(sLib, "sqlite3_finalize");
            fnColCount = (MCP3SqliteColCountFn)dlsym(sLib, "sqlite3_column_count");
            fnColName = (MCP3SqliteColNameFn)dlsym(sLib, "sqlite3_column_name");
            fnColType = (MCP3SqliteColTypeFn)dlsym(sLib, "sqlite3_column_type");
            fnColInt64 = (MCP3SqliteColInt64Fn)dlsym(sLib, "sqlite3_column_int64");
            fnColDouble = (MCP3SqliteColDoubleFn)dlsym(sLib, "sqlite3_column_double");
            fnColText = (MCP3SqliteColTextFn)dlsym(sLib, "sqlite3_column_text");
            fnColBlob = (MCP3SqliteColBlobFn)dlsym(sLib, "sqlite3_column_blob");
            fnColBytes = (MCP3SqliteColBytesFn)dlsym(sLib, "sqlite3_column_bytes");
            fnErrMsg = (MCP3SqliteErrMsgFn)dlsym(sLib, "sqlite3_errmsg");
        }
    });
    if (!fnOpen || !fnClose || !fnPrep || !fnStep || !fnFin) {
        return @{@"ok": @NO, @"error": @"libsqlite3 unavailable"};
    }

    sqlite3 *db = NULL;
    int rc = fnOpen(dbPath.fileSystemRepresentation, &db, SQLITE_OPEN_READONLY, NULL);
    if (rc != SQLITE_OK || !db) {
        NSString *msg = (db && fnErrMsg) ? [NSString stringWithUTF8String:fnErrMsg(db)] : @"sqlite3_open_v2 failed";
        if (db) fnClose(db);
        return @{@"ok": @NO, @"error": msg ?: @"sqlite3_open_v2 failed"};
    }
    if (fnBusy) fnBusy(db, 1500);

    sqlite3_stmt *stmt = NULL;
    rc = fnPrep(db, sql.UTF8String, -1, &stmt, NULL);
    if (rc != SQLITE_OK || !stmt) {
        NSString *msg = fnErrMsg ? [NSString stringWithUTF8String:fnErrMsg(db)] : @"sqlite3_prepare_v2 failed";
        fnClose(db);
        return @{@"ok": @NO, @"error": msg ?: @"sqlite3_prepare_v2 failed"};
    }

    int colCount = fnColCount(stmt);
    NSMutableArray<NSString *> *columns = [NSMutableArray arrayWithCapacity:(NSUInteger)MAX(colCount, 0)];
    for (int i = 0; i < colCount; i++) {
        const char *name = fnColName(stmt, i);
        [columns addObject:(name ? [NSString stringWithUTF8String:name] : [NSString stringWithFormat:@"col_%d", i])];
    }

    NSMutableArray<NSDictionary *> *rows = [NSMutableArray array];
    BOOL truncated = NO;
    while (rows.count < limit) {
        int step = fnStep(stmt);
        if (step == SQLITE_ROW) {
            NSMutableDictionary *row = [NSMutableDictionary dictionaryWithCapacity:(NSUInteger)MAX(colCount, 0)];
            for (int i = 0; i < colCount; i++) {
                int ctype = fnColType(stmt, i);
                id val = [NSNull null];
                if (ctype == SQLITE_INTEGER) {
                    val = @(fnColInt64(stmt, i));
                } else if (ctype == SQLITE_FLOAT) {
                    double dv = fnColDouble(stmt, i);
                    val = isfinite(dv) ? @(dv) : [NSNull null];
                } else if (ctype == SQLITE_TEXT) {
                    const unsigned char *txt = fnColText(stmt, i);
                    int nbytes = fnColBytes(stmt, i);
                    val = txt ? ([[NSString alloc] initWithBytes:txt length:(NSUInteger)MAX(nbytes, 0) encoding:NSUTF8StringEncoding] ?: @"") : @"";
                } else if (ctype == SQLITE_BLOB) {
                    const void *blob = fnColBlob(stmt, i);
                    int nbytes = fnColBytes(stmt, i);
                    if (blob && nbytes > 0) {
                        NSData *bd = [NSData dataWithBytes:blob length:(NSUInteger)MIN(nbytes, 65536)];
                        val = @{@"_type": @"blob_base64", @"size": @(nbytes), @"base64": [bd base64EncodedStringWithOptions:0] ?: @""};
                    }
                }
                row[columns[(NSUInteger)i]] = val;
            }
            [rows addObject:row];
        } else if (step == SQLITE_DONE) {
            break;
        } else {
            NSString *msg = fnErrMsg ? [NSString stringWithUTF8String:fnErrMsg(db)] : @"sqlite3_step error";
            fnFin(stmt);
            fnClose(db);
            return @{@"ok": @NO, @"error": msg ?: @"sqlite3_step error"};
        }
    }
    if (rows.count == limit && fnStep(stmt) == SQLITE_ROW) {
        truncated = YES;
    }

    fnFin(stmt);
    fnClose(db);
    return @{
        @"ok": @YES,
        @"columns": columns,
        @"rows": rows,
        @"row_count": @(rows.count),
        @"truncated": @(truncated)
    };
}

static NSDictionary *MCP3OpAppStoreStatus(NSDictionary *req) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        dlopen("/System/Library/Frameworks/MobileCoreServices.framework/MobileCoreServices", RTLD_LAZY);
        dlopen("/System/Library/PrivateFrameworks/StoreServices.framework/StoreServices", RTLD_LAZY);
        dlopen("/System/Library/PrivateFrameworks/AppStoreDaemon.framework/AppStoreDaemon", RTLD_LAZY);
        dlopen("/System/Library/PrivateFrameworks/InstallCoordination.framework/InstallCoordination", RTLD_LAZY);
    });

    NSString *filterBundleId = [req[@"bundle_id"] isKindOfClass:[NSString class]] ? req[@"bundle_id"] : nil;
    NSMutableArray *asdJobs = [NSMutableArray array];
    NSMutableArray *ssDownloads = [NSMutableArray array];
    NSMutableArray *ixPlaceholders = [NSMutableArray array];

    Class asdCls = objc_getClass("ASDJobManager");
    if (asdCls) {
        id mgr = [[asdCls alloc] init];
        SEL getJobs = NSSelectorFromString(@"getJobsUsingBlock:");
        if (mgr && [mgr respondsToSelector:getJobs]) {
            dispatch_semaphore_t sem = dispatch_semaphore_create(0);
            NSMutableArray *pending = [NSMutableArray array];
            void (^blk)(NSArray *) = ^(NSArray *jobs) {
                if ([jobs isKindOfClass:[NSArray class]]) {
                    for (id j in jobs) {
                        SEL bidSel = NSSelectorFromString(@"bundleID");
                        SEL pctSel = NSSelectorFromString(@"percentComplete");
                        SEL phaseSel = NSSelectorFromString(@"phase");
                        SEL idSel = NSSelectorFromString(@"persistentID");
                        id bid = [j respondsToSelector:bidSel] ? ((id (*)(id, SEL))objc_msgSend)(j, bidSel) : nil;
                        if (filterBundleId.length && ![bid isEqual:filterBundleId]) continue;
                        double pct = [j respondsToSelector:pctSel] ? ((double (*)(id, SEL))objc_msgSend)(j, pctSel) : 0.0;
                        int64_t phase = [j respondsToSelector:phaseSel] ? ((int64_t (*)(id, SEL))objc_msgSend)(j, phaseSel) : 0;
                        int64_t jid = [j respondsToSelector:idSel] ? ((int64_t (*)(id, SEL))objc_msgSend)(j, idSel) : 0;
                        [pending addObject:@{
                            @"bundle_id": [bid isKindOfClass:[NSString class]] ? bid : @"",
                            @"percent_complete": isfinite(pct) ? @(pct) : @0,
                            @"phase": @(phase),
                            @"job_id": @(jid)
                        }];
                    }
                }
                dispatch_semaphore_signal(sem);
            };
            ((void (*)(id, SEL, id))objc_msgSend)(mgr, getJobs, blk);
            MCP3LanePumpRunLoopWait(sem, 1.5);
            [asdJobs addObjectsFromArray:pending];
        }
    }

    Class ssCls = objc_getClass("SSDownloadManager");
    SEL swSel = NSSelectorFromString(@"softwareDownloadManager");
    if (ssCls && [ssCls respondsToSelector:swSel]) {
        id dlMgr = ((id (*)(id, SEL))objc_msgSend)(ssCls, swSel);
        SEL dlsSel = NSSelectorFromString(@"downloads");
        NSArray *dls = (dlMgr && [dlMgr respondsToSelector:dlsSel]) ? ((id (*)(id, SEL))objc_msgSend)(dlMgr, dlsSel) : nil;
        if ([dls isKindOfClass:[NSArray class]]) {
            for (id dl in [dls copy]) {
                SEL valSel = NSSelectorFromString(@"valueForProperty:");
                SEL pctSel = NSSelectorFromString(@"percentComplete");
                SEL phaseSel = NSSelectorFromString(@"downloadPhaseIdentifier");
                id bid = [dl respondsToSelector:valSel] ? ((id (*)(id, SEL, id))objc_msgSend)(dl, valSel, @"bundle-id") : nil;
                if (filterBundleId.length && ![bid isEqual:filterBundleId]) continue;
                double pct = [dl respondsToSelector:pctSel] ? ((double (*)(id, SEL))objc_msgSend)(dl, pctSel) : 0.0;
                id phase = [dl respondsToSelector:phaseSel] ? ((id (*)(id, SEL))objc_msgSend)(dl, phaseSel) : @"";
                [ssDownloads addObject:@{
                    @"bundle_id": [bid isKindOfClass:[NSString class]] ? bid : @"",
                    @"percent_complete": isfinite(pct) ? @(pct) : @0,
                    @"phase": [phase isKindOfClass:[NSString class]] ? phase : @""
                }];
            }
        }
    }

    Class lsCls = objc_getClass("LSApplicationWorkspace");
    SEL defWs = NSSelectorFromString(@"defaultWorkspace");
    if (lsCls && [lsCls respondsToSelector:defWs]) {
        id ws = ((id (*)(id, SEL))objc_msgSend)(lsCls, defWs);
        SEL phSel = NSSelectorFromString(@"placeholderApplications");
        NSArray *phs = (ws && [ws respondsToSelector:phSel]) ? ((id (*)(id, SEL))objc_msgSend)(ws, phSel) : nil;
        if ([phs isKindOfClass:[NSArray class]]) {
            for (id proxy in phs) {
                SEL idSel = NSSelectorFromString(@"applicationIdentifier");
                id bid = [proxy respondsToSelector:idSel] ? ((id (*)(id, SEL))objc_msgSend)(proxy, idSel) : nil;
                if ([bid isKindOfClass:[NSString class]] && (!filterBundleId.length || [bid isEqualToString:filterBundleId])) {
                    [ixPlaceholders addObject:bid];
                }
            }
        }
    }

    return @{
        @"ok": @YES,
        @"asd_jobs": asdJobs,
        @"ss_downloads": ssDownloads,
        @"ix_placeholders": ixPlaceholders,
        @"active_jobs": @(asdJobs.count + ssDownloads.count + ixPlaceholders.count)
    };
}

static NSDictionary *MCP3DispatchOp(NSDictionary *req) {
    NSString *op = [req[@"op"] isKindOfClass:[NSString class]] ? [req[@"op"] lowercaseString]
                 : ([req[@"helperd_op"] isKindOfClass:[NSString class]] ? [req[@"helperd_op"] lowercaseString] : @"");
    if ([op isEqualToString:@"ping"]) {
        NSMutableDictionary *ping = [@{
            @"ok": @YES,
            @"op": @"ping",
            @"protocol": @"MCP3",
            @"pid": @(getpid()),
            @"uid": @(getuid()),
            @"euid": @(geteuid()),
            @"uptime": @([NSProcessInfo processInfo].systemUptime)
        } mutableCopy];
#ifdef MCP_HELPERD_HAS_WARM_OCR
        NSDictionary *warm = MCPWarmOCRStatus();
        if (warm) ping[@"warm_ocr"] = warm;
#endif
        return ping;
    }
#ifdef MCP_HELPERD_HAS_WARM_OCR
    if ([op isEqualToString:@"ocr_worker_status"]) return MCPWarmOCRStatus();
    if ([op isEqualToString:@"ocr_worker_evict"]) {
        NSString *reason = [req[@"reason"] isKindOfClass:[NSString class]] ? req[@"reason"] : @"mcp3";
        return MCPWarmOCREvict(reason);
    }
    if ([op isEqualToString:@"exec"] || req[@"launch_path"] != nil) {
        return MCPRunSyncProcessRequest(req);
    }
#endif
    if ([op isEqualToString:@"stat"]) return MCP3OpStat(req);
    if ([op isEqualToString:@"read_file"]) return MCP3OpReadFile(req);
    if ([op isEqualToString:@"hash_file"]) return MCP3OpHashFile(req);
    if ([op isEqualToString:@"plist_get"]) return MCP3OpPlistGet(req);
    if ([op isEqualToString:@"plist_set"]) return MCP3OpPlistSet(req);
    if ([op isEqualToString:@"sqlite_query"]) return MCP3OpSqliteQuery(req);
    if ([op isEqualToString:@"appstore_status"]) return MCP3OpAppStoreStatus(req);
    return @{@"ok": @NO, @"error": [NSString stringWithFormat:@"Unsupported MCP3 op: %@", op]};
}

static void MCPHandleMCP3Session(int clientFD, uint32_t firstReqId, uint32_t firstPayloadLen) {
    int yes = 1;
    struct timeval tv = { .tv_sec = 30, .tv_usec = 0 };
    setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes));
    setsockopt(clientFD, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(clientFD, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    NSProcessInfo *clock = [NSProcessInfo processInfo];
    for (uint32_t reqNum = 0; reqNum < MCP3_MAX_REQS_PER_CONN; reqNum++) {
        @autoreleasepool {
            uint32_t reqId = firstReqId;
            uint32_t payloadLen = firstPayloadLen;
            NSTimeInterval frameDeadline = clock.systemUptime + 15.0;
            if (reqNum > 0) {
                NSTimeInterval idleDeadline = clock.systemUptime + MCP3_SESSION_IDLE_SEC;
                uint32_t netMagic = 0;
                if (!MCP3LaneReadExactWithDeadline(clientFD, &netMagic, 4, idleDeadline)) break;
                if (ntohl(netMagic) != MCP3_PROTOCOL_MAGIC) break;

                uint32_t rest[2] = {0, 0};
                frameDeadline = clock.systemUptime + 15.0;
                if (!MCP3LaneReadExactWithDeadline(clientFD, rest, sizeof(rest), frameDeadline)) break;
                reqId = ntohl(rest[0]);
                payloadLen = ntohl(rest[1]);
            }
            if (payloadLen == 0 || payloadLen > MCP3_MAX_PAYLOAD_BYTES) break;

            NSMutableData *reqData = [NSMutableData dataWithLength:payloadLen];
            if (!reqData || !MCP3LaneReadExactWithDeadline(clientFD, reqData.mutableBytes, payloadLen, frameDeadline)) break;

            NSError *jsonErr = nil;
            id parsed = [NSJSONSerialization JSONObjectWithData:reqData options:0 error:&jsonErr];
            NSDictionary *resp = nil;
            if ([parsed isKindOfClass:[NSDictionary class]]) {
                @try {
                    resp = MCP3DispatchOp((NSDictionary *)parsed);
                } @catch (NSException *ex) {
                    resp = @{@"ok": @NO, @"error": ex.reason ?: ex.name ?: @"MCP3 handler exception"};
                }
            } else {
                resp = @{@"ok": @NO, @"error": jsonErr.localizedDescription ?: @"Malformed MCP3 JSON payload"};
            }

            if (!resp || ![NSJSONSerialization isValidJSONObject:resp]) {
                resp = @{@"ok": @NO, @"error": @"MCP3 response serialization failed"};
            }
            NSData *respData = [NSJSONSerialization dataWithJSONObject:resp options:0 error:nil];
            if (!respData || respData.length == 0 || respData.length > MCP3_MAX_PAYLOAD_BYTES) {
                NSData *errData = [@"{\"ok\":false,\"error\":\"MCP3 response exceeds 16 MiB cap\"}" dataUsingEncoding:NSUTF8StringEncoding];
                uint8_t errHdr[MCP3_HEADER_BYTES];
                uint32_t nm = htonl(MCP3_PROTOCOL_MAGIC), ni = htonl(reqId), nl = htonl((uint32_t)errData.length);
                memcpy(errHdr + 0, &nm, 4); memcpy(errHdr + 4, &ni, 4); memcpy(errHdr + 8, &nl, 4);
                MCP3LaneWriteExactWithDeadline(clientFD, errHdr, sizeof(errHdr), clock.systemUptime + 10.0);
                MCP3LaneWriteExactWithDeadline(clientFD, errData.bytes, errData.length, clock.systemUptime + 10.0);
                continue;
            }

            uint8_t hdr[MCP3_HEADER_BYTES];
            uint32_t nm = htonl(MCP3_PROTOCOL_MAGIC), ni = htonl(reqId), nl = htonl((uint32_t)respData.length);
            memcpy(hdr + 0, &nm, 4); memcpy(hdr + 4, &ni, 4); memcpy(hdr + 8, &nl, 4);
            NSTimeInterval writeDeadline = clock.systemUptime + 15.0;
            if (!MCP3LaneWriteExactWithDeadline(clientFD, hdr, sizeof(hdr), writeDeadline) ||
                !MCP3LaneWriteExactWithDeadline(clientFD, respData.bytes, respData.length, writeDeadline)) {
                break;
            }
        }
    }

    close(clientFD);
}

static void MCP3HandlePersistentSessionWithFirstHeader(int clientFD, uint32_t firstMagic) {
    if (firstMagic != MCP3_PROTOCOL_MAGIC) {
        close(clientFD);
        return;
    }
    uint32_t rest[2] = {0, 0};
    if (!MCP3LaneReadExactWithDeadline(clientFD, rest, sizeof(rest), [NSProcessInfo processInfo].systemUptime + 15.0)) {
        close(clientFD);
        return;
    }
    MCPHandleMCP3Session(clientFD, ntohl(rest[0]), ntohl(rest[1]));
}

static void MCP3HandlePersistentSession(int clientFD) {
    MCP3HandlePersistentSessionWithFirstHeader(clientFD, MCP3_PROTOCOL_MAGIC);
}
