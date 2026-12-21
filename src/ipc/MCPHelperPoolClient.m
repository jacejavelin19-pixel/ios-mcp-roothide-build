#import "MCPHelperPoolClient.h"
#import "MCPProcessUtil.h"
#import <arpa/inet.h>
#import <errno.h>
#import <fcntl.h>
#include <math.h>
#import <netinet/in.h>
#import <poll.h>
#import <string.h>
#import <sys/socket.h>
#import <sys/time.h>
#import <sys/un.h>
#import <unistd.h>
#ifdef MCP_ROOTHIDE
#include <roothide.h>
#endif

const uint32_t kMCP3ProtocolMagic = 0x4D435033U; /* "MCP3" */
const uint32_t kMCP3MaxPayloadBytes = 16U * 1024U * 1024U;

#define MCP3_DEFAULT_SOCK_REL "/var/tmp/.mcp-helperd.sock"
#define MCP3_DEFAULT_TCP_PORT 48091
#define MCP3_HEADER_BYTES     12U
#define MCP3_MAX_IDLE_SEC     120.0

static BOOL MCP3EnsureFDAboveStdio(int *fd) {
    if (!fd || *fd < 0) return NO;
    if (*fd >= 3) return fcntl(*fd, F_SETFD, FD_CLOEXEC) == 0;
    int moved = fcntl(*fd, F_DUPFD_CLOEXEC, 3);
    if (moved < 0) return NO;
    close(*fd);
    *fd = moved;
    return YES;
}

static BOOL MCP3WaitSocket(int fd, short events, NSTimeInterval deadline) {
    if (fd < 0) return NO;
    NSProcessInfo *clock = [NSProcessInfo processInfo];
    struct pollfd p = { .fd = fd, .events = events, .revents = 0 };
    for (;;) {
        NSTimeInterval left = deadline - clock.systemUptime;
        if (left <= 0.0) return NO;
        int ms = (int)ceil(MIN(left, 60.0) * 1000.0);
        if (ms < 1) ms = 1;
        int rc = poll(&p, 1, ms);
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0) return NO;
        if (p.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            if ((events & POLLIN) && (p.revents & POLLIN)) return YES;
            return NO;
        }
        if (p.revents & events) return YES;
    }
}

static BOOL MCP3WriteExact(int fd, const void *buf, size_t len, NSTimeInterval deadline) {
    const uint8_t *p = (const uint8_t *)buf;
    while (len > 0) {
        if (!MCP3WaitSocket(fd, POLLOUT, deadline)) return NO;
        ssize_t n = send(fd, p, len, MSG_DONTWAIT);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0) return NO;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return YES;
}

static BOOL MCP3ReadExact(int fd, void *buf, size_t len, NSTimeInterval deadline) {
    uint8_t *p = (uint8_t *)buf;
    while (len > 0) {
        if (!MCP3WaitSocket(fd, POLLIN, deadline)) return NO;
        ssize_t n = recv(fd, p, len, MSG_DONTWAIT);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0) return NO;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return YES;
}

static BOOL MCP3ApplySocketOptions(int *fd, NSTimeInterval ioTimeoutSec) {
    if (!MCP3EnsureFDAboveStdio(fd)) return NO;
    int yes = 1;
    long sec = (long)MAX(1.0, ceil(ioTimeoutSec));
    struct timeval tv = { .tv_sec = (__darwin_time_t)sec, .tv_usec = 0 };
    if (setsockopt(*fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes)) != 0) return NO;
    if (setsockopt(*fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0) return NO;
    if (setsockopt(*fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) return NO;
    return YES;
}

static BOOL MCP3ConnectWithDeadline(int fd, const struct sockaddr *addr, socklen_t len, NSTimeInterval deadline) {
    int origFlags = fcntl(fd, F_GETFL);
    if (origFlags < 0 || fcntl(fd, F_SETFL, origFlags | O_NONBLOCK) != 0) return NO;
    if (connect(fd, addr, len) != 0) {
        if (errno != EINPROGRESS && errno != EINTR) return NO;
        int soErr = 0;
        socklen_t soLen = (socklen_t)sizeof(soErr);
        if (!MCP3WaitSocket(fd, POLLOUT, deadline) ||
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &soLen) != 0 ||
            soErr != 0) {
            return NO;
        }
    }
    return fcntl(fd, F_SETFL, origFlags) == 0;
}

static int MCP3OpenSocket(NSTimeInterval connectTimeoutSec) {
    NSTimeInterval deadline = [NSProcessInfo processInfo].systemUptime + MAX(0.5, connectTimeoutSec);

    // Prefer Unix-domain socket for lowest local IPC latency (<1ms)
    int unixFD = socket(AF_UNIX, SOCK_STREAM, 0);
    if (unixFD >= 0) {
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
#ifdef MCP_ROOTHIDE
        NSString *sockPathObj = jbroot(@MCP3_DEFAULT_SOCK_REL);
#elif defined(MCP_ROOTLESS)
        NSString *sockPathObj = [@"/var/jb" stringByAppendingString:@MCP3_DEFAULT_SOCK_REL];
#else
        NSString *sockPathObj = @MCP3_DEFAULT_SOCK_REL;
#endif
        const char *sockPath = sockPathObj.fileSystemRepresentation ?: MCP3_DEFAULT_SOCK_REL;
        if (strlcpy(addr.sun_path, sockPath, sizeof(addr.sun_path)) < sizeof(addr.sun_path) &&
            MCP3ApplySocketOptions(&unixFD, 5.0) &&
            MCP3ConnectWithDeadline(unixFD, (struct sockaddr *)&addr, (socklen_t)sizeof(addr), deadline)) {
            return unixFD;
        }
        close(unixFD);
    }

    // Fallback to loopback TCP listener (48091)
    int tcpFD = socket(AF_INET, SOCK_STREAM, 0);
    if (tcpFD >= 0) {
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(MCP3_DEFAULT_TCP_PORT);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (MCP3ApplySocketOptions(&tcpFD, 5.0) &&
            MCP3ConnectWithDeadline(tcpFD, (struct sockaddr *)&addr, (socklen_t)sizeof(addr), deadline)) {
            return tcpFD;
        }
        close(tcpFD);
    }

    return -1;
}

static BOOL MCP3IsSocketAlive(int fd) {
    if (fd < 0) return NO;
    struct pollfd p = { .fd = fd, .events = POLLIN | POLLERR | POLLHUP, .revents = 0 };
    int rc = poll(&p, 1, 0);
    if (rc < 0) return NO;
    if (rc == 0) return YES;
    if (p.revents & (POLLERR | POLLHUP | POLLNVAL)) return NO;
    if (p.revents & POLLIN) {
        uint8_t byte = 0;
        ssize_t peeked = recv(fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT);
        if (peeked == 0) return NO;
        if (peeked < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return NO;
    }
    return YES;
}

static void MCP3EncodeHeader(uint8_t out[MCP3_HEADER_BYTES], uint32_t magic, uint32_t reqId, uint32_t payloadLen) {
    uint32_t netMagic = htonl(magic);
    uint32_t netReqId = htonl(reqId);
    uint32_t netLen = htonl(payloadLen);
    memcpy(out + 0, &netMagic, 4);
    memcpy(out + 4, &netReqId, 4);
    memcpy(out + 8, &netLen, 4);
}

static void MCP3DecodeHeader(const uint8_t in[MCP3_HEADER_BYTES], uint32_t *magic, uint32_t *reqId, uint32_t *payloadLen) {
    uint32_t netMagic = 0, netReqId = 0, netLen = 0;
    memcpy(&netMagic, in + 0, 4);
    memcpy(&netReqId, in + 4, 4);
    memcpy(&netLen, in + 8, 4);
    if (magic) *magic = ntohl(netMagic);
    if (reqId) *reqId = ntohl(netReqId);
    if (payloadLen) *payloadLen = ntohl(netLen);
}

@interface MCPHelperPoolClient ()
@property (nonatomic, strong) NSLock *ioLock;
@property (nonatomic, assign) int sockFD;
@property (nonatomic, assign) uint32_t nextReqId;
@property (nonatomic, assign) NSTimeInterval lastActivityUptime;
@property (nonatomic, assign) uint64_t requestsServed;
@property (nonatomic, assign) uint64_t reconnectCount;
@end

@implementation MCPHelperPoolClient

+ (instancetype)sharedInstance {
    static MCPHelperPoolClient *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[MCPHelperPoolClient alloc] init];
    });
    return instance;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _ioLock = [[NSLock alloc] init];
        _sockFD = -1;
        _nextReqId = 1;
        _lastActivityUptime = 0.0;
    }
    return self;
}

- (void)dealloc {
    if (_sockFD >= 0) {
        close(_sockFD);
        _sockFD = -1;
    }
}

- (BOOL)isConnected {
    [_ioLock lock];
    BOOL alive = (_sockFD >= 0) && MCP3IsSocketAlive(_sockFD);
    [_ioLock unlock];
    return alive;
}

- (void)disconnectLocked {
    if (_sockFD >= 0) {
        close(_sockFD);
        _sockFD = -1;
    }
    _lastActivityUptime = 0.0;
}

- (void)disconnect {
    [_ioLock lock];
    [self disconnectLocked];
    [_ioLock unlock];
}

- (BOOL)ensureConnectedLockedWithTimeout:(NSTimeInterval)timeoutSec isReconnect:(BOOL)isReconnect error:(NSString **)error {
    NSTimeInterval now = [NSProcessInfo processInfo].systemUptime;
    if (_sockFD >= 0) {
        BOOL idleExpired = (_lastActivityUptime > 0.0 && (now - _lastActivityUptime) > MCP3_MAX_IDLE_SEC);
        if (!idleExpired && MCP3IsSocketAlive(_sockFD)) {
            return YES;
        }
        [self disconnectLocked];
        isReconnect = YES;
    }

    int fd = MCP3OpenSocket(MIN(MAX(timeoutSec, 1.0), 3.0));
    if (fd < 0 && isReconnect) {
        for (int attempt = 0; attempt < 6 && fd < 0; attempt++) {
            usleep(120 * 1000);
            fd = MCP3OpenSocket(1.0);
        }
    }
    if (fd < 0) {
        if (error) *error = @"mcp-helperd MCP3 socket unreachable";
        return NO;
    }
    _sockFD = fd;
    _lastActivityUptime = [NSProcessInfo processInfo].systemUptime;
    if (isReconnect) {
        _reconnectCount++;
    }
    return YES;
}

- (NSDictionary *)sendOp:(NSString *)op
                    args:(NSDictionary *)args
                 timeout:(NSTimeInterval)timeout
                   error:(NSString **)error {
    if (error) *error = nil;
    if (!op.length) {
        if (error) *error = @"MCP3 op is required";
        return nil;
    }

    NSTimeInterval effectiveTimeout = (isfinite(timeout) && timeout > 0.0) ? MIN(MAX(timeout, 0.5), 120.0) : 10.0;
    NSMutableDictionary *payload = [NSMutableDictionary dictionaryWithDictionary:(args ?: @{})];
    payload[@"op"] = op;

    if (![NSJSONSerialization isValidJSONObject:payload]) {
        if (error) *error = @"MCP3 payload is not valid JSON";
        return nil;
    }

    NSError *jsonErr = nil;
    NSData *reqBytes = [NSJSONSerialization dataWithJSONObject:payload options:0 error:&jsonErr];
    if (!reqBytes || reqBytes.length == 0 || reqBytes.length > kMCP3MaxPayloadBytes) {
        if (error) *error = jsonErr.localizedDescription ?: @"MCP3 payload size out of bounds (1..16 MiB)";
        return nil;
    }

    [_ioLock lock];
    @try {
        for (int attempt = 0; attempt < 2; attempt++) {
            NSString *connErr = nil;
            if (![self ensureConnectedLockedWithTimeout:effectiveTimeout isReconnect:(attempt > 0) error:&connErr]) {
                if (error) *error = connErr ?: @"MCP3 connection failed";
                return nil;
            }

            long sockSec = (long)MAX(1.0, ceil(effectiveTimeout));
            struct timeval tv = { .tv_sec = (__darwin_time_t)sockSec, .tv_usec = 0 };
            setsockopt(_sockFD, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
            setsockopt(_sockFD, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

            uint32_t reqId = _nextReqId++;
            if (_nextReqId == 0) _nextReqId = 1;

            uint8_t reqHdr[MCP3_HEADER_BYTES];
            MCP3EncodeHeader(reqHdr, kMCP3ProtocolMagic, reqId, (uint32_t)reqBytes.length);

            NSTimeInterval deadline = [NSProcessInfo processInfo].systemUptime + effectiveTimeout;
            if (!MCP3WriteExact(_sockFD, reqHdr, sizeof(reqHdr), deadline) ||
                !MCP3WriteExact(_sockFD, reqBytes.bytes, reqBytes.length, deadline)) {
                [self disconnectLocked];
                if (attempt == 0) continue;
                if (error) *error = @"Failed to send MCP3 request frame";
                return nil;
            }

            uint8_t respHdr[MCP3_HEADER_BYTES];
            uint32_t respMagic = 0, respId = 0, respLen = 0;
            BOOL headerOK = NO;
            while ([NSProcessInfo processInfo].systemUptime < deadline) {
                if (!MCP3ReadExact(_sockFD, respHdr, sizeof(respHdr), deadline)) {
                    break;
                }
                MCP3DecodeHeader(respHdr, &respMagic, &respId, &respLen);
                if (respMagic != kMCP3ProtocolMagic || respLen == 0 || respLen > kMCP3MaxPayloadBytes) {
                    headerOK = NO;
                    break;
                }
                if (respId == reqId) {
                    headerOK = YES;
                    break;
                }
                NSMutableData *discard = [NSMutableData dataWithLength:MIN(respLen, 65536U)];
                uint32_t remaining = respLen;
                BOOL drained = YES;
                while (remaining > 0) {
                    uint32_t chunk = MIN(remaining, (uint32_t)discard.length);
                    if (!MCP3ReadExact(_sockFD, discard.mutableBytes, chunk, deadline)) {
                        drained = NO;
                        break;
                    }
                    remaining -= chunk;
                }
                if (!drained) break;
            }

            if (!headerOK) {
                [self disconnectLocked];
                if (attempt == 0) continue;
                if (error) *error = @"Invalid or timed-out MCP3 response frame";
                return nil;
            }

            NSMutableData *respBytes = [NSMutableData dataWithLength:respLen];
            if (!respBytes || !MCP3ReadExact(_sockFD, respBytes.mutableBytes, respLen, deadline)) {
                [self disconnectLocked];
                if (attempt == 0) continue;
                if (error) *error = @"Truncated MCP3 response payload";
                return nil;
            }

            _lastActivityUptime = [NSProcessInfo processInfo].systemUptime;
            NSDictionary *respObj = [NSJSONSerialization JSONObjectWithData:respBytes options:0 error:&jsonErr];
            if (![respObj isKindOfClass:[NSDictionary class]]) {
                [self disconnectLocked];
                if (error) *error = jsonErr.localizedDescription ?: @"Malformed MCP3 JSON response";
                return nil;
            }

            _requestsServed++;
            BOOL ok = [respObj[@"ok"] respondsToSelector:@selector(boolValue)] && [respObj[@"ok"] boolValue];
            if (!ok) {
                if (error) {
                    *error = [respObj[@"error"] isKindOfClass:[NSString class]]
                        ? respObj[@"error"]
                        : [NSString stringWithFormat:@"MCP3 op '%@' failed", op];
                }
                return nil;
            }
            return respObj;
        }
    } @finally {
        [_ioLock unlock];
    }

    if (error) *error = @"MCP3 request exhausted retries";
    return nil;
}

#pragma mark - Convenience Hot-Path Operations

- (NSDictionary *)pingWithTimeout:(NSTimeInterval)timeout error:(NSString **)error {
    return [self sendOp:@"ping" args:nil timeout:(timeout > 0 ? timeout : 3.0) error:error];
}

- (NSDictionary *)statPath:(NSString *)path error:(NSString **)error {
    if (!path.length) {
        if (error) *error = @"stat path is required";
        return nil;
    }
    return [self sendOp:@"stat" args:@{@"path": path} timeout:5.0 error:error];
}

- (NSData *)readFileAtPath:(NSString *)path
                    offset:(uint64_t)offset
                  maxBytes:(NSUInteger)maxBytes
                 truncated:(BOOL *)truncated
                     error:(NSString **)error {
    if (truncated) *truncated = NO;
    if (!path.length) {
        if (error) *error = @"read_file path is required";
        return nil;
    }
    NSUInteger budget = maxBytes > 0 ? MIN(maxBytes, 8U * 1024U * 1024U) : (1024U * 1024U);
    NSDictionary *resp = [self sendOp:@"read_file"
                                 args:@{@"path": path, @"offset": @(offset), @"max_bytes": @(budget)}
                              timeout:10.0
                                error:error];
    if (!resp) return nil;
    if (truncated) *truncated = [resp[@"truncated"] boolValue];
    NSString *b64 = [resp[@"data_base64"] isKindOfClass:[NSString class]] ? resp[@"data_base64"] : @"";
    if (!b64.length) return [NSData data];
    NSData *decoded = [[NSData alloc] initWithBase64EncodedString:b64 options:0];
    if (!decoded && error) {
        *error = @"Failed to decode base64 payload from MCP3 read_file";
    }
    return decoded;
}

- (NSDictionary *)hashFileAtPath:(NSString *)path algorithm:(NSString *)algorithm error:(NSString **)error {
    if (!path.length) {
        if (error) *error = @"hash_file path is required";
        return nil;
    }
    NSString *alg = algorithm.length ? algorithm.lowercaseString : @"sha256";
    return [self sendOp:@"hash_file" args:@{@"path": path, @"algorithm": alg} timeout:15.0 error:error];
}

- (NSDictionary *)plistGetAtPath:(NSString *)path keyPath:(NSString *)keyPath error:(NSString **)error {
    if (!path.length) {
        if (error) *error = @"plist_get path is required";
        return nil;
    }
    NSMutableDictionary *args = [NSMutableDictionary dictionaryWithObject:path forKey:@"path"];
    if (keyPath.length) args[@"key_path"] = keyPath;
    return [self sendOp:@"plist_get" args:args timeout:5.0 error:error];
}

- (BOOL)plistSetAtPath:(NSString *)path
               keyPath:(NSString *)keyPath
                 value:(id)value
                format:(NSString *)format
                 error:(NSString **)error {
    if (!path.length || !keyPath.length) {
        if (error) *error = @"plist_set requires path and key_path";
        return NO;
    }
    NSMutableDictionary *args = [NSMutableDictionary dictionary];
    args[@"path"] = path;
    args[@"key_path"] = keyPath;
    args[@"value"] = value ?: [NSNull null];
    if (format.length) args[@"format"] = format;
    return [self sendOp:@"plist_set" args:args timeout:5.0 error:error] != nil;
}

- (NSDictionary *)sqliteQueryAtPath:(NSString *)dbPath
                                sql:(NSString *)sql
                              limit:(NSUInteger)limit
                              error:(NSString **)error {
    if (!dbPath.length || !sql.length) {
        if (error) *error = @"sqlite_query requires path and sql";
        return nil;
    }
    NSUInteger maxRows = (limit == 0) ? 200 : MIN(limit, 5000);
    return [self sendOp:@"sqlite_query"
                   args:@{@"path": dbPath, @"sql": sql, @"limit": @(maxRows)}
                timeout:10.0
                  error:error];
}

- (NSDictionary *)appStoreStatusWithBundleId:(NSString *)bundleId error:(NSString **)error {
    NSMutableDictionary *args = [NSMutableDictionary dictionary];
    if (bundleId.length) args[@"bundle_id"] = bundleId;
    return [self sendOp:@"appstore_status" args:args timeout:8.0 error:error];
}

@end
