#import "MCPEventBus.h"
#import <CommonCrypto/CommonDigest.h>
#import <errno.h>
#import <fcntl.h>
#import <math.h>
#import <netinet/tcp.h>
#import <poll.h>
#import <stdlib.h>
#import <string.h>
#import <sys/socket.h>
#import <sys/stat.h>
#import <unistd.h>

NSString *const MCPEventTopicCrashDetected        = @"crash_detected";
NSString *const MCPEventTopicAlertAppeared        = @"alert_appeared";
NSString *const MCPEventTopicNotificationReceived = @"notification_received";
NSString *const MCPEventTopicAppChanged           = @"app_changed";
NSString *const MCPEventTopicInstallProgress      = @"install_progress";
NSString *const MCPEventTopicNetworkChanged       = @"network_changed";

const NSUInteger kMCPEventBusRingCapacity         = 256;
const NSUInteger kMCPEventBusMaxWSFrameBytes      = 1024 * 1024;
const NSUInteger kMCPEventBusMaxClientQueueBytes  = 1024 * 1024;
const NSTimeInterval kMCPEventBusKeepaliveSec     = 15.0;

static NSString *const kMCPRFC6455GUID            = @"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
static const NSUInteger kMCPEventBusMaxSeenCrashes = 1024;

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

typedef NS_ENUM(NSUInteger, MCPEventClientKind) {
    MCPEventClientKindSSE = 0,
    MCPEventClientKindWebSocket = 1,
};

@interface MCPEventBusRecord : NSObject
@property (nonatomic, assign) uint64_t seq;
@property (nonatomic, assign) NSTimeInterval ts;
@property (nonatomic, copy) NSString *eventType;
@property (nonatomic, copy, nullable) NSString *sessionId;
@property (nonatomic, copy) NSDictionary *payload;
@property (nonatomic, copy) NSData *sseFrame;
@property (nonatomic, copy) NSData *wsFrame;
@end

@implementation MCPEventBusRecord
@end

@interface MCPEventBusClient : NSObject
@property (nonatomic, assign) int fd;
@property (nonatomic, assign) MCPEventClientKind kind;
@property (nonatomic, copy, nullable) NSString *sessionId;
@property (nonatomic, strong, nullable) NSMutableSet<NSString *> *topicFilter;
@property (nonatomic, strong) NSMutableData *readBuffer;
@property (nonatomic, strong) NSMutableArray<NSData *> *writeQueue;
@property (nonatomic, assign) NSUInteger writeOffset;
@property (nonatomic, assign) NSUInteger queuedBytes;
@property (nonatomic, assign) NSTimeInterval lastSendUptime;
@property (nonatomic, assign) NSTimeInterval lastActivityUptime;
@property (nonatomic, assign) BOOL closingAfterFlush;
@property (nonatomic, assign) BOOL wsCloseSent;
@property (nonatomic, strong, nullable) NSMutableData *wsFragBuffer;
@property (nonatomic, assign) uint8_t wsFragOpcode;
@end

@implementation MCPEventBusClient
- (instancetype)initWithFD:(int)fd kind:(MCPEventClientKind)kind {
    self = [super init];
    if (self) {
        _fd = fd;
        _kind = kind;
        _readBuffer = [NSMutableData data];
        _writeQueue = [NSMutableArray array];
        NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
        _lastSendUptime = now;
        _lastActivityUptime = now;
    }
    return self;
}

- (BOOL)enqueueData:(NSData *)data {
    if (!data || data.length == 0) return YES;
    if (self.closingAfterFlush) return NO;
    if (self.queuedBytes > kMCPEventBusMaxClientQueueBytes ||
        data.length > kMCPEventBusMaxClientQueueBytes - self.queuedBytes) {
        return NO;
    }
    [self.writeQueue addObject:data];
    self.queuedBytes += data.length;
    return YES;
}

- (void)enqueueCloseData:(NSData *)data {
    if (data && data.length > 0 && self.queuedBytes <= kMCPEventBusMaxClientQueueBytes) {
        [self.writeQueue addObject:data];
        self.queuedBytes += data.length;
    }
    self.closingAfterFlush = YES;
}

- (BOOL)matchesEvent:(NSString *)eventType sessionId:(nullable NSString *)eventSessionId {
    if (eventSessionId.length > 0 && self.sessionId.length > 0 &&
        ![eventSessionId isEqualToString:self.sessionId]) {
        return NO;
    }
    if (self.topicFilter.count > 0 && eventType.length > 0) {
        return [self.topicFilter containsObject:eventType] || [self.topicFilter containsObject:@"*"];
    }
    return YES;
}
@end

static BOOL MCPEventHeaderHasToken(NSString *value, NSString *tokenLower) {
    if (!value.length || !tokenLower.length) return NO;
    for (NSString *part in [value.lowercaseString componentsSeparatedByString:@","]) {
        NSString *trimmed = [part stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if ([trimmed isEqualToString:tokenLower]) return YES;
    }
    return NO;
}

static void MCPConfigureNonBlockingEventSocket(int fd) {
    if (fd < 0) return;
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes));
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof(yes));
    int fdFlags = fcntl(fd, F_GETFD, 0);
    if (fdFlags >= 0) fcntl(fd, F_SETFD, fdFlags | FD_CLOEXEC);
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static NSData *MCPBuildWebSocketFrame(uint8_t opcode, const void *bytes, NSUInteger length) {
    uint8_t header[10];
    NSUInteger headerLen = 0;
    header[0] = (uint8_t)(0x80 | (opcode & 0x0F));
    if (length <= 125) {
        header[1] = (uint8_t)length;
        headerLen = 2;
    } else if (length <= 65535) {
        header[1] = 126;
        header[2] = (uint8_t)((length >> 8) & 0xFF);
        header[3] = (uint8_t)(length & 0xFF);
        headerLen = 4;
    } else {
        header[1] = 127;
        uint64_t len64 = (uint64_t)length;
        header[2] = (uint8_t)((len64 >> 56) & 0xFF);
        header[3] = (uint8_t)((len64 >> 48) & 0xFF);
        header[4] = (uint8_t)((len64 >> 40) & 0xFF);
        header[5] = (uint8_t)((len64 >> 32) & 0xFF);
        header[6] = (uint8_t)((len64 >> 24) & 0xFF);
        header[7] = (uint8_t)((len64 >> 16) & 0xFF);
        header[8] = (uint8_t)((len64 >> 8) & 0xFF);
        header[9] = (uint8_t)(len64 & 0xFF);
        headerLen = 10;
    }
    NSMutableData *frame = [NSMutableData dataWithCapacity:headerLen + length];
    [frame appendBytes:header length:headerLen];
    if (bytes && length > 0) {
        [frame appendBytes:bytes length:length];
    }
    return frame;
}

static NSData *MCPBuildWebSocketTextDataFrame(NSData *utf8Data) {
    return MCPBuildWebSocketFrame(0x1, utf8Data.bytes, utf8Data.length);
}

static NSData *MCPBuildWebSocketCloseFrame(uint16_t statusCode) {
    uint8_t payload[2] = {
        (uint8_t)((statusCode >> 8) & 0xFF),
        (uint8_t)(statusCode & 0xFF)
    };
    return MCPBuildWebSocketFrame(0x8, payload, sizeof(payload));
}

static NSData *MCPBuildSSEFrame(uint64_t seq, NSString *eventType, NSData *jsonData) {
    NSString *jsonStr = jsonData ? [[NSString alloc] initWithData:jsonData encoding:NSUTF8StringEncoding] : @"{}";
    NSString *safeType = [[eventType ?: @"message" stringByReplacingOccurrencesOfString:@"\r" withString:@""]
                          stringByReplacingOccurrencesOfString:@"\n" withString:@""];
    NSString *frame = [NSString stringWithFormat:@"id: %llu\nevent: %@\ndata: %@\n\n",
                       (unsigned long long)seq,
                       safeType.length ? safeType : @"message",
                       jsonStr ?: @"{}"];
    return [frame dataUsingEncoding:NSUTF8StringEncoding] ?: [NSData data];
}

static NSSet<NSString *> *MCPParseTopicsQuery(NSString * _Nullable topicsStr) {
    if (!topicsStr.length) return nil;
    NSMutableSet<NSString *> *set = [NSMutableSet set];
    for (NSString *raw in [topicsStr componentsSeparatedByString:@","]) {
        NSString *trimmed = [raw stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (trimmed.length > 0) [set addObject:trimmed];
    }
    return set.count > 0 ? set : nil;
}

static uint64_t MCPParseLastEventId(NSDictionary<NSString *, NSString *> *headers,
                                    NSDictionary<NSString *, NSString *> * _Nullable queryParams) {
    NSString *raw = headers[@"last-event-id"];
    if (!raw.length && queryParams) {
        raw = queryParams[@"last_event_id"];
    }
    if (!raw.length) return 0;
    uint64_t val = 0;
    const char *s = raw.UTF8String;
    if (!s) return 0;
    while (*s == ' ' || *s == '\t') s++;
    while (*s >= '0' && *s <= '9') {
        uint64_t d = (uint64_t)(*s - '0');
        if (val > (UINT64_MAX - d) / 10ULL) return UINT64_MAX;
        val = val * 10ULL + d;
        s++;
    }
    return val;
}

static BOOL MCPIsCrashReportFileName(NSString *name) {
    if (!name.length) return NO;
    NSString *lower = name.lowercaseString;
    return [lower hasSuffix:@".ips"] || [lower hasSuffix:@".crash"];
}

@implementation MCPEventBus {
    NSObject *_stateLock;
    NSMutableArray<MCPEventBusClient *> *_clients;
    NSMutableArray<MCPEventBusRecord *> *_ringBuffer;
    uint64_t _nextSeq;
    BOOL _running;
    int _wakeupPipe[2];
    NSThread *_loopThread;
    dispatch_queue_t _wsRPCQueue;
    dispatch_queue_t _crashWatchQueue;
    dispatch_source_t _crashWatchSource;
    int _crashDirFD;
    NSMutableSet<NSString *> *_seenCrashFiles;
    NSData *_sseKeepaliveBytes;
}

+ (instancetype)sharedInstance {
    static MCPEventBus *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[MCPEventBus alloc] init];
    });
    return instance;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _stateLock = [[NSObject alloc] init];
        _clients = [NSMutableArray array];
        _ringBuffer = [NSMutableArray arrayWithCapacity:kMCPEventBusRingCapacity];
        _nextSeq = 0;
        _wakeupPipe[0] = -1;
        _wakeupPipe[1] = -1;
        _crashDirFD = -1;
        _crashReporterPath = @"/var/mobile/Library/Logs/CrashReporter";
        _wsRPCQueue = dispatch_queue_create("com.witchan.ios-mcp.eventbus.wsrpc", DISPATCH_QUEUE_CONCURRENT);
        _crashWatchQueue = dispatch_queue_create("com.witchan.ios-mcp.eventbus.crashwatch", DISPATCH_QUEUE_SERIAL);
        _seenCrashFiles = [NSMutableSet set];
        _sseKeepaliveBytes = [@": keepalive\n\n" dataUsingEncoding:NSUTF8StringEncoding];
    }
    return self;
}

- (void)dealloc {
    [self stop];
}

- (BOOL)isRunning {
    @synchronized (_stateLock) {
        return _running;
    }
}

- (uint64_t)latestEventSeq {
    @synchronized (_stateLock) {
        return _nextSeq;
    }
}

- (NSUInteger)activeSSEClientCount {
    @synchronized (_stateLock) {
        NSUInteger count = 0;
        for (MCPEventBusClient *c in _clients) {
            if (c.kind == MCPEventClientKindSSE) count++;
        }
        return count;
    }
}

- (NSUInteger)activeWSClientCount {
    @synchronized (_stateLock) {
        NSUInteger count = 0;
        for (MCPEventBusClient *c in _clients) {
            if (c.kind == MCPEventClientKindWebSocket) count++;
        }
        return count;
    }
}

- (NSUInteger)activeClientCount {
    @synchronized (_stateLock) {
        return _clients.count;
    }
}

- (void)wakeLoop {
    int wfd = -1;
    @synchronized (_stateLock) {
        wfd = _wakeupPipe[1];
    }
    if (wfd >= 0) {
        uint8_t b = 1;
        ssize_t n;
        do { n = write(wfd, &b, 1); } while (n < 0 && errno == EINTR);
    }
}

- (void)start {
    @synchronized (_stateLock) {
        if (_running) return;
        if (pipe(_wakeupPipe) != 0) {
            _wakeupPipe[0] = -1;
            _wakeupPipe[1] = -1;
            return;
        }
        for (int i = 0; i < 2; i++) {
            int fl = fcntl(_wakeupPipe[i], F_GETFL, 0);
            if (fl >= 0) fcntl(_wakeupPipe[i], F_SETFL, fl | O_NONBLOCK);
            int fdFl = fcntl(_wakeupPipe[i], F_GETFD, 0);
            if (fdFl >= 0) fcntl(_wakeupPipe[i], F_SETFD, fdFl | FD_CLOEXEC);
        }
        _running = YES;
        _loopThread = [[NSThread alloc] initWithTarget:self selector:@selector(eventLoopMain) object:nil];
        _loopThread.name = @"ios-mcp-eventbus";
        _loopThread.qualityOfService = NSQualityOfServiceUserInitiated;
        [_loopThread start];
    }
    [self startCrashReporterWatcher];
}

- (void)stop {
    [self stopCrashReporterWatcher];
    NSArray<MCPEventBusClient *> *toClose = nil;
    int rfd = -1;
    int wfd = -1;
    @synchronized (_stateLock) {
        if (!_running) return;
        _running = NO;
        toClose = [_clients copy];
        [_clients removeAllObjects];
        rfd = _wakeupPipe[0];
        wfd = _wakeupPipe[1];
        _wakeupPipe[0] = -1;
        _wakeupPipe[1] = -1;
    }
    if (wfd >= 0) {
        uint8_t b = 1;
        ssize_t n;
        do { n = write(wfd, &b, 1); } while (n < 0 && errno == EINTR);
        close(wfd);
    }
    if (rfd >= 0) {
        close(rfd);
    }
    for (MCPEventBusClient *c in toClose) {
        if (c.fd >= 0) {
            shutdown(c.fd, SHUT_RDWR);
            close(c.fd);
            c.fd = -1;
        }
    }
    @synchronized (_stateLock) {
        _loopThread = nil;
    }
}

#pragma mark - CrashReporter Vnode Watcher

- (void)startCrashReporterWatcher {
    dispatch_async(_crashWatchQueue, ^{
        [self stopCrashReporterWatcherLocked];
        NSString *dirPath = self.crashReporterPath;
        if (!dirPath.length) return;
        int fd = open(dirPath.fileSystemRepresentation, O_EVTONLY | O_CLOEXEC);
        if (fd < 0) return;

        NSFileManager *fm = [NSFileManager defaultManager];
        NSArray<NSString *> *initial = [fm contentsOfDirectoryAtPath:dirPath error:nil];
        @synchronized (self->_stateLock) {
            [self->_seenCrashFiles removeAllObjects];
            for (NSString *name in initial) {
                if (MCPIsCrashReportFileName(name)) {
                    [self->_seenCrashFiles addObject:name];
                    if (self->_seenCrashFiles.count >= kMCPEventBusMaxSeenCrashes) break;
                }
            }
        }

        self->_crashDirFD = fd;
        dispatch_source_t src = dispatch_source_create(DISPATCH_SOURCE_TYPE_VNODE,
                                                       (uintptr_t)fd,
                                                       DISPATCH_VNODE_WRITE | DISPATCH_VNODE_EXTEND | DISPATCH_VNODE_RENAME,
                                                       self->_crashWatchQueue);
        if (!src) {
            close(fd);
            self->_crashDirFD = -1;
            return;
        }
        __weak MCPEventBus *weakSelf = self;
        dispatch_source_set_event_handler(src, ^{
            MCPEventBus *strongSelf = weakSelf;
            if (!strongSelf) return;
            [strongSelf scanCrashDirectoryForNewFiles];
        });
        dispatch_source_set_cancel_handler(src, ^{
            if (fd >= 0) close(fd);
        });
        self->_crashWatchSource = src;
        dispatch_resume(src);
    });
}

- (void)stopCrashReporterWatcherLocked {
    if (_crashWatchSource) {
        dispatch_source_cancel(_crashWatchSource);
        _crashWatchSource = nil;
        _crashDirFD = -1;
    } else if (_crashDirFD >= 0) {
        close(_crashDirFD);
        _crashDirFD = -1;
    }
}

- (void)stopCrashReporterWatcher {
    dispatch_sync(_crashWatchQueue, ^{
        [self stopCrashReporterWatcherLocked];
    });
}

- (void)scanCrashDirectoryForNewFiles {
    NSString *dirPath = self.crashReporterPath;
    if (!dirPath.length) return;
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray<NSString *> *entries = [fm contentsOfDirectoryAtPath:dirPath error:nil];
    if (!entries.count) return;

    NSMutableArray<NSString *> *newFiles = [NSMutableArray array];
    @synchronized (_stateLock) {
        for (NSString *name in entries) {
            if (!MCPIsCrashReportFileName(name)) continue;
            if (![_seenCrashFiles containsObject:name]) {
                if (_seenCrashFiles.count >= kMCPEventBusMaxSeenCrashes) {
                    [_seenCrashFiles removeAllObjects];
                }
                [_seenCrashFiles addObject:name];
                [newFiles addObject:name];
            }
        }
    }

    for (NSString *name in newFiles) {
        NSString *fullPath = [dirPath stringByAppendingPathComponent:name];
        struct stat st;
        long long size = 0;
        double mtime = [[NSDate date] timeIntervalSince1970];
        if (stat(fullPath.fileSystemRepresentation, &st) == 0) {
            size = (long long)st.st_size;
            mtime = (double)st.st_mtime;
        }
        [self publishEvent:MCPEventTopicCrashDetected payload:@{
            @"filename": name,
            @"path": fullPath,
            @"size": @(size),
            @"mtime": @(mtime)
        }];
    }
}

#pragma mark - RFC 6455 Handshake Helpers

+ (BOOL)isValidWebSocketUpgradeHeaders:(NSDictionary<NSString *, NSString *> *)lowercaseHeaders {
    if (!lowercaseHeaders) return NO;
    NSString *upgrade = [lowercaseHeaders[@"upgrade"] lowercaseString] ?: @"";
    NSString *conn = lowercaseHeaders[@"connection"] ?: @"";
    NSString *key = [lowercaseHeaders[@"sec-websocket-key"] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]] ?: @"";
    NSString *version = [lowercaseHeaders[@"sec-websocket-version"] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]] ?: @"";
    return ([upgrade isEqualToString:@"websocket"] &&
            MCPEventHeaderHasToken(conn, @"upgrade") &&
            key.length > 0 &&
            (version.length == 0 || [version isEqualToString:@"13"]));
}

+ (nullable NSString *)webSocketAcceptForKey:(NSString *)clientKey {
    NSString *trimmed = [clientKey stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (!trimmed.length) return nil;
    NSString *combined = [trimmed stringByAppendingString:kMCPRFC6455GUID];
    NSData *utf8 = [combined dataUsingEncoding:NSUTF8StringEncoding];
    if (!utf8.length) return nil;
    unsigned char digest[CC_SHA1_DIGEST_LENGTH];
    CC_SHA1(utf8.bytes, (CC_LONG)utf8.length, digest);
    NSData *digestData = [NSData dataWithBytes:digest length:sizeof(digest)];
    return [digestData base64EncodedStringWithOptions:0];
}

#pragma mark - Client Registration

- (BOOL)acceptSSEClientSocket:(int)clientSocket
                      headers:(NSDictionary<NSString *, NSString *> *)lowercaseHeaders
                    sessionId:(nullable NSString *)sessionId
                  queryParams:(nullable NSDictionary<NSString *, NSString *> *)queryParams
              initialSnapshot:(nullable NSDictionary *)initialSnapshot {
    if (clientSocket < 0) return NO;
    if (!self.isRunning) [self start];
    MCPConfigureNonBlockingEventSocket(clientSocket);

    MCPEventBusClient *client = [[MCPEventBusClient alloc] initWithFD:clientSocket kind:MCPEventClientKindSSE];
    client.sessionId = sessionId.length ? sessionId : lowercaseHeaders[@"mcp-session-id"];
    NSSet<NSString *> *topicFilter = MCPParseTopicsQuery(queryParams[@"topics"]);
    if (topicFilter.count > 0) client.topicFilter = [topicFilter mutableCopy];

    uint64_t lastId = MCPParseLastEventId(lowercaseHeaders, queryParams);

    NSMutableString *hdr = [NSMutableString stringWithString:
        @"HTTP/1.1 200 OK\r\n"
        @"Content-Type: text/event-stream\r\n"
        @"Cache-Control: no-cache\r\n"
        @"Connection: keep-alive\r\n"
        @"X-Accel-Buffering: no\r\n"
        @"Access-Control-Allow-Origin: *\r\n"];
    if (client.sessionId.length > 0) {
        [hdr appendFormat:@"Mcp-Session-Id: %@\r\n", client.sessionId];
    }
    [hdr appendString:@"\r\n"];
    NSData *hdrData = [hdr dataUsingEncoding:NSUTF8StringEncoding];
    if (![client enqueueData:hdrData]) return NO;

    NSDictionary *snap = initialSnapshot ?: @{@"status": @"connected"};
    NSData *snapJson = [NSJSONSerialization dataWithJSONObject:snap options:0 error:nil];
    uint64_t currentSeq = self.latestEventSeq;
    NSData *connectedFrame = MCPBuildSSEFrame(currentSeq, @"connected", snapJson);
    if (![client enqueueData:connectedFrame]) return NO;

    @synchronized (_stateLock) {
        if (!_running) return NO;
        if (lastId > 0) {
            for (MCPEventBusRecord *rec in _ringBuffer) {
                if (rec.seq > lastId && [client matchesEvent:rec.eventType sessionId:rec.sessionId]) {
                    [client enqueueData:rec.sseFrame];
                }
            }
        }
        [_clients addObject:client];
    }
    [self wakeLoop];
    return YES;
}

- (BOOL)acceptWebSocketClientSocket:(int)clientSocket
                            headers:(NSDictionary<NSString *, NSString *> *)lowercaseHeaders
                          sessionId:(nullable NSString *)sessionId
                        queryParams:(nullable NSDictionary<NSString *, NSString *> *)queryParams
                        initialBody:(nullable NSData *)initialBody
                    initialSnapshot:(nullable NSDictionary *)initialSnapshot {
    if (clientSocket < 0) return NO;
    if (![MCPEventBus isValidWebSocketUpgradeHeaders:lowercaseHeaders]) return NO;
    NSString *accept = [MCPEventBus webSocketAcceptForKey:lowercaseHeaders[@"sec-websocket-key"]];
    if (!accept.length) return NO;

    if (!self.isRunning) [self start];
    MCPConfigureNonBlockingEventSocket(clientSocket);

    MCPEventBusClient *client = [[MCPEventBusClient alloc] initWithFD:clientSocket kind:MCPEventClientKindWebSocket];
    client.sessionId = sessionId.length ? sessionId : lowercaseHeaders[@"mcp-session-id"];
    NSSet<NSString *> *topicFilter = MCPParseTopicsQuery(queryParams[@"topics"]);
    if (topicFilter.count > 0) client.topicFilter = [topicFilter mutableCopy];
    if (initialBody.length > 0 && initialBody.length <= kMCPEventBusMaxWSFrameBytes) {
        [client.readBuffer appendData:initialBody];
    }

    uint64_t lastId = MCPParseLastEventId(lowercaseHeaders, queryParams);

    NSMutableString *respHdr = [NSMutableString stringWithFormat:
        @"HTTP/1.1 101 Switching Protocols\r\n"
        @"Upgrade: websocket\r\n"
        @"Connection: Upgrade\r\n"
        @"Sec-WebSocket-Accept: %@\r\n",
        accept];
    if (client.sessionId.length > 0) {
        [respHdr appendFormat:@"Mcp-Session-Id: %@\r\n", client.sessionId];
    }
    [respHdr appendString:@"\r\n"];
    NSData *respData = [respHdr dataUsingEncoding:NSUTF8StringEncoding];
    if (![client enqueueData:respData]) return NO;

    NSDictionary *helloObj = @{
        @"event": @"connected",
        @"seq": @(self.latestEventSeq),
        @"ts": @([[NSDate date] timeIntervalSince1970]),
        @"data": initialSnapshot ?: @{@"status": @"connected"}
    };
    NSData *helloJson = [NSJSONSerialization dataWithJSONObject:helloObj options:0 error:nil];
    if (helloJson) {
        [client enqueueData:MCPBuildWebSocketTextDataFrame(helloJson)];
    }

    @synchronized (_stateLock) {
        if (!_running) return NO;
        if (lastId > 0) {
            for (MCPEventBusRecord *rec in _ringBuffer) {
                if (rec.seq > lastId && [client matchesEvent:rec.eventType sessionId:rec.sessionId]) {
                    [client enqueueData:rec.wsFrame];
                }
            }
        }
        [_clients addObject:client];
    }
    [self wakeLoop];
    return YES;
}

#pragma mark - Publishing

- (uint64_t)publishEvent:(NSString *)eventType payload:(nullable NSDictionary *)payload {
    return [self publishEvent:eventType payload:payload sessionId:nil];
}

- (uint64_t)publishEvent:(NSString *)eventType
                 payload:(nullable NSDictionary *)payload
               sessionId:(nullable NSString *)sessionId {
    if (!eventType.length) return 0;
    NSDictionary *safePayload = [payload isKindOfClass:[NSDictionary class]] ? payload : @{};
    NSTimeInterval ts = [[NSDate date] timeIntervalSince1970];
    NSData *sseJson = [NSJSONSerialization dataWithJSONObject:safePayload options:0 error:nil] ?: [@"{}" dataUsingEncoding:NSUTF8StringEncoding];

    uint64_t seq = 0;
    NSMutableArray<MCPEventBusClient *> *evict = nil;

    @synchronized (_stateLock) {
        seq = ++_nextSeq;
        NSDictionary *wsEnvelope = @{
            @"event": eventType,
            @"id": [NSString stringWithFormat:@"%llu", (unsigned long long)seq],
            @"seq": @(seq),
            @"ts": @(ts),
            @"data": safePayload
        };
        NSData *wsJson = [NSJSONSerialization dataWithJSONObject:wsEnvelope options:0 error:nil] ?: [@"{}" dataUsingEncoding:NSUTF8StringEncoding];

        MCPEventBusRecord *rec = [[MCPEventBusRecord alloc] init];
        rec.seq = seq;
        rec.ts = ts;
        rec.eventType = eventType;
        rec.sessionId = sessionId;
        rec.payload = safePayload;
        rec.sseFrame = MCPBuildSSEFrame(seq, eventType, sseJson);
        rec.wsFrame = MCPBuildWebSocketTextDataFrame(wsJson);

        if (_ringBuffer.count >= kMCPEventBusRingCapacity) {
            [_ringBuffer removeObjectAtIndex:0];
        }
        [_ringBuffer addObject:rec];

        for (MCPEventBusClient *c in _clients) {
            if (![c matchesEvent:eventType sessionId:sessionId]) continue;
            NSData *frame = (c.kind == MCPEventClientKindSSE) ? rec.sseFrame : rec.wsFrame;
            if (![c enqueueData:frame]) {
                if (!evict) evict = [NSMutableArray array];
                [evict addObject:c];
            }
        }
        for (MCPEventBusClient *dead in evict) {
            [_clients removeObject:dead];
        }
    }

    for (MCPEventBusClient *dead in evict) {
        if (dead.fd >= 0) {
            shutdown(dead.fd, SHUT_RDWR);
            close(dead.fd);
            dead.fd = -1;
        }
    }
    [self wakeLoop];
    return seq;
}

- (uint64_t)publishProgressToken:(id)token
                        progress:(double)progress
                           total:(double)total
                         message:(nullable NSString *)message {
    return [self publishProgressToken:token progress:progress total:total message:message sessionId:nil];
}

- (uint64_t)publishProgressToken:(id)token
                        progress:(double)progress
                           total:(double)total
                         message:(nullable NSString *)message
                       sessionId:(nullable NSString *)sessionId {
    if (!token || token == [NSNull null]) return 0;
    if (![token isKindOfClass:[NSString class]] && ![token isKindOfClass:[NSNumber class]]) return 0;
    NSMutableDictionary *params = [NSMutableDictionary dictionary];
    params[@"progressToken"] = token;
    params[@"progress"] = @(isfinite(progress) ? progress : 0.0);
    if (isfinite(total) && total > 0.0) {
        params[@"total"] = @(total);
    }
    if (message.length > 0) {
        params[@"message"] = message;
    }
    NSDictionary *rpcNote = @{
        @"jsonrpc": @"2.0",
        @"method": @"notifications/progress",
        @"params": params
    };
    return [self publishEvent:@"notifications/progress" payload:rpcNote sessionId:sessionId];
}

- (NSArray<NSDictionary *> *)recentEventsSinceSeq:(uint64_t)sinceSeq
                                           topics:(nullable NSSet<NSString *> *)topics {
    NSMutableArray<NSDictionary *> *out = [NSMutableArray array];
    @synchronized (_stateLock) {
        for (MCPEventBusRecord *rec in _ringBuffer) {
            if (rec.seq <= sinceSeq) continue;
            if (topics.count > 0 && ![topics containsObject:rec.eventType] && ![topics containsObject:@"*"]) continue;
            [out addObject:@{
                @"seq": @(rec.seq),
                @"id": [NSString stringWithFormat:@"%llu", (unsigned long long)rec.seq],
                @"event": rec.eventType,
                @"ts": @(rec.ts),
                @"data": rec.payload ?: @{}
            }];
        }
    }
    return out;
}

- (NSDictionary *)statusSummary {
    @synchronized (_stateLock) {
        NSUInteger sseCount = 0;
        NSUInteger wsCount = 0;
        for (MCPEventBusClient *c in _clients) {
            if (c.kind == MCPEventClientKindSSE) sseCount++;
            else wsCount++;
        }
        return @{
            @"running": @(_running),
            @"sse_clients": @(sseCount),
            @"ws_clients": @(wsCount),
            @"ring_count": @(_ringBuffer.count),
            @"ring_capacity": @(kMCPEventBusRingCapacity),
            @"latest_seq": @(_nextSeq),
            @"crash_watcher_active": @(_crashWatchSource != nil)
        };
    }
}

#pragma mark - WebSocket Frame Processing

- (void)enqueueWSJSONForClient:(MCPEventBusClient *)client object:(NSDictionary *)obj {
    NSData *json = [NSJSONSerialization dataWithJSONObject:obj options:0 error:nil];
    if (!json) return;
    NSData *frame = MCPBuildWebSocketTextDataFrame(json);
    BOOL ok = NO;
    @synchronized (_stateLock) {
        if ([_clients containsObject:client]) {
            ok = [client enqueueData:frame];
            if (!ok) [_clients removeObject:client];
        } else {
            return;
        }
    }
    if (!ok && client.fd >= 0) {
        shutdown(client.fd, SHUT_RDWR);
        close(client.fd);
        client.fd = -1;
    } else {
        [self wakeLoop];
    }
}

- (void)handleWebSocketTextPayload:(NSData *)payload forClient:(MCPEventBusClient *)client {
    if (!payload.length) return;
    id parsed = [NSJSONSerialization JSONObjectWithData:payload options:0 error:nil];
    if (![parsed isKindOfClass:[NSDictionary class]]) {
        [self enqueueWSJSONForClient:client object:@{
            @"jsonrpc": @"2.0",
            @"id": [NSNull null],
            @"error": @{@"code": @(-32700), @"message": @"Parse error"}
        }];
        return;
    }
    NSDictionary *dict = (NSDictionary *)parsed;
    NSString *ctrlType = [dict[@"type"] isKindOfClass:[NSString class]] ? dict[@"type"] : nil;
    NSString *method = [dict[@"method"] isKindOfClass:[NSString class]] ? dict[@"method"] : nil;

    // Lightweight subscription update control frame.
    if ([ctrlType isEqualToString:@"subscribe"] || [method isEqualToString:@"events/subscribe"]) {
        NSDictionary *params = [dict[@"params"] isKindOfClass:[NSDictionary class]] ? dict[@"params"] : dict;
        NSArray *topics = [params[@"topics"] isKindOfClass:[NSArray class]] ? params[@"topics"] : nil;
        @synchronized (_stateLock) {
            if (topics.count == 0) {
                client.topicFilter = nil;
            } else {
                NSMutableSet<NSString *> *set = [NSMutableSet set];
                for (id t in topics) {
                    if ([t isKindOfClass:[NSString class]] && [t length] > 0) [set addObject:t];
                }
                client.topicFilter = set.count > 0 ? set : nil;
            }
        }
        id reqId = dict[@"id"];
        if (reqId) {
            [self enqueueWSJSONForClient:client object:@{
                @"jsonrpc": @"2.0",
                @"id": reqId,
                @"result": @{@"subscribed": topics ?: @[@"*"]}
            }];
        } else {
            [self enqueueWSJSONForClient:client object:@{
                @"event": @"subscribed",
                @"data": @{@"topics": topics ?: @[@"*"]}
            }];
        }
        return;
    }

    if (method.length > 0 && self.onWSRPCRequest) {
        MCPWSRPCHandler handler = self.onWSRPCRequest;
        NSString *sess = client.sessionId;
        __weak MCPEventBus *weakSelf = self;
        dispatch_async(_wsRPCQueue, ^{
            @autoreleasepool {
                handler(dict, sess, ^(NSDictionary * _Nullable response) {
                    if (!response) return;
                    MCPEventBus *strongSelf = weakSelf;
                    if (!strongSelf) return;
                    [strongSelf enqueueWSJSONForClient:client object:response];
                });
            }
        });
        return;
    }

    if (method.length > 0) {
        [self enqueueWSJSONForClient:client object:@{
            @"jsonrpc": @"2.0",
            @"id": dict[@"id"] ?: [NSNull null],
            @"error": @{@"code": @(-32601), @"message": @"WebSocket RPC handler not attached"}
        }];
    }
}

/// Returns NO if the client should be closed/removed.
- (BOOL)processWebSocketFramesForClient:(MCPEventBusClient *)client {
    NSMutableData *buf = client.readBuffer;
    while (buf.length >= 2) {
        const uint8_t *bytes = buf.bytes;
        uint8_t b0 = bytes[0];
        uint8_t b1 = bytes[1];
        BOOL fin = (b0 & 0x80) != 0;
        uint8_t opcode = b0 & 0x0F;
        BOOL masked = (b1 & 0x80) != 0;
        uint64_t payloadLen = b1 & 0x7F;
        NSUInteger headerLen = 2;

        if (!masked) {
            @synchronized (_stateLock) { [client enqueueCloseData:MCPBuildWebSocketCloseFrame(1002)]; }
            return YES;
        }
        if (payloadLen == 126) {
            if (buf.length < 4) return YES;
            payloadLen = ((uint64_t)bytes[2] << 8) | (uint64_t)bytes[3];
            headerLen = 4;
        } else if (payloadLen == 127) {
            if (buf.length < 10) return YES;
            payloadLen = 0;
            for (int i = 0; i < 8; i++) {
                payloadLen = (payloadLen << 8) | (uint64_t)bytes[2 + i];
            }
            headerLen = 10;
        }
        if (payloadLen > (uint64_t)kMCPEventBusMaxWSFrameBytes) {
            @synchronized (_stateLock) { [client enqueueCloseData:MCPBuildWebSocketCloseFrame(1009)]; }
            return YES;
        }
        NSUInteger totalLen = headerLen + 4 + (NSUInteger)payloadLen;
        if (buf.length < totalLen) return YES;

        uint8_t maskKey[4];
        memcpy(maskKey, bytes + headerLen, 4);
        NSMutableData *payload = [NSMutableData dataWithLength:(NSUInteger)payloadLen];
        if (payloadLen > 0) {
            uint8_t *dst = payload.mutableBytes;
            const uint8_t *src = bytes + headerLen + 4;
            for (NSUInteger i = 0; i < (NSUInteger)payloadLen; i++) {
                dst[i] = (uint8_t)(src[i] ^ maskKey[i & 3]);
            }
        }
        [buf replaceBytesInRange:NSMakeRange(0, totalLen) withBytes:NULL length:0];

        if (opcode == 0x8) {
            if (!client.wsCloseSent) {
                uint16_t code = 1000;
                if (payload.length >= 2) {
                    const uint8_t *p = payload.bytes;
                    code = (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
                }
                client.wsCloseSent = YES;
                @synchronized (_stateLock) { [client enqueueCloseData:MCPBuildWebSocketCloseFrame(code)]; }
            } else {
                return NO;
            }
            return YES;
        } else if (opcode == 0x9) {
            BOOL enqOK = NO;
            @synchronized (_stateLock) { enqOK = [client enqueueData:MCPBuildWebSocketFrame(0xA, payload.bytes, payload.length)]; }
            if (!enqOK) {
                return NO;
            }
        } else if (opcode == 0xA) {
            client.lastActivityUptime = NSProcessInfo.processInfo.systemUptime;
        } else if (opcode == 0x0) {
            if (!client.wsFragBuffer) {
                @synchronized (_stateLock) { [client enqueueCloseData:MCPBuildWebSocketCloseFrame(1002)]; }
                return YES;
            }
            if (client.wsFragBuffer.length + payload.length > kMCPEventBusMaxWSFrameBytes) {
                @synchronized (_stateLock) { [client enqueueCloseData:MCPBuildWebSocketCloseFrame(1009)]; }
                return YES;
            }
            [client.wsFragBuffer appendData:payload];
            if (fin) {
                uint8_t origOp = client.wsFragOpcode;
                NSData *assembled = [client.wsFragBuffer copy];
                client.wsFragBuffer = nil;
                client.wsFragOpcode = 0;
                if (origOp == 0x1) {
                    [self handleWebSocketTextPayload:assembled forClient:client];
                }
            }
        } else if (opcode == 0x1 || opcode == 0x2) {
            if (!fin) {
                client.wsFragOpcode = opcode;
                client.wsFragBuffer = [payload mutableCopy];
            } else if (opcode == 0x1) {
                [self handleWebSocketTextPayload:payload forClient:client];
            }
        } else {
            @synchronized (_stateLock) { [client enqueueCloseData:MCPBuildWebSocketCloseFrame(1003)]; }
            return YES;
        }
    }
    return YES;
}

#pragma mark - Single-Thread Non-Blocking poll() Multiplexer

- (void)eventLoopMain {
    while (YES) {
        @autoreleasepool {
            int wakeFD = -1;
            NSArray<MCPEventBusClient *> *snapshot = nil;
            @synchronized (_stateLock) {
                if (!_running) break;
                wakeFD = _wakeupPipe[0];
                snapshot = [_clients copy];
            }

            nfds_t count = (nfds_t)(1 + snapshot.count);
            struct pollfd *pfds = calloc(count, sizeof(struct pollfd));
            if (!pfds) {
                usleep(50000);
                continue;
            }
            pfds[0].fd = wakeFD;
            pfds[0].events = POLLIN;

            NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
            int timeoutMs = 1000;
            for (NSUInteger i = 0; i < snapshot.count; i++) {
                MCPEventBusClient *c = snapshot[i];
                short events = POLLIN;
                @synchronized (_stateLock) {
                    if (c.writeQueue.count > 0) events |= POLLOUT;
                }
                pfds[i + 1].fd = c.fd;
                pfds[i + 1].events = events;
                NSTimeInterval sinceSend = now - c.lastSendUptime;
                NSTimeInterval untilPing = kMCPEventBusKeepaliveSec - sinceSend;
                if (untilPing > 0 && untilPing * 1000.0 < timeoutMs) {
                    timeoutMs = MAX(50, (int)ceil(untilPing * 1000.0));
                }
            }

            int ready = poll(pfds, count, timeoutMs);
            if (ready < 0) {
                free(pfds);
                if (errno == EINTR) continue;
                usleep(20000);
                continue;
            }

            if (pfds[0].revents & POLLIN) {
                uint8_t drain[128];
                while (read(wakeFD, drain, sizeof(drain)) > 0) {}
            }

            now = NSProcessInfo.processInfo.systemUptime;
            NSMutableArray<MCPEventBusClient *> *toDrop = nil;

            for (NSUInteger i = 0; i < snapshot.count; i++) {
                MCPEventBusClient *c = snapshot[i];
                short rev = pfds[i + 1].revents;
                BOOL dead = NO;

                if (rev & (POLLERR | POLLNVAL)) {
                    dead = YES;
                }

                // Flush queued non-blocking writes first.
                if (!dead && (rev & POLLOUT)) {
                    @synchronized (_stateLock) {
                        while (c.writeQueue.count > 0) {
                            NSData *head = c.writeQueue[0];
                            const uint8_t *ptr = (const uint8_t *)head.bytes + c.writeOffset;
                            NSUInteger rem = head.length - c.writeOffset;
                            ssize_t n = send(c.fd, ptr, rem, MSG_DONTWAIT | MSG_NOSIGNAL);
                            if (n > 0) {
                                c.lastSendUptime = now;
                                c.writeOffset += (NSUInteger)n;
                                c.queuedBytes -= (NSUInteger)n;
                                if (c.writeOffset >= head.length) {
                                    [c.writeQueue removeObjectAtIndex:0];
                                    c.writeOffset = 0;
                                }
                            } else if (n < 0 && (errno == EINTR)) {
                                continue;
                            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                                break;
                            } else {
                                dead = YES;
                                break;
                            }
                        }
                        if (c.closingAfterFlush && c.writeQueue.count == 0) {
                            dead = YES;
                        }
                    }
                }

                // Read incoming bytes (SSE disconnect detect; WS RFC 6455 frame decoding).
                if (!dead && (rev & (POLLIN | POLLHUP))) {
                    uint8_t rbuf[8192];
                    for (;;) {
                        ssize_t n = read(c.fd, rbuf, sizeof(rbuf));
                        if (n > 0) {
                            c.lastActivityUptime = now;
                            if (c.kind == MCPEventClientKindWebSocket) {
                                if (c.readBuffer.length + (NSUInteger)n > kMCPEventBusMaxWSFrameBytes * 2) {
                                    dead = YES;
                                    break;
                                }
                                [c.readBuffer appendBytes:rbuf length:(NSUInteger)n];
                            }
                        } else if (n < 0 && errno == EINTR) {
                            continue;
                        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                            break;
                        } else {
                            dead = YES;
                            break;
                        }
                    }
                    if (!dead && c.kind == MCPEventClientKindWebSocket && c.readBuffer.length > 0) {
                        if (![self processWebSocketFramesForClient:c]) {
                            dead = YES;
                        }
                    }
                }

                // Send 15s keepalive heartbeat (SSE comment ping / WS Ping frame) — no 15-min disconnect cap!
                if (!dead) {
                    @synchronized (_stateLock) {
                        if (now - c.lastSendUptime >= kMCPEventBusKeepaliveSec && c.writeQueue.count == 0) {
                            NSData *ka = (c.kind == MCPEventClientKindSSE)
                                ? _sseKeepaliveBytes
                                : MCPBuildWebSocketFrame(0x9, NULL, 0);
                            if (![c enqueueData:ka]) {
                                dead = YES;
                            } else {
                                c.lastSendUptime = now;
                            }
                        }
                    }
                }

                if (dead) {
                    if (!toDrop) toDrop = [NSMutableArray array];
                    [toDrop addObject:c];
                }
            }

            free(pfds);

            if (toDrop.count > 0) {
                @synchronized (_stateLock) {
                    for (MCPEventBusClient *d in toDrop) {
                        [_clients removeObject:d];
                    }
                }
                for (MCPEventBusClient *d in toDrop) {
                    if (d.fd >= 0) {
                        shutdown(d.fd, SHUT_RDWR);
                        close(d.fd);
                        d.fd = -1;
                    }
                }
            }
        }
    }
}

@end
