#import "MCPHTTPConnection.h"
#import <errno.h>
#import <fcntl.h>
#import <limits.h>
#import <math.h>
#import <poll.h>
#import <stdlib.h>
#import <string.h>
#import <sys/socket.h>
#import <sys/stat.h>
#import <sys/time.h>
#import <unistd.h>

const NSUInteger kMCPHTTPMaxHeaderBytes         = 64 * 1024;
const NSUInteger kMCPHTTPMaxJSONBodyBytes       = 1024 * 1024;
const NSUInteger kMCPHTTPMaxChunkLineBytes      = 8 * 1024;
const NSUInteger kMCPHTTPChunkBufBytes          = 64 * 1024;
const long long  kMCPHTTPMaxUploadBytes         = 500LL * 1024LL * 1024LL;
const NSTimeInterval kMCPHTTPKeepAliveIdleSec   = 30.0;
const NSUInteger kMCPHTTPKeepAliveMaxRequests   = 64;
const NSTimeInterval kMCPHTTPDefaultReadTimeoutSec = 10.0;
const NSTimeInterval kMCPHTTPDefaultSendTimeoutSec = 3.0;
const NSTimeInterval kMCPHTTPDownloadSendTimeoutSec = 15.0;
const NSUInteger kMCPHTTPLargeWriteThreshold    = 64 * 1024;

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

static NSString *MCPHTTPNextLogRequestId(void) {
    static volatile unsigned long long counter = 0;
    unsigned long long seq = __sync_add_and_fetch(&counter, 1);
    return [NSString stringWithFormat:@"%d-%llu", getpid(), seq];
}

static void MCPHTTPSetError(int *errorStatus, NSString **errorMessage, int status, NSString *message) {
    if (errorStatus) *errorStatus = status;
    if (errorMessage) *errorMessage = message;
}

static BOOL MCPHTTPFindCRLF(const uint8_t *bytes, NSUInteger length, NSUInteger offset, NSUInteger *outPos) {
    if (!bytes || offset >= length) return NO;
    for (NSUInteger i = offset; i + 1 < length; i++) {
        if (bytes[i] == '\r' && bytes[i + 1] == '\n') {
            if (outPos) *outPos = i;
            return YES;
        }
    }
    return NO;
}

static BOOL MCPHTTPParseChunkSize(const uint8_t *line, NSUInteger length, unsigned long long *outSize) {
    NSUInteger i = 0;
    while (i < length && (line[i] == ' ' || line[i] == '\t')) i++;
    NSUInteger digitsStart = i;
    unsigned long long value = 0;
    for (; i < length; i++) {
        unsigned c = line[i];
        unsigned d = 0;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else break;
        if (value > (~0ULL - d) / 16ULL) return NO;
        value = value * 16ULL + d;
    }
    if (i == digitsStart) return NO;
    while (i < length && (line[i] == ' ' || line[i] == '\t')) i++;
    if (i < length && line[i] != ';') return NO;
    if (outSize) *outSize = value;
    return YES;
}

static BOOL MCPHTTPHeaderTokenContains(NSString *headerValue, NSString *tokenLower) {
    if (!headerValue.length || !tokenLower.length) return NO;
    NSArray<NSString *> *parts = [[headerValue lowercaseString] componentsSeparatedByString:@","];
    for (NSString *part in parts) {
        NSString *trimmed = [part stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if ([trimmed isEqualToString:tokenLower]) return YES;
    }
    return NO;
}

static BOOL MCPHTTPParseSingleByteRange(NSString *rangeHeader,
                                        long long fileSize,
                                        long long *outStart,
                                        long long *outEnd,
                                        BOOL *outInvalid) {
    if (outInvalid) *outInvalid = NO;
    if (!rangeHeader.length || fileSize <= 0) return NO;
    NSString *trimmed = [rangeHeader stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
    if (![trimmed.lowercaseString hasPrefix:@"bytes="]) return NO;
    NSString *spec = [trimmed substringFromIndex:6];
    if ([spec containsString:@","]) return NO; // Multi-range falls back to full 200 representation.
    NSRange dash = [spec rangeOfString:@"-"];
    if (dash.location == NSNotFound) {
        if (outInvalid) *outInvalid = YES;
        return NO;
    }
    NSString *startStr = [[spec substringToIndex:dash.location] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
    NSString *endStr = [[spec substringFromIndex:dash.location + 1] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
    if (!startStr.length && !endStr.length) {
        if (outInvalid) *outInvalid = YES;
        return NO;
    }
    long long start = 0;
    long long end = fileSize - 1;
    if (!startStr.length) {
        long long suffix = 0;
        for (NSUInteger i = 0; i < endStr.length; i++) {
            unichar c = [endStr characterAtIndex:i];
            if (c < '0' || c > '9') { if (outInvalid) *outInvalid = YES; return NO; }
            if (suffix > (LLONG_MAX - (c - '0')) / 10) { if (outInvalid) *outInvalid = YES; return NO; }
            suffix = suffix * 10 + (c - '0');
        }
        if (suffix <= 0) { if (outInvalid) *outInvalid = YES; return NO; }
        start = (suffix >= fileSize) ? 0 : (fileSize - suffix);
        end = fileSize - 1;
    } else {
        for (NSUInteger i = 0; i < startStr.length; i++) {
            unichar c = [startStr characterAtIndex:i];
            if (c < '0' || c > '9') { if (outInvalid) *outInvalid = YES; return NO; }
            if (start > (LLONG_MAX - (c - '0')) / 10) { if (outInvalid) *outInvalid = YES; return NO; }
            start = start * 10 + (c - '0');
        }
        if (endStr.length) {
            end = 0;
            for (NSUInteger i = 0; i < endStr.length; i++) {
                unichar c = [endStr characterAtIndex:i];
                if (c < '0' || c > '9') { if (outInvalid) *outInvalid = YES; return NO; }
                if (end > (LLONG_MAX - (c - '0')) / 10) { if (outInvalid) *outInvalid = YES; return NO; }
                end = end * 10 + (c - '0');
            }
        }
        if (start >= fileSize || end < start) {
            if (outInvalid) *outInvalid = YES;
            return NO;
        }
        if (end >= fileSize) end = fileSize - 1;
    }
    if (outStart) *outStart = start;
    if (outEnd) *outEnd = end;
    return YES;
}

@implementation MCPHTTPRequest

- (instancetype)init {
    self = [super init];
    if (self) {
        _method = @"";
        _rawTarget = @"";
        _path = @"";
        _httpVersion = @"HTTP/1.1";
        _headers = @{};
        _contentLength = -1;
        _initialBody = [NSData data];
        _requestLogId = @"";
        _clientSocket = -1;
    }
    return self;
}

- (nullable NSString *)headerValueForKey:(NSString *)lowercaseKey {
    if (!lowercaseKey.length) return nil;
    return self.headers[lowercaseKey.lowercaseString];
}

- (nullable NSString *)queryParameter:(NSString *)key {
    if (!key.length || !self.queryString.length) return nil;
    for (NSString *pair in [self.queryString componentsSeparatedByString:@"&"]) {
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

@end

@implementation MCPHTTPResponse

- (instancetype)init {
    self = [super init];
    if (self) {
        _statusCode = 200;
        _reasonPhrase = @"OK";
        _keepAlive = YES;
    }
    return self;
}

+ (NSString *)defaultReasonPhraseForStatus:(int)status {
    switch (status) {
        case 100: return @"Continue";
        case 101: return @"Switching Protocols";
        case 200: return @"OK";
        case 201: return @"Created";
        case 202: return @"Accepted";
        case 204: return @"No Content";
        case 206: return @"Partial Content";
        case 400: return @"Bad Request";
        case 401: return @"Unauthorized";
        case 403: return @"Forbidden";
        case 404: return @"Not Found";
        case 405: return @"Method Not Allowed";
        case 408: return @"Request Timeout";
        case 411: return @"Length Required";
        case 413: return @"Payload Too Large";
        case 415: return @"Unsupported Media Type";
        case 416: return @"Range Not Satisfiable";
        case 431: return @"Request Header Fields Too Large";
        case 500: return @"Internal Server Error";
        case 502: return @"Bad Gateway";
        case 503: return @"Service Unavailable";
        default:  return @"Error";
    }
}

+ (instancetype)jsonResponseWithStatus:(int)status
                                  body:(NSDictionary *)body
                             sessionId:(nullable NSString *)sessionId
                       protocolVersion:(nullable NSString *)protocolVersion
                             keepAlive:(BOOL)keepAlive {
    MCPHTTPResponse *resp = [[MCPHTTPResponse alloc] init];
    resp.statusCode = status;
    resp.reasonPhrase = [self defaultReasonPhraseForStatus:status];
    resp.contentType = @"application/json";
    resp.sessionId = sessionId;
    resp.protocolVersion = protocolVersion;
    resp.keepAlive = keepAlive;
    resp.body = [NSJSONSerialization dataWithJSONObject:(body ?: @{}) options:0 error:nil];
    return resp;
}

+ (instancetype)errorResponseWithStatus:(int)status
                                message:(NSString *)message
                        protocolVersion:(nullable NSString *)protocolVersion
                              keepAlive:(BOOL)keepAlive {
    MCPHTTPResponse *resp = [[MCPHTTPResponse alloc] init];
    resp.statusCode = status;
    resp.reasonPhrase = [self defaultReasonPhraseForStatus:status];
    resp.contentType = @"application/json";
    resp.protocolVersion = protocolVersion;
    resp.keepAlive = keepAlive;
    NSDictionary *payload = @{@"error": message ?: resp.reasonPhrase};
    resp.body = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];
    return resp;
}

+ (instancetype)emptyResponseWithStatus:(int)status
                              sessionId:(nullable NSString *)sessionId
                        protocolVersion:(nullable NSString *)protocolVersion
                              keepAlive:(BOOL)keepAlive {
    MCPHTTPResponse *resp = [[MCPHTTPResponse alloc] init];
    resp.statusCode = status;
    resp.reasonPhrase = [self defaultReasonPhraseForStatus:status];
    resp.sessionId = sessionId;
    resp.protocolVersion = protocolVersion;
    resp.keepAlive = keepAlive;
    resp.body = [NSData data];
    return resp;
}

+ (instancetype)methodNotAllowedResponseWithAllow:(NSString *)allowedMethods
                                          message:(nullable NSString *)message
                                  protocolVersion:(nullable NSString *)protocolVersion
                                        keepAlive:(BOOL)keepAlive {
    MCPHTTPResponse *resp = [self errorResponseWithStatus:405
                                                  message:(message ?: @"Method Not Allowed")
                                          protocolVersion:protocolVersion
                                                keepAlive:keepAlive];
    resp.allowMethods = allowedMethods.length ? allowedMethods : @"POST";
    return resp;
}

- (nullable NSData *)serializedHeaderData {
    NSUInteger bodyLen = self.body.length;
    NSMutableString *hdr = [NSMutableString stringWithFormat:@"HTTP/1.1 %d %@\r\n",
                            self.statusCode,
                            self.reasonPhrase.length ? self.reasonPhrase : [MCPHTTPResponse defaultReasonPhraseForStatus:self.statusCode]];
    if (self.contentType.length > 0) {
        [hdr appendFormat:@"Content-Type: %@\r\n", self.contentType];
    }
    [hdr appendFormat:@"Content-Length: %lu\r\n", (unsigned long)bodyLen];
    if (self.allowMethods.length > 0) {
        [hdr appendFormat:@"Allow: %@\r\n", self.allowMethods];
    }
    if (self.sessionId.length > 0) {
        [hdr appendFormat:@"Mcp-Session-Id: %@\r\n", self.sessionId];
    }
    if (self.protocolVersion.length > 0) {
        [hdr appendFormat:@"MCP-Protocol-Version: %@\r\n", self.protocolVersion];
    }
    [self.extraHeaders enumerateKeysAndObjectsUsingBlock:^(NSString *key, NSString *val, BOOL *stop) {
        if (!key.length) return;
        NSString *safeKey = [[key stringByReplacingOccurrencesOfString:@"\r" withString:@""] stringByReplacingOccurrencesOfString:@"\n" withString:@""];
        NSString *safeVal = [[val ?: @"" stringByReplacingOccurrencesOfString:@"\r" withString:@""] stringByReplacingOccurrencesOfString:@"\n" withString:@""];
        [hdr appendFormat:@"%@: %@\r\n", safeKey, safeVal];
    }];
    if (self.keepAlive) {
        [hdr appendString:@"Connection: keep-alive\r\nKeep-Alive: timeout=30, max=64\r\n\r\n"];
    } else {
        [hdr appendString:@"Connection: close\r\n\r\n"];
    }
    return [hdr dataUsingEncoding:NSUTF8StringEncoding];
}

- (nullable NSData *)serializedPacketData {
    NSData *header = [self serializedHeaderData];
    if (!header) return nil;
    if (self.body.length == 0) return header;
    NSMutableData *packet = [NSMutableData dataWithCapacity:header.length + self.body.length];
    [packet appendData:header];
    [packet appendData:self.body];
    return packet;
}

@end

@implementation MCPHTTPConnection {
    NSMutableData *_pendingBytes;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _keepAliveIdleSec = kMCPHTTPKeepAliveIdleSec;
        _keepAliveMaxRequests = kMCPHTTPKeepAliveMaxRequests;
        _readTimeoutSec = kMCPHTTPDefaultReadTimeoutSec;
        _sendTimeoutSec = kMCPHTTPDefaultSendTimeoutSec;
        _downloadSendTimeoutSec = kMCPHTTPDownloadSendTimeoutSec;
        _uploadReadTimeoutSec = 120.0;
        _pendingBytes = [NSMutableData data];
    }
    return self;
}

- (void)emitLog:(NSString *)format, ... NS_FORMAT_FUNCTION(1, 2) {
    if (!self.logCallback || !format) return;
    va_list args;
    va_start(args, format);
    NSString *line = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    self.logCallback(line);
}

+ (BOOL)setCloseOnExec:(int)fd {
    if (fd < 0) {
        errno = EBADF;
        return NO;
    }
    int flags = fcntl(fd, F_GETFD, 0);
    if (flags < 0) return NO;
    return fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0;
}

+ (BOOL)configureAcceptedSocket:(int)fd
                 readTimeoutSec:(NSTimeInterval)readTimeoutSec
                 sendTimeoutSec:(NSTimeInterval)sendTimeoutSec {
    if (![self setCloseOnExec:fd]) return NO;

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return NO;
    if ((flags & O_NONBLOCK) && fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) < 0) {
        return NO;
    }

    int noSigPipe = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, sizeof(noSigPipe));

    NSTimeInterval rSec = readTimeoutSec > 0.1 ? readTimeoutSec : kMCPHTTPDefaultReadTimeoutSec;
    struct timeval rtv = {
        .tv_sec = (time_t)rSec,
        .tv_usec = (suseconds_t)((rSec - floor(rSec)) * 1000000.0)
    };
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv)) < 0) {
        return NO;
    }

    NSTimeInterval sSec = sendTimeoutSec > 0.1 ? sendTimeoutSec : kMCPHTTPDefaultSendTimeoutSec;
    struct timeval stv = {
        .tv_sec = (time_t)sSec,
        .tv_usec = (suseconds_t)((sSec - floor(sSec)) * 1000000.0)
    };
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof(stv));
    return YES;
}

+ (BOOL)writeAllToFD:(int)fd bytes:(const void *)bytes length:(size_t)length {
    const uint8_t *cursor = (const uint8_t *)bytes;
    size_t remaining = length;
    while (remaining > 0) {
        ssize_t written = write(fd, cursor, remaining);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) return NO;
        cursor += (size_t)written;
        remaining -= (size_t)written;
    }
    return YES;
}

+ (BOOL)constantTimeEqualsString:(nullable NSString *)a toString:(nullable NSString *)b {
    if (!a || !b) return NO;
    NSData *da = [a dataUsingEncoding:NSUTF8StringEncoding];
    NSData *db = [b dataUsingEncoding:NSUTF8StringEncoding];
    if (!da || !db) return NO;
    const uint8_t *pa = da.bytes;
    const uint8_t *pb = db.bytes;
    NSUInteger la = da.length;
    NSUInteger lb = db.length;
    NSUInteger maxLen = MAX(la, lb);
    volatile uint8_t diff = (la == lb) ? 0 : 1;
    for (NSUInteger i = 0; i < maxLen; i++) {
        uint8_t ba = (i < la) ? pa[i] : 0;
        uint8_t bb = (i < lb) ? pb[i] : 0;
        diff |= (uint8_t)(ba ^ bb);
    }
    return diff == 0;
}

+ (BOOL)authorizeRequest:(MCPHTTPRequest *)request expectedBearerToken:(nullable NSString *)expectedToken {
    if (!expectedToken.length) return YES;
    NSString *authHdr = [request headerValueForKey:@"authorization"] ?: @"";
    NSString *provided = nil;
    if (authHdr.length > 7 && [[authHdr substringToIndex:7].lowercaseString isEqualToString:@"bearer "]) {
        provided = [[authHdr substringFromIndex:7] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    }
    if (!provided.length) {
        NSString *qTok = [request queryParameter:@"token"];
        if (qTok.length > 0) provided = qTok;
    }
    if (!provided.length) return NO;
    return [self constantTimeEqualsString:provided toString:expectedToken];
}

- (BOOL)sendContinueIfRequestedForRequest:(MCPHTTPRequest *)request {
    NSString *expect = [[request headerValueForKey:@"expect"] lowercaseString] ?: @"";
    if (![expect containsString:@"100-continue"]) return YES;
    static const char kContinue[] = "HTTP/1.1 100 Continue\r\n\r\n";
    NSData *data = [NSData dataWithBytesNoCopy:(void *)kContinue length:sizeof(kContinue) - 1 freeWhenDone:NO];
    return [self writeAllToSocket:request.clientSocket
                             data:data
                noProgressTimeout:self.sendTimeoutSec
                      shouldAbort:nil
                     requestLogId:request.requestLogId];
}

- (ssize_t)pollAndReadSocket:(int)fd
                      buffer:(uint8_t *)buf
                      length:(size_t)len
                    deadline:(NSTimeInterval)deadline
                 shouldAbort:(nullable MCPHTTPAbortCheck)shouldAbort
                 outTimedOut:(BOOL * _Nullable)outTimedOut {
    if (outTimedOut) *outTimedOut = NO;
    for (;;) {
        if (shouldAbort && shouldAbort()) {
            errno = ECANCELED;
            return -1;
        }
        NSTimeInterval remaining = deadline - NSProcessInfo.processInfo.systemUptime;
        if (remaining <= 0.0) {
            if (outTimedOut) *outTimedOut = YES;
            errno = ETIMEDOUT;
            return -1;
        }
        int timeoutMs = (int)ceil(MIN(remaining, 0.5) * 1000.0);
        if (timeoutMs < 1) timeoutMs = 1;
        struct pollfd pfd = {.fd = fd, .events = POLLIN, .revents = 0};
        int ready = poll(&pfd, 1, timeoutMs);
        if (ready < 0 && errno == EINTR) continue;
        if (ready < 0) return -1;
        if (ready == 0) continue;
        if (pfd.revents & POLLNVAL) {
            errno = EBADF;
            return -1;
        }
        ssize_t n = read(fd, buf, len);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        return n;
    }
}

- (nullable MCPHTTPRequest *)readNextRequestFromSocket:(int)clientSocket
                                          listenerPort:(uint16_t)listenerPort
                                        isFirstRequest:(BOOL)isFirstRequest
                                           shouldAbort:(nullable MCPHTTPAbortCheck)shouldAbort
                                          outErrorCode:(MCPHTTPReadErrorCode *)outErrorCode
                                       outErrorMessage:(NSString * _Nullable * _Nullable)outErrorMessage {
    if (outErrorCode) *outErrorCode = MCPHTTPReadErrorNone;
    NSTimeInterval waitSec = isFirstRequest ? self.readTimeoutSec : self.keepAliveIdleSec;
    NSTimeInterval deadline = NSProcessInfo.processInfo.systemUptime + MAX(0.5, waitSec);

    NSUInteger headerEnd = NSNotFound;
    uint8_t scratch[8192];

    for (;;) {
        const uint8_t *buf = _pendingBytes.bytes;
        NSUInteger len = _pendingBytes.length;
        if (len >= 4) {
            for (NSUInteger i = 0; i + 3 < len; i++) {
                if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') {
                    headerEnd = i + 4;
                    break;
                }
                if (buf[i] == '\0') {
                    if (outErrorCode) *outErrorCode = MCPHTTPReadErrorBadRequest;
                    if (outErrorMessage) *outErrorMessage = @"Null byte in HTTP headers";
                    return nil;
                }
            }
            if (headerEnd != NSNotFound) break;
        }
        if (len >= kMCPHTTPMaxHeaderBytes) {
            if (outErrorCode) *outErrorCode = MCPHTTPReadErrorHeaderTooLarge;
            if (outErrorMessage) *outErrorMessage = @"HTTP headers too large";
            return nil;
        }

        BOOL timedOut = NO;
        ssize_t n = [self pollAndReadSocket:clientSocket
                                     buffer:scratch
                                     length:MIN(sizeof(scratch), kMCPHTTPMaxHeaderBytes - len)
                                   deadline:deadline
                                shouldAbort:shouldAbort
                                outTimedOut:&timedOut];
        if (n <= 0) {
            if (_pendingBytes.length == 0) {
                if (outErrorCode) *outErrorCode = MCPHTTPReadErrorEOF;
            } else if (timedOut) {
                if (outErrorCode) *outErrorCode = MCPHTTPReadErrorTimeout;
                if (outErrorMessage) *outErrorMessage = @"Timed out reading HTTP headers";
            } else {
                if (outErrorCode) *outErrorCode = MCPHTTPReadErrorBadRequest;
                if (outErrorMessage) *outErrorMessage = @"Incomplete HTTP headers";
            }
            return nil;
        }
        // Once first byte of a request arrives, bound the rest of header read with readTimeoutSec.
        if (_pendingBytes.length == 0 && !isFirstRequest) {
            deadline = NSProcessInfo.processInfo.systemUptime + MAX(1.0, self.readTimeoutSec);
        }
        [_pendingBytes appendBytes:scratch length:(NSUInteger)n];
    }

    NSData *headerData = [_pendingBytes subdataWithRange:NSMakeRange(0, headerEnd)];
    [_pendingBytes replaceBytesInRange:NSMakeRange(0, headerEnd) withBytes:NULL length:0];

    NSString *headerStr = [[NSString alloc] initWithData:headerData encoding:NSUTF8StringEncoding];
    if (!headerStr.length) {
        if (outErrorCode) *outErrorCode = MCPHTTPReadErrorBadRequest;
        if (outErrorMessage) *outErrorMessage = @"Invalid UTF-8 in HTTP headers";
        return nil;
    }

    NSArray<NSString *> *lines = [headerStr componentsSeparatedByString:@"\r\n"];
    if (!lines.count || !lines[0].length) {
        if (outErrorCode) *outErrorCode = MCPHTTPReadErrorBadRequest;
        if (outErrorMessage) *outErrorMessage = @"Empty HTTP request line";
        return nil;
    }

    NSArray<NSString *> *reqParts = [lines[0] componentsSeparatedByString:@" "];
    if (reqParts.count < 2 || !reqParts[0].length || !reqParts[1].length) {
        if (outErrorCode) *outErrorCode = MCPHTTPReadErrorBadRequest;
        if (outErrorMessage) *outErrorMessage = @"Malformed HTTP request line";
        return nil;
    }

    MCPHTTPRequest *req = [[MCPHTTPRequest alloc] init];
    req.method = reqParts[0];
    req.rawTarget = reqParts[1];
    req.httpVersion = (reqParts.count >= 3 && reqParts[2].length) ? reqParts[2] : @"HTTP/1.0";
    req.listenerPort = listenerPort;
    req.clientSocket = clientSocket;
    req.requestLogId = MCPHTTPNextLogRequestId();

    NSRange qRange = [req.rawTarget rangeOfString:@"?"];
    if (qRange.location != NSNotFound) {
        req.path = [req.rawTarget substringToIndex:qRange.location];
        req.queryString = [req.rawTarget substringFromIndex:qRange.location + 1];
    } else {
        req.path = req.rawTarget;
    }

    NSMutableDictionary<NSString *, NSString *> *headers = [NSMutableDictionary dictionary];
    for (NSUInteger i = 1; i < lines.count; i++) {
        NSString *line = lines[i];
        if (!line.length) continue;
        NSRange colon = [line rangeOfString:@":"];
        if (colon.location == NSNotFound || colon.location == 0) continue;
        NSString *name = [[line substringToIndex:colon.location] lowercaseString];
        NSString *value = [[line substringFromIndex:colon.location + 1] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if (headers[name].length > 0 && [name isEqualToString:@"connection"]) {
            headers[name] = [NSString stringWithFormat:@"%@, %@", headers[name], value ?: @""];
        } else {
            headers[name] = value ?: @"";
        }
    }
    req.headers = [headers copy];

    NSString *clHeader = headers[@"content-length"];
    if (clHeader != nil) {
        req.hasContentLength = YES;
        if (clHeader.length == 0) {
            req.invalidContentLength = YES;
        } else {
            long long parsedCL = 0;
            for (NSUInteger i = 0; i < clHeader.length; i++) {
                unichar c = [clHeader characterAtIndex:i];
                if (c < '0' || c > '9') { req.invalidContentLength = YES; break; }
                long long d = (long long)(c - '0');
                if (parsedCL > (LLONG_MAX - d) / 10LL) { req.invalidContentLength = YES; break; }
                parsedCL = parsedCL * 10LL + d;
            }
            if (!req.invalidContentLength) req.contentLength = parsedCL;
        }
    }

    NSString *teHeader = [headers[@"transfer-encoding"] lowercaseString] ?: @"";
    req.chunked = [teHeader containsString:@"chunked"];
    req.protocolVersion = headers[@"mcp-protocol-version"];
    req.sessionId = headers[@"mcp-session-id"];

    NSString *connHeader = headers[@"connection"] ?: @"";
    BOOL wantsClose = MCPHTTPHeaderTokenContains(connHeader, @"close");
    BOOL wantsKeepAlive = MCPHTTPHeaderTokenContains(connHeader, @"keep-alive");
    BOOL isHTTP11 = [req.httpVersion isEqualToString:@"HTTP/1.1"];
    req.keepAlive = isHTTP11 ? !wantsClose : wantsKeepAlive;

    // Keep any bytes already buffered beyond \r\n\r\n inside _pendingBytes so body readers
    // consume exact framing and preserve pipelined bytes for subsequent keep-alive requests.
    req.initialBody = [_pendingBytes copy];
    return req;
}

- (BOOL)serveSocket:(int)clientSocket
       listenerPort:(uint16_t)listenerPort
        shouldAbort:(nullable MCPHTTPAbortCheck)shouldAbort
     requestHandler:(MCPHTTPRequestHandler)requestHandler {
    if (!requestHandler || clientSocket < 0) return NO;
    [_pendingBytes setLength:0];

    NSUInteger served = 0;
    NSUInteger maxReqs = self.keepAliveMaxRequests > 0 ? self.keepAliveMaxRequests : kMCPHTTPKeepAliveMaxRequests;

    while (served < maxReqs) {
        if (shouldAbort && shouldAbort()) break;
        MCPHTTPReadErrorCode errCode = MCPHTTPReadErrorNone;
        NSString *errMsg = nil;
        MCPHTTPRequest *req = [self readNextRequestFromSocket:clientSocket
                                                 listenerPort:listenerPort
                                               isFirstRequest:(served == 0)
                                                  shouldAbort:shouldAbort
                                                 outErrorCode:&errCode
                                              outErrorMessage:&errMsg];
        if (!req) {
            if (errCode == MCPHTTPReadErrorBadRequest) {
                [self writeErrorToSocket:clientSocket
                                  status:400
                                 message:(errMsg ?: @"Bad Request")
                         protocolVersion:self.defaultProtocolVersion
                               keepAlive:NO
                             shouldAbort:shouldAbort
                            requestLogId:nil];
            } else if (errCode == MCPHTTPReadErrorHeaderTooLarge) {
                [self writeErrorToSocket:clientSocket
                                  status:431
                                 message:(errMsg ?: @"Request Header Fields Too Large")
                         protocolVersion:self.defaultProtocolVersion
                               keepAlive:NO
                             shouldAbort:shouldAbort
                            requestLogId:nil];
            } else if (errCode == MCPHTTPReadErrorTimeout) {
                [self writeErrorToSocket:clientSocket
                                  status:408
                                 message:(errMsg ?: @"Request Timeout")
                         protocolVersion:self.defaultProtocolVersion
                               keepAlive:NO
                             shouldAbort:shouldAbort
                            requestLogId:nil];
            }
            break;
        }

        served++;
        if (served >= maxReqs) {
            req.keepAlive = NO;
        }

        BOOL tookOwnership = NO;
        BOOL forceClose = NO;
        @autoreleasepool {
            requestHandler(req, self, &tookOwnership, &forceClose);
        }

        if (tookOwnership) {
            return YES;
        }
        if (forceClose || !req.keepAlive) {
            break;
        }
    }

    return NO;
}

- (nullable NSData *)readContentLengthBodyForRequest:(MCPHTTPRequest *)request
                                            maxBytes:(NSUInteger)maxBytes
                                         shouldAbort:(nullable MCPHTTPAbortCheck)shouldAbort
                                         errorStatus:(int * _Nullable)errorStatus
                                        errorMessage:(NSString * _Nullable * _Nullable)errorMessage {
    if (request.invalidContentLength) {
        MCPHTTPSetError(errorStatus, errorMessage, 400, @"Invalid Content-Length");
        return nil;
    }
    long long target = request.hasContentLength ? request.contentLength : 0;
    if (target < 0) target = 0;
    if ((unsigned long long)target > (unsigned long long)maxBytes) {
        MCPHTTPSetError(errorStatus, errorMessage, 413, @"MCP request body too large");
        return nil;
    }
    if (target == 0) {
        return [NSData data];
    }

    NSUInteger needed = (NSUInteger)target;
    NSTimeInterval deadline = NSProcessInfo.processInfo.systemUptime + MAX(1.0, self.readTimeoutSec);
    uint8_t scratch[16384];

    while (_pendingBytes.length < needed) {
        NSUInteger rem = needed - _pendingBytes.length;
        BOOL timedOut = NO;
        ssize_t n = [self pollAndReadSocket:request.clientSocket
                                     buffer:scratch
                                     length:MIN(sizeof(scratch), rem)
                                   deadline:deadline
                                shouldAbort:shouldAbort
                                outTimedOut:&timedOut];
        if (n <= 0) {
            MCPHTTPSetError(errorStatus,
                            errorMessage,
                            timedOut ? 408 : 400,
                            timedOut ? @"Timed out reading request body" : @"Incomplete MCP request body");
            return nil;
        }
        [_pendingBytes appendBytes:scratch length:(NSUInteger)n];
    }

    NSData *body = [_pendingBytes subdataWithRange:NSMakeRange(0, needed)];
    [_pendingBytes replaceBytesInRange:NSMakeRange(0, needed) withBytes:NULL length:0];
    return body;
}

- (nullable NSData *)readChunkedBodyForRequest:(MCPHTTPRequest *)request
                                      maxBytes:(NSUInteger)maxBytes
                                   shouldAbort:(nullable MCPHTTPAbortCheck)shouldAbort
                                   errorStatus:(int * _Nullable)errorStatus
                                  errorMessage:(NSString * _Nullable * _Nullable)errorMessage {
    NSMutableData *decoded = [NSMutableData data];
    NSUInteger offset = 0;
    NSTimeInterval deadline = NSProcessInfo.processInfo.systemUptime + MAX(1.0, self.readTimeoutSec);
    uint8_t chunkBuf[kMCPHTTPChunkBufBytes];
    uint8_t *chunkPtr = chunkBuf;
    const size_t chunkCap = sizeof(chunkBuf);
    __block int blockErrStatus = 0;
    __block NSString *blockErrMsg = nil;

    BOOL (^readMore)(void) = ^BOOL {
        BOOL timedOut = NO;
        ssize_t n = [self pollAndReadSocket:request.clientSocket
                                     buffer:chunkPtr
                                     length:chunkCap
                                   deadline:deadline
                                shouldAbort:shouldAbort
                                outTimedOut:&timedOut];
        if (n <= 0) {
            blockErrStatus = timedOut ? 408 : 400;
            blockErrMsg = timedOut ? @"Timed out reading chunked request body" : @"Incomplete chunked MCP request body";
            return NO;
        }
        [self->_pendingBytes appendBytes:chunkPtr length:(NSUInteger)n];
        return YES;
    };

    for (;;) {
        NSUInteger lineEndPos = 0;
        BOOL found = MCPHTTPFindCRLF(_pendingBytes.bytes, _pendingBytes.length, offset, &lineEndPos);
        while (!found) {
            NSUInteger pending = _pendingBytes.length - offset;
            NSUInteger scan = pending ? (_pendingBytes.length - 1) : offset;
            BOOL splitCR = pending && ((const uint8_t *)_pendingBytes.bytes)[scan] == '\r';
            if (pending > kMCPHTTPMaxChunkLineBytes + (NSUInteger)splitCR) {
                MCPHTTPSetError(errorStatus, errorMessage, 400, @"Malformed chunked MCP request body");
                return nil;
            }
            if (!readMore()) {
                MCPHTTPSetError(errorStatus, errorMessage, blockErrStatus, blockErrMsg);
                return nil;
            }
            found = MCPHTTPFindCRLF(_pendingBytes.bytes, _pendingBytes.length, scan, &lineEndPos);
        }

        NSUInteger lineLen = lineEndPos - offset;
        unsigned long long chunkSize = 0;
        if (lineLen > kMCPHTTPMaxChunkLineBytes ||
            !MCPHTTPParseChunkSize((const uint8_t *)_pendingBytes.bytes + offset, lineLen, &chunkSize)) {
            MCPHTTPSetError(errorStatus, errorMessage, 400, @"Malformed chunked MCP request body");
            return nil;
        }

        offset = lineEndPos + 2;
        if (chunkSize == 0) {
            // Drain optional trailer header lines until the terminating empty CRLF so
            // subsequent HTTP/1.1 keep-alive requests start at an exact frame boundary.
            NSUInteger trailerBytes = 0;
            for (;;) {
                NSUInteger trailerEnd = 0;
                BOOL trailerFound = MCPHTTPFindCRLF(_pendingBytes.bytes, _pendingBytes.length, offset, &trailerEnd);
                while (!trailerFound) {
                    NSUInteger pending = _pendingBytes.length - offset;
                    if (trailerBytes + pending > kMCPHTTPMaxChunkLineBytes) {
                        MCPHTTPSetError(errorStatus, errorMessage, 400, @"Malformed chunked trailer");
                        return nil;
                    }
                    NSUInteger scan = pending ? (_pendingBytes.length - 1) : offset;
                    if (!readMore()) {
                        MCPHTTPSetError(errorStatus, errorMessage, blockErrStatus, blockErrMsg);
                        return nil;
                    }
                    trailerFound = MCPHTTPFindCRLF(_pendingBytes.bytes, _pendingBytes.length, scan, &trailerEnd);
                }
                NSUInteger tLen = trailerEnd - offset;
                trailerBytes += tLen + 2;
                offset = trailerEnd + 2;
                if (tLen == 0) {
                    [_pendingBytes replaceBytesInRange:NSMakeRange(0, offset) withBytes:NULL length:0];
                    return [decoded copy];
                }
                if (trailerBytes > kMCPHTTPMaxChunkLineBytes) {
                    MCPHTTPSetError(errorStatus, errorMessage, 400, @"Malformed chunked trailer");
                    return nil;
                }
            }
        }

        if (chunkSize > (unsigned long long)maxBytes ||
            decoded.length > maxBytes - (NSUInteger)chunkSize) {
            MCPHTTPSetError(errorStatus, errorMessage, 413, @"MCP request body too large");
            return nil;
        }

        NSUInteger chunkLen = (NSUInteger)chunkSize;
        NSUInteger needed = chunkLen + 2;
        while (_pendingBytes.length - offset < needed) {
            if (!readMore()) {
                MCPHTTPSetError(errorStatus, errorMessage, blockErrStatus, blockErrMsg);
                return nil;
            }
        }

        const uint8_t *bytes = _pendingBytes.bytes;
        if (bytes[offset + chunkLen] != '\r' || bytes[offset + chunkLen + 1] != '\n') {
            MCPHTTPSetError(errorStatus, errorMessage, 400, @"Malformed chunked MCP request body");
            return nil;
        }

        [decoded appendBytes:bytes + offset length:chunkLen];
        offset += needed;

        if (offset > kMCPHTTPChunkBufBytes) {
            [_pendingBytes replaceBytesInRange:NSMakeRange(0, offset) withBytes:NULL length:0];
            offset = 0;
        }
    }
}

- (nullable NSData *)readMCPBodyForRequest:(MCPHTTPRequest *)request
                               shouldAbort:(nullable MCPHTTPAbortCheck)shouldAbort
                               errorStatus:(int * _Nullable)errorStatus
                              errorMessage:(NSString * _Nullable * _Nullable)errorMessage {
    if (![self sendContinueIfRequestedForRequest:request]) {
        MCPHTTPSetError(errorStatus, errorMessage, 400, @"Failed to send 100 Continue");
        return nil;
    }
    if (request.chunked) {
        return [self readChunkedBodyForRequest:request
                                      maxBytes:kMCPHTTPMaxJSONBodyBytes
                                   shouldAbort:shouldAbort
                                   errorStatus:errorStatus
                                  errorMessage:errorMessage];
    }
    return [self readContentLengthBodyForRequest:request
                                        maxBytes:kMCPHTTPMaxJSONBodyBytes
                                     shouldAbort:shouldAbort
                                     errorStatus:errorStatus
                                    errorMessage:errorMessage];
}

+ (NSString *)safeUploadFileNameFromRequest:(MCPHTTPRequest *)request {
    NSString *candidate = [request headerValueForKey:@"x-filename"];
    if (!candidate.length) {
        candidate = [request queryParameter:@"filename"];
    }
    NSString *safeName = candidate.lastPathComponent;
    if (!safeName.length || [safeName isEqualToString:@"."] || [safeName isEqualToString:@".."]) {
        safeName = @"upload.bin";
    }
    return safeName;
}

- (nullable NSDictionary *)streamUploadForRequest:(MCPHTTPRequest *)request
                                  uploadDirectory:(NSString *)uploadDirectory
                                         maxBytes:(long long)maxBytes
                                      shouldAbort:(nullable MCPHTTPAbortCheck)shouldAbort
                                      errorStatus:(int * _Nullable)errorStatus
                                     errorMessage:(NSString * _Nullable * _Nullable)errorMessage {
    NSString *contentType = [[request headerValueForKey:@"content-type"] lowercaseString] ?: @"";
    if ([contentType hasPrefix:@"multipart/form-data"]) {
        MCPHTTPSetError(errorStatus,
                        errorMessage,
                        415,
                        @"multipart/form-data is not supported; upload raw file bytes with curl --data-binary @file");
        return nil;
    }
    if (request.invalidContentLength) {
        MCPHTTPSetError(errorStatus, errorMessage, 400, @"Invalid Content-Length");
        return nil;
    }
    if (!request.hasContentLength || request.contentLength <= 0) {
        MCPHTTPSetError(errorStatus, errorMessage, 411, @"Content-Length is required for file upload");
        return nil;
    }
    long long limit = maxBytes > 0 ? maxBytes : kMCPHTTPMaxUploadBytes;
    if (request.contentLength > limit) {
        MCPHTTPSetError(errorStatus, errorMessage, 413, @"File upload is too large");
        return nil;
    }

    NSTimeInterval uploadWait = self.uploadReadTimeoutSec > 1.0 ? self.uploadReadTimeoutSec : 120.0;
    struct timeval uploadTV = {.tv_sec = (time_t)uploadWait, .tv_usec = 0};
    setsockopt(request.clientSocket, SOL_SOCKET, SO_RCVTIMEO, &uploadTV, sizeof(uploadTV));

    [self sendContinueIfRequestedForRequest:request];

    NSFileManager *fm = [NSFileManager defaultManager];
    NSError *dirError = nil;
    if (![fm createDirectoryAtPath:uploadDirectory
      withIntermediateDirectories:YES
                       attributes:@{NSFilePosixPermissions: @0777}
                            error:&dirError]) {
        MCPHTTPSetError(errorStatus,
                        errorMessage,
                        500,
                        [NSString stringWithFormat:@"Failed to create upload directory: %@", dirError.localizedDescription ?: @"unknown"]);
        return nil;
    }
    chmod(uploadDirectory.fileSystemRepresentation, 0777);
    chown(uploadDirectory.fileSystemRepresentation, 501, 501);

    NSString *safeName = [MCPHTTPConnection safeUploadFileNameFromRequest:request];
    NSString *uploadId = [[NSUUID UUID] UUIDString];
    NSString *destPath = [uploadDirectory stringByAppendingPathComponent:[NSString stringWithFormat:@"%@-%@", uploadId, safeName]];

    int fd = open(destPath.fileSystemRepresentation, O_CREAT | O_EXCL | O_WRONLY, 0644);
    if (fd < 0) {
        MCPHTTPSetError(errorStatus,
                        errorMessage,
                        500,
                        [NSString stringWithFormat:@"Failed to open upload file: %s", strerror(errno)]);
        return nil;
    }

    BOOL ok = YES;
    BOOL writeFailed = NO;
    long long bytesWritten = 0;
    long long remaining = request.contentLength;

    if (_pendingBytes.length > 0 && remaining > 0) {
        NSUInteger take = (NSUInteger)MIN((long long)_pendingBytes.length, remaining);
        ok = [MCPHTTPConnection writeAllToFD:fd bytes:_pendingBytes.bytes length:take];
        writeFailed = !ok;
        if (ok) {
            [_pendingBytes replaceBytesInRange:NSMakeRange(0, take) withBytes:NULL length:0];
            bytesWritten += (long long)take;
            remaining -= (long long)take;
        }
    }

    uint8_t *chunk = (ok && remaining > 0) ? (uint8_t *)malloc(kMCPHTTPChunkBufBytes) : NULL;
    if (ok && remaining > 0 && !chunk) {
        ok = NO;
        writeFailed = YES;
    }

    NSTimeInterval progressDeadline = NSProcessInfo.processInfo.systemUptime + uploadWait;
    while (ok && remaining > 0) {
        size_t want = (size_t)MIN((long long)kMCPHTTPChunkBufBytes, remaining);
        BOOL timedOut = NO;
        ssize_t n = [self pollAndReadSocket:request.clientSocket
                                     buffer:chunk
                                     length:want
                                   deadline:progressDeadline
                                shouldAbort:shouldAbort
                                outTimedOut:&timedOut];
        if (n <= 0) {
            ok = NO;
            break;
        }
        if (![MCPHTTPConnection writeAllToFD:fd bytes:chunk length:(size_t)n]) {
            ok = NO;
            writeFailed = YES;
            break;
        }
        bytesWritten += n;
        remaining -= n;
        progressDeadline = NSProcessInfo.processInfo.systemUptime + uploadWait;
    }

    if (chunk) free(chunk);
    if (close(fd) < 0) {
        ok = NO;
        writeFailed = YES;
    }

    // Restore normal read timeout for subsequent keep-alive requests on this socket.
    struct timeval restoreTV = {.tv_sec = (time_t)MAX(1.0, self.readTimeoutSec), .tv_usec = 0};
    setsockopt(request.clientSocket, SOL_SOCKET, SO_RCVTIMEO, &restoreTV, sizeof(restoreTV));

    if (!ok || remaining != 0) {
        [fm removeItemAtPath:destPath error:nil];
        MCPHTTPSetError(errorStatus,
                        errorMessage,
                        writeFailed ? 500 : 400,
                        writeFailed ? @"Failed to write uploaded file" : @"Incomplete file upload");
        return nil;
    }

    [self emitLog:@"file_upload req=%@ sock=%d ok=yes bytes=%lld id=%@",
     request.requestLogId ?: @"-", request.clientSocket, bytesWritten, uploadId];

    return @{
        @"path": destPath,
        @"filename": safeName,
        @"size": @(bytesWritten)
    };
}

- (BOOL)streamDownloadFileAtPath:(NSString *)diskPath
                    downloadName:(NSString *)downloadName
                         request:(MCPHTTPRequest *)request
                     shouldAbort:(nullable MCPHTTPAbortCheck)shouldAbort
                     errorStatus:(int * _Nullable)errorStatus
                    errorMessage:(NSString * _Nullable * _Nullable)errorMessage {
    int fd = open(diskPath.fileSystemRepresentation, O_RDONLY);
    if (fd < 0) {
        MCPHTTPSetError(errorStatus, errorMessage, 500,
                        [NSString stringWithFormat:@"Failed to open file: %s", strerror(errno)]);
        return NO;
    }

    struct stat st;
    if (fstat(fd, &st) < 0 || st.st_size < 0) {
        int err = errno;
        close(fd);
        MCPHTTPSetError(errorStatus, errorMessage, 500,
                        [NSString stringWithFormat:@"Failed to inspect file: %s", strerror(err)]);
        return NO;
    }
    long long fileSize = st.st_size;
    long long start = 0;
    long long end = fileSize > 0 ? fileSize - 1 : -1;
    int statusCode = 200;

    NSString *rangeHdr = [request headerValueForKey:@"range"];
    if (rangeHdr.length > 0) {
        BOOL invalidRange = NO;
        if (MCPHTTPParseSingleByteRange(rangeHdr, fileSize, &start, &end, &invalidRange)) {
            statusCode = 206;
        } else if (invalidRange) {
            close(fd);
            MCPHTTPResponse *r416 = [MCPHTTPResponse errorResponseWithStatus:416
                                                                     message:@"Range Not Satisfiable"
                                                             protocolVersion:self.defaultProtocolVersion
                                                                   keepAlive:request.keepAlive];
            r416.extraHeaders = @{@"Content-Range": [NSString stringWithFormat:@"bytes */%lld", fileSize]};
            [self writeResponse:r416 toSocket:request.clientSocket shouldAbort:shouldAbort requestLogId:request.requestLogId];
            return YES;
        }
    }

    long long contentLen = (fileSize == 0) ? 0 : (end - start + 1);
    if (start > 0 && lseek(fd, (off_t)start, SEEK_SET) < 0) {
        close(fd);
        MCPHTTPSetError(errorStatus, errorMessage, 500, @"Failed to seek file");
        return NO;
    }

    uint8_t *chunk = contentLen > 0 ? (uint8_t *)malloc(kMCPHTTPChunkBufBytes) : NULL;
    if (contentLen > 0 && !chunk) {
        close(fd);
        MCPHTTPSetError(errorStatus, errorMessage, 500, @"Failed to allocate download buffer");
        return NO;
    }

    BOOL ownsLargeSlot = (contentLen >= (long long)kMCPHTTPLargeWriteThreshold && self.largeWriteAcquire != nil);
    if (ownsLargeSlot && !self.largeWriteAcquire(request.clientSocket, (unsigned long long)contentLen, request.requestLogId)) {
        if (chunk) free(chunk);
        close(fd);
        MCPHTTPSetError(errorStatus, errorMessage, 503, @"Server is busy; retry the download later");
        return NO;
    }

    BOOL ok = YES;
    @try {
        NSString *safeName = [[downloadName ?: @"file" stringByReplacingOccurrencesOfString:@"\"" withString:@""]
                              stringByReplacingOccurrencesOfString:@"\r" withString:@""];
        safeName = [safeName stringByReplacingOccurrencesOfString:@"\n" withString:@""];
        NSMutableString *hdr = [NSMutableString stringWithFormat:
            @"HTTP/1.1 %d %@\r\n"
            @"Content-Type: application/octet-stream\r\n"
            @"Content-Length: %lld\r\n"
            @"Accept-Ranges: bytes\r\n"
            @"Content-Disposition: attachment; filename=\"%@\"\r\n",
            statusCode,
            [MCPHTTPResponse defaultReasonPhraseForStatus:statusCode],
            contentLen,
            safeName.length ? safeName : @"file"];
        if (statusCode == 206) {
            [hdr appendFormat:@"Content-Range: bytes %lld-%lld/%lld\r\n", start, end, fileSize];
        }
        [hdr appendString:(request.keepAlive ? @"Connection: keep-alive\r\nKeep-Alive: timeout=30, max=64\r\n\r\n" : @"Connection: close\r\n\r\n")];

        ok = [self writeAllToSocket:request.clientSocket
                               data:[hdr dataUsingEncoding:NSUTF8StringEncoding]
                  noProgressTimeout:self.downloadSendTimeoutSec
                        shouldAbort:shouldAbort
                       requestLogId:request.requestLogId];

        long long sent = 0;
        while (ok && chunk && sent < contentLen) {
            size_t want = (size_t)MIN((long long)kMCPHTTPChunkBufBytes, contentLen - sent);
            ssize_t n = read(fd, chunk, want);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) { ok = NO; break; }
            NSData *slice = [NSData dataWithBytesNoCopy:chunk length:(NSUInteger)n freeWhenDone:NO];
            ok = [self writeAllToSocket:request.clientSocket
                                   data:slice
                      noProgressTimeout:self.downloadSendTimeoutSec
                            shouldAbort:shouldAbort
                           requestLogId:request.requestLogId];
            if (ok) sent += n;
        }
    } @finally {
        if (chunk) free(chunk);
        close(fd);
        if (ownsLargeSlot && self.largeWriteRelease) self.largeWriteRelease();
    }

    return ok;
}

- (BOOL)writeAllToSocket:(int)socket
                    data:(NSData *)data
       noProgressTimeout:(NSTimeInterval)timeout
             shouldAbort:(nullable MCPHTTPAbortCheck)shouldAbort
            requestLogId:(nullable NSString *)requestLogId {
    if (!data || data.length == 0) return YES;
    const uint8_t *bytes = data.bytes;
    NSUInteger remaining = data.length;
    NSUInteger offset = 0;
    NSTimeInterval effectiveTimeout = MAX(0.1, timeout);
    NSTimeInterval progressDeadline = NSProcessInfo.processInfo.systemUptime + effectiveTimeout;

    while (remaining > 0) {
        if (shouldAbort && shouldAbort()) return NO;
        ssize_t written = send(socket, bytes + offset, remaining, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (written > 0) {
            offset += (NSUInteger)written;
            remaining -= (NSUInteger)written;
            progressDeadline = NSProcessInfo.processInfo.systemUptime + effectiveTimeout;
            continue;
        }
        if (written < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
            int sendErr = errno;
            NSTimeInterval waitSec = progressDeadline - NSProcessInfo.processInfo.systemUptime;
            if (sendErr == EINTR && waitSec > 0) continue;
            if (waitSec <= 0) {
                [self emitLog:@"socket_write_failed req=%@ sock=%d errno=%d remaining=%lu",
                 requestLogId ?: @"-", socket, ETIMEDOUT, (unsigned long)remaining];
                return NO;
            }
            int timeoutMs = MAX(1, (int)ceil(MIN(waitSec, 0.5) * 1000.0));
            struct pollfd pfd = {.fd = socket, .events = POLLOUT, .revents = 0};
            int pr = poll(&pfd, 1, timeoutMs);
            if (pr < 0 && errno == EINTR) continue;
            if (pr == 0) continue;
            if (pr > 0 && !(pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) continue;
            [self emitLog:@"socket_write_failed req=%@ sock=%d errno=%d remaining=%lu",
             requestLogId ?: @"-", socket, errno, (unsigned long)remaining];
            return NO;
        }
        [self emitLog:@"socket_write_failed req=%@ sock=%d errno=%d remaining=%lu",
         requestLogId ?: @"-", socket, (written == 0 ? EPIPE : errno), (unsigned long)remaining];
        return NO;
    }
    return YES;
}

- (BOOL)writeResponse:(MCPHTTPResponse *)response
             toSocket:(int)socket
          shouldAbort:(nullable MCPHTTPAbortCheck)shouldAbort
         requestLogId:(nullable NSString *)requestLogId {
    if (!response) return NO;
    NSData *header = [response serializedHeaderData];
    if (!header) return NO;
    NSUInteger total = header.length + response.body.length;
    BOOL ownsLargeSlot = (total >= kMCPHTTPLargeWriteThreshold && self.largeWriteAcquire != nil);
    if (ownsLargeSlot && !self.largeWriteAcquire(socket, (unsigned long long)total, requestLogId)) {
        return [self writeErrorToSocket:socket
                                 status:503
                                message:@"Server is busy; retry later"
                        protocolVersion:response.protocolVersion
                              keepAlive:NO
                            shouldAbort:shouldAbort
                           requestLogId:requestLogId];
    }

    BOOL ok = NO;
    @try {
        if (requestLogId.length > 0) {
            [self emitLog:@"http_response req=%@ sock=%d status=%d bytes=%lu keepAlive=%@",
             requestLogId, socket, response.statusCode, (unsigned long)total, response.keepAlive ? @"yes" : @"no"];
        }
        if (ownsLargeSlot) {
            ok = [self writeAllToSocket:socket data:header noProgressTimeout:self.sendTimeoutSec shouldAbort:shouldAbort requestLogId:requestLogId];
            if (ok && response.body.length > 0) {
                ok = [self writeAllToSocket:socket data:response.body noProgressTimeout:self.sendTimeoutSec shouldAbort:shouldAbort requestLogId:requestLogId];
            }
        } else {
            NSData *packet = [response serializedPacketData];
            ok = [self writeAllToSocket:socket data:packet noProgressTimeout:self.sendTimeoutSec shouldAbort:shouldAbort requestLogId:requestLogId];
        }
    } @finally {
        if (ownsLargeSlot && self.largeWriteRelease) self.largeWriteRelease();
    }
    return ok;
}

- (BOOL)writeJSONToSocket:(int)socket
                   status:(int)status
                     body:(NSDictionary *)body
                sessionId:(nullable NSString *)sessionId
          protocolVersion:(nullable NSString *)protocolVersion
                keepAlive:(BOOL)keepAlive
              shouldAbort:(nullable MCPHTTPAbortCheck)shouldAbort
             requestLogId:(nullable NSString *)requestLogId {
    MCPHTTPResponse *resp = [MCPHTTPResponse jsonResponseWithStatus:status
                                                               body:body
                                                          sessionId:(sessionId ?: self.defaultSessionId)
                                                    protocolVersion:(protocolVersion ?: self.defaultProtocolVersion)
                                                          keepAlive:keepAlive];
    if (!resp.body) {
        return [self writeErrorToSocket:socket
                                 status:500
                                message:@"JSON serialization error"
                        protocolVersion:(protocolVersion ?: self.defaultProtocolVersion)
                              keepAlive:NO
                            shouldAbort:shouldAbort
                           requestLogId:requestLogId];
    }
    return [self writeResponse:resp toSocket:socket shouldAbort:shouldAbort requestLogId:requestLogId];
}

- (BOOL)writeErrorToSocket:(int)socket
                    status:(int)status
                   message:(NSString *)message
           protocolVersion:(nullable NSString *)protocolVersion
                 keepAlive:(BOOL)keepAlive
               shouldAbort:(nullable MCPHTTPAbortCheck)shouldAbort
              requestLogId:(nullable NSString *)requestLogId {
    MCPHTTPResponse *resp = [MCPHTTPResponse errorResponseWithStatus:status
                                                             message:message
                                                     protocolVersion:(protocolVersion ?: self.defaultProtocolVersion)
                                                           keepAlive:keepAlive];
    return [self writeResponse:resp toSocket:socket shouldAbort:shouldAbort requestLogId:requestLogId];
}

- (BOOL)writeEmptyToSocket:(int)socket
                    status:(int)status
                 sessionId:(nullable NSString *)sessionId
           protocolVersion:(nullable NSString *)protocolVersion
                 keepAlive:(BOOL)keepAlive
               shouldAbort:(nullable MCPHTTPAbortCheck)shouldAbort
              requestLogId:(nullable NSString *)requestLogId {
    MCPHTTPResponse *resp = [MCPHTTPResponse emptyResponseWithStatus:status
                                                           sessionId:(sessionId ?: self.defaultSessionId)
                                                     protocolVersion:(protocolVersion ?: self.defaultProtocolVersion)
                                                           keepAlive:keepAlive];
    return [self writeResponse:resp toSocket:socket shouldAbort:shouldAbort requestLogId:requestLogId];
}

- (BOOL)writeMethodNotAllowedToSocket:(int)socket
                       allowedMethods:(NSString *)allowedMethods
                              message:(nullable NSString *)message
                      protocolVersion:(nullable NSString *)protocolVersion
                            keepAlive:(BOOL)keepAlive
                          shouldAbort:(nullable MCPHTTPAbortCheck)shouldAbort
                         requestLogId:(nullable NSString *)requestLogId {
    MCPHTTPResponse *resp = [MCPHTTPResponse methodNotAllowedResponseWithAllow:allowedMethods
                                                                      message:message
                                                              protocolVersion:(protocolVersion ?: self.defaultProtocolVersion)
                                                                    keepAlive:keepAlive];
    return [self writeResponse:resp toSocket:socket shouldAbort:shouldAbort requestLogId:requestLogId];
}

@end
