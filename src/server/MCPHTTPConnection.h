#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

FOUNDATION_EXPORT const NSUInteger kMCPHTTPMaxHeaderBytes;
FOUNDATION_EXPORT const NSUInteger kMCPHTTPMaxJSONBodyBytes;
FOUNDATION_EXPORT const NSUInteger kMCPHTTPMaxChunkLineBytes;
FOUNDATION_EXPORT const NSUInteger kMCPHTTPChunkBufBytes;
FOUNDATION_EXPORT const long long  kMCPHTTPMaxUploadBytes;
FOUNDATION_EXPORT const NSTimeInterval kMCPHTTPKeepAliveIdleSec;
FOUNDATION_EXPORT const NSUInteger kMCPHTTPKeepAliveMaxRequests;
FOUNDATION_EXPORT const NSTimeInterval kMCPHTTPDefaultReadTimeoutSec;
FOUNDATION_EXPORT const NSTimeInterval kMCPHTTPDefaultSendTimeoutSec;
FOUNDATION_EXPORT const NSTimeInterval kMCPHTTPDownloadSendTimeoutSec;
FOUNDATION_EXPORT const NSUInteger kMCPHTTPLargeWriteThreshold;

typedef NS_ENUM(NSInteger, MCPHTTPReadErrorCode) {
    MCPHTTPReadErrorNone = 0,
    MCPHTTPReadErrorEOF = 1,
    MCPHTTPReadErrorBadRequest = 2,
    MCPHTTPReadErrorHeaderTooLarge = 3,
    MCPHTTPReadErrorTimeout = 4,
    MCPHTTPReadErrorAllocation = 5,
};

@interface MCPHTTPRequest : NSObject

@property (nonatomic, copy) NSString *method;
@property (nonatomic, copy) NSString *rawTarget;
@property (nonatomic, copy) NSString *path;
@property (nonatomic, copy, nullable) NSString *queryString;
@property (nonatomic, copy) NSString *httpVersion;
@property (nonatomic, copy) NSDictionary<NSString *, NSString *> *headers;
@property (nonatomic, assign) long long contentLength;
@property (nonatomic, assign) BOOL hasContentLength;
@property (nonatomic, assign) BOOL invalidContentLength;
@property (nonatomic, assign) BOOL chunked;
@property (nonatomic, assign) BOOL keepAlive;
@property (nonatomic, copy, nullable) NSString *protocolVersion;
@property (nonatomic, copy, nullable) NSString *sessionId;
@property (nonatomic, copy) NSData *initialBody;
@property (nonatomic, copy) NSString *requestLogId;
@property (nonatomic, assign) uint16_t listenerPort;
@property (nonatomic, assign) int clientSocket;

- (nullable NSString *)headerValueForKey:(NSString *)lowercaseKey;
- (nullable NSString *)queryParameter:(NSString *)key;

@end

@interface MCPHTTPResponse : NSObject

@property (nonatomic, assign) int statusCode;
@property (nonatomic, copy) NSString *reasonPhrase;
@property (nonatomic, copy, nullable) NSString *contentType;
@property (nonatomic, copy, nullable) NSData *body;
@property (nonatomic, copy, nullable) NSString *sessionId;
@property (nonatomic, copy, nullable) NSString *protocolVersion;
@property (nonatomic, copy, nullable) NSString *allowMethods;
@property (nonatomic, copy, nullable) NSDictionary<NSString *, NSString *> *extraHeaders;
@property (nonatomic, assign) BOOL keepAlive;

+ (instancetype)jsonResponseWithStatus:(int)status
                                  body:(NSDictionary *)body
                             sessionId:(nullable NSString *)sessionId
                       protocolVersion:(nullable NSString *)protocolVersion
                             keepAlive:(BOOL)keepAlive;

+ (instancetype)errorResponseWithStatus:(int)status
                                message:(NSString *)message
                        protocolVersion:(nullable NSString *)protocolVersion
                              keepAlive:(BOOL)keepAlive;

+ (instancetype)emptyResponseWithStatus:(int)status
                              sessionId:(nullable NSString *)sessionId
                        protocolVersion:(nullable NSString *)protocolVersion
                              keepAlive:(BOOL)keepAlive;

+ (instancetype)methodNotAllowedResponseWithAllow:(NSString *)allowedMethods
                                          message:(nullable NSString *)message
                                  protocolVersion:(nullable NSString *)protocolVersion
                                        keepAlive:(BOOL)keepAlive;

+ (NSString *)defaultReasonPhraseForStatus:(int)status;
- (nullable NSData *)serializedHeaderData;
- (nullable NSData *)serializedPacketData;

@end

@class MCPHTTPConnection;

/// Handler invoked once per parsed HTTP request on a keep-alive connection.
/// Set *outTookOwnership = YES if the handler adopted clientSocket (e.g. SSE, WebSocket, MJPEG)
/// and MCPHTTPConnection must neither write again nor close the socket.
/// Set *outForceClose = YES to close the socket immediately after the handler returns.
typedef void (^MCPHTTPRequestHandler)(MCPHTTPRequest *request,
                                      MCPHTTPConnection *connection,
                                      BOOL *outTookOwnership,
                                      BOOL *outForceClose);

typedef BOOL (^MCPHTTPAbortCheck)(void);
typedef BOOL (^MCPHTTPLargeWriteAcquire)(int socket, unsigned long long bytes, NSString * _Nullable requestLogId);
typedef void (^MCPHTTPLargeWriteRelease)(void);
typedef void (^MCPHTTPLogCallback)(NSString *line);

@interface MCPHTTPConnection : NSObject

@property (nonatomic, assign) NSTimeInterval keepAliveIdleSec;
@property (nonatomic, assign) NSUInteger keepAliveMaxRequests;
@property (nonatomic, assign) NSTimeInterval readTimeoutSec;
@property (nonatomic, assign) NSTimeInterval sendTimeoutSec;
@property (nonatomic, assign) NSTimeInterval downloadSendTimeoutSec;
@property (nonatomic, assign) NSTimeInterval uploadReadTimeoutSec;
@property (nonatomic, copy, nullable) NSString *defaultProtocolVersion;
@property (nonatomic, copy, nullable) NSString *defaultSessionId;
@property (nonatomic, copy, nullable) MCPHTTPLargeWriteAcquire largeWriteAcquire;
@property (nonatomic, copy, nullable) MCPHTTPLargeWriteRelease largeWriteRelease;
@property (nonatomic, copy, nullable) MCPHTTPLogCallback logCallback;

/// Socket helpers (FD_CLOEXEC, SO_NOSIGPIPE, blocking mode with timeouts).
+ (BOOL)setCloseOnExec:(int)fd;
+ (BOOL)configureAcceptedSocket:(int)fd
                 readTimeoutSec:(NSTimeInterval)readTimeoutSec
                 sendTimeoutSec:(NSTimeInterval)sendTimeoutSec;
+ (BOOL)writeAllToFD:(int)fd bytes:(const void *)bytes length:(size_t)length;

/// Constant-time string comparison for Bearer token verification.
+ (BOOL)constantTimeEqualsString:(nullable NSString *)a toString:(nullable NSString *)b;

/// Verifies Authorization: Bearer <token> (or ?token=<token> query fallback) in constant time.
+ (BOOL)authorizeRequest:(MCPHTTPRequest *)request expectedBearerToken:(nullable NSString *)expectedToken;

/// Sends "HTTP/1.1 100 Continue\r\n\r\n" when Expect: 100-continue is present.
- (BOOL)sendContinueIfRequestedForRequest:(MCPHTTPRequest *)request;

/// Runs a keep-alive HTTP/1.1 request loop (idle timeout 30s, max 64 requests/socket).
/// Returns YES if ownership of clientSocket was transferred to the handler (do NOT close it).
/// Returns NO when the caller should close clientSocket.
- (BOOL)serveSocket:(int)clientSocket
       listenerPort:(uint16_t)listenerPort
        shouldAbort:(nullable MCPHTTPAbortCheck)shouldAbort
     requestHandler:(MCPHTTPRequestHandler)requestHandler;

/// Reads and decodes a fixed Content-Length request body (preserving pipelined trailing bytes).
- (nullable NSData *)readContentLengthBodyForRequest:(MCPHTTPRequest *)request
                                            maxBytes:(NSUInteger)maxBytes
                                         shouldAbort:(nullable MCPHTTPAbortCheck)shouldAbort
                                         errorStatus:(int * _Nullable)errorStatus
                                        errorMessage:(NSString * _Nullable * _Nullable)errorMessage;

/// Reads and decodes a Transfer-Encoding: chunked body (8 KiB chunk-line cap, 1 MiB default cap,
/// draining trailing headers cleanly so keep-alive framing remains aligned).
- (nullable NSData *)readChunkedBodyForRequest:(MCPHTTPRequest *)request
                                      maxBytes:(NSUInteger)maxBytes
                                   shouldAbort:(nullable MCPHTTPAbortCheck)shouldAbort
                                   errorStatus:(int * _Nullable)errorStatus
                                  errorMessage:(NSString * _Nullable * _Nullable)errorMessage;

/// Reads a POST /mcp body (handles 100-continue, chunked, and Content-Length cleanly).
- (nullable NSData *)readMCPBodyForRequest:(MCPHTTPRequest *)request
                               shouldAbort:(nullable MCPHTTPAbortCheck)shouldAbort
                               errorStatus:(int * _Nullable)errorStatus
                              errorMessage:(NSString * _Nullable * _Nullable)errorMessage;

/// Extracts a safe upload filename from X-Filename header or ?filename= query parameter.
+ (NSString *)safeUploadFileNameFromRequest:(MCPHTTPRequest *)request;

/// Streams a raw POST /upload_file body directly to disk (max 500 MiB, rejects multipart/form-data).
- (nullable NSDictionary *)streamUploadForRequest:(MCPHTTPRequest *)request
                                  uploadDirectory:(NSString *)uploadDirectory
                                         maxBytes:(long long)maxBytes
                                      shouldAbort:(nullable MCPHTTPAbortCheck)shouldAbort
                                      errorStatus:(int * _Nullable)errorStatus
                                     errorMessage:(NSString * _Nullable * _Nullable)errorMessage;

/// Streams a file download (supports HTTP/1.1 keep-alive and single byte Range requests).
- (BOOL)streamDownloadFileAtPath:(NSString *)diskPath
                    downloadName:(NSString *)downloadName
                         request:(MCPHTTPRequest *)request
                     shouldAbort:(nullable MCPHTTPAbortCheck)shouldAbort
                     errorStatus:(int * _Nullable)errorStatus
                    errorMessage:(NSString * _Nullable * _Nullable)errorMessage;

/// Low-level non-blocking-send with poll() progress timeout.
- (BOOL)writeAllToSocket:(int)socket
                    data:(NSData *)data
       noProgressTimeout:(NSTimeInterval)timeout
             shouldAbort:(nullable MCPHTTPAbortCheck)shouldAbort
            requestLogId:(nullable NSString *)requestLogId;

/// High-level response writers honoring request.keepAlive cleanly.
- (BOOL)writeResponse:(MCPHTTPResponse *)response
             toSocket:(int)socket
          shouldAbort:(nullable MCPHTTPAbortCheck)shouldAbort
         requestLogId:(nullable NSString *)requestLogId;

- (BOOL)writeJSONToSocket:(int)socket
                   status:(int)status
                     body:(NSDictionary *)body
                sessionId:(nullable NSString *)sessionId
          protocolVersion:(nullable NSString *)protocolVersion
                keepAlive:(BOOL)keepAlive
              shouldAbort:(nullable MCPHTTPAbortCheck)shouldAbort
             requestLogId:(nullable NSString *)requestLogId;

- (BOOL)writeErrorToSocket:(int)socket
                    status:(int)status
                   message:(NSString *)message
           protocolVersion:(nullable NSString *)protocolVersion
                 keepAlive:(BOOL)keepAlive
               shouldAbort:(nullable MCPHTTPAbortCheck)shouldAbort
              requestLogId:(nullable NSString *)requestLogId;

- (BOOL)writeEmptyToSocket:(int)socket
                    status:(int)status
                 sessionId:(nullable NSString *)sessionId
           protocolVersion:(nullable NSString *)protocolVersion
                 keepAlive:(BOOL)keepAlive
               shouldAbort:(nullable MCPHTTPAbortCheck)shouldAbort
              requestLogId:(nullable NSString *)requestLogId;

- (BOOL)writeMethodNotAllowedToSocket:(int)socket
                       allowedMethods:(NSString *)allowedMethods
                              message:(nullable NSString *)message
                      protocolVersion:(nullable NSString *)protocolVersion
                            keepAlive:(BOOL)keepAlive
                          shouldAbort:(nullable MCPHTTPAbortCheck)shouldAbort
                         requestLogId:(nullable NSString *)requestLogId;

@end

NS_ASSUME_NONNULL_END
