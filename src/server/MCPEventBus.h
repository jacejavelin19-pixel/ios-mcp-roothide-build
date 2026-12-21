#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Standardized v3.0.0 live event topics broadcast on both GET /events (SSE) and GET /ws (WebSocket).
FOUNDATION_EXPORT NSString *const MCPEventTopicCrashDetected;
FOUNDATION_EXPORT NSString *const MCPEventTopicAlertAppeared;
FOUNDATION_EXPORT NSString *const MCPEventTopicNotificationReceived;
FOUNDATION_EXPORT NSString *const MCPEventTopicAppChanged;
FOUNDATION_EXPORT NSString *const MCPEventTopicInstallProgress;
FOUNDATION_EXPORT NSString *const MCPEventTopicNetworkChanged;

/// RFC 6455 & EventBus limits.
FOUNDATION_EXPORT const NSUInteger kMCPEventBusRingCapacity;
FOUNDATION_EXPORT const NSUInteger kMCPEventBusMaxWSFrameBytes;
FOUNDATION_EXPORT const NSUInteger kMCPEventBusMaxClientQueueBytes;
FOUNDATION_EXPORT const NSTimeInterval kMCPEventBusKeepaliveSec;

/// Callback invoked asynchronously on a concurrent queue when a WebSocket client sends a JSON-RPC
/// request frame ({id, method, params}). Call reply(responseDict) when finished (or nil for notifications).
typedef void (^MCPWSRPCResponseBlock)(NSDictionary * _Nullable response);
typedef void (^MCPWSRPCHandler)(NSDictionary *rpcRequest,
                                NSString * _Nullable sessionId,
                                MCPWSRPCResponseBlock reply);

/// Single-thread non-blocking poll() event broadcaster replacing 1-thread-per-client blocking SSE loops.
/// Supports unlimited-duration GET /events SSE (with Last-Event-ID replay + 15s keepalive),
/// lightweight RFC 6455 GET /ws WebSocket (bidirectional JSON-RPC + event stream),
/// CrashReporter vnode directory watching, and MCP 2025-11-25 notifications/progress.
@interface MCPEventBus : NSObject

@property (nonatomic, copy, nullable) MCPWSRPCHandler onWSRPCRequest;
@property (nonatomic, copy) NSString *crashReporterPath;
@property (nonatomic, assign, readonly, getter=isRunning) BOOL running;
@property (nonatomic, assign, readonly) uint64_t latestEventSeq;
@property (nonatomic, assign, readonly) NSUInteger activeSSEClientCount;
@property (nonatomic, assign, readonly) NSUInteger activeWSClientCount;
@property (nonatomic, assign, readonly) NSUInteger activeClientCount;

+ (instancetype)sharedInstance;

/// Starts the single background poll() event loop and CrashReporter vnode watcher.
- (void)start;

/// Stops the event loop, closes all attached SSE/WS sockets, and cancels the vnode watcher.
- (void)stop;

/// Returns YES if the request headers represent a valid RFC 6455 WebSocket upgrade request.
+ (BOOL)isValidWebSocketUpgradeHeaders:(NSDictionary<NSString *, NSString *> *)lowercaseHeaders;

/// Computes Sec-WebSocket-Accept = Base64(SHA-1(clientKey + RFC6455_GUID)).
+ (nullable NSString *)webSocketAcceptForKey:(NSString *)clientKey;

/// Adopts an accepted HTTP socket as an unlimited-duration SSE subscriber (GET /events).
/// Returns YES if MCPEventBus took ownership of clientSocket (caller MUST NOT close it).
/// Honors Last-Event-ID header (or query last_event_id) for bounded 256-event ring replay,
/// MCP-Session-Id awareness, and optional comma-separated ?topics= filter.
- (BOOL)acceptSSEClientSocket:(int)clientSocket
                      headers:(NSDictionary<NSString *, NSString *> *)lowercaseHeaders
                    sessionId:(nullable NSString *)sessionId
                  queryParams:(nullable NSDictionary<NSString *, NSString *> *)queryParams
              initialSnapshot:(nullable NSDictionary *)initialSnapshot;

/// Performs RFC 6455 handshake and adopts an accepted HTTP socket as a bidirectional WS client (GET /ws).
/// Returns YES if MCPEventBus took ownership of clientSocket (caller MUST NOT close it).
- (BOOL)acceptWebSocketClientSocket:(int)clientSocket
                            headers:(NSDictionary<NSString *, NSString *> *)lowercaseHeaders
                          sessionId:(nullable NSString *)sessionId
                        queryParams:(nullable NSDictionary<NSString *, NSString *> *)queryParams
                        initialBody:(nullable NSData *)initialBody
                    initialSnapshot:(nullable NSDictionary *)initialSnapshot;

/// Publishes a live event to the ring buffer and all subscribed SSE/WS clients.
/// Returns the monotonically assigned sequence ID.
- (uint64_t)publishEvent:(NSString *)eventType payload:(nullable NSDictionary *)payload;

/// Publishes an event scoped to a specific MCP-Session-Id (or broadcasts globally if sessionId is nil).
- (uint64_t)publishEvent:(NSString *)eventType
                 payload:(nullable NSDictionary *)payload
               sessionId:(nullable NSString *)sessionId;

/// Publishes an MCP 2025-11-25 notifications/progress frame over SSE and WebSocket.
- (uint64_t)publishProgressToken:(id)token
                        progress:(double)progress
                           total:(double)total
                         message:(nullable NSString *)message;

/// Session-scoped variant of notifications/progress.
- (uint64_t)publishProgressToken:(id)token
                        progress:(double)progress
                           total:(double)total
                         message:(nullable NSString *)message
                       sessionId:(nullable NSString *)sessionId;

/// Returns a snapshot of recent buffered events with seq > sinceSeq (for diagnostics/replay).
- (NSArray<NSDictionary *> *)recentEventsSinceSeq:(uint64_t)sinceSeq
                                           topics:(nullable NSSet<NSString *> *)topics;

/// Diagnostics summary dictionary suitable for GET /health.
- (NSDictionary *)statusSummary;

@end

NS_ASSUME_NONNULL_END
