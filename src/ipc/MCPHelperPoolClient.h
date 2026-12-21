#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Framed binary protocol identifier ("MCP3").
/// Wire format: 12-byte big-endian header [uint32 magic][uint32 req_id][uint32 payload_len]
/// followed by UTF-8 JSON payload (1..16 MiB).
FOUNDATION_EXPORT const uint32_t kMCP3ProtocolMagic;
FOUNDATION_EXPORT const uint32_t kMCP3MaxPayloadBytes;

/// Persistent Unix-socket / loopback TCP client for mcp-helperd's MCP3 hot-path worker lane.
/// Maintains a keep-alive framed connection with automatic reconnect when mcp-helperd restarts,
/// avoiding posix_spawn overhead for recurring file, plist, sqlite, hash, and status operations.
@interface MCPHelperPoolClient : NSObject

+ (instancetype)sharedInstance;

/// YES when a live socket is currently connected (does not perform network I/O).
@property (nonatomic, readonly, getter=isConnected) BOOL connected;

/// Monotonic count of successful requests served over the persistent lane.
@property (nonatomic, readonly) uint64_t requestsServed;

/// Monotonic count of reconnects performed since launch.
@property (nonatomic, readonly) uint64_t reconnectCount;

/// Close the persistent connection (next request will lazily reconnect).
- (void)disconnect;

/// Send a framed MCP3 request dictionary and receive the matching response dictionary.
/// Automatically reconnects once if the peer restarted mid-session.
- (NSDictionary * _Nullable)sendOp:(NSString *)op
                              args:(NSDictionary * _Nullable)args
                           timeout:(NSTimeInterval)timeout
                             error:(NSString * _Nullable * _Nullable)error;

/// Fast-path convenience helpers (< 5ms warm over Unix socket)
- (NSDictionary * _Nullable)pingWithTimeout:(NSTimeInterval)timeout
                                      error:(NSString * _Nullable * _Nullable)error;

- (NSDictionary * _Nullable)statPath:(NSString *)path
                               error:(NSString * _Nullable * _Nullable)error;

- (NSData * _Nullable)readFileAtPath:(NSString *)path
                              offset:(uint64_t)offset
                            maxBytes:(NSUInteger)maxBytes
                           truncated:(BOOL * _Nullable)truncated
                               error:(NSString * _Nullable * _Nullable)error;

- (NSDictionary * _Nullable)hashFileAtPath:(NSString *)path
                                 algorithm:(NSString * _Nullable)algorithm
                                     error:(NSString * _Nullable * _Nullable)error;

- (NSDictionary * _Nullable)plistGetAtPath:(NSString *)path
                                   keyPath:(NSString * _Nullable)keyPath
                                     error:(NSString * _Nullable * _Nullable)error;

- (BOOL)plistSetAtPath:(NSString *)path
               keyPath:(NSString * _Nullable)keyPath
                 value:(id)value
                format:(NSString * _Nullable)format
                 error:(NSString * _Nullable * _Nullable)error;

- (NSDictionary * _Nullable)sqliteQueryAtPath:(NSString *)dbPath
                                          sql:(NSString *)sql
                                        limit:(NSUInteger)limit
                                        error:(NSString * _Nullable * _Nullable)error;

- (NSDictionary * _Nullable)appStoreStatusWithBundleId:(NSString * _Nullable)bundleId
                                                 error:(NSString * _Nullable * _Nullable)error;

@end

NS_ASSUME_NONNULL_END
