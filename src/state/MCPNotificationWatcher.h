#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef void (^MCPNotificationEventHandler)(NSString *eventName, NSDictionary *payload);

/// Passive SpringBoard notification, clipboard, and SMS OTP watcher.
/// Maintains a strictly bounded 200-entry in-memory ring buffer (< 256 KB RAM),
/// extracts context-gated 4-8 digit OTP codes, emits `notification_received` events,
/// and provides server-side `wait_for_otp` across live events + clipboard + read-only sms.db.
@interface MCPNotificationWatcher : NSObject

+ (instancetype)sharedInstance;

/// Optional event sink hooked into MCPEventBus in Wave 3 (emits "notification_received").
@property (nonatomic, copy, nullable) MCPNotificationEventHandler onNotificationEvent;

/// YES when passive notification/clipboard observation is currently active.
@property (nonatomic, readonly, getter=isWatching) BOOL watching;

/// Latest monotonic sequence number inserted into the ring buffer.
@property (nonatomic, readonly) uint64_t latestSeq;

/// MCP tool definitions (2025-11-25 annotations included) for MCPToolRegistry.
+ (NSArray<NSDictionary *> *)toolDefinitions;

/// Handle `watch_notifications` tool call.
/// Args: {enabled?: bool, bundle_ids?: string[], max_buffer?: 200, watch_clipboard?: true}
- (NSDictionary * _Nullable)watchNotificationsWithArgs:(NSDictionary *)args
                                                 error:(NSString * _Nullable * _Nullable)error;

/// Handle `get_notifications` tool call.
/// Args: {since_seq?: 0, bundle_id?, query?, limit?: 30, include_clipboard?: true}
- (NSDictionary * _Nullable)getNotificationsWithArgs:(NSDictionary *)args
                                               error:(NSString * _Nullable * _Nullable)error;

/// Handle `wait_for_otp` tool call.
/// Args: {sender_or_bundle?, pattern?, since_seq?: 0, timeout_ms?: 60000, mark_clipboard?: false}
- (NSDictionary * _Nullable)waitForOTPWithArgs:(NSDictionary *)args
                                         error:(NSString * _Nullable * _Nullable)error;

/// Extract context-gated 4-8 digit OTP codes from free text (or using an explicit regex pattern).
+ (NSArray<NSString *> *)extractOTPCodesFromText:(NSString *)text
                                         pattern:(NSString * _Nullable)customPattern;

/// Direct ingestion entry point (called by SpringBoard runtime hooks or unit tests).
- (void)ingestNotificationWithBundleId:(NSString *)bundleId
                                 title:(NSString * _Nullable)title
                              subtitle:(NSString * _Nullable)subtitle
                                  body:(NSString * _Nullable)body
                              category:(NSString * _Nullable)category
                                source:(NSString * _Nullable)source;

@end

NS_ASSUME_NONNULL_END
