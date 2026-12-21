#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef void (^MCPAlertEventHandler)(NSString *eventName, NSDictionary *payload);

/// Automated iOS system alert & popup inspector/dismisser.
/// Implements `handle_system_alert` and `auto_dismiss_popups` with SpringBoard runtime
/// inspection (SBAlertItemsController / UIAlertController), Accessibility query (bounded cap),
/// and Vision OCR fallback for out-of-process TCC / StoreKit / AuthKit sheets.
@interface MCPAlertWatcher : NSObject

+ (instancetype)sharedInstance;

/// Optional event sink hooked into MCPEventBus in Wave 3 (emits "alert_appeared").
@property (nonatomic, copy, nullable) MCPAlertEventHandler onAlertEvent;

/// YES when the background auto-dismiss watcher timer is currently running.
@property (nonatomic, readonly, getter=isAutoDismissEnabled) BOOL autoDismissEnabled;

/// Active policy name ("permissive", "privacy", or "custom").
@property (nonatomic, readonly) NSString *activePolicy;

/// MCP tool definitions (2025-11-25 annotations included) for MCPToolRegistry.
+ (NSArray<NSDictionary *> *)toolDefinitions;

/// Inspect currently visible SpringBoard / TCC / StoreKit / AuthKit alert.
- (NSDictionary *)inspectActiveAlert;

/// YES strictly when an App Store / StoreKit / AuthKit / Passbook purchase/auth sheet is active.
/// Replaces the legacy global appstore-auth-active.flag file hack.
- (BOOL)isStoreAuthSheetActive:(NSDictionary * _Nullable * _Nullable)outDetail;

/// Handle `handle_system_alert` tool call.
/// Args: {action: "inspect"|"accept"|"dismiss"|"tap_button", button_text?, prefer_allow_while_using?: true}
- (NSDictionary * _Nullable)handleSystemAlertWithArgs:(NSDictionary *)args
                                                error:(NSString * _Nullable * _Nullable)error;

/// Handle `auto_dismiss_popups` tool call.
/// Args: {enabled?: bool, policy?: "permissive"|"privacy"|"custom", custom_rules?: [{match, tap}], duration_sec?: 120, return_history?: true}
- (NSDictionary * _Nullable)autoDismissPopupsWithArgs:(NSDictionary *)args
                                                error:(NSString * _Nullable * _Nullable)error;

/// Return a snapshot copy of the 100-entry popup_history ring buffer.
- (NSArray<NSDictionary *> *)popupHistory;

/// Stop the background watcher immediately.
- (void)stopAutoDismiss;

@end

NS_ASSUME_NONNULL_END
