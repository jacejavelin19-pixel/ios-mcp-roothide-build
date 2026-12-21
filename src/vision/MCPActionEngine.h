#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Real SpringBoard compound action engine implementing:
///   - tap_target
///   - fill_target
///   - batch_actions
///   - wait_for_condition
/// Backed by MCPObserveEngine, IOSMCPHIDManager, TextInputManager, AppManager, ScreenManager, and MCPAlertWatcher.
@interface MCPActionEngine : NSObject

+ (instancetype)sharedInstance;

/// MCP tool definitions (2025-11-25 annotations included) for MCPToolRegistry.
+ (NSArray<NSDictionary *> *)toolDefinitions;

/// Execute `tap_target` (with optional outJPEG when observe_after=true and include_image=true).
- (nullable NSDictionary *)tapTargetWithArgs:(NSDictionary *)args
                                 outJPEGData:(NSData * _Nullable * _Nullable)outJPEG
                                       error:(NSString * _Nullable * _Nullable)error;

/// Execute `fill_target` (focus target -> optional clear -> input/type -> optional submit -> optional observe).
- (nullable NSDictionary *)fillTargetWithArgs:(NSDictionary *)args
                                  outJPEGData:(NSData * _Nullable * _Nullable)outJPEG
                                        error:(NSString * _Nullable * _Nullable)error;

/// Execute `batch_actions` (local atomic macro, max 50 steps, monotonic max_total_ms cap up to 60000ms).
- (nullable NSDictionary *)batchActionsWithArgs:(NSDictionary *)args
                                    outJPEGData:(NSData * _Nullable * _Nullable)outJPEG
                                          error:(NSString * _Nullable * _Nullable)error;

/// Execute `wait_for_condition` (pure server-side monotonic loop with dHash diffing and AX/OCR fallback).
- (nullable NSDictionary *)waitForConditionWithArgs:(NSDictionary *)args
                                        outJPEGData:(NSData * _Nullable * _Nullable)outJPEG
                                              error:(NSString * _Nullable * _Nullable)error;

@end

NS_ASSUME_NONNULL_END
