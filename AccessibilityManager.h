#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>

NS_ASSUME_NONNULL_BEGIN

@interface AccessibilityManager : NSObject

+ (instancetype)sharedInstance;

/// Get frontmost application info resolved from SpringBoard/runtime state.
/// Returns keys like pid, bundleId, name when available.
- (NSDictionary *)frontmostApplicationInfo;

/// Non-blocking snapshot of the most recently observed AX runtime mode
/// (e.g. @"inactive", @"voiceover_registered", @"active_current_process_registrar", or @"unknown").
- (NSString *)cachedAXRuntimeMode;

/// Bounded synchronous UI element query for observe_screen / action engines / direct tools.
/// Options keys (all optional):
///   - @"max_elements" (NSNumber, default 2000)
///   - @"limit" (NSNumber, overrides max_elements when > 0)
///   - @"visible_only" (NSNumber/BOOL, default YES)
///   - @"clickable_only" (NSNumber/BOOL, default NO)
///   - @"force_bootstrap" (NSNumber/BOOL, default NO)
///   - @"force_refresh" (NSNumber/BOOL, default NO; bypasses short inactive cache)
///   - @"include_frontmost" (NSNumber/BOOL, default YES)
/// timeoutMs: monotonic wall-clock cap in ms (0 defaults to 3500ms; clamped 200..15000ms).
/// Always returns a dictionary with @"ok", @"ax_status" (@"ok"|@"inactive"|@"timed_out"|@"empty"|@"error"),
/// @"elements", @"count", @"elapsed_ms", and when available @"axRuntimeMode" / @"frontmostContext".
- (NSDictionary *)getUIElementsWithOptions:(nullable NSDictionary *)options
                                 timeoutMs:(NSUInteger)timeoutMs;

/// Legacy-compatible asynchronous API (now strictly bounded to 3500ms with inactive short-circuit).
- (void)getCompactUIElementsWithMaxElements:(NSInteger)maxElements
                                visibleOnly:(BOOL)visibleOnly
                              clickableOnly:(BOOL)clickableOnly
                                 completion:(void (^ _Nullable)(NSDictionary * _Nullable payload, NSString * _Nullable error))completion;

/// Bounded asynchronous UI element query with explicit monotonic timeout in milliseconds.
- (void)getCompactUIElementsWithMaxElements:(NSInteger)maxElements
                                visibleOnly:(BOOL)visibleOnly
                              clickableOnly:(BOOL)clickableOnly
                                  timeoutMs:(NSUInteger)timeoutMs
                                 completion:(void (^ _Nullable)(NSDictionary * _Nullable payload, NSString * _Nullable error))completion;

/// Get the accessibility element at a specific screen point
- (void)getElementAtPoint:(CGPoint)point
               completion:(void (^ _Nullable)(NSDictionary * _Nullable element, NSString * _Nullable error))completion;

@end

NS_ASSUME_NONNULL_END
