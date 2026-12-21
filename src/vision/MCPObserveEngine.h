#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#include <stdint.h>

NS_ASSUME_NONNULL_BEGIN

/// Real SpringBoard fused vision + AX observation engine (`observe_screen`).
/// Combines bounded AccessibilityManager queries, Vision/PaddleOCR fallback,
/// IoU-based box fusion (MCPBestOverlap), 64-bit grayscale dHash (MCPDHash64),
/// Set-of-Marks [1]..[N] CoreGraphics JPEG rendering, and a bounded 8-entry / 30s LRU snapshot cache.
@interface MCPObserveEngine : NSObject

+ (instancetype)sharedInstance;

/// MCP tool definitions (2025-11-25 annotations included) for MCPToolRegistry.
+ (NSArray<NSDictionary *> *)toolDefinitions;

/// Compute 64-bit horizontal difference hash (9x8 grayscale downsample) for any UIImage.
+ (uint64_t)dHashForImage:(nullable UIImage *)image;

/// Execute `observe_screen`.
/// Args: {mode?, include_image?, annotate_som?, image_max_width?, image_quality?,
///        ocr_engine?, ax_timeout_ms?, max_targets?, min_confidence?, languages?, skip_ax?, skip_alerts?}
/// Returns structured observation dictionary (with snapshot_id, targets, frontmost, screen, alerts, etc.)
/// and optionally populates *outJPEG with the (SoM-annotated) JPEG bytes.
- (nullable NSDictionary *)observeScreenWithArgs:(NSDictionary *)args
                                     outJPEGData:(NSData * _Nullable * _Nullable)outJPEG
                                           error:(NSString * _Nullable * _Nullable)error;

/// Fast (<5ms) lookup of a numbered SoM target inside a cached snapshot.
/// If snapshotId is nil/empty, searches the most recent unexpired snapshot.
- (nullable NSDictionary *)resolveTargetInSnapshot:(nullable NSString *)snapshotId
                                          targetId:(NSInteger)targetId;

/// Return metadata dictionary for a cached snapshot (targets, dhash, screen, frontmost, expires), or nil if stale/missing.
- (nullable NSDictionary *)snapshotInfoForId:(nullable NSString *)snapshotId;

/// Capture current screen and compute its 64-bit dHash (returns 0 if screen capture fails).
- (uint64_t)currentScreenDHash;

/// Hex-encoded 16-char lowercase dHash string for the current screen, or nil if capture fails.
- (nullable NSString *)currentScreenDHashHex;

/// Clear all cached Set-of-Marks snapshots immediately.
- (void)invalidateSnapshots;

@end

NS_ASSUME_NONNULL_END
