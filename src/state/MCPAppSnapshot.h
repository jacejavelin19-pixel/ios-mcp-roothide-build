#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Real installed app container snapshot manager backed by APFS clonefile(2) (via dlsym)
/// with recursive POSIX copy fallback, atomic backup/rename-swap restore, lstat/lchown(501,501)
/// ownership normalization, JSON manifests, and container diffing.
/// Stores snapshots under /var/mobile/Library/ios-mcp/snapshots/<safe_bundle_id>/<snapshot_id>/.
@interface MCPAppSnapshot : NSObject

+ (instancetype)sharedInstance;

/// MCP tool definitions (2025-11-25 annotations included) for MCPToolRegistry.
+ (NSArray<NSDictionary *> *)toolDefinitions;

/// Execute `app_snapshot` tool call.
/// Args: {action: "create"|"list"|"restore"|"delete"|"diff", bundle_id, snapshot_id?,
///        include_tmp?: false, include_group_containers?: false, kill_before_restore?: true,
///        compute_hashes?: false}
- (nullable NSDictionary *)handleAppSnapshotWithArgs:(NSDictionary *)args
                                               error:(NSString * _Nullable * _Nullable)error;

/// Thin backward-compatibility adapter for legacy `checkpoint_app_state` callers.
/// Maps checkpoint_id -> snapshot_id and preserves expected response keys.
- (nullable NSDictionary *)handleCheckpointAliasWithArgs:(NSDictionary *)args
                                                   error:(NSString * _Nullable * _Nullable)error;

/// Convenience wrapper for App Store downgrade pre-backup.
- (nullable NSDictionary *)createSnapshotForBundleId:(NSString *)bundleId
                                          snapshotId:(nullable NSString *)snapshotId
                                          includeTmp:(BOOL)includeTmp
                              includeGroupContainers:(BOOL)includeGroups
                                               error:(NSString * _Nullable * _Nullable)error;

@end

NS_ASSUME_NONNULL_END
