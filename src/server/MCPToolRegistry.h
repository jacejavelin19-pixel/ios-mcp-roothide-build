#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Centralized MCP 2025-11-25 tool metadata, annotation classifier,
/// token-saving response projector, and notifications/progress frame builder.
@interface MCPToolRegistry : NSObject

/// Returns the sorted list of all 14 net-new v3.0.0 canonical tool names.
+ (NSArray<NSString *> *)v3NewToolNames;

/// Returns default MCP 2025-11-25 annotations dictionary for a tool name:
/// @{ @"readOnlyHint": @(...), @"destructiveHint": @(...),
///    @"idempotentHint": @(...), @"openWorldHint": @(...) }.
/// Covers all 89 clean-room core tools, all 14 net-new v3.0.0 canonical tools,
/// all remaining private/extension/alias tools from TOOL_INVENTORY.md,
/// and deterministic heuristics for future tools.
+ (NSDictionary<NSString *, NSNumber *> *)defaultAnnotationsForToolNamed:(NSString *)toolName;

/// Attaches accurate MCP 2025-11-25 annotations to every tool schema dictionary in rawTools,
/// preserving any explicit annotation keys already set on an entry and filling any missing hints.
+ (NSArray<NSDictionary *> *)annotatedToolDefinitionsFromRaw:(NSArray<NSDictionary *> *)rawTools;

/// Token-saving projection helper for verbose read tools
/// (list_apps, observe_screen, get_notifications, get_crash_logs, etc.).
/// When compact=YES, drops nulls/empties and verbose raw keys while preserving essential fields.
/// When fields is non-empty, projects dictionaries (and items inside known list envelopes) to those keys.
+ (id)projectResponseObject:(id)obj
                    compact:(BOOL)compact
                     fields:(NSArray<NSString *> * _Nullable)fields;

/// Builds a spec-compliant MCP 2025-11-25 JSON-RPC 2.0 notifications/progress payload.
/// Returns nil if token is nil, NSNull, or neither NSString nor NSNumber.
+ (nullable NSDictionary *)progressNotificationPayloadForToken:(id)token
                                                      progress:(double)progress
                                                         total:(double)total
                                                       message:(NSString * _Nullable)message;

@end

NS_ASSUME_NONNULL_END
