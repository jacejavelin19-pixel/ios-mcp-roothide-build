#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef void (^MCPAppStoreProgressHandler)(NSString *eventName, NSDictionary *payload);

/// SpringBoard-side 3-Lane Hybrid App Store Orchestrator for v3.0.0:
///   Lane 1: Repaired native iOS 18 SKUI / AMS / ASD helper (/usr/libexec/ios-mcp/mcp-appstore)
///           with CFRunLoop pump and IXAppInstallCoordinator placeholder cleanup.
///   Lane 2: Direct authenticated IPA fetcher (MCPMZClient / optional host ipatool bridge)
///           + SC_Info SINF & iTunesMetadata.plist injection + local AppManager install_app.
///   Lane 3: Scoped UI AppStore.app fallback strictly limited to com.apple.AppStore /
///           StoreKitUIService / PassbookUIService (never sets generic appstore-auth-active.flag).
@interface MCPAppStoreHybrid : NSObject

+ (instancetype)sharedInstance;

/// Optional event sink hooked into MCPEventBus in Wave 3 (emits "install_progress" / "alert_appeared").
@property (nonatomic, copy, nullable) MCPAppStoreProgressHandler onProgressEvent;

/// MCP tool definitions (2025-11-25 annotations included) for MCPToolRegistry.
+ (NSArray<NSDictionary *> *)toolDefinitions;

/// Exact MCPServer entry points:
- (NSDictionary * _Nullable)handleAppStoreAuth:(NSDictionary *)args
                                         error:(NSString * _Nullable * _Nullable)error;

- (NSDictionary * _Nullable)handleAppStoreStatus:(NSDictionary *)args
                                           error:(NSString * _Nullable * _Nullable)error;

- (NSDictionary * _Nullable)handleAppStoreCancelDownloads:(NSDictionary *)args
                                                    error:(NSString * _Nullable * _Nullable)error;

- (NSDictionary * _Nullable)handleAppStoreInstall:(NSDictionary *)args
                                            error:(NSString * _Nullable * _Nullable)error;

- (NSDictionary * _Nullable)handleAppStoreDowngrade:(NSDictionary *)args
                                              error:(NSString * _Nullable * _Nullable)error;

@end

NS_ASSUME_NONNULL_END
