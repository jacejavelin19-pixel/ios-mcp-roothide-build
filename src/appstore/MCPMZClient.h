#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef void (^MCPMZProgressHandler)(NSString *phase, double percent, uint64_t bytesDone, uint64_t bytesTotal);

/// Lane 2 direct authenticated App Store IPA fetcher implementing the MZFinance / MZBuy XML plist protocol.
/// - Stores session tokens in iOS Keychain (kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly) with an
///   encrypted 0600 fallback file (AES-256-GCM via CommonCrypto when available, or AES-256-CBC + HMAC-SHA256).
/// - Never reads or writes plaintext password files.
/// - Supports historical externalVersionId downloads, resumable NSURLSession transfers,
///   in-place PKZIP SC_Info SINF + iTunesMetadata.plist injection, and optional host ipatool bridge.
@interface MCPMZClient : NSObject

+ (instancetype)sharedInstance;

/// Handle `appstore_auth` actions: "login", "verify_2fa", "status", "logout".
- (NSDictionary * _Nullable)handleAuthActionWithArgs:(NSDictionary *)args
                                               error:(NSString * _Nullable * _Nullable)error;

/// Return masked authentication status dictionary without touching network.
- (NSDictionary *)authStatus;

/// YES when a valid Keychain or encrypted-file MZ session exists.
- (BOOL)hasStoredSession;

/// Acquire a free-app license via MZBuy buyProduct (uses session kbsync if stored).
- (BOOL)acquireLicenseForAdamId:(uint64_t)adamId
                   extVersionId:(uint64_t)extVersionId
                          error:(NSString * _Nullable * _Nullable)error;

/// Fetch download URL, sinfs, and metadata via MZFinance volumeStoreDownloadProduct.
- (NSDictionary * _Nullable)fetchDownloadProductForAdamId:(uint64_t)adamId
                                             extVersionId:(uint64_t)extVersionId
                                                    error:(NSString * _Nullable * _Nullable)error;

/// Download signed .ipa (resumable), inject SC_Info sinfs + iTunesMetadata.plist, and return local path & metadata.
/// If args[@"use_host_ipatool"] is YES (or env IOS_MCP_HOST_IPATOOL_URL is set), delegates download to the host bridge.
- (NSDictionary * _Nullable)downloadAndPrepareIPAForAdamId:(uint64_t)adamId
                                                  bundleId:(NSString * _Nullable)bundleId
                                              extVersionId:(uint64_t)extVersionId
                                                   country:(NSString * _Nullable)country
                                            useHostIpatool:(BOOL)useHostIpatool
                                             hostBridgeURL:(NSString * _Nullable)hostBridgeURL
                                                  progress:(MCPMZProgressHandler _Nullable)progress
                                                     error:(NSString * _Nullable * _Nullable)error;

/// Inject sinfs array ({id, sinf}) per SC_Info/Manifest.plist and iTunesMetadata.plist at zip root.
+ (BOOL)injectSinfs:(NSArray<NSDictionary *> * _Nullable)sinfs
        andMetadata:(NSDictionary * _Nullable)metadata
            appleId:(NSString * _Nullable)appleId
        intoIPAPath:(NSString *)ipaPath
      sinfsInjected:(NSUInteger * _Nullable)outSinfsInjected
              error:(NSString * _Nullable * _Nullable)error;

@end

NS_ASSUME_NONNULL_END
