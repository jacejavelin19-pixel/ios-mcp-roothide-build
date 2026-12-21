#import "MCPAppStoreHybrid.h"
#import "MCPMZClient.h"
#import "AppManager.h"
#import "AccessibilityManager.h"
#import "OCRManager.h"
#import "HIDManager.h"
#import "ScreenManager.h"
#import "MCPProcessUtil.h"
#import "MCPLogger.h"
#import "../vision/MCPAlertWatcher.h"
#import "../ipc/MCPHelperPoolClient.h"
#include <math.h>
#include <stdatomic.h>
#import <sys/stat.h>

#define MCP_HYBRID_HELPER_PATH       @"/usr/libexec/ios-mcp/mcp-appstore"
#define MCP_HYBRID_DEFAULT_STALL_SEC 12.0
#define MCP_HYBRID_UI_TIMEOUT_SEC    75.0

static NSSet<NSString *> *MCPHybridScopedAppStoreBundles(void) {
    static NSSet<NSString *> *sBundles = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        sBundles = [NSSet setWithArray:@[
            @"com.apple.appstore",
            @"com.apple.storekituiservice",
            @"com.apple.passbookuiservice"
        ]];
    });
    return sBundles;
}

static BOOL MCPHybridExtractTapPoint(NSDictionary *item, CGPoint *outPt) {
    if (![item isKindOfClass:[NSDictionary class]] || !outPt) return NO;
    NSDictionary *tap = [item[@"tap"] isKindOfClass:[NSDictionary class]] ? item[@"tap"] : nil;
    if ([tap[@"x"] respondsToSelector:@selector(doubleValue)] && [tap[@"y"] respondsToSelector:@selector(doubleValue)]) {
        double x = [tap[@"x"] doubleValue], y = [tap[@"y"] doubleValue];
        if (isfinite(x) && isfinite(y) && (x > 0 || y > 0)) {
            *outPt = CGPointMake((CGFloat)x, (CGFloat)y);
            return YES;
        }
    }
    NSDictionary *fr = [item[@"frame"] isKindOfClass:[NSDictionary class]] ? item[@"frame"] : nil;
    if (fr && [fr[@"x"] respondsToSelector:@selector(doubleValue)] &&
        [fr[@"y"] respondsToSelector:@selector(doubleValue)] &&
        [fr[@"width"] respondsToSelector:@selector(doubleValue)] &&
        [fr[@"height"] respondsToSelector:@selector(doubleValue)]) {
        double w = [fr[@"width"] doubleValue], h = [fr[@"height"] doubleValue];
        if (isfinite(w) && isfinite(h) && w > 1.0 && h > 1.0) {
            *outPt = CGPointMake((CGFloat)([fr[@"x"] doubleValue] + w * 0.5),
                                 (CGFloat)([fr[@"y"] doubleValue] + h * 0.5));
            return YES;
        }
    }
    return NO;
}

@interface MCPAppStoreHybrid ()
@property (nonatomic, strong) NSLock *stateLock;
@property (nonatomic, copy) NSString *lastLane;
@property (nonatomic, copy) NSString *lastPhase;
@property (nonatomic, assign) double lastPercent;
@property (nonatomic, assign) double stalledSeconds;
@end

@implementation MCPAppStoreHybrid

+ (instancetype)sharedInstance {
    static MCPAppStoreHybrid *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[MCPAppStoreHybrid alloc] init];
    });
    return instance;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _stateLock = [[NSLock alloc] init];
        _lastLane = @"none";
        _lastPhase = @"idle";
        _lastPercent = 0.0;
        _stalledSeconds = 0.0;
    }
    return self;
}

+ (NSArray<NSDictionary *> *)toolDefinitions {
    return @[
        @{
            @"name": @"appstore_auth",
            @"description": @"Authenticate, verify 2FA, check status, or log out of the direct MZFinance/App Store session (Keychain + AES-256 encrypted fallback, never plaintext).",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"action": @{@"type": @"string", @"enum": @[@"login", @"verify_2fa", @"status", @"logout"]},
                    @"apple_id": @{@"type": @"string"},
                    @"password": @{@"type": @"string"},
                    @"code": @{@"type": @"string", @"description": @"6-digit 2FA verification code for verify_2fa."},
                    @"kbsync_b64": @{@"type": @"string", @"description": @"Optional base64 kbsync blob for first-time free app license acquisition."},
                    @"use_host_ipatool": @{@"type": @"boolean"}
                },
                @"required": @[@"action"]
            },
            @"annotations": @{
                @"title": @"App Store Auth",
                @"readOnlyHint": @NO,
                @"destructiveHint": @NO,
                @"idempotentHint": @NO,
                @"openWorldHint": @YES
            }
        },
        @{
            @"name": @"appstore_status",
            @"description": @"Inspect active ASDJobManager jobs, SSDownloadManager items, InstallCoordination placeholders, and last hybrid engine phase.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string"}
                }
            },
            @"annotations": @{
                @"title": @"App Store Status",
                @"readOnlyHint": @YES,
                @"destructiveHint": @NO,
                @"idempotentHint": @YES,
                @"openWorldHint": @NO
            }
        },
        @{
            @"name": @"appstore_cancel_downloads",
            @"description": @"Cancel stalled or active App Store downloads across ASDJobManager, SSDownloadManager, and InstallCoordination (wiping stranded 0% Home Screen placeholders).",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string"},
                    @"clear_placeholders": @{@"type": @"boolean", @"description": @"Force-cancel IXAppInstallCoordinator placeholders (default true)."}
                }
            },
            @"annotations": @{
                @"title": @"Cancel App Store Downloads",
                @"readOnlyHint": @NO,
                @"destructiveHint": @YES,
                @"idempotentHint": @YES,
                @"openWorldHint": @NO
            }
        },
        @{
            @"name": @"appstore_install",
            @"description": @"Install an App Store app via the 3-lane hybrid engine (Lane 1 native SKUI/AMS/ASD -> 12s stall watchdog + IX cleanup -> Lane 2 direct MZ/host ipatool -> Lane 3 scoped AppStore.app UI fallback).",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string"},
                    @"adam_id": @{@"type": @"integer"},
                    @"country": @{@"type": @"string"},
                    @"lane": @{@"type": @"string", @"enum": @[@"auto", @"native", @"ipa", @"ui"]},
                    @"stall_timeout_sec": @{@"type": @"number"},
                    @"timeout": @{@"type": @"number"},
                    @"auto_fallback": @{@"type": @"boolean"},
                    @"use_host_ipatool": @{@"type": @"boolean"},
                    @"host_ipatool_url": @{@"type": @"string"},
                    @"progress_token": @{@"type": @"string"}
                }
            },
            @"annotations": @{
                @"title": @"App Store Install (Hybrid 3-Lane)",
                @"readOnlyHint": @NO,
                @"destructiveHint": @NO,
                @"idempotentHint": @NO,
                @"openWorldHint": @YES
            }
        },
        @{
            @"name": @"appstore_downgrade",
            @"description": @"Downgrade an App Store app to a historical externalVersionId using the 3-lane hybrid engine with automatic data container snapshot preservation.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bundle_id": @{@"type": @"string"},
                    @"adam_id": @{@"type": @"integer"},
                    @"version": @{@"type": @"string"},
                    @"app_ext_vrs_id": @{@"type": @"string"},
                    @"country": @{@"type": @"string"},
                    @"lane": @{@"type": @"string", @"enum": @[@"auto", @"native", @"ipa", @"ui"]},
                    @"stall_timeout_sec": @{@"type": @"number"},
                    @"timeout": @{@"type": @"number"},
                    @"auto_fallback": @{@"type": @"boolean"},
                    @"preserve_data": @{@"type": @"boolean"},
                    @"use_host_ipatool": @{@"type": @"boolean"},
                    @"host_ipatool_url": @{@"type": @"string"},
                    @"progress_token": @{@"type": @"string"}
                }
            },
            @"annotations": @{
                @"title": @"App Store Downgrade (Hybrid 3-Lane)",
                @"readOnlyHint": @NO,
                @"destructiveHint": @NO,
                @"idempotentHint": @NO,
                @"openWorldHint": @YES
            }
        }
    ];
}

#pragma mark - Progress Publishing

- (void)publishProgressForBundle:(NSString *)bundleId
                            lane:(NSString *)lane
                           phase:(NSString *)phase
                         percent:(double)percent
                       bytesDone:(uint64_t)bytesDone
                      bytesTotal:(uint64_t)bytesTotal
                   progressToken:(NSString *)token {
    [_stateLock lock];
    _lastLane = lane ?: @"none";
    _lastPhase = phase ?: @"idle";
    _lastPercent = isfinite(percent) ? percent : 0.0;
    [_stateLock unlock];

    MCPAppStoreProgressHandler sink = self.onProgressEvent;
    if (!sink) return;
    NSMutableDictionary *payload = [@{
        @"bundle_id": bundleId ?: @"",
        @"lane": lane ?: @"none",
        @"phase": phase ?: @"idle",
        @"percent": @(isfinite(percent) ? percent : 0.0),
        @"bytes_done": @(bytesDone),
        @"bytes_total": @(bytesTotal),
        @"ts": @([[NSDate date] timeIntervalSince1970])
    } mutableCopy];
    if (token.length) payload[@"progress_token"] = token;
    @try {
        sink(@"install_progress", payload);
    } @catch (NSException *ex) {
        [MCPLogger log:@"[MCPAppStoreHybrid] progress sink exception: %@", ex.reason ?: ex.name];
    }
}

#pragma mark - Root Helper Invocation (NO silent non-root fallback)

- (NSDictionary *)runHelperOp:(NSString *)op
                         args:(NSDictionary *)args
                      timeout:(NSTimeInterval)timeout
                    requireRoot:(BOOL)requireRoot
                        error:(NSString **)error {
    if (error) *error = nil;
    NSString *workDir = MCPResolvedJailbreakPath(@"/var/mobile/Library/Caches/ios-mcp-work");
    [[NSFileManager defaultManager] createDirectoryAtPath:workDir
                              withIntermediateDirectories:YES
                                               attributes:@{NSFilePosixPermissions: @0755}
                                                    error:nil];

    NSString *reqFile = [workDir stringByAppendingPathComponent:[NSString stringWithFormat:@"appstore-req-%@.json", NSUUID.UUID.UUIDString]];
    NSMutableDictionary *payload = [NSMutableDictionary dictionaryWithDictionary:(args ?: @{})];
    payload[@"op"] = op ?: @"";
    payload[@"timeout"] = @(timeout > 0 ? timeout : 90.0);

    // Replace legacy appstore-auth-active.flag polling with live bundle-scoped auth sheet check
    NSDictionary *authDetail = nil;
    BOOL authActive = [[MCPAlertWatcher sharedInstance] isStoreAuthSheetActive:&authDetail];
    payload[@"auth_sheet_active"] = @(authActive);

    NSData *reqData = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];
    if (!reqData || ![reqData writeToFile:reqFile atomically:YES]) {
        if (error) *error = @"Failed to serialize mcp-appstore request file";
        return nil;
    }
    chmod(reqFile.fileSystemRepresentation, 0600);

    @try {
        NSString *outStr = nil;
        NSString *runErr = nil;
        int exitCode = -1;
        NSTimeInterval effTimeout = MAX(timeout, 25.0);
        BOOL launched = NO;

        if (requireRoot) {
            launched = MCPRunRootProcess(MCP_HYBRID_HELPER_PATH,
                                         @[@"--req", reqFile],
                                         effTimeout,
                                         4 * 1024 * 1024,
                                         &outStr,
                                         &exitCode,
                                         &runErr);
            if (!launched) {
                if (error) *error = runErr ?: @"mcp-root unavailable for privileged mcp-appstore operation";
                return nil;
            }
        } else {
            NSString *helperPath = MCPResolvedJailbreakPath(MCP_HYBRID_HELPER_PATH);
            launched = MCPRunProcess(helperPath,
                                     @[@"--req", reqFile],
                                     MCPJailbreakEnvironment(),
                                     effTimeout,
                                     4 * 1024 * 1024,
                                     &outStr,
                                     &exitCode,
                                     &runErr);
            if (!launched) {
                launched = MCPRunRootProcess(MCP_HYBRID_HELPER_PATH,
                                             @[@"--req", reqFile],
                                             effTimeout,
                                             4 * 1024 * 1024,
                                             &outStr,
                                             &exitCode,
                                             &runErr);
            }
        }

        NSData *respData = [outStr dataUsingEncoding:NSUTF8StringEncoding];
        NSDictionary *resp = respData ? [NSJSONSerialization JSONObjectWithData:respData options:0 error:nil] : nil;
        if (!launched || ![resp isKindOfClass:[NSDictionary class]]) {
            if (error) *error = runErr ?: (outStr.length ? outStr : @"mcp-appstore returned invalid JSON");
            return nil;
        }
        if (exitCode != 0 || ![resp[@"ok"] boolValue] || ![resp[@"result"] isKindOfClass:[NSDictionary class]]) {
            if (error) *error = [resp[@"error"] isKindOfClass:[NSString class]] ? resp[@"error"] : @"mcp-appstore operation failed";
            return nil;
        }
        return resp[@"result"];
    } @finally {
        [[NSFileManager defaultManager] removeItemAtPath:reqFile error:nil];
    }
}

#pragma mark - MCPServer Entry Points: Auth, Status, Cancel

- (NSDictionary *)handleAppStoreAuth:(NSDictionary *)args error:(NSString **)error {
    return [[MCPMZClient sharedInstance] handleAuthActionWithArgs:(args ?: @{}) error:error];
}

- (NSDictionary *)handleAppStoreStatus:(NSDictionary *)args error:(NSString **)error {
    if (error) *error = nil;
    NSString *bundleId = [args[@"bundle_id"] isKindOfClass:[NSString class]] ? args[@"bundle_id"] : nil;

    // Fast path via persistent MCP3 helperd lane (< 5ms)
    NSDictionary *fastStatus = [[MCPHelperPoolClient sharedInstance] appStoreStatusWithBundleId:bundleId error:nil];
    NSDictionary *authDetail = nil;
    BOOL authActive = [[MCPAlertWatcher sharedInstance] isStoreAuthSheetActive:&authDetail];

    [_stateLock lock];
    NSString *lastLane = _lastLane ?: @"none";
    NSString *lastPhase = _lastPhase ?: @"idle";
    double lastPct = _lastPercent;
    double stalled = _stalledSeconds;
    [_stateLock unlock];

    if (fastStatus) {
        return @{
            @"ok": @YES,
            @"active_jobs": fastStatus[@"active_jobs"] ?: @0,
            @"asd_jobs": fastStatus[@"asd_jobs"] ?: @[],
            @"ss_downloads": fastStatus[@"ss_downloads"] ?: @[],
            @"ix_placeholders": fastStatus[@"ix_placeholders"] ?: @[],
            @"last_lane": lastLane,
            @"last_phase": lastPhase,
            @"percent": @(lastPct),
            @"stalled_seconds": @(stalled),
            @"auth_sheet_active": @(authActive),
            @"mz_auth": [[MCPMZClient sharedInstance] authStatus],
            @"transport": @"mcp3"
        };
    }

    // Fallback to mobile mcp-appstore status CLI
    NSMutableDictionary *req = [NSMutableDictionary dictionary];
    if (bundleId.length) req[@"bundle_id"] = bundleId;
    NSDictionary *helperRes = [self runHelperOp:@"status" args:req timeout:20.0 requireRoot:NO error:error];
    if (!helperRes) return nil;
    NSDictionary *dl = [helperRes[@"downloads"] isKindOfClass:[NSDictionary class]] ? helperRes[@"downloads"] : @{};
    return @{
        @"ok": @YES,
        @"active_jobs": dl[@"active_count"] ?: @0,
        @"asd_jobs": dl[@"asd_jobs"] ?: @[],
        @"ss_downloads": dl[@"ss_downloads"] ?: @[],
        @"ix_placeholders": dl[@"ix_placeholders"] ?: @[],
        @"store_account": helperRes[@"store_account"] ?: @{},
        @"last_lane": lastLane,
        @"last_phase": lastPhase,
        @"percent": @(lastPct),
        @"stalled_seconds": @(stalled),
        @"auth_sheet_active": @(authActive),
        @"mz_auth": [[MCPMZClient sharedInstance] authStatus],
        @"transport": @"cli"
    };
}

- (NSDictionary *)handleAppStoreCancelDownloads:(NSDictionary *)args error:(NSString **)error {
    if (error) *error = nil;
    NSString *bundleId = [args[@"bundle_id"] isKindOfClass:[NSString class]] ? args[@"bundle_id"] : nil;
    BOOL clearPlaceholders = (args[@"clear_placeholders"] == nil) ? YES : [args[@"clear_placeholders"] boolValue];

    NSMutableDictionary *req = [NSMutableDictionary dictionary];
    if (bundleId.length) req[@"bundle_id"] = bundleId;
    req[@"clear_placeholders"] = @(clearPlaceholders);

    NSDictionary *res = [self runHelperOp:@"cancel_downloads" args:req timeout:30.0 requireRoot:YES error:error];
    if (!res) return nil;
    return @{
        @"ok": @YES,
        @"canceled_asd_ids": res[@"canceled_asd_job_ids"] ?: @[],
        @"canceled_ss_count": res[@"canceled_ss_downloads"] ?: @0,
        @"cleared_ix_placeholders": res[@"cleared_ix_placeholders"] ?: @[],
        @"remaining_placeholders": res[@"remaining_placeholders"] ?: @[]
    };
}

#pragma mark - Lane 3: Scoped UI AppStore.app Fallback

- (NSDictionary *)runLane3UIFallbackForAdamId:(uint64_t)adamId
                                     bundleId:(NSString *)bundleId
                                    timeoutSec:(NSTimeInterval)timeoutSec
                                 progressToken:(NSString *)token {
    if (adamId == 0) {
        return @{@"completed": @NO, @"status": @"error", @"error": @"Lane 3 UI fallback requires adam_id"};
    }
    [self publishProgressForBundle:bundleId lane:@"ui" phase:@"opening_appstore" percent:0 bytesDone:0 bytesTotal:0 progressToken:token];
    NSString *urlStr = [NSString stringWithFormat:@"itms-apps://apps.apple.com/app/id%llu", adamId];
    NSString *openErr = nil;
    if (![[AppManager sharedInstance] openURL:urlStr error:&openErr]) {
        return @{@"completed": @NO, @"status": @"error", @"error": openErr ?: @"Failed to open itms-apps URL"};
    }

    NSProcessInfo *clock = [NSProcessInfo processInfo];
    NSTimeInterval deadline = clock.systemUptime + MAX(20.0, MIN(timeoutSec, 180.0));
    NSArray<NSString *> *targets = @[
        @"get", @"install", @"redownload", @"confirm", @"always require", @"require after 15 minutes"
    ];

    while (clock.systemUptime < deadline) @autoreleasepool {
        [NSThread sleepForTimeInterval:1.5];

        if (bundleId.length > 0) {
            NSDictionary *info = [[AppManager sharedInstance] appInfoForBundleId:bundleId error:nil];
            if (info && [info[@"bundle_path"] length] > 0) {
                [self publishProgressForBundle:bundleId lane:@"ui" phase:@"completed" percent:100 bytesDone:0 bytesTotal:0 progressToken:token];
                return @{@"completed": @YES, @"status": @"completed", @"version": info[@"short_version"] ?: @""};
            }
        }

        NSDictionary *front = [[AccessibilityManager sharedInstance] frontmostApplicationInfo] ?: @{};
        NSString *frontBundle = [[front[@"bundleId"] isKindOfClass:[NSString class]] ? front[@"bundleId"] : @"" lowercaseString];

        // Strictly scope automation to AppStore / StoreKitUIService / PassbookUIService / AuthKitUIService
        if ([frontBundle isEqualToString:@"com.apple.authkituiservice"]) {
            MCPAppStoreProgressHandler sink = self.onProgressEvent;
            if (sink) {
                sink(@"alert_appeared", @{
                    @"kind": @"apple_id_password",
                    @"bundle_id": frontBundle,
                    @"ts": @([[NSDate date] timeIntervalSince1970])
                });
            }
            return @{@"completed": @NO, @"status": @"awaiting_user_auth", @"bundle_id": frontBundle};
        }
        if (![MCPHybridScopedAppStoreBundles() containsObject:frontBundle]) {
            continue;
        }

        // Check AX first (bounded 1.2s)
        __block NSDictionary *axPayload = nil;
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        [[AccessibilityManager sharedInstance] getCompactUIElementsWithMaxElements:180
                                                                       visibleOnly:YES
                                                                     clickableOnly:NO
                                                                        completion:^(NSDictionary *p, __unused NSString *e) {
            axPayload = p;
            dispatch_semaphore_signal(sem);
        }];
        dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)));

        NSArray *elements = [axPayload[@"elements"] isKindOfClass:[NSArray class]] ? axPayload[@"elements"] : @[];
        BOOL hasSecure = NO;
        NSDictionary *chosen = nil;
        for (NSDictionary *el in elements) {
            if (![el isKindOfClass:[NSDictionary class]]) continue;
            NSString *type = [[el[@"type"] isKindOfClass:[NSString class]] ? el[@"type"] : @"" lowercaseString];
            if ([type containsString:@"securetextfield"]) hasSecure = YES;
            NSString *lbl = [[el[@"text"] isKindOfClass:[NSString class]] ? el[@"text"] :
                            ([el[@"label"] isKindOfClass:[NSString class]] ? el[@"label"] : @"") lowercaseString];
            lbl = [lbl stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            if ([targets containsObject:lbl]) {
                chosen = el;
                break;
            }
        }
        if (hasSecure) {
            MCPAppStoreProgressHandler sink = self.onProgressEvent;
            if (sink) {
                sink(@"alert_appeared", @{
                    @"kind": @"apple_id_password",
                    @"bundle_id": frontBundle,
                    @"ts": @([[NSDate date] timeIntervalSince1970])
                });
            }
            return @{@"completed": @NO, @"status": @"awaiting_user_auth", @"bundle_id": frontBundle};
        }

        if (!chosen) {
            NSDictionary *ocr = [[OCRManager sharedInstance] recognizeTextWithLanguages:@[@"en-US"]
                                                                          minConfidence:0.35
                                                                                 region:nil
                                                                                   fast:YES
                                                                                 engine:@"vision"
                                                                                  error:nil];
            for (NSDictionary *item in ([ocr[@"texts"] isKindOfClass:[NSArray class]] ? ocr[@"texts"] : @[])) {
                NSString *t = [[item[@"text"] isKindOfClass:[NSString class]] ? item[@"text"] : @"" lowercaseString];
                t = [t stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
                if ([targets containsObject:t]) {
                    chosen = item;
                    break;
                }
            }
        }

        CGPoint tapPt = CGPointZero;
        if (chosen && MCPHybridExtractTapPoint(chosen, &tapPt)) {
            dispatch_semaphore_t tapSem = dispatch_semaphore_create(0);
            [[IOSMCPHIDManager sharedInstance] tapAtPoint:tapPt completion:^(__unused BOOL ok, __unused NSString *e) {
                dispatch_semaphore_signal(tapSem);
            }];
            dispatch_semaphore_wait(tapSem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)));
            [NSThread sleepForTimeInterval:1.5];
        }
    }

    return @{@"completed": @NO, @"status": @"stalled_aborted", @"error": @"Lane 3 UI fallback timed out"};
}

#pragma mark - 3-Lane Hybrid Install & Downgrade Orchestrator

- (NSDictionary *)executeHybridInstallOrDowngrade:(NSDictionary *)args
                                      isDowngrade:(BOOL)isDowngrade
                                            error:(NSString **)error {
    if (error) *error = nil;
    NSDate *startAt = [NSDate date];
    NSString *bundleId = [args[@"bundle_id"] isKindOfClass:[NSString class]] ? args[@"bundle_id"] : nil;
    uint64_t adamId = [args[@"adam_id"] respondsToSelector:@selector(unsignedLongLongValue)]
        ? [args[@"adam_id"] unsignedLongLongValue] : 0;
    NSString *country = [args[@"country"] isKindOfClass:[NSString class]] ? args[@"country"] : @"US";
    NSString *laneReq = [args[@"lane"] isKindOfClass:[NSString class]] ? [args[@"lane"] lowercaseString] : @"auto";
    BOOL autoFallback = (args[@"auto_fallback"] == nil) ? YES : [args[@"auto_fallback"] boolValue];
    double stallTimeoutSec = [args[@"stall_timeout_sec"] respondsToSelector:@selector(doubleValue)]
        ? [args[@"stall_timeout_sec"] doubleValue] : MCP_HYBRID_DEFAULT_STALL_SEC;
    if (stallTimeoutSec < 5.0) stallTimeoutSec = 5.0;
    if (stallTimeoutSec > 60.0) stallTimeoutSec = 60.0;
    double totalTimeoutSec = [args[@"timeout"] respondsToSelector:@selector(doubleValue)]
        ? [args[@"timeout"] doubleValue] : (isDowngrade ? 150.0 : 120.0);
    BOOL useHostIpatool = [args[@"use_host_ipatool"] boolValue];
    NSString *hostBridgeURL = [args[@"host_ipatool_url"] isKindOfClass:[NSString class]] ? args[@"host_ipatool_url"] : nil;
    NSString *progressToken = [args[@"progress_token"] isKindOfClass:[NSString class]] ? args[@"progress_token"] : nil;

    if (!bundleId.length && adamId == 0) {
        if (error) *error = @"Provide bundle_id or adam_id";
        return nil;
    }

    if (isDowngrade && bundleId.length > 0) {
        [[AppManager sharedInstance] killApp:bundleId error:nil];
    }

    // Resolve missing adam_id / bundle_id via search_and_versions
    uint64_t targetExtVrsId = 0;
    id rawExt = args[@"app_ext_vrs_id"] ?: args[@"external_version_id"];
    if ([rawExt respondsToSelector:@selector(unsignedLongLongValue)]) {
        targetExtVrsId = [rawExt unsignedLongLongValue];
    }
    if ((adamId == 0 || !bundleId.length) || (isDowngrade && targetExtVrsId == 0)) {
        [self publishProgressForBundle:bundleId lane:@"preflight" phase:@"resolving" percent:0 bytesDone:0 bytesTotal:0 progressToken:progressToken];
        NSDictionary *hist = [self runHelperOp:@"search_and_versions"
                                          args:@{
                                              @"bundle_id": bundleId ?: @"",
                                              @"adam_id": @(adamId),
                                              @"country": country
                                          }
                                       timeout:25.0
                                   requireRoot:NO
                                         error:nil];
        if (hist) {
            if (adamId == 0) adamId = [hist[@"adam_id"] unsignedLongLongValue];
            if (!bundleId.length && [hist[@"bundle_id"] isKindOfClass:[NSString class]]) bundleId = hist[@"bundle_id"];
        }
    }

    NSMutableArray<NSString *> *lanesTried = [NSMutableArray array];
    NSMutableArray<NSString *> *placeholdersCleared = [NSMutableArray array];
    NSMutableDictionary *laneErrors = [NSMutableDictionary dictionary];

    BOOL tryNative = [laneReq isEqualToString:@"native"] || [laneReq isEqualToString:@"auto"];
    BOOL tryIPA = [laneReq isEqualToString:@"ipa"] || ([laneReq isEqualToString:@"auto"] && autoFallback);
    BOOL tryUI = [laneReq isEqualToString:@"ui"] || ([laneReq isEqualToString:@"auto"] && autoFallback);

    // ─── LANE 1: Repaired Native iOS 18 (SKUI -> AMS -> ASD + CFRunLoop + IX Cleanup) ───
    if (tryNative) {
        [lanesTried addObject:@"native"];
        [self publishProgressForBundle:bundleId lane:@"native" phase:@"queued" percent:0 bytesDone:0 bytesTotal:0 progressToken:progressToken];
        NSMutableDictionary *nativeArgs = [NSMutableDictionary dictionaryWithDictionary:(args ?: @{})];
        if (bundleId.length) nativeArgs[@"bundle_id"] = bundleId;
        if (adamId > 0) nativeArgs[@"adam_id"] = @(adamId);
        nativeArgs[@"stall_timeout_sec"] = @(stallTimeoutSec);
        nativeArgs[@"timeout"] = @(totalTimeoutSec);

        BOOL autoConfirm = (args[@"auto_confirm"] == nil) ? YES : [args[@"auto_confirm"] boolValue];
        NSMutableData *stopBox = [NSMutableData dataWithLength:sizeof(atomic_int)];
        atomic_int *stopFlag = (atomic_int *)stopBox.mutableBytes;
        atomic_init(stopFlag, 0);
        if (autoConfirm) {
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                atomic_int *flag = (atomic_int *)stopBox.mutableBytes;
                NSTimeInterval endAt = NSProcessInfo.processInfo.systemUptime + 24.0;
                int tapsDone = 0;
                // Give StoreKit sheet ~2.0s to animate in after SKUIItemStateCenter fires.
                for (int w = 0; w < 10 && !atomic_load(flag); w++) {
                    [NSThread sleepForTimeInterval:0.2];
                }
                while (!atomic_load(flag) && tapsDone < 2 && NSProcessInfo.processInfo.systemUptime < endAt) {
                    @autoreleasepool {
                        NSDictionary *scr = [[ScreenManager sharedInstance] screenInfo];
                        double screenH = [scr[@"height"] respondsToSelector:@selector(doubleValue)] ? [scr[@"height"] doubleValue] : 667.0;
                        if (screenH < 320.0) screenH = 667.0;

                        NSDictionary *ocr = [[OCRManager sharedInstance] recognizeTextWithLanguages:@[@"en-US"]
                                                                                      minConfidence:0.40
                                                                                             region:nil
                                                                                               fast:YES
                                                                                             engine:@"vision"
                                                                                              error:nil];
                        NSArray *items = [ocr[@"texts"] isKindOfClass:[NSArray class]] ? ocr[@"texts"] : @[];
                        NSDictionary *installBtn = nil;
                        BOOL hasSheetContext = NO;
                        for (NSDictionary *item in items) {
                            if (![item isKindOfClass:[NSDictionary class]]) continue;
                            NSString *txt = [[item[@"text"] isKindOfClass:[NSString class]] ? item[@"text"] : @""
                                stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]].lowercaseString;
                            if (!txt.length) continue;
                            if ([txt isEqualToString:@"app store"] || [txt isEqualToString:@"account"] ||
                                [txt isEqualToString:@"free"] || [txt isEqualToString:@"price"] ||
                                [txt isEqualToString:@"cancel"] || [txt containsString:@"in-app purchase"]) {
                                hasSheetContext = YES;
                            }
                            if ([txt isEqualToString:@"install"] || [txt isEqualToString:@"confirm"]) {
                                CGPoint candidate = CGPointZero;
                                if (MCPHybridExtractTapPoint(item, &candidate) && candidate.y >= screenH * 0.62) {
                                    installBtn = item;
                                }
                            }
                        }
                        if (installBtn && hasSheetContext && !atomic_load(flag)) {
                            CGPoint pt = CGPointZero;
                            if (MCPHybridExtractTapPoint(installBtn, &pt)) {
                                dispatch_semaphore_t tSem = dispatch_semaphore_create(0);
                                [[IOSMCPHIDManager sharedInstance] tapAtPoint:pt completion:^(__unused BOOL ok, __unused NSString *e) {
                                    dispatch_semaphore_signal(tSem);
                                }];
                                dispatch_semaphore_wait(tSem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)));
                                tapsDone++;
                                for (int w = 0; w < 12 && !atomic_load(flag); w++) {
                                    [NSThread sleepForTimeInterval:0.25];
                                }
                                continue;
                            }
                        }
                    }
                    for (int w = 0; w < 5 && !atomic_load(flag); w++) {
                        [NSThread sleepForTimeInterval:0.25];
                    }
                }
            });
        }

        NSString *nativeErr = nil;
        NSDictionary *nativeRes = nil;
        @try {
            nativeRes = [self runHelperOp:(isDowngrade ? @"downgrade" : @"install")
                                     args:nativeArgs
                                  timeout:(totalTimeoutSec + 20.0)
                              requireRoot:YES
                                    error:&nativeErr];
        } @finally {
            atomic_store(stopFlag, 1);
        }
        if (nativeRes && [nativeRes[@"cleared_ix_placeholders"] isKindOfClass:[NSArray class]]) {
            [placeholdersCleared addObjectsFromArray:nativeRes[@"cleared_ix_placeholders"]];
        }
        if (nativeRes && [nativeRes[@"completed"] boolValue]) {
            NSDictionary *after = [nativeRes[@"after_install"] isKindOfClass:[NSDictionary class]] ? nativeRes[@"after_install"] : @{};
            [self publishProgressForBundle:bundleId lane:@"native" phase:@"completed" percent:100 bytesDone:0 bytesTotal:0 progressToken:progressToken];
            return @{
                @"ok": @YES,
                @"completed": @YES,
                @"lane_used": @"native",
                @"lanes_tried": lanesTried,
                @"bundle_id": bundleId ?: @"",
                @"adam_id": @(adamId),
                @"version": after[@"installed_version"] ?: nativeRes[@"target_version"] ?: @"",
                @"ext_vrs_id": after[@"installed_ext_vrs_id"] ?: nativeRes[@"target_external_version_id"] ?: @0,
                @"duration_ms": @([[NSDate date] timeIntervalSinceDate:startAt] * 1000.0),
                @"placeholders_cleared": placeholdersCleared,
                @"detail": nativeRes
            };
        }

        laneErrors[@"native"] = nativeErr ?: nativeRes[@"error"] ?: @"Lane 1 did not complete";
        // Guarantee zero stranded placeholders before trying Lane 2/3
        if (bundleId.length > 0) {
            NSDictionary *can = [self handleAppStoreCancelDownloads:@{@"bundle_id": bundleId, @"clear_placeholders": @YES} error:nil];
            if ([can[@"cleared_ix_placeholders"] isKindOfClass:[NSArray class]]) {
                [placeholdersCleared addObjectsFromArray:can[@"cleared_ix_placeholders"]];
            }
        }
    }

    // ─── LANE 2: Direct Authenticated IPA Fetcher (MCPMZClient / host ipatool -> install_app) ───
    if (tryIPA && (useHostIpatool || [[MCPMZClient sharedInstance] hasStoredSession])) {
        [lanesTried addObject:@"ipa"];
        [self publishProgressForBundle:bundleId lane:@"ipa" phase:@"acquiring_license" percent:0 bytesDone:0 bytesTotal:0 progressToken:progressToken];

        NSString *ipaErr = nil;
        __weak typeof(self) weakSelf = self;
        NSDictionary *dl = [[MCPMZClient sharedInstance] downloadAndPrepareIPAForAdamId:adamId
                                                                               bundleId:bundleId
                                                                           extVersionId:targetExtVrsId
                                                                                country:country
                                                                         useHostIpatool:useHostIpatool
                                                                          hostBridgeURL:hostBridgeURL
                                                                               progress:^(NSString *ph, double pct, uint64_t done, uint64_t tot) {
            [weakSelf publishProgressForBundle:bundleId lane:@"ipa" phase:ph percent:pct bytesDone:done bytesTotal:tot progressToken:progressToken];
        }
                                                                                  error:&ipaErr];
        NSString *ipaPath = [dl[@"ipa_path"] isKindOfClass:[NSString class]] ? dl[@"ipa_path"] : nil;
        if (ipaPath.length > 0) {
            [self publishProgressForBundle:bundleId lane:@"ipa" phase:@"installing" percent:98 bytesDone:0 bytesTotal:0 progressToken:progressToken];
            NSString *instErr = nil;
            BOOL ok = [[AppManager sharedInstance] installApp:ipaPath error:&instErr];
            if (ok) {
                NSDictionary *info = bundleId.length ? [[AppManager sharedInstance] appInfoForBundleId:bundleId error:nil] : @{};
                [self publishProgressForBundle:bundleId lane:@"ipa" phase:@"completed" percent:100 bytesDone:0 bytesTotal:0 progressToken:progressToken];
                return @{
                    @"ok": @YES,
                    @"completed": @YES,
                    @"lane_used": @"ipa",
                    @"lanes_tried": lanesTried,
                    @"bundle_id": bundleId ?: @"",
                    @"adam_id": @(adamId),
                    @"version": info[@"short_version"] ?: @"",
                    @"ext_vrs_id": dl[@"ext_vrs_id"] ?: @(targetExtVrsId),
                    @"duration_ms": @([[NSDate date] timeIntervalSinceDate:startAt] * 1000.0),
                    @"placeholders_cleared": placeholdersCleared,
                    @"ipa_source": dl[@"source"] ?: @"mz_direct",
                    @"sha256": dl[@"sha256"] ?: @"",
                    @"sinfs_injected": dl[@"sinfs_injected"] ?: @0
                };
            }
            laneErrors[@"ipa"] = instErr ?: @"Local install_app failed after IPA fetch";
        } else {
            laneErrors[@"ipa"] = ipaErr ?: @"Lane 2 IPA fetch failed";
        }
    } else if (tryIPA) {
        laneErrors[@"ipa"] = @"skipped_no_mz_session_or_host_ipatool";
    }

    // ─── LANE 3: Scoped UI AppStore.app Fallback ───
    if (tryUI && adamId > 0 && !isDowngrade) {
        [lanesTried addObject:@"ui"];
        NSDictionary *uiRes = [self runLane3UIFallbackForAdamId:adamId
                                                       bundleId:bundleId
                                                     timeoutSec:MIN(totalTimeoutSec, MCP_HYBRID_UI_TIMEOUT_SEC)
                                                  progressToken:progressToken];
        if ([uiRes[@"completed"] boolValue]) {
            return @{
                @"ok": @YES,
                @"completed": @YES,
                @"lane_used": @"ui",
                @"lanes_tried": lanesTried,
                @"bundle_id": bundleId ?: @"",
                @"adam_id": @(adamId),
                @"version": uiRes[@"version"] ?: @"",
                @"ext_vrs_id": @(targetExtVrsId),
                @"duration_ms": @([[NSDate date] timeIntervalSinceDate:startAt] * 1000.0),
                @"placeholders_cleared": placeholdersCleared
            };
        }
        laneErrors[@"ui"] = uiRes[@"error"] ?: uiRes[@"status"] ?: @"Lane 3 UI fallback did not complete";
        if ([uiRes[@"status"] isEqualToString:@"awaiting_user_auth"]) {
            return @{
                @"ok": @YES,
                @"completed": @NO,
                @"status": @"awaiting_user_auth",
                @"lane_used": @"ui",
                @"lanes_tried": lanesTried,
                @"bundle_id": bundleId ?: @"",
                @"adam_id": @(adamId),
                @"duration_ms": @([[NSDate date] timeIntervalSinceDate:startAt] * 1000.0),
                @"placeholders_cleared": placeholdersCleared,
                @"lane_errors": laneErrors
            };
        }
    }

    [self publishProgressForBundle:bundleId lane:@"none" phase:@"error" percent:0 bytesDone:0 bytesTotal:0 progressToken:progressToken];
    return @{
        @"ok": @YES,
        @"completed": @NO,
        @"status": @"stalled_aborted",
        @"lane_used": @"none",
        @"lanes_tried": lanesTried,
        @"bundle_id": bundleId ?: @"",
        @"adam_id": @(adamId),
        @"duration_ms": @([[NSDate date] timeIntervalSinceDate:startAt] * 1000.0),
        @"placeholders_cleared": placeholdersCleared,
        @"lane_errors": laneErrors
    };
}

- (NSDictionary *)handleAppStoreInstall:(NSDictionary *)args error:(NSString **)error {
    return [self executeHybridInstallOrDowngrade:(args ?: @{}) isDowngrade:NO error:error];
}

- (NSDictionary *)handleAppStoreDowngrade:(NSDictionary *)args error:(NSString **)error {
    return [self executeHybridInstallOrDowngrade:(args ?: @{}) isDowngrade:YES error:error];
}

@end
