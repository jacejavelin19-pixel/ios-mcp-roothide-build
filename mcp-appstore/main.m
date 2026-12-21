#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <Security/Security.h>
#import <CommonCrypto/CommonCryptor.h>
#import <CommonCrypto/CommonDigest.h>
#import <CommonCrypto/CommonHMAC.h>
#import <CommonCrypto/CommonKeyDerivation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <dirent.h>
#include <errno.h>
#import <fcntl.h>
#include <math.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <sys/stat.h>
#import <sys/sysctl.h>
#import <unistd.h>
#ifdef MCP_ROOTHIDE
#include <roothide.h>
#endif

#define MCP_AS_KEYCHAIN_SERVICE      @"com.witchan.ios-mcp.appstore.mz"
#define MCP_AS_KEYCHAIN_ACCT_SESSION @"active_session"
#define MCP_AS_KEYCHAIN_ACCT_WRAPKEY @"session_wrap_key"
#define MCP_AS_SESSION_FILE_REL      @"/var/mobile/Library/ios-mcp/.mz_session.enc"
#define MCP_AS_IPA_CACHE_REL         @"/var/mobile/Library/Caches/ios-mcp-work/ipa"
#define MCP_AS_AUTH_URL_FAST         @"https://auth.itunes.apple.com/auth/v1/native/fast"
#define MCP_AS_AUTH_URL_LEGACY       @"https://p25-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate"
#define MCP_AS_BUY_URL               @"https://buy.itunes.apple.com/WebObjects/MZBuy.woa/wa/buyProduct"
#define MCP_AS_DOWNLOAD_URL          @"https://p25-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct"
#define MCP_AS_DEFAULT_UA            @"Configurator/2.17 (Macintosh; OS X 15.2; 24C101) AppleWebKit/0620.1.16.11.6"
#define MCP_AS_DEFAULT_STALL_SEC     12.0
#define MCP_AS_RESUME_WAIT_SEC       5.0

// Strict arm64 / arm64e typed objc_msgSend helpers
static id MCPMsg0(id target, SEL sel) {
    if (!target || !sel || ![target respondsToSelector:sel]) return nil;
    return ((id (*)(id, SEL))objc_msgSend)(target, sel);
}

static id MCPMsg1(id target, SEL sel, id a1) {
    if (!target || !sel || ![target respondsToSelector:sel]) return nil;
    return ((id (*)(id, SEL, id))objc_msgSend)(target, sel, a1);
}

static id MCPMsg2(id target, SEL sel, id a1, id a2) {
    if (!target || !sel || ![target respondsToSelector:sel]) return nil;
    return ((id (*)(id, SEL, id, id))objc_msgSend)(target, sel, a1, a2);
}

static void MCPMsgVoid0(id target, SEL sel) {
    if (!target || !sel || ![target respondsToSelector:sel]) return;
    ((void (*)(id, SEL))objc_msgSend)(target, sel);
}

static void MCPMsgVoid1(id target, SEL sel, id a1) {
    if (!target || !sel || ![target respondsToSelector:sel]) return;
    ((void (*)(id, SEL, id))objc_msgSend)(target, sel, a1);
}

static void MCPMsgVoid2(id target, SEL sel, id a1, id a2) {
    if (!target || !sel || ![target respondsToSelector:sel]) return;
    ((void (*)(id, SEL, id, id))objc_msgSend)(target, sel, a1, a2);
}

static void MCPMsgVoidBool(id target, SEL sel, BOOL val) {
    if (!target || !sel || ![target respondsToSelector:sel]) return;
    ((void (*)(id, SEL, BOOL))objc_msgSend)(target, sel, val);
}

static BOOL MCPMsgBool0(id target, SEL sel) {
    if (!target || !sel || ![target respondsToSelector:sel]) return NO;
    return ((BOOL (*)(id, SEL))objc_msgSend)(target, sel);
}

static BOOL MCPMsgBool2(id target, SEL sel, id a1, id a2) {
    if (!target || !sel || ![target respondsToSelector:sel]) return NO;
    return ((BOOL (*)(id, SEL, id, id))objc_msgSend)(target, sel, a1, a2);
}

static double MCPMsgDouble0(id target, SEL sel) {
    if (!target || !sel || ![target respondsToSelector:sel]) return 0.0;
    return ((double (*)(id, SEL))objc_msgSend)(target, sel);
}

static int64_t MCPMsgInt64(id target, SEL sel) {
    if (!target || !sel || ![target respondsToSelector:sel]) return 0;
    return ((int64_t (*)(id, SEL))objc_msgSend)(target, sel);
}

static NSString *MCPResolveJBPathLocal(NSString *path) {
    if (!path.length) return @"";
#ifdef MCP_ROOTHIDE
    if ([path rangeOfString:@"/.jbroot-"].location != NSNotFound) return path;
    NSString *resolved = jbroot(path);
    if (resolved.length) return resolved;
#elif defined(MCP_ROOTLESS)
    if ([path hasPrefix:@"/"] && ![path hasPrefix:@"/var/jb/"]) {
        NSString *cand = [@"/var/jb" stringByAppendingString:path];
        if ([[NSFileManager defaultManager] fileExistsAtPath:cand]) return cand;
    }
#endif
    return path;
}

static void MCPAppStoreLoadPrivateFrameworks(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        const char *frameworks[] = {
            "/System/Library/Frameworks/MobileCoreServices.framework/MobileCoreServices",
            "/System/Library/Frameworks/Accounts.framework/Accounts",
            "/System/Library/PrivateFrameworks/MobileContainerManager.framework/MobileContainerManager",
            "/System/Library/PrivateFrameworks/StoreServices.framework/StoreServices",
            "/System/Library/PrivateFrameworks/AppStoreDaemon.framework/AppStoreDaemon",
            "/System/Library/PrivateFrameworks/AppleMediaServices.framework/AppleMediaServices",
            "/System/Library/PrivateFrameworks/StoreKitUI.framework/StoreKitUI",
            "/System/Library/PrivateFrameworks/InstallCoordination.framework/InstallCoordination",
            NULL
        };
        for (int i = 0; frameworks[i] != NULL; i++) {
            dlopen(frameworks[i], RTLD_NOW | RTLD_GLOBAL);
        }
    });
}

// Pump CFRunLoop while waiting on async Store/XPC callbacks so main-thread replies never deadlock.
static BOOL MCPWaitForSemaphoreWithRunLoop(dispatch_semaphore_t sem, NSTimeInterval timeoutSec) {
    if (!sem) return NO;
    NSProcessInfo *clock = [NSProcessInfo processInfo];
    NSTimeInterval deadline = clock.systemUptime + MAX(0.1, timeoutSec);
    BOOL isMain = [NSThread isMainThread];

    while (clock.systemUptime < deadline) {
        if (dispatch_semaphore_wait(sem, DISPATCH_TIME_NOW) == 0) {
            return YES;
        }
        NSTimeInterval left = deadline - clock.systemUptime;
        if (left <= 0.0) break;
        NSTimeInterval slice = MIN(0.1, left);
        if (isMain) {
            NSTimeInterval before = clock.systemUptime;
            CFRunLoopRunResult rc = CFRunLoopRunInMode(kCFRunLoopDefaultMode, slice, true);
            if (dispatch_semaphore_wait(sem, DISPATCH_TIME_NOW) == 0) {
                return YES;
            }
            // Prevent tight spin when no sources are attached or RunLoop finishes early
            if (rc == kCFRunLoopRunFinished || rc == kCFRunLoopRunStopped ||
                (clock.systemUptime - before) < 0.002) {
                usleep(10000);
            }
        } else {
            if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(slice * NSEC_PER_SEC))) == 0) {
                return YES;
            }
        }
    }
    return (dispatch_semaphore_wait(sem, DISPATCH_TIME_NOW) == 0);
}

// Run block under targetUID without throwing silent MCPIdentity crashes on UID 501 mobile ops.
// Only requires root (uid 0) when switching into targetUID 0 from mobile 501.
static BOOL MCPRunWithEffectiveUIDEx(uid_t targetUID, NSString **outError, dispatch_block_t block) {
    if (outError) *outError = nil;
    uid_t origEUID = geteuid();
    gid_t origEGID = getegid();

    if (origEUID == targetUID) {
        if (block) block();
        return YES;
    }

    if (getuid() != 0) {
        if (outError) {
            *outError = [NSString stringWithFormat:@"root_required: operation needs UID %u but running as UID %u (invoke via mcp-root)",
                         (unsigned int)targetUID, (unsigned int)getuid()];
        }
        return NO;
    }

    if (![NSThread isMainThread]) {
        if (outError) *outError = @"identity_switch_requires_main_thread";
        return NO;
    }

    BOOL switched = NO;
    @try {
        if (targetUID == 501) {
            switched = (setegid(501) == 0 && seteuid(501) == 0);
        } else if (targetUID == 0) {
            switched = (seteuid(0) == 0 && setegid(0) == 0);
        }
        if (!switched || geteuid() != targetUID) {
            if (outError) *outError = [NSString stringWithFormat:@"Failed to switch effective UID to %u", (unsigned int)targetUID];
            return NO;
        }
        if (block) block();
        return YES;
    } @finally {
        BOOL restored = YES;
        if (origEUID == 0 && geteuid() != origEUID && seteuid(origEUID) != 0) restored = NO;
        if (getegid() != origEGID && setegid(origEGID) != 0) restored = NO;
        if (geteuid() != origEUID && seteuid(origEUID) != 0) restored = NO;
        if (!restored || geteuid() != origEUID || getegid() != origEGID) {
            if (outError && !*outError) *outError = @"identity_restoration_failed";
        }
    }
}

static uint64_t MCPGenerateClientBuyId(void) {
    uint64_t hi = (uint64_t)arc4random();
    uint64_t lo = (uint64_t)arc4random();
    uint64_t val = (hi << 32) | lo;
    return val == 0 ? 1ULL : val;
}

static NSString *MCPDecodeStoreError(NSError *err) {
    if (!err) return @"";
    NSString *dom = err.domain ?: @"";
    NSInteger code = err.code;
    NSString *desc = err.localizedDescription ?: @"unknown error";
    NSString *hint = nil;

    if ([dom isEqualToString:@"ASDErrorDomain"]) {
        if (code == 500 || code == 507 || code == 512) hint = @"purchase_failed_or_cancelled";
        else if (code == 504 || code == 505) hint = @"auth_required_or_invalid_account";
        else if (code == 510) hint = @"store_item_unavailable";
        else if (code == 900 || code == 901) hint = @"job_already_exists_or_conflict";
        else if (code == 909) hint = @"entitlement_missing_for_appstored";
    } else if ([dom isEqualToString:@"AMSErrorDomain"]) {
        if (code == 2 || code == 3) hint = @"ams_invalid_bag_or_parameter";
        else if (code == 6 || code == 100 || code == 101) hint = @"ams_auth_required";
        else if (code == 105) hint = @"ams_user_cancelled";
        else if (code == 300 || code == 301 || code == 305) hint = @"ams_server_rejected_request";
    } else if ([dom isEqualToString:@"SSErrorDomain"]) {
        if (code == 16 || code == 100 || code == 109) hint = @"ss_auth_required";
        else if (code == 110 || code == 118) hint = @"ss_network_failure";
        else if (code == 121) hint = @"ss_duplicate_purchase";
    } else if ([dom isEqualToString:@"IXErrorDomain"]) {
        if (code == 29) hint = @"ix_coordinator_already_pending";
        else if (code == 2 || code == 4) hint = @"ix_placeholder_or_install_failed";
        else if (code == 13) hint = @"ix_entitlement_denied";
    } else if ([dom isEqualToString:@"MIInstallerErrorDomain"]) {
        if (code == 19 || [desc.lowercaseString containsString:@"downgrade"]) hint = @"mie_downgrade_blocked";
    }

    if (hint) {
        return [NSString stringWithFormat:@"%@(%ld:%@) - %@", dom, (long)code, hint, desc];
    }
    return [NSString stringWithFormat:@"%@(%ld) - %@", dom, (long)code, desc];
}

static void MCPSetObjectIvarSafe(id obj, const char *ivarName, id value) {
    if (!obj || !ivarName) return;
    Ivar iv = class_getInstanceVariable([obj class], ivarName);
    if (!iv) return;
    const char *enc = ivar_getTypeEncoding(iv);
    if (enc && enc[0] == '@') {
        object_setIvar(obj, iv, value);
    }
}

static NSString *MCPHexStringLocal(const uint8_t *bytes, size_t len) {
    static const char kHex[] = "0123456789abcdef";
    char *buf = malloc(len * 2 + 1);
    if (!buf) return @"";
    for (size_t i = 0; i < len; i++) {
        buf[i * 2] = kHex[(bytes[i] >> 4) & 0x0F];
        buf[i * 2 + 1] = kHex[bytes[i] & 0x0F];
    }
    buf[len * 2] = '\0';
    NSString *out = [NSString stringWithUTF8String:buf] ?: @"";
    free(buf);
    return out;
}

#pragma mark - Synchronous HTTP JSON Helper (CFRunLoop-safe)

static id MCPFetchJSONSynchronously(NSURLRequest *request,
                                    NSHTTPURLResponse **outResponse,
                                    NSTimeInterval timeoutSeconds,
                                    NSString **outError) {
    if (outError) *outError = nil;
    if (outResponse) *outResponse = nil;

    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cfg.timeoutIntervalForRequest = MAX(timeoutSeconds, 2.0);
    cfg.timeoutIntervalForResource = MAX(timeoutSeconds, 2.0);
    NSURLSession *session = [NSURLSession sessionWithConfiguration:cfg];

    __block NSData *respData = nil;
    __block NSHTTPURLResponse *httpResp = nil;
    __block NSError *netErr = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);

    NSURLSessionDataTask *task = [session dataTaskWithRequest:request
                                            completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        respData = data;
        if ([response isKindOfClass:[NSHTTPURLResponse class]]) httpResp = (NSHTTPURLResponse *)response;
        netErr = error;
        dispatch_semaphore_signal(sem);
    }];
    [task resume];

    if (!MCPWaitForSemaphoreWithRunLoop(sem, timeoutSeconds + 1.0)) {
        [session invalidateAndCancel];
        if (outError) *outError = [NSString stringWithFormat:@"HTTP request timed out after %.1fs", timeoutSeconds];
        return nil;
    }
    [session finishTasksAndInvalidate];
    if (outResponse) *outResponse = httpResp;
    if (netErr) {
        if (outError) *outError = netErr.localizedDescription ?: @"HTTP request failed";
        return nil;
    }
    if (!httpResp || httpResp.statusCode < 200 || httpResp.statusCode >= 300) {
        if (outError) *outError = [NSString stringWithFormat:@"HTTP status %ld", (long)httpResp.statusCode];
        return nil;
    }
    if (!respData.length) {
        if (outError) *outError = @"Empty HTTP response body";
        return nil;
    }

    NSError *jsonErr = nil;
    id parsed = [NSJSONSerialization JSONObjectWithData:respData options:0 error:&jsonErr];
    if (!parsed) {
        parsed = [NSPropertyListSerialization propertyListWithData:respData options:NSPropertyListImmutable format:NULL error:NULL];
    }
    if (parsed && ![parsed isKindOfClass:NSDictionary.class] && ![parsed isKindOfClass:NSArray.class]) {
        if (outError) *outError = @"Expected an object or array";
        return nil;
    }
    if (!parsed && outError) *outError = jsonErr.localizedDescription ?: @"Failed to parse JSON/plist response";
    return parsed;
}

#pragma mark - InstallCoordination.framework Placeholder Listing & Cleanup

static NSArray<NSString *> *MCPListIXPlaceholders(NSString *filterBundleId) {
    MCPAppStoreLoadPrivateFrameworks();
    NSMutableOrderedSet<NSString *> *found = [NSMutableOrderedSet orderedSet];

    void (^probe)(void) = ^{
        // 1. LaunchServices placeholderApplications
        Class lsCls = objc_getClass("LSApplicationWorkspace");
        id ws = lsCls ? MCPMsg0(lsCls, NSSelectorFromString(@"defaultWorkspace")) : nil;
        NSArray *phs = ws ? MCPMsg0(ws, NSSelectorFromString(@"placeholderApplications")) : nil;
        if ([phs isKindOfClass:[NSArray class]]) {
            for (id proxy in phs) {
                id bid = MCPMsg0(proxy, NSSelectorFromString(@"applicationIdentifier"));
                if ([bid isKindOfClass:[NSString class]] && [bid length] > 0) {
                    if (!filterBundleId.length || [bid isEqualToString:filterBundleId]) {
                        [found addObject:bid];
                    }
                }
            }
        }

        // 2. IXAppInstallCoordinator enumeratorForCoordinatorsWithError:
        Class ixCoordCls = objc_getClass("IXAppInstallCoordinator");
        SEL enumSel = NSSelectorFromString(@"enumeratorForCoordinatorsWithError:");
        if (ixCoordCls && [ixCoordCls respondsToSelector:enumSel]) {
            NSError *enumErr = nil;
            id enumerator = ((id (*)(id, SEL, NSError * __autoreleasing *))objc_msgSend)(ixCoordCls, enumSel, &enumErr);
            if ([enumerator respondsToSelector:@selector(nextObject)]) {
                id coord = nil;
                NSUInteger guard = 0;
                while ((coord = MCPMsg0(enumerator, @selector(nextObject))) != nil && guard++ < 256) {
                    id ident = MCPMsg0(coord, NSSelectorFromString(@"identity"));
                    id bid = ident ? MCPMsg0(ident, NSSelectorFromString(@"bundleIdentifier")) : nil;
                    if ([bid isKindOfClass:[NSString class]] && [bid length] > 0) {
                        if (!filterBundleId.length || [bid isEqualToString:filterBundleId]) {
                            [found addObject:bid];
                        }
                    }
                }
            }
        }
    };

    if (!MCPRunWithEffectiveUIDEx(501, NULL, probe)) {
        probe();
    }
    return [found array];
}

static NSDictionary *MCPCancelIXPlaceholders(NSString *bundleId) {
    MCPAppStoreLoadPrivateFrameworks();
    void *ixHandle = dlopen("/System/Library/PrivateFrameworks/InstallCoordination.framework/InstallCoordination", RTLD_NOW | RTLD_GLOBAL);
    Class ixIdentCls = objc_getClass("IXApplicationIdentity");
    Class ixCoordCls = objc_getClass("IXAppInstallCoordinator");

    NSMutableOrderedSet<NSString *> *targets = [NSMutableOrderedSet orderedSet];
    if (bundleId.length > 0) {
        [targets addObject:bundleId];
    } else {
        [targets addObjectsFromArray:MCPListIXPlaceholders(nil)];
    }

    NSMutableArray<NSString *> *cleared = [NSMutableArray array];
    NSMutableArray<NSString *> *errors = [NSMutableArray array];

    void (^cancelBlock)(void) = ^{
        if (!ixCoordCls || !ixIdentCls) {
            [errors addObject:@"InstallCoordination classes unavailable"];
            return;
        }
        SEL initIdentSel = NSSelectorFromString(@"initWithBundleIdentifier:");
        SEL cancelForAppSel = NSSelectorFromString(@"cancelCoordinatorForAppWithIdentity:withReason:client:error:");
        SEL coordForAppSel = NSSelectorFromString(@"coordinatorForAppWithIdentity:withClient:createIfNotExisting:created:error:");
        SEL cancelInstSel = NSSelectorFromString(@"cancelForReason:client:error:");
        SEL enumSel = NSSelectorFromString(@"enumeratorForCoordinatorsWithError:");
        NSError *reasonErr = [NSError errorWithDomain:@"com.witchan.ios-mcp.appstore"
                                                 code:-100
                                             userInfo:@{NSLocalizedDescriptionKey: @"Cancelled by ios-mcp stall watchdog"}];

        for (NSString *targetBid in targets) {
            id ident = nil;
            if ([ixIdentCls instancesRespondToSelector:initIdentSel]) {
                ident = ((id (*)(id, SEL, id))objc_msgSend)([ixIdentCls alloc], initIdentSel, targetBid);
            }
            if (!ident) continue;

            BOOL anySuccess = NO;
            // Try client IDs 1, 2, 3, 4 as required by InstallCoordination ownership rules
            for (NSUInteger client = 1; client <= 4; client++) {
                if ([ixCoordCls respondsToSelector:cancelForAppSel]) {
                    NSError *cErr = nil;
                    BOOL ok = ((BOOL (*)(id, SEL, id, id, NSUInteger, NSError * __autoreleasing *))objc_msgSend)(
                        ixCoordCls, cancelForAppSel, ident, reasonErr, client, &cErr);
                    if (ok) {
                        anySuccess = YES;
                    } else if (cErr && cErr.code != 4) {
                        [errors addObject:[NSString stringWithFormat:@"%@[c%lu]: %@", targetBid, (unsigned long)client, MCPDecodeStoreError(cErr)]];
                    }
                }
                if ([ixCoordCls respondsToSelector:coordForAppSel]) {
                    BOOL created = NO;
                    NSError *getErr = nil;
                    id coord = ((id (*)(id, SEL, id, NSUInteger, BOOL, BOOL *, NSError * __autoreleasing *))objc_msgSend)(
                        ixCoordCls, coordForAppSel, ident, client, NO, &created, &getErr);
                    if (coord && [coord respondsToSelector:cancelInstSel]) {
                        NSError *ciErr = nil;
                        BOOL ok = ((BOOL (*)(id, SEL, id, NSUInteger, NSError * __autoreleasing *))objc_msgSend)(
                            coord, cancelInstSel, reasonErr, client, &ciErr);
                        if (ok) anySuccess = YES;
                    }
                }
            }

            // Also scan enumerator for matching live coordinators
            if ([ixCoordCls respondsToSelector:enumSel]) {
                NSError *eErr = nil;
                id enumerator = ((id (*)(id, SEL, NSError * __autoreleasing *))objc_msgSend)(ixCoordCls, enumSel, &eErr);
                id coord = nil;
                NSUInteger guard = 0;
                while (enumerator && (coord = MCPMsg0(enumerator, @selector(nextObject))) != nil && guard++ < 256) {
                    id cIdent = MCPMsg0(coord, NSSelectorFromString(@"identity"));
                    id cBid = cIdent ? MCPMsg0(cIdent, NSSelectorFromString(@"bundleIdentifier")) : nil;
                    if ([cBid isEqual:targetBid] && [coord respondsToSelector:cancelInstSel]) {
                        for (NSUInteger client = 1; client <= 4; client++) {
                            NSError *ciErr = nil;
                            if (((BOOL (*)(id, SEL, id, NSUInteger, NSError * __autoreleasing *))objc_msgSend)(
                                    coord, cancelInstSel, reasonErr, client, &ciErr)) {
                                anySuccess = YES;
                                break;
                            }
                        }
                    }
                }
            }

            if (anySuccess) {
                [cleared addObject:targetBid];
            }
        }
    };

    // Prefer root (0) if available for InstallCoordination cancel privileges, else mobile (501)
    if (!MCPRunWithEffectiveUIDEx(0, NULL, cancelBlock)) {
        MCPRunWithEffectiveUIDEx(501, NULL, cancelBlock);
    }

    NSArray<NSString *> *remaining = MCPListIXPlaceholders(bundleId);
    // If target disappeared from placeholder list even if cancel returned NO (already finished aborting), count it cleared
    for (NSString *t in targets) {
        if (![remaining containsObject:t] && ![cleared containsObject:t] && bundleId.length > 0) {
            [cleared addObject:t];
        }
    }

    return @{
        @"ix_loaded": @(ixHandle != NULL && ixCoordCls != nil),
        @"cleared_ix_placeholders": cleared,
        @"remaining_placeholders": remaining,
        @"errors": errors
    };
}

#pragma mark - Active Store Account Resolution

static NSDictionary *MCPResolveActiveStoreAccount(id *outSSAccountObj) {
    MCPAppStoreLoadPrivateFrameworks();
    if (outSSAccountObj) *outSSAccountObj = nil;

    __block id activeAccount = nil;
    __block NSNumber *dsid = nil;
    __block NSString *accountName = nil;
    __block NSString *storeFront = nil;
    __block NSString *source = @"none";

    void (^probeAccount)(void) = ^{
        Class SSAccountStoreCls = objc_getClass("SSAccountStore");
        if (SSAccountStoreCls) {
            id store = MCPMsg0(SSAccountStoreCls, NSSelectorFromString(@"defaultStore"));
            id acct = MCPMsg0(store, NSSelectorFromString(@"activeAccount"));
            if (acct) {
                activeAccount = acct;
                id uid = MCPMsg0(acct, NSSelectorFromString(@"uniqueIdentifier"));
                if ([uid isKindOfClass:[NSNumber class]]) dsid = uid;
                id name = MCPMsg0(acct, NSSelectorFromString(@"accountName"));
                if ([name isKindOfClass:[NSString class]]) accountName = name;
                id sf = MCPMsg0(acct, NSSelectorFromString(@"storeFrontIdentifier"));
                if ([sf isKindOfClass:[NSString class]]) storeFront = sf;
                source = @"SSAccountStore";
            }
        }
        if (!dsid || !accountName) {
            Class ACAccountStoreCls = objc_getClass("ACAccountStore");
            if (ACAccountStoreCls) {
                id acStore = MCPMsg0(ACAccountStoreCls, NSSelectorFromString(@"defaultStore"));
                if (!acStore) acStore = [[ACAccountStoreCls alloc] init];
                id amsAcct = MCPMsg0(acStore, NSSelectorFromString(@"ams_activeiTunesAccount"));
                if (amsAcct) {
                    if (!accountName) {
                        id u = MCPMsg0(amsAcct, NSSelectorFromString(@"username"));
                        if ([u isKindOfClass:[NSString class]]) accountName = u;
                    }
                    if (!dsid) {
                        id d = MCPMsg0(amsAcct, NSSelectorFromString(@"ams_DSID"));
                        if ([d isKindOfClass:[NSNumber class]]) dsid = d;
                    }
                    if (!storeFront) {
                        id sf = MCPMsg0(amsAcct, NSSelectorFromString(@"ams_storefront"));
                        if ([sf isKindOfClass:[NSString class]]) storeFront = sf;
                    }
                    if ([source isEqualToString:@"none"]) source = @"AppleMediaServices";
                }
            }
        }
    };

    MCPRunWithEffectiveUIDEx(501, NULL, probeAccount);
    if (!activeAccount && !dsid && getuid() == 0) {
        MCPRunWithEffectiveUIDEx(0, NULL, probeAccount);
    }

    if (outSSAccountObj) *outSSAccountObj = activeAccount;

    NSMutableDictionary *info = [NSMutableDictionary dictionary];
    info[@"authenticated"] = @((dsid != nil) || (accountName.length > 0));
    info[@"source"] = source;
    if (dsid) info[@"dsid"] = dsid;
    if (accountName.length) info[@"account_name"] = accountName;
    info[@"storefront"] = storeFront.length ? storeFront : @"143441-1,29";
    return info;
}

#pragma mark - Installed App & iTunesMetadata.plist Inspector

static NSDictionary *MCPInspectInstalledAppAndMetadata(NSString *bundleId, uint64_t targetAdamId) {
    MCPAppStoreLoadPrivateFrameworks();
    __block NSMutableDictionary *result = [NSMutableDictionary dictionary];

    void (^inspectBlock)(void) = ^{
        Class LSWorkspaceCls = objc_getClass("LSApplicationWorkspace");
        id workspace = LSWorkspaceCls ? MCPMsg0(LSWorkspaceCls, NSSelectorFromString(@"defaultWorkspace")) : nil;
        id matchedProxy = nil;
        NSString *resolvedBundleId = bundleId;

        if (workspace && resolvedBundleId.length > 0) {
            matchedProxy = MCPMsg1(workspace, NSSelectorFromString(@"applicationProxyForIdentifier:"), resolvedBundleId);
            if (matchedProxy) {
                SEL installed = NSSelectorFromString(@"isInstalled");
                if ([matchedProxy respondsToSelector:installed]) {
                    NSMethodSignature *sig = [matchedProxy methodSignatureForSelector:installed];
                    const char *type = sig.methodReturnType;
                    if (!type || sig.numberOfArguments != 2) {
                        matchedProxy = nil;
                    } else if (!strcmp(type, @encode(BOOL))) {
                        if (!MCPMsgBool0(matchedProxy, installed)) matchedProxy = nil;
                    } else if (*type == '@') {
                        id flag = MCPMsg0(matchedProxy, installed);
                        if ([flag respondsToSelector:@selector(boolValue)] && ![flag boolValue]) matchedProxy = nil;
                    } else {
                        matchedProxy = nil;
                    }
                }
            }
        }

        if (!matchedProxy && workspace) {
            NSArray *allApps = MCPMsg0(workspace, NSSelectorFromString(@"allInstalledApplications"));
            for (id proxy in allApps) {
                NSString *bid = MCPMsg0(proxy, NSSelectorFromString(@"applicationIdentifier"));
                if (resolvedBundleId.length > 0 && [bid isEqualToString:resolvedBundleId]) {
                    matchedProxy = proxy;
                    break;
                }
                if (targetAdamId > 0) {
                    id itemID = MCPMsg0(proxy, NSSelectorFromString(@"itemID"));
                    if ([itemID respondsToSelector:@selector(unsignedLongLongValue)] &&
                        [itemID unsignedLongLongValue] == targetAdamId) {
                        matchedProxy = proxy;
                        resolvedBundleId = bid;
                        break;
                    }
                }
            }
        }

        NSString *bundlePath = nil;
        if (matchedProxy) {
            result[@"installed"] = @YES;
            if (resolvedBundleId.length) result[@"bundle_id"] = resolvedBundleId;
            id bURL = MCPMsg0(matchedProxy, NSSelectorFromString(@"bundleURL"));
            if ([bURL isKindOfClass:[NSURL class]]) {
                bundlePath = [((NSURL *)bURL).path stringByStandardizingPath];
                if (bundlePath.length) result[@"bundle_path"] = bundlePath;
            }
            id dURL = MCPMsg0(matchedProxy, NSSelectorFromString(@"dataContainerURL"));
            if ([dURL isKindOfClass:[NSURL class]]) {
                NSString *dp = [((NSURL *)dURL).path stringByStandardizingPath];
                if (dp.length) result[@"data_container_path"] = dp;
            }
            id shortVer = MCPMsg0(matchedProxy, NSSelectorFromString(@"shortVersionString"));
            if ([shortVer isKindOfClass:[NSString class]]) result[@"installed_version"] = shortVer;
            id bundleVer = MCPMsg0(matchedProxy, NSSelectorFromString(@"bundleVersion"));
            if ([bundleVer isKindOfClass:[NSString class]]) result[@"installed_build"] = bundleVer;
            id itemID = MCPMsg0(matchedProxy, NSSelectorFromString(@"itemID"));
            if ([itemID respondsToSelector:@selector(unsignedLongLongValue)] && [itemID unsignedLongLongValue] > 0) {
                result[@"adam_id"] = @([itemID unsignedLongLongValue]);
            }
            id extVer = MCPMsg0(matchedProxy, NSSelectorFromString(@"externalVersionIdentifier"));
            if ([extVer respondsToSelector:@selector(unsignedLongLongValue)] && [extVer unsignedLongLongValue] > 0) {
                result[@"installed_ext_vrs_id"] = @([extVer unsignedLongLongValue]);
            }
        } else {
            result[@"installed"] = @NO;
        }

        NSString *bundleContainerDir = bundlePath.length ? [bundlePath stringByDeletingLastPathComponent] : nil;
        NSString *metadataPath = bundleContainerDir.length ? [bundleContainerDir stringByAppendingPathComponent:@"iTunesMetadata.plist"] : nil;
        if ((!metadataPath || ![[NSFileManager defaultManager] isReadableFileAtPath:metadataPath]) && geteuid() == 0) {
            NSString *appsRoot = @"/var/containers/Bundle/Application";
            NSArray<NSString *> *uuids = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:appsRoot error:nil];
            for (NSString *uuid in uuids) {
                NSString *cand = [[appsRoot stringByAppendingPathComponent:uuid] stringByAppendingPathComponent:@"iTunesMetadata.plist"];
                if (![[NSFileManager defaultManager] fileExistsAtPath:cand]) continue;
                NSDictionary *meta = [NSDictionary dictionaryWithContentsOfFile:cand];
                if (![meta isKindOfClass:[NSDictionary class]]) continue;
                NSString *metaBid = [meta[@"softwareVersionBundleId"] isKindOfClass:[NSString class]] ? meta[@"softwareVersionBundleId"] : nil;
                uint64_t metaAdam = [meta[@"itemId"] respondsToSelector:@selector(unsignedLongLongValue)] ? [meta[@"itemId"] unsignedLongLongValue] : 0;
                if ((resolvedBundleId.length > 0 && [metaBid isEqualToString:resolvedBundleId]) ||
                    (targetAdamId > 0 && metaAdam == targetAdamId)) {
                    metadataPath = cand;
                    break;
                }
            }
        }

        if (metadataPath && [[NSFileManager defaultManager] isReadableFileAtPath:metadataPath]) {
            NSDictionary *meta = [NSDictionary dictionaryWithContentsOfFile:metadataPath];
            if ([meta isKindOfClass:[NSDictionary class]]) {
                result[@"itunes_metadata_path"] = metadataPath;
                if ([meta[@"softwareVersionBundleId"] isKindOfClass:[NSString class]] && !result[@"bundle_id"]) {
                    result[@"bundle_id"] = meta[@"softwareVersionBundleId"];
                }
                if ([meta[@"itemId"] respondsToSelector:@selector(unsignedLongLongValue)] && [meta[@"itemId"] unsignedLongLongValue] > 0) {
                    result[@"adam_id"] = @([meta[@"itemId"] unsignedLongLongValue]);
                }
                if ([meta[@"softwareVersionExternalIdentifier"] respondsToSelector:@selector(unsignedLongLongValue)]) {
                    result[@"installed_ext_vrs_id"] = @([meta[@"softwareVersionExternalIdentifier"] unsignedLongLongValue]);
                }
                if ([meta[@"bundleShortVersionString"] isKindOfClass:[NSString class]] && !result[@"installed_version"]) {
                    result[@"installed_version"] = meta[@"bundleShortVersionString"];
                }
                if ([meta[@"softwareVersionExternalIdentifiers"] isKindOfClass:[NSArray class]]) {
                    result[@"metadata_ext_vrs_ids"] = meta[@"softwareVersionExternalIdentifiers"];
                }
            }
        }
    };

    if (!MCPRunWithEffectiveUIDEx(0, NULL, inspectBlock)) {
        result[@"metadata_root_skipped"] = @YES;
        inspectBlock();
    }
    return result;
}

#pragma mark - Search & MuffinStore Version History

static NSDictionary *MCPFormatITunesTrackItem(NSDictionary *item) {
    if (![item isKindOfClass:[NSDictionary class]]) return @{};
    NSMutableDictionary *entry = [NSMutableDictionary dictionary];
    uint64_t trackId = [item[@"trackId"] respondsToSelector:@selector(unsignedLongLongValue)] ? [item[@"trackId"] unsignedLongLongValue] : 0;
    if (trackId > 0) {
        entry[@"adam_id"] = @(trackId);
        entry[@"track_id"] = @(trackId);
    }
    if ([item[@"bundleId"] isKindOfClass:[NSString class]]) entry[@"bundle_id"] = item[@"bundleId"];
    if ([item[@"trackName"] isKindOfClass:[NSString class]]) entry[@"name"] = item[@"trackName"];
    if ([item[@"version"] isKindOfClass:[NSString class]]) entry[@"version"] = item[@"version"];
    if ([item[@"minimumOsVersion"] isKindOfClass:[NSString class]]) entry[@"minimum_os_version"] = item[@"minimumOsVersion"];
    if (item[@"price"] && item[@"price"] != [NSNull null]) entry[@"price"] = item[@"price"];
    if ([item[@"formattedPrice"] isKindOfClass:[NSString class]]) entry[@"formatted_price"] = item[@"formattedPrice"];
    if ([item[@"currency"] isKindOfClass:[NSString class]]) entry[@"currency"] = item[@"currency"];
    if ([item[@"sellerName"] isKindOfClass:[NSString class]]) entry[@"seller_name"] = item[@"sellerName"];
    if ([item[@"artistName"] isKindOfClass:[NSString class]]) entry[@"artist_name"] = item[@"artistName"];
    if ([item[@"currentVersionReleaseDate"] isKindOfClass:[NSString class]]) entry[@"release_date"] = item[@"currentVersionReleaseDate"];
    else if ([item[@"releaseDate"] isKindOfClass:[NSString class]]) entry[@"release_date"] = item[@"releaseDate"];
    if ([item[@"fileSizeBytes"] isKindOfClass:[NSString class]] || [item[@"fileSizeBytes"] isKindOfClass:[NSNumber class]]) {
        entry[@"file_size_bytes"] = @([item[@"fileSizeBytes"] longLongValue]);
    }
    if ([item[@"primaryGenreName"] isKindOfClass:[NSString class]]) entry[@"primary_genre"] = item[@"primaryGenreName"];
    if ([item[@"contentAdvisoryRating"] isKindOfClass:[NSString class]]) entry[@"content_rating"] = item[@"contentAdvisoryRating"];
    if ([item[@"releaseNotes"] isKindOfClass:[NSString class]]) {
        NSString *notes = item[@"releaseNotes"];
        if (notes.length > 500) notes = [[notes substringToIndex:500] stringByAppendingString:@"..."];
        entry[@"release_notes"] = notes;
    }
    return entry;
}

static NSArray<NSNumber *> *MCPFetchStoreServicesExternalVersionIDs(uint64_t adamId, NSString *storeFront) {
    if (adamId == 0) return @[];
    MCPAppStoreLoadPrivateFrameworks();
    NSMutableArray<NSNumber *> *extIds = [NSMutableArray array];

    MCPRunWithEffectiveUIDEx(501, NULL, ^{
        Class SSLookupRequestCls = objc_getClass("SSLookupRequest");
        if (!SSLookupRequestCls) return;
        id lookupReq = [[SSLookupRequestCls alloc] init];
        if (!lookupReq) return;
        MCPMsgVoid1(lookupReq, NSSelectorFromString(@"setKeyProfile:"), @"lockup");
        NSString *idStr = [NSString stringWithFormat:@"%llu", adamId];
        MCPMsgVoid2(lookupReq, NSSelectorFromString(@"setValue:forRequestParameter:"), idStr, @"id");
        MCPMsgVoid2(lookupReq, NSSelectorFromString(@"setValue:forRequestParameter:"), @"2", @"version");
        SEL startSel = NSSelectorFromString(@"startWithLookupBlock:");
        if ([lookupReq respondsToSelector:startSel]) {
            dispatch_semaphore_t sem = dispatch_semaphore_create(0);
            NSMutableArray<NSNumber *> *pending = [NSMutableArray array];
            void (^lookupBlock)(id, NSError *) = ^(id response, NSError *error) {
                if (response && !error) {
                    id item = MCPMsg1(response, NSSelectorFromString(@"itemForKey:"), idStr);
                    if (!item) {
                        NSArray *allItems = MCPMsg0(response, NSSelectorFromString(@"allItems"));
                        item = [allItems isKindOfClass:NSArray.class] ? allItems.firstObject : nil;
                    }
                    if (item) {
                        id rawDict = MCPMsg0(item, NSSelectorFromString(@"lookupDictionary"));
                        NSArray *rawArr = [rawDict isKindOfClass:[NSDictionary class]] ? rawDict[@"softwareVersionExternalIdentifiers"] : nil;
                        if (![rawArr isKindOfClass:[NSArray class]]) {
                            rawArr = MCPMsg1(item, NSSelectorFromString(@"valueForProperty:"), @"softwareVersionExternalIdentifiers");
                        }
                        if ([rawArr isKindOfClass:[NSArray class]]) {
                            for (id v in rawArr) {
                                if ([v respondsToSelector:@selector(unsignedLongLongValue)] && [v unsignedLongLongValue] > 0) {
                                    [pending addObject:@([v unsignedLongLongValue])];
                                }
                            }
                        }
                    }
                }
                dispatch_semaphore_signal(sem);
            };
            ((void (*)(id, SEL, id))objc_msgSend)(lookupReq, startSel, lookupBlock);
            if (MCPWaitForSemaphoreWithRunLoop(sem, 5.0)) {
                [extIds addObjectsFromArray:pending];
            }
        }
    });

    if (extIds.count == 0) {
        NSString *sf = storeFront.length ? storeFront : @"143441-1,29";
        NSString *urlStr = [NSString stringWithFormat:@"https://itunes.apple.com/lookup?id=%llu&entity=software", adamId];
        NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:urlStr]];
        [req setValue:sf forHTTPHeaderField:@"X-Apple-Store-Front"];
        [req setValue:@"AppStore/3.0 iOS/18.0 model/iPhone16,2 hwp/t8130 build/22A3354 (6; dt:309)" forHTTPHeaderField:@"User-Agent"];
        id json = MCPFetchJSONSynchronously(req, NULL, 5.0, NULL);
        if ([json isKindOfClass:[NSDictionary class]]) {
            NSArray *results = [json[@"results"] isKindOfClass:[NSArray class]] ? json[@"results"] : nil;
            NSDictionary *first = [results.firstObject isKindOfClass:[NSDictionary class]] ? results.firstObject : nil;
            NSArray *rawArr = [first[@"softwareVersionExternalIdentifiers"] isKindOfClass:[NSArray class]] ? first[@"softwareVersionExternalIdentifiers"] : nil;
            for (id v in rawArr) {
                if ([v respondsToSelector:@selector(unsignedLongLongValue)] && [v unsignedLongLongValue] > 0) {
                    [extIds addObject:@([v unsignedLongLongValue])];
                }
            }
        }
    }
    return extIds;
}

static NSDictionary *MCPFetchVersionHistoryForApp(NSString *bundleIdInput,
                                                  uint64_t adamIdInput,
                                                  NSString *country,
                                                  NSString **outError) {
    if (outError) *outError = nil;
    NSString *cc = (country.length > 0) ? country.uppercaseString : @"US";
    NSString *bundleId = bundleIdInput;
    uint64_t adamId = adamIdInput;
    NSDictionary *trackMetadata = nil;

    NSDictionary *installedInfo = MCPInspectInstalledAppAndMetadata(bundleId, adamId);
    if (!bundleId.length && [installedInfo[@"bundle_id"] isKindOfClass:[NSString class]]) bundleId = installedInfo[@"bundle_id"];
    if (adamId == 0 && [installedInfo[@"adam_id"] respondsToSelector:@selector(unsignedLongLongValue)]) adamId = [installedInfo[@"adam_id"] unsignedLongLongValue];

    NSString *lookupURL = nil;
    if (adamId > 0) {
        lookupURL = [NSString stringWithFormat:@"https://itunes.apple.com/lookup?id=%llu&country=%@", adamId, cc];
    } else if (bundleId.length > 0) {
        NSString *escaped = [bundleId stringByAddingPercentEncodingWithAllowedCharacters:[NSCharacterSet URLQueryAllowedCharacterSet]];
        lookupURL = [NSString stringWithFormat:@"https://itunes.apple.com/lookup?bundleId=%@&country=%@", escaped, cc];
    }

    if (lookupURL) {
        NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:lookupURL]];
        [req setValue:@"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)" forHTTPHeaderField:@"User-Agent"];
        id json = MCPFetchJSONSynchronously(req, NULL, 6.0, NULL);
        if ([json isKindOfClass:[NSDictionary class]]) {
            NSArray *results = [json[@"results"] isKindOfClass:[NSArray class]] ? json[@"results"] : nil;
            if ([results.firstObject isKindOfClass:[NSDictionary class]]) {
                trackMetadata = MCPFormatITunesTrackItem(results.firstObject);
                if (adamId == 0) adamId = [trackMetadata[@"adam_id"] unsignedLongLongValue];
                if (!bundleId.length && [trackMetadata[@"bundle_id"] isKindOfClass:[NSString class]]) bundleId = trackMetadata[@"bundle_id"];
            }
        }
    }

    if (adamId == 0) {
        if (outError) *outError = [NSString stringWithFormat:@"Could not resolve App Store adamId for %@", bundleId ?: @"request"];
        return nil;
    }

    installedInfo = MCPInspectInstalledAppAndMetadata(bundleId, adamId);
    NSDictionary *accountInfo = MCPResolveActiveStoreAccount(NULL);

    NSMutableOrderedSet<NSNumber *> *orderedExtIds = [NSMutableOrderedSet orderedSet];
    for (id v in ([installedInfo[@"metadata_ext_vrs_ids"] isKindOfClass:[NSArray class]] ? installedInfo[@"metadata_ext_vrs_ids"] : @[])) {
        if ([v respondsToSelector:@selector(unsignedLongLongValue)] && [v unsignedLongLongValue] > 0) {
            [orderedExtIds addObject:@([v unsignedLongLongValue])];
        }
    }
    [orderedExtIds addObjectsFromArray:MCPFetchStoreServicesExternalVersionIDs(adamId, accountInfo[@"storefront"])];

    NSMutableDictionary<NSNumber *, NSMutableDictionary *> *versionByExtId = [NSMutableDictionary dictionary];
    NSString *catalogSource = @"none";
    NSArray<NSDictionary *> *catalogEndpoints = @[
        @{@"name": @"apis.bilin.eu.org (MuffinStore)", @"url": [NSString stringWithFormat:@"https://apis.bilin.eu.org/history/%llu", adamId]},
        @{@"name": @"api.timbrd.com", @"url": [NSString stringWithFormat:@"https://api.timbrd.com/apple/app-version/index.php?id=%llu", adamId]}
    ];
    for (NSDictionary *ep in catalogEndpoints) {
        if (versionByExtId.count > 0) break;
        NSMutableURLRequest *creq = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:ep[@"url"]]];
        [creq setValue:@"MuffinStore/1.1 (iOS; arm64e)" forHTTPHeaderField:@"User-Agent"];
        id cjson = MCPFetchJSONSynchronously(creq, NULL, 4.5, NULL);
        NSArray *rows = [cjson isKindOfClass:[NSArray class]] ? (NSArray *)cjson :
                        ([cjson isKindOfClass:[NSDictionary class]] && [cjson[@"data"] isKindOfClass:[NSArray class]] ? cjson[@"data"] : nil);
        if (rows.count > 0) {
            catalogSource = ep[@"name"];
            for (id row in rows) {
                if (![row isKindOfClass:[NSDictionary class]]) continue;
                id extRaw = row[@"external_identifier"] ?: (row[@"appExtVrsId"] ?: (row[@"bundle_version_id"] ?: row[@"id"]));
                uint64_t extVal = [extRaw respondsToSelector:@selector(unsignedLongLongValue)] ? [extRaw unsignedLongLongValue] : 0;
                if (extVal == 0) continue;
                NSMutableDictionary *vEntry = [NSMutableDictionary dictionary];
                vEntry[@"appExtVrsId"] = [NSString stringWithFormat:@"%llu", extVal];
                vEntry[@"external_version_id"] = @(extVal);
                NSString *verStr = [row[@"bundle_version"] isKindOfClass:[NSString class]] ? row[@"bundle_version"] :
                                   ([row[@"version"] isKindOfClass:[NSString class]] ? row[@"version"] : nil);
                NSString *createdAt = [row[@"created_at"] isKindOfClass:[NSString class]] ? row[@"created_at"] :
                                      ([row[@"release_date"] isKindOfClass:[NSString class]] ? row[@"release_date"] : nil);
                if (verStr.length) vEntry[@"version"] = verStr;
                if (createdAt.length) vEntry[@"releaseDate"] = createdAt;
                versionByExtId[@(extVal)] = vEntry;
                [orderedExtIds addObject:@(extVal)];
            }
        }
    }

    uint64_t installedExtId = [installedInfo[@"installed_ext_vrs_id"] unsignedLongLongValue];
    NSString *installedVerStr = [installedInfo[@"installed_version"] isKindOfClass:[NSString class]] ? installedInfo[@"installed_version"] : nil;
    if (installedExtId > 0) {
        [orderedExtIds addObject:@(installedExtId)];
        NSMutableDictionary *vEntry = versionByExtId[@(installedExtId)] ?: [NSMutableDictionary dictionary];
        vEntry[@"appExtVrsId"] = [NSString stringWithFormat:@"%llu", installedExtId];
        vEntry[@"external_version_id"] = @(installedExtId);
        if (!vEntry[@"version"] && installedVerStr.length) vEntry[@"version"] = installedVerStr;
        vEntry[@"is_installed"] = @YES;
        versionByExtId[@(installedExtId)] = vEntry;
    }

    NSArray<NSNumber *> *sortedExtIds = [[orderedExtIds array] sortedArrayUsingSelector:@selector(compare:)];
    NSString *latestStoreVersion = [trackMetadata[@"version"] isKindOfClass:[NSString class]] ? trackMetadata[@"version"] : nil;
    NSString *latestReleaseDate = [trackMetadata[@"release_date"] isKindOfClass:[NSString class]] ? trackMetadata[@"release_date"] : nil;
    NSMutableArray<NSDictionary *> *versionsList = [NSMutableArray arrayWithCapacity:sortedExtIds.count];
    for (NSUInteger i = 0; i < sortedExtIds.count; i++) {
        NSNumber *extNum = sortedExtIds[i];
        uint64_t extVal = [extNum unsignedLongLongValue];
        BOOL isLatest = (i + 1 == sortedExtIds.count);
        NSMutableDictionary *entry = versionByExtId[extNum] ? [versionByExtId[extNum] mutableCopy] : [NSMutableDictionary dictionary];
        entry[@"appExtVrsId"] = [NSString stringWithFormat:@"%llu", extVal];
        entry[@"external_version_id"] = @(extVal);
        entry[@"index"] = @(i);
        entry[@"is_latest"] = @(isLatest);
        entry[@"is_installed"] = @((installedExtId > 0 && extVal == installedExtId));
        if (isLatest) {
            if (!entry[@"version"] && latestStoreVersion.length) entry[@"version"] = latestStoreVersion;
            if (!entry[@"releaseDate"] && latestReleaseDate.length) entry[@"releaseDate"] = latestReleaseDate;
        }
        if (!entry[@"version"]) entry[@"version"] = [NSString stringWithFormat:@"build-%llu", extVal];
        [versionsList addObject:entry];
    }

    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    out[@"adam_id"] = @(adamId);
    if (bundleId.length) out[@"bundle_id"] = bundleId;
    if (trackMetadata) out[@"app"] = trackMetadata;
    out[@"installed_info"] = installedInfo ?: @{};
    out[@"store_account"] = accountInfo ?: @{};
    out[@"catalog_source"] = catalogSource;
    out[@"version_count"] = @(versionsList.count);
    out[@"softwareVersionExternalIdentifiers"] = sortedExtIds ?: @[];
    out[@"versions"] = versionsList;
    return out;
}

#pragma mark - Root Container Snapshot & Restore (Downgrade Preservation)

static BOOL MCPRealDirectory(NSString *path) {
    struct stat st;
    return path.length && lstat(path.fileSystemRepresentation, &st) == 0 && S_ISDIR(st.st_mode);
}

static BOOL MCPSetCopyOwner(NSString *root, uid_t uid, gid_t gid) {
    NSMutableArray<NSString *> *todo = [NSMutableArray arrayWithObject:root];
    while (todo.count) {
        @autoreleasepool {
            NSString *path = todo.lastObject;
            [todo removeLastObject];
            struct stat st;
            if (lstat(path.fileSystemRepresentation, &st) || lchown(path.fileSystemRepresentation, uid, gid)) return NO;
            if (!S_ISDIR(st.st_mode)) continue;
            NSArray *names = [NSFileManager.defaultManager contentsOfDirectoryAtPath:path error:NULL];
            if (!names) return NO;
            for (NSString *name in names) [todo addObject:[path stringByAppendingPathComponent:name]];
        }
    }
    return YES;
}

static BOOL MCPCopyDirectoryContentsRecursive(NSString *srcDir, NSString *dstDir, uid_t uid, gid_t gid) {
    NSFileManager *fm = NSFileManager.defaultManager;
    if (!MCPRealDirectory(srcDir)) return NO;
    NSArray *items = [fm contentsOfDirectoryAtPath:srcDir error:NULL];
    if (!items) return NO;
    if (!MCPRealDirectory(dstDir)) {
        if (![fm createDirectoryAtPath:dstDir withIntermediateDirectories:NO attributes:nil error:NULL] ||
            !MCPRealDirectory(dstDir) || lchown(dstDir.fileSystemRepresentation, uid, gid)) return NO;
    }
    for (NSString *item in items) {
        @autoreleasepool {
            NSString *src = [srcDir stringByAppendingPathComponent:item];
            NSString *dst = [dstDir stringByAppendingPathComponent:item];
            NSString *dir = [dstDir stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
            if (![fm createDirectoryAtPath:dir withIntermediateDirectories:NO attributes:nil error:NULL]) return NO;
            NSString *fresh = [dir stringByAppendingPathComponent:@"new"];
            NSString *old = [dir stringByAppendingPathComponent:@"old"];
            BOOL ok = [fm copyItemAtPath:src toPath:fresh error:NULL] && MCPSetCopyOwner(fresh, uid, gid);
            if (ok) {
                BOOL moved = rename(dst.fileSystemRepresentation, old.fileSystemRepresentation) == 0;
                ok = moved || errno == ENOENT;
                if (ok && rename(fresh.fileSystemRepresentation, dst.fileSystemRepresentation)) {
                    if (moved && rename(old.fileSystemRepresentation, dst.fileSystemRepresentation)) return NO;
                    ok = NO;
                }
            }
            if (![fm removeItemAtPath:dir error:NULL] || !ok) return NO;
        }
    }
    return YES;
}

static NSString *MCPSnapshotAppDataContainer(NSString *bundleId, NSString *dataContainerPath, NSString **outError) {
    if (!bundleId.length || !dataContainerPath.length) return nil;
    __block NSString *backupDir = nil;
    NSString *uidErr = nil;
    BOOL ok = MCPRunWithEffectiveUIDEx(0, &uidErr, ^{
        NSFileManager *fm = [NSFileManager defaultManager];
        if (!MCPRealDirectory(dataContainerPath)) return;
        NSString *workBase = MCPResolveJBPathLocal(@"/var/mobile/Library/Caches/ios-mcp-work");
        [fm createDirectoryAtPath:workBase withIntermediateDirectories:YES attributes:nil error:nil];
        chmod(workBase.fileSystemRepresentation, 0755);
        chown(workBase.fileSystemRepresentation, 501, 501);
        NSString *workRoot = [workBase stringByAppendingPathComponent:@"appstore-backups"];
        [fm createDirectoryAtPath:workRoot withIntermediateDirectories:YES attributes:nil error:nil];
        chmod(workRoot.fileSystemRepresentation, 0755);
        chown(workRoot.fileSystemRepresentation, 501, 501);
        NSString *targetBackup = [workRoot stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
        if (![fm createDirectoryAtPath:targetBackup withIntermediateDirectories:NO attributes:nil error:NULL]) return;
        BOOL copied = NO;
        for (NSString *sub in @[@"Documents", @"Library", @"tmp"]) {
            NSString *srcSub = [dataContainerPath stringByAppendingPathComponent:sub];
            NSString *dstSub = [targetBackup stringByAppendingPathComponent:sub];
            struct stat st;
            if (lstat(srcSub.fileSystemRepresentation, &st) != 0 && errno == ENOENT) {
                if (![fm createDirectoryAtPath:dstSub withIntermediateDirectories:NO attributes:nil error:NULL]) {
                    [fm removeItemAtPath:targetBackup error:NULL];
                    return;
                }
                continue;
            }
            if (!MCPCopyDirectoryContentsRecursive(srcSub, dstSub, 0, 0)) {
                [fm removeItemAtPath:targetBackup error:NULL];
                return;
            }
            copied = YES;
        }
        if (copied) backupDir = targetBackup;
        else [fm removeItemAtPath:targetBackup error:NULL];
    });
    if (!ok && outError) *outError = uidErr;
    return backupDir;
}

static BOOL MCPRestoreAppDataContainer(NSString *backupDir, NSString *newDataContainerPath, NSString **outError) {
    if (!backupDir.length || !newDataContainerPath.length) return NO;
    __block BOOL restored = NO;
    NSString *uidErr = nil;
    BOOL ok = MCPRunWithEffectiveUIDEx(0, &uidErr, ^{
        if (!MCPRealDirectory(backupDir) || !MCPRealDirectory(newDataContainerPath)) return;
        BOOL copied = NO;
        for (NSString *sub in @[@"Documents", @"Library", @"tmp"]) {
            NSString *srcSub = [backupDir stringByAppendingPathComponent:sub];
            NSString *dstSub = [newDataContainerPath stringByAppendingPathComponent:sub];
            if (!MCPCopyDirectoryContentsRecursive(srcSub, dstSub, 501, 501)) return;
            copied = YES;
        }
        restored = copied;
    });
    if (!ok && outError) *outError = uidErr;
    return ok && restored;
}

static BOOL MCPUninstallAppBundleOnly(NSString *bundleId, NSString **outError) {
    if (!bundleId.length) return NO;
    MCPAppStoreLoadPrivateFrameworks();
    __block BOOL ok = NO;
    NSString *uidErr = nil;
    MCPRunWithEffectiveUIDEx(0, &uidErr, ^{
        Class LSWorkspaceCls = objc_getClass("LSApplicationWorkspace");
        id workspace = LSWorkspaceCls ? MCPMsg0(LSWorkspaceCls, NSSelectorFromString(@"defaultWorkspace")) : nil;
        if (workspace) {
            ok = MCPMsgBool2(workspace, NSSelectorFromString(@"uninstallApplication:withOptions:"), bundleId, @{});
        }
    });
    if (uidErr && outError) *outError = uidErr;
    if (ok) {
        NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:10.0];
        while ([deadline timeIntervalSinceNow] > 0) {
            NSDictionary *check = MCPInspectInstalledAppAndMetadata(bundleId, 0);
            if (![check[@"installed"] boolValue]) break;
            [NSThread sleepForTimeInterval:0.25];
        }
    }
    return ok;
}

#pragma mark - Store Download Queue Query / Resume / Cancel (+ IX Cleanup)

static id MCPCreateASDJobManagerInstance(void) {
    Class ASDJobManagerCls = objc_getClass("ASDJobManager");
    Class ASDJobManagerOptionsCls = objc_getClass("ASDJobManagerOptions");
    if (!ASDJobManagerCls) return nil;
    id jobMgr = nil;
    if (ASDJobManagerOptionsCls) {
        id opts = [[ASDJobManagerOptionsCls alloc] init];
        MCPMsgVoid1(opts, NSSelectorFromString(@"setPersistenceIdentifier:"), @"com.witchan.mcp-appstore");
        SEL initOptsSel = NSSelectorFromString(@"initWithOptions:");
        if ([ASDJobManagerCls instancesRespondToSelector:initOptsSel]) {
            jobMgr = MCPMsg1([ASDJobManagerCls alloc], initOptsSel, opts);
        }
    }
    if (!jobMgr) jobMgr = [[ASDJobManagerCls alloc] init];
    return jobMgr;
}

static NSDictionary *MCPQueryActiveStoreDownloads(NSString *filterBundleId) {
    MCPAppStoreLoadPrivateFrameworks();
    __block NSMutableArray *asdJobs = [NSMutableArray array];
    __block NSMutableArray *ssDownloads = [NSMutableArray array];
    __block BOOL incomplete = NO;

    MCPRunWithEffectiveUIDEx(501, NULL, ^{
        id jobMgr = MCPCreateASDJobManagerInstance();
        SEL getJobsSel = NSSelectorFromString(@"getJobsUsingBlock:");
        if (jobMgr && [jobMgr respondsToSelector:getJobsSel]) {
            dispatch_semaphore_t sem = dispatch_semaphore_create(0);
            NSMutableArray *pending = [NSMutableArray array];
            __block BOOL valid = NO;
            void (^jobsBlock)(NSArray *) = ^(NSArray *jobs) {
                if (![jobs isKindOfClass:NSArray.class]) {
                    dispatch_semaphore_signal(sem);
                    return;
                }
                valid = YES;
                for (id job in jobs) {
                    id bid = MCPMsg0(job, NSSelectorFromString(@"bundleID"));
                    if (filterBundleId.length && ![bid isEqual:filterBundleId]) continue;
                    NSMutableDictionary *jd = [NSMutableDictionary dictionary];
                    if ([bid isKindOfClass:[NSString class]]) jd[@"bundle_id"] = bid;
                    double pct = MCPMsgDouble0(job, NSSelectorFromString(@"percentComplete"));
                    jd[@"percent_complete"] = isfinite(pct) ? @(pct) : @0;
                    jd[@"phase"] = @(MCPMsgInt64(job, NSSelectorFromString(@"phase")));
                    jd[@"job_id"] = @(MCPMsgInt64(job, NSSelectorFromString(@"persistentID")));
                    [pending addObject:jd];
                }
                dispatch_semaphore_signal(sem);
            };
            ((void (*)(id, SEL, id))objc_msgSend)(jobMgr, getJobsSel, jobsBlock);
            if (MCPWaitForSemaphoreWithRunLoop(sem, 3.0) && valid) {
                [asdJobs addObjectsFromArray:pending];
            } else {
                incomplete = YES;
            }
        }

        Class SSDownloadManagerCls = objc_getClass("SSDownloadManager");
        if (SSDownloadManagerCls) {
            id dlMgr = MCPMsg0(SSDownloadManagerCls, NSSelectorFromString(@"softwareDownloadManager"));
            NSArray *dls = MCPMsg0(dlMgr, NSSelectorFromString(@"downloads"));
            if (dls && ![dls isKindOfClass:NSArray.class]) incomplete = YES;
            dls = [dls isKindOfClass:NSArray.class] ? [dls copy] : nil;
            for (id dl in dls) {
                id bid = MCPMsg1(dl, NSSelectorFromString(@"valueForProperty:"), @"bundle-id");
                if (filterBundleId.length && ![bid isEqual:filterBundleId]) continue;
                NSMutableDictionary *dd = [NSMutableDictionary dictionary];
                double pct = MCPMsgDouble0(dl, NSSelectorFromString(@"percentComplete"));
                dd[@"percent_complete"] = isfinite(pct) ? @(pct) : @0;
                id status = MCPMsg0(dl, NSSelectorFromString(@"downloadPhaseIdentifier"));
                if ([status isKindOfClass:[NSString class]]) dd[@"phase"] = status;
                if ([bid isKindOfClass:[NSString class]]) dd[@"bundle_id"] = bid;
                [ssDownloads addObject:dd];
            }
        }
    });

    NSArray<NSString *> *ixPlaceholders = MCPListIXPlaceholders(filterBundleId);
    return @{
        @"query_incomplete": @(incomplete),
        @"asd_jobs": asdJobs,
        @"ss_downloads": ssDownloads,
        @"ix_placeholders": ixPlaceholders,
        @"active_count": @(asdJobs.count + ssDownloads.count + ixPlaceholders.count)
    };
}

static NSDictionary *MCPResumeStoreDownloadsForApp(NSString *bundleId) {
    MCPAppStoreLoadPrivateFrameworks();
    __block NSMutableArray *resumedJobIDs = [NSMutableArray array];
    __block NSUInteger resumedSSCount = 0;

    MCPRunWithEffectiveUIDEx(501, NULL, ^{
        id jobMgr = MCPCreateASDJobManagerInstance();
        SEL getJobsSel = NSSelectorFromString(@"getJobsUsingBlock:");
        SEL resumeJobsSel = NSSelectorFromString(@"resumeJobsWithIDs:completionBlock:");
        if (jobMgr && [jobMgr respondsToSelector:getJobsSel]) {
            NSMutableArray *targetIDs = [NSMutableArray array];
            dispatch_semaphore_t getSem = dispatch_semaphore_create(0);
            void (^jobsBlock)(NSArray *) = ^(NSArray *jobs) {
                if ([jobs isKindOfClass:NSArray.class]) {
                    for (id job in jobs) {
                        id bid = MCPMsg0(job, NSSelectorFromString(@"bundleID"));
                        if (!bundleId.length || ([bid isKindOfClass:NSString.class] && [bid isEqualToString:bundleId])) {
                            int64_t jid = MCPMsgInt64(job, NSSelectorFromString(@"persistentID"));
                            if (jid != 0) [targetIDs addObject:@(jid)];
                        }
                    }
                }
                dispatch_semaphore_signal(getSem);
            };
            ((void (*)(id, SEL, id))objc_msgSend)(jobMgr, getJobsSel, jobsBlock);
            if (MCPWaitForSemaphoreWithRunLoop(getSem, 3.0) && targetIDs.count > 0 && [jobMgr respondsToSelector:resumeJobsSel]) {
                dispatch_semaphore_t resSem = dispatch_semaphore_create(0);
                __block BOOL accepted = NO;
                void (^compBlock)(BOOL, NSError *) = ^(BOOL ok, NSError *err) {
                    accepted = ok && !err;
                    dispatch_semaphore_signal(resSem);
                };
                ((void (*)(id, SEL, id, id))objc_msgSend)(jobMgr, resumeJobsSel, targetIDs, compBlock);
                if (MCPWaitForSemaphoreWithRunLoop(resSem, 3.0) && accepted) {
                    [resumedJobIDs addObjectsFromArray:targetIDs];
                }
            }
        }

        Class SSDownloadManagerCls = objc_getClass("SSDownloadManager");
        if (SSDownloadManagerCls) {
            id dlMgr = MCPMsg0(SSDownloadManagerCls, NSSelectorFromString(@"softwareDownloadManager"));
            NSArray *dls = MCPMsg0(dlMgr, NSSelectorFromString(@"downloads"));
            dls = [dls isKindOfClass:NSArray.class] ? [dls copy] : nil;
            for (id dl in dls) {
                id bid = MCPMsg1(dl, NSSelectorFromString(@"valueForProperty:"), @"bundle-id");
                if (bundleId.length && ![bid isEqual:bundleId]) continue;
                SEL resumeSel = NSSelectorFromString(@"resume");
                SEL restartSel = NSSelectorFromString(@"restart");
                if ([dl respondsToSelector:resumeSel]) {
                    MCPMsgVoid0(dl, resumeSel);
                    resumedSSCount++;
                } else if ([dl respondsToSelector:restartSel]) {
                    MCPMsgVoid0(dl, restartSel);
                    resumedSSCount++;
                }
            }
        }
    });

    return @{
        @"resumed_asd_job_ids": resumedJobIDs,
        @"resumed_ss_downloads": @(resumedSSCount)
    };
}

static NSDictionary *MCPCancelStoreDownloadsForApp(NSString *bundleId, BOOL clearPlaceholders) {
    MCPAppStoreLoadPrivateFrameworks();
    __block NSMutableArray *canceledJobIDs = [NSMutableArray array];
    __block NSUInteger canceledSSCount = 0;

    MCPRunWithEffectiveUIDEx(501, NULL, ^{
        id jobMgr = MCPCreateASDJobManagerInstance();
        SEL getJobsSel = NSSelectorFromString(@"getJobsUsingBlock:");
        SEL cancelJobsSel = NSSelectorFromString(@"cancelJobsWithIDs:completionBlock:");
        if (jobMgr && [jobMgr respondsToSelector:getJobsSel]) {
            NSMutableArray *targetIDs = [NSMutableArray array];
            dispatch_semaphore_t getSem = dispatch_semaphore_create(0);
            void (^jobsBlock)(NSArray *) = ^(NSArray *jobs) {
                if ([jobs isKindOfClass:NSArray.class]) {
                    for (id job in jobs) {
                        id bid = MCPMsg0(job, NSSelectorFromString(@"bundleID"));
                        if (!bundleId.length || ([bid isKindOfClass:NSString.class] && [bid isEqualToString:bundleId])) {
                            int64_t jid = MCPMsgInt64(job, NSSelectorFromString(@"persistentID"));
                            if (jid != 0) [targetIDs addObject:@(jid)];
                        }
                    }
                }
                dispatch_semaphore_signal(getSem);
            };
            ((void (*)(id, SEL, id))objc_msgSend)(jobMgr, getJobsSel, jobsBlock);
            if (MCPWaitForSemaphoreWithRunLoop(getSem, 3.0) && targetIDs.count > 0 && [jobMgr respondsToSelector:cancelJobsSel]) {
                dispatch_semaphore_t canSem = dispatch_semaphore_create(0);
                __block BOOL accepted = NO;
                void (^compBlock)(BOOL, NSError *) = ^(BOOL ok, NSError *err) {
                    accepted = ok && !err;
                    dispatch_semaphore_signal(canSem);
                };
                ((void (*)(id, SEL, id, id))objc_msgSend)(jobMgr, cancelJobsSel, targetIDs, compBlock);
                if (MCPWaitForSemaphoreWithRunLoop(canSem, 4.0) && accepted) {
                    [canceledJobIDs addObjectsFromArray:targetIDs];
                }
            }
        }

        Class SSDownloadManagerCls = objc_getClass("SSDownloadManager");
        if (SSDownloadManagerCls) {
            id dlMgr = MCPMsg0(SSDownloadManagerCls, NSSelectorFromString(@"softwareDownloadManager"));
            NSArray *dls = MCPMsg0(dlMgr, NSSelectorFromString(@"downloads"));
            NSMutableArray *toCancel = [NSMutableArray array];
            dls = [dls isKindOfClass:NSArray.class] ? [dls copy] : nil;
            for (id dl in dls) {
                id bid = MCPMsg1(dl, NSSelectorFromString(@"valueForProperty:"), @"bundle-id");
                if (bundleId.length && ![bid isEqual:bundleId]) continue;
                [toCancel addObject:dl];
                MCPMsgVoid0(dl, NSSelectorFromString(@"cancel"));
            }
            SEL cancelDlsSel = NSSelectorFromString(@"cancelDownloads:completionBlock:");
            if (toCancel.count > 0 && dlMgr && [dlMgr respondsToSelector:cancelDlsSel]) {
                dispatch_semaphore_t canSem = dispatch_semaphore_create(0);
                void (^compBlock)(NSError *) = ^(__unused NSError *err) {
                    dispatch_semaphore_signal(canSem);
                };
                ((void (*)(id, SEL, id, id))objc_msgSend)(dlMgr, cancelDlsSel, toCancel, compBlock);
                MCPWaitForSemaphoreWithRunLoop(canSem, 4.0);
            }
            canceledSSCount = toCancel.count;
        }
    });

    NSDictionary *ixRes = clearPlaceholders
        ? MCPCancelIXPlaceholders(bundleId)
        : @{@"cleared_ix_placeholders": @[], @"remaining_placeholders": MCPListIXPlaceholders(bundleId)};

    return @{
        @"canceled_asd_job_ids": canceledJobIDs,
        @"canceled_ss_downloads": @(canceledSSCount),
        @"cleared_ix_placeholders": ixRes[@"cleared_ix_placeholders"] ?: @[],
        @"remaining_placeholders": ixRes[@"remaining_placeholders"] ?: @[],
        @"ix_errors": ixRes[@"errors"] ?: @[]
    };
}

#pragma mark - Lane 1 Native Sub-Engines (SKUIItemStateCenter -> AMSPurchase -> ASDPurchaseManager)

static NSDictionary *MCPTryPurchaseViaSKUI(uint64_t adamId,
                                           NSString *bundleId,
                                           uint64_t extVersionId,
                                           NSString *buyParams,
                                           NSTimeInterval timeoutSec) {
    Class centerCls = objc_getClass("SKUIItemStateCenter");
    Class itemCls = objc_getClass("SKUIItem");
    Class offerCls = objc_getClass("SKUIItemOffer");
    Class ctxCls = objc_getClass("SKUIClientContext");
    if (!centerCls || !itemCls || !offerCls) {
        return @{@"dispatched": @NO, @"timed_out": @NO, @"engine": @"SKUIItemStateCenter", @"error": @"StoreKitUI classes unavailable"};
    }

    __block BOOL ok = NO;
    __block BOOL timedOut = NO;
    __block NSString *errStr = nil;

    @try {
        id center = MCPMsg0(centerCls, NSSelectorFromString(@"defaultCenter"));
        if (!center) {
            return @{@"dispatched": @NO, @"timed_out": @NO, @"engine": @"SKUIItemStateCenter", @"error": @"SKUIItemStateCenter.defaultCenter returned nil"};
        }
        id clientCtx = ctxCls ? MCPMsg0(ctxCls, NSSelectorFromString(@"defaultContext")) : nil;

        id offer = [[offerCls alloc] init];
        MCPSetObjectIvarSafe(offer, "_actionParameters", buyParams);
        MCPSetObjectIvarSafe(offer, "_confirmationText", @"GET");
        if ([offer respondsToSelector:NSSelectorFromString(@"setActionParameters:")]) {
            MCPMsgVoid1(offer, NSSelectorFromString(@"setActionParameters:"), buyParams);
        }

        id item = [[itemCls alloc] init];
        Ivar idIvar = class_getInstanceVariable(itemCls, "_itemIdentifier");
        if (idIvar) {
            ptrdiff_t off = ivar_getOffset(idIvar);
            *(int64_t *)((uint8_t *)(__bridge void *)item + off) = (int64_t)adamId;
        }
        MCPSetObjectIvarSafe(item, "_itemKindString", @"iosSoftware");
        MCPSetObjectIvarSafe(item, "_itemOffer", offer);
        if (bundleId.length) MCPSetObjectIvarSafe(item, "_bundleIdentifier", bundleId);
        if (extVersionId > 0) MCPSetObjectIvarSafe(item, "_versionIdentifier", @(extVersionId));

        SEL newPurchasesSel = NSSelectorFromString(@"_newPurchasesWithItems:");
        SEL performSel = NSSelectorFromString(@"_performPurchases:hasBundlePurchase:withClientContext:completionBlock:");
        SEL purchaseItemSel = NSSelectorFromString(@"purchaseItem:withClientContext:completionBlock:");

        if ([center respondsToSelector:newPurchasesSel] && [center respondsToSelector:performSel]) {
            id purchases = MCPMsg1(center, newPurchasesSel, @[item]);
            if (purchases) {
                dispatch_semaphore_t sem = dispatch_semaphore_create(0);
                __block NSError *skErr = nil;
                void (^compBlock)(BOOL, NSError *) = ^(BOOL finished, NSError *err) {
                    if (err) skErr = err;
                    else if (!finished) skErr = [NSError errorWithDomain:@"SKUIErrorDomain" code:-1 userInfo:@{NSLocalizedDescriptionKey: @"SKUI purchase returned finished=NO"}];
                    dispatch_semaphore_signal(sem);
                };
                ((void (*)(id, SEL, id, BOOL, id, id))objc_msgSend)(center, performSel, purchases, NO, clientCtx, compBlock);
                if (MCPWaitForSemaphoreWithRunLoop(sem, timeoutSec)) {
                    if (!skErr) {
                        ok = YES;
                    } else {
                        errStr = MCPDecodeStoreError(skErr);
                    }
                } else {
                    timedOut = YES;
                    errStr = [NSString stringWithFormat:@"SKUIItemStateCenter timed out after %.1fs", timeoutSec];
                }
            } else {
                errStr = @"_newPurchasesWithItems: returned nil";
            }
        } else if ([center respondsToSelector:purchaseItemSel]) {
            dispatch_semaphore_t sem = dispatch_semaphore_create(0);
            __block NSError *skErr = nil;
            void (^compBlock)(id, NSError *) = ^(__unused id state, NSError *err) {
                skErr = err;
                dispatch_semaphore_signal(sem);
            };
            ((void (*)(id, SEL, id, id, id))objc_msgSend)(center, purchaseItemSel, item, clientCtx, compBlock);
            if (MCPWaitForSemaphoreWithRunLoop(sem, timeoutSec)) {
                if (!skErr) ok = YES;
                else errStr = MCPDecodeStoreError(skErr);
            } else {
                timedOut = YES;
                errStr = [NSString stringWithFormat:@"SKUIItemStateCenter timed out after %.1fs", timeoutSec];
            }
        } else {
            errStr = @"SKUIItemStateCenter purchase selectors unavailable on this OS";
        }
    } @catch (NSException *ex) {
        errStr = [NSString stringWithFormat:@"SKUI exception: %@", ex.reason ?: ex.name];
    }

    NSMutableDictionary *res = [NSMutableDictionary dictionary];
    res[@"dispatched"] = @(ok);
    res[@"timed_out"] = @(timedOut);
    res[@"engine"] = @"SKUIItemStateCenter";
    if (errStr.length) res[@"error"] = errStr;
    return res;
}

static NSDictionary *MCPTryPurchaseViaAMS(uint64_t adamId,
                                          NSString *bundleId,
                                          NSString *buyParamsStr,
                                          NSTimeInterval timeoutSec) {
    (void)adamId; (void)bundleId;
    Class amsBagCls = objc_getClass("AMSBag");
    Class amsBuyParamsCls = objc_getClass("AMSBuyParams");
    Class amsPurchaseCls = objc_getClass("AMSPurchase");
    Class amsTaskCls = objc_getClass("AMSPurchaseTask");
    Class amsQueueCls = objc_getClass("AMSPurchaseQueue");
    Class amsQueueCfgCls = objc_getClass("AMSPurchaseQueueConfiguration");
    Class acStoreCls = objc_getClass("ACAccountStore");

    if (!amsBagCls || !amsBuyParamsCls || !amsPurchaseCls || (!amsTaskCls && !amsQueueCls)) {
        return @{@"dispatched": @NO, @"timed_out": @NO, @"engine": @"AMSPurchase", @"error": @"AppleMediaServices purchase classes unavailable"};
    }

    BOOL ok = NO;
    BOOL timedOut = NO;
    NSString *errStr = nil;

    @try {
        SEL bagSel = NSSelectorFromString(@"bagForProfile:profileVersion:");
        id bag = [amsBagCls respondsToSelector:bagSel]
            ? ((id (*)(id, SEL, id, id))objc_msgSend)(amsBagCls, bagSel, @"AppStore", @"1") : nil;
        if (!bag) {
            return @{@"dispatched": @NO, @"timed_out": @NO, @"engine": @"AMSPurchase", @"error": @"AMSBag AppStore v1 unavailable"};
        }

        id acStore = acStoreCls ? MCPMsg0(acStoreCls, NSSelectorFromString(@"defaultStore")) : nil;
        if (!acStore && acStoreCls) acStore = [[acStoreCls alloc] init];
        id amsAccount = acStore ? MCPMsg0(acStore, NSSelectorFromString(@"ams_activeiTunesAccount")) : nil;

        id buyParams = nil;
        SEL bpWithStr = NSSelectorFromString(@"buyParamsWithString:");
        SEL initWithStr = NSSelectorFromString(@"initWithString:");
        if ([amsBuyParamsCls respondsToSelector:bpWithStr]) {
            buyParams = MCPMsg1(amsBuyParamsCls, bpWithStr, buyParamsStr);
        } else if ([amsBuyParamsCls instancesRespondToSelector:initWithStr]) {
            buyParams = MCPMsg1([amsBuyParamsCls alloc], initWithStr, buyParamsStr);
        }
        if (!buyParams) {
            return @{@"dispatched": @NO, @"timed_out": @NO, @"engine": @"AMSPurchase", @"error": @"Failed to construct AMSBuyParams"};
        }

        SEL initPurchSel = NSSelectorFromString(@"initWithPurchaseType:buyParams:");
        id purchase = [amsPurchaseCls instancesRespondToSelector:initPurchSel]
            ? ((id (*)(id, SEL, NSInteger, id))objc_msgSend)([amsPurchaseCls alloc], initPurchSel, 0, buyParams)
            : nil;
        if (!purchase) {
            return @{@"dispatched": @NO, @"timed_out": @NO, @"engine": @"AMSPurchase", @"error": @"Failed to construct AMSPurchase"};
        }
        if (amsAccount) MCPMsgVoid1(purchase, NSSelectorFromString(@"setAccount:"), amsAccount);
        MCPMsgVoidBool(purchase, NSSelectorFromString(@"setRequiresAccount:"), YES);
        MCPMsgVoidBool(purchase, NSSelectorFromString(@"setUserInitiated:"), YES);
        MCPMsgVoid1(purchase, NSSelectorFromString(@"setCallerBundleId:"), @"com.witchan.mcp-appstore");

        id promise = nil;
        if (amsTaskCls) {
            SEL initTaskSel = NSSelectorFromString(@"initWithPurchase:bag:");
            id task = [amsTaskCls instancesRespondToSelector:initTaskSel]
                ? MCPMsg2([amsTaskCls alloc], initTaskSel, purchase, bag) : nil;
            if (task) promise = MCPMsg0(task, NSSelectorFromString(@"performPurchase"));
        }
        if (!promise && amsQueueCls && amsQueueCfgCls) {
            SEL initCfgSel = NSSelectorFromString(@"initWithBag:");
            id qcfg = [amsQueueCfgCls instancesRespondToSelector:initCfgSel]
                ? MCPMsg1([amsQueueCfgCls alloc], initCfgSel, bag) : [[amsQueueCfgCls alloc] init];
            SEL initQSel = NSSelectorFromString(@"initWithConfiguration:");
            id queue = [amsQueueCls instancesRespondToSelector:initQSel]
                ? MCPMsg1([amsQueueCls alloc], initQSel, qcfg) : nil;
            SEL enqSel = NSSelectorFromString(@"enquePurchases:");
            if (queue && [queue respondsToSelector:enqSel]) {
                promise = MCPMsg1(queue, enqSel, @[purchase]);
            }
        }

        SEL addFinishSel = NSSelectorFromString(@"addFinishBlock:");
        if (promise && [promise respondsToSelector:addFinishSel]) {
            dispatch_semaphore_t sem = dispatch_semaphore_create(0);
            __block NSError *amsErr = nil;
            void (^finishBlk)(id, NSError *) = ^(__unused id result, NSError *error) {
                amsErr = error;
                dispatch_semaphore_signal(sem);
            };
            ((void (*)(id, SEL, id))objc_msgSend)(promise, addFinishSel, finishBlk);
            if (MCPWaitForSemaphoreWithRunLoop(sem, timeoutSec)) {
                if (!amsErr) ok = YES;
                else errStr = MCPDecodeStoreError(amsErr);
            } else {
                timedOut = YES;
                errStr = [NSString stringWithFormat:@"AMSPurchase timed out after %.1fs", timeoutSec];
            }
        } else {
            errStr = @"AMSPurchase promise unavailable";
        }
    } @catch (NSException *ex) {
        errStr = [NSString stringWithFormat:@"AMS exception: %@", ex.reason ?: ex.name];
    }

    NSMutableDictionary *res = [NSMutableDictionary dictionary];
    res[@"dispatched"] = @(ok);
    res[@"timed_out"] = @(timedOut);
    res[@"engine"] = @"AMSPurchase";
    if (errStr.length) res[@"error"] = errStr;
    return res;
}

static NSDictionary *MCPTryPurchaseViaASD(uint64_t adamId,
                                          NSString *bundleId,
                                          NSString *buyParams,
                                          NSString *pricingParams,
                                          NSNumber *accountDSID,
                                          NSTimeInterval timeoutSec) {
    Class ASDPurchaseCls = objc_getClass("ASDPurchase");
    Class ASDPurchaseManagerCls = objc_getClass("ASDPurchaseManager");
    if (!ASDPurchaseCls || !ASDPurchaseManagerCls) {
        return @{@"dispatched": @NO, @"timed_out": @NO, @"engine": @"ASDPurchaseManager", @"error": @"AppStoreDaemon purchase classes unavailable"};
    }

    id asdPurchase = [[ASDPurchaseCls alloc] init];
    MCPMsgVoid1(asdPurchase, NSSelectorFromString(@"setBuyParameters:"), buyParams);
    MCPMsgVoid1(asdPurchase, NSSelectorFromString(@"setItemID:"), @(adamId));
    if (bundleId.length > 0) MCPMsgVoid1(asdPurchase, NSSelectorFromString(@"setBundleID:"), bundleId);
    if (accountDSID) MCPMsgVoid1(asdPurchase, NSSelectorFromString(@"setAccountIdentifier:"), accountDSID);
    MCPMsgVoidBool(asdPurchase, NSSelectorFromString(@"setCreatesJobs:"), YES);
    BOOL isRedownload = [pricingParams isEqualToString:@"STDRDL"];
    MCPMsgVoidBool(asdPurchase, NSSelectorFromString(@"setIsRedownload:"), isRedownload);
    if (isRedownload) MCPMsgVoidBool(asdPurchase, NSSelectorFromString(@"setIgnoresForcedPasswordRestriction:"), YES);

    id mgr = MCPMsg0(ASDPurchaseManagerCls, NSSelectorFromString(@"sharedManager"));
    SEL procSel = NSSelectorFromString(@"processPurchase:withResponseHandler:");
    if (!mgr || ![mgr respondsToSelector:procSel]) {
        return @{@"dispatched": @NO, @"timed_out": @NO, @"engine": @"ASDPurchaseManager", @"error": @"ASDPurchaseManager.processPurchase unavailable"};
    }

    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block NSError *asdErr = nil;
    void (^handler)(id, NSError *) = ^(id resp, NSError *err) {
        if (err) {
            asdErr = err;
        } else if (resp) {
            NSError *rErr = MCPMsg0(resp, NSSelectorFromString(@"error"));
            if (rErr) asdErr = rErr;
        }
        dispatch_semaphore_signal(sem);
    };
    ((void (*)(id, SEL, id, id))objc_msgSend)(mgr, procSel, asdPurchase, handler);

    if (!MCPWaitForSemaphoreWithRunLoop(sem, timeoutSec)) {
        // NEVER fake awaiting_auth success on timeout!
        return @{
            @"dispatched": @NO,
            @"timed_out": @YES,
            @"engine": @"ASDPurchaseManager",
            @"error": [NSString stringWithFormat:@"ASDPurchaseManager timed out after %.1fs", timeoutSec]
        };
    }

    if (asdErr) {
        return @{
            @"dispatched": @NO,
            @"timed_out": @NO,
            @"engine": @"ASDPurchaseManager",
            @"error_domain": asdErr.domain ?: @"",
            @"error_code": @(asdErr.code),
            @"error": MCPDecodeStoreError(asdErr)
        };
    }
    return @{@"dispatched": @YES, @"timed_out": @NO, @"engine": @"ASDPurchaseManager"};
}

// Strict Lane 1 sub-engine order: 1. SKUIItemStateCenter -> 2. AMSPurchase -> 3. ASDPurchaseManager
static NSDictionary *MCPDispatchPurchaseTransactionEx(uint64_t adamId,
                                                      NSString *bundleId,
                                                      uint64_t extVersionId,
                                                      NSString *pricingParams,
                                                      NSNumber *accountDSID,
                                                      NSTimeInterval perEngineTimeoutSec) {
    MCPAppStoreLoadPrivateFrameworks();
    uint64_t buySeq = MCPGenerateClientBuyId();
    NSString *effectivePricing = pricingParams.length ? pricingParams : @"STDQ";
    NSString *buyParams = [NSString stringWithFormat:
        @"productType=C&price=0&salableAdamId=%llu&pricingParameters=%@&installed=0&trolled=1&clientBuyId=%llu%@",
        adamId,
        effectivePricing,
        buySeq,
        extVersionId > 0 ? [NSString stringWithFormat:@"&appExtVrsId=%llu", extVersionId] : @""];

    __block NSMutableArray<NSDictionary *> *attempts = [NSMutableArray array];
    __block NSDictionary *winning = nil;
    __block BOOL anyTimedOut = NO;
    __block BOOL sawIXConflict = NO;
    NSTimeInterval engineTimeout = MAX(5.0, MIN(perEngineTimeoutSec, 30.0));

    MCPRunWithEffectiveUIDEx(501, NULL, ^{
        // Sub-engine 1: SKUIItemStateCenter (MuffinStore)
        NSDictionary *skRes = MCPTryPurchaseViaSKUI(adamId, bundleId, extVersionId, buyParams, engineTimeout);
        [attempts addObject:skRes];
        if ([skRes[@"dispatched"] boolValue]) { winning = skRes; return; }
        if ([skRes[@"timed_out"] boolValue]) anyTimedOut = YES;

        // Sub-engine 2: AMSPurchase / AMSPurchaseQueue
        NSDictionary *amsRes = MCPTryPurchaseViaAMS(adamId, bundleId, buyParams, engineTimeout);
        [attempts addObject:amsRes];
        if ([amsRes[@"dispatched"] boolValue]) { winning = amsRes; return; }
        if ([amsRes[@"timed_out"] boolValue]) anyTimedOut = YES;

        // Sub-engine 3: ASDPurchaseManager (fixed buyParams + real error decoding)
        NSDictionary *asdRes = MCPTryPurchaseViaASD(adamId, bundleId, buyParams, effectivePricing, accountDSID, engineTimeout);
        [attempts addObject:asdRes];
        if ([asdRes[@"dispatched"] boolValue]) { winning = asdRes; return; }
        if ([asdRes[@"timed_out"] boolValue]) anyTimedOut = YES;
        if ([asdRes[@"error_domain"] isEqualToString:@"IXErrorDomain"] && [asdRes[@"error_code"] integerValue] == 29) {
            sawIXConflict = YES;
        }
    });

    if (winning) {
        return @{
            @"dispatched": @YES,
            @"timed_out": @NO,
            @"engine": winning[@"engine"] ?: @"unknown",
            @"buy_parameters": buyParams,
            @"client_buy_id": [NSString stringWithFormat:@"%llu", buySeq],
            @"pricing_parameters": effectivePricing,
            @"attempts": attempts
        };
    }

    NSString *lastErr = attempts.lastObject[@"error"] ?: @"All Lane 1 purchase engines failed";
    return @{
        @"dispatched": @NO,
        @"timed_out": @(anyTimedOut),
        @"ix_conflict": @(sawIXConflict),
        @"engine": @"none",
        @"buy_parameters": buyParams,
        @"client_buy_id": [NSString stringWithFormat:@"%llu", buySeq],
        @"pricing_parameters": effectivePricing,
        @"error": lastErr,
        @"attempts": attempts
    };
}

#pragma mark - Install & Downgrade State Machine (12s 0%-Stall Watchdog + IX Cleanup)

static NSDictionary *MCPPerformInstallOrDowngrade(NSDictionary *req, BOOL isDowngradeOp, NSString **outError) {
    if (outError) *outError = nil;

    NSString *bundleId = [req[@"bundle_id"] isKindOfClass:[NSString class]] ? req[@"bundle_id"] : nil;
    uint64_t adamId = [req[@"adam_id"] respondsToSelector:@selector(unsignedLongLongValue)]
        ? [req[@"adam_id"] unsignedLongLongValue]
        : ([req[@"track_id"] respondsToSelector:@selector(unsignedLongLongValue)] ? [req[@"track_id"] unsignedLongLongValue] : 0);
    NSString *targetVersion = [req[@"version"] isKindOfClass:[NSString class]] ? req[@"version"] : nil;
    id rawExtId = req[@"app_ext_vrs_id"] ?: req[@"external_version_id"];
    uint64_t targetExtId = [rawExtId respondsToSelector:@selector(unsignedLongLongValue)] ? [rawExtId unsignedLongLongValue] : 0;
    NSString *country = [req[@"country"] isKindOfClass:[NSString class]] ? req[@"country"] : @"US";
    BOOL waitForInstall = (req[@"wait_for_install"] == nil) ? YES : [req[@"wait_for_install"] boolValue];
    BOOL preserveData = (req[@"preserve_data"] == nil) ? YES : [req[@"preserve_data"] boolValue];
    BOOL authSheetActive = [req[@"auth_sheet_active"] boolValue];
    double timeoutSec = [req[@"timeout"] respondsToSelector:@selector(doubleValue)] ? [req[@"timeout"] doubleValue] : 120.0;
    double stallTimeoutSec = [req[@"stall_timeout_sec"] respondsToSelector:@selector(doubleValue)] ? [req[@"stall_timeout_sec"] doubleValue] : MCP_AS_DEFAULT_STALL_SEC;
    if (timeoutSec < 10.0) timeoutSec = 10.0;
    if (timeoutSec > 300.0) timeoutSec = 300.0;
    if (stallTimeoutSec < 5.0) stallTimeoutSec = 5.0;
    if (stallTimeoutSec > 60.0) stallTimeoutSec = 60.0;

    NSString *histErr = nil;
    NSDictionary *historyInfo = MCPFetchVersionHistoryForApp(bundleId, adamId, country, &histErr);
    if (!historyInfo) {
        if (outError) *outError = histErr ?: @"Failed to resolve app metadata on App Store";
        return nil;
    }

    adamId = [historyInfo[@"adam_id"] unsignedLongLongValue];
    if (!bundleId.length && [historyInfo[@"bundle_id"] isKindOfClass:[NSString class]]) bundleId = historyInfo[@"bundle_id"];
    NSArray<NSDictionary *> *versions = [historyInfo[@"versions"] isKindOfClass:[NSArray class]] ? historyInfo[@"versions"] : @[];
    NSDictionary *beforeInstallInfo = [historyInfo[@"installed_info"] isKindOfClass:[NSDictionary class]] ? historyInfo[@"installed_info"] : @{};
    BOOL wasInstalled = [beforeInstallInfo[@"installed"] boolValue];
    uint64_t beforeExtId = [beforeInstallInfo[@"installed_ext_vrs_id"] unsignedLongLongValue];
    NSString *beforeVersion = [beforeInstallInfo[@"installed_version"] isKindOfClass:[NSString class]] ? beforeInstallInfo[@"installed_version"] : nil;

    NSString *resolvedTargetVersionString = targetVersion;
    BOOL wantsPrevious = targetVersion.length
        ? [@[@"previous", @"n-1", @"prev"] containsObject:targetVersion.lowercaseString]
        : isDowngradeOp;
    if (!targetExtId && wantsPrevious && beforeExtId && versions.count &&
        [versions.firstObject[@"external_version_id"] unsignedLongLongValue] == beforeExtId) {
        if (outError) *outError = @"No version precedes the installed build";
        return nil;
    }
    if (targetExtId == 0 && targetVersion.length > 0) {
        NSString *lowVer = targetVersion.lowercaseString;
        if ([lowVer isEqualToString:@"previous"] || [lowVer isEqualToString:@"n-1"] || [lowVer isEqualToString:@"prev"]) {
            if (versions.count >= 2) {
                NSDictionary *prevEntry = versions[versions.count - 2];
                if (beforeExtId > 0) {
                    for (NSUInteger i = 1; i < versions.count; i++) {
                        if ([versions[i][@"external_version_id"] unsignedLongLongValue] == beforeExtId) {
                            prevEntry = versions[i - 1];
                            break;
                        }
                    }
                }
                targetExtId = [prevEntry[@"external_version_id"] unsignedLongLongValue];
                resolvedTargetVersionString = prevEntry[@"version"];
            }
        } else if ([lowVer isEqualToString:@"oldest"] || [lowVer isEqualToString:@"first"]) {
            if (versions.count >= 1) {
                targetExtId = [versions.firstObject[@"external_version_id"] unsignedLongLongValue];
                resolvedTargetVersionString = versions.firstObject[@"version"];
            }
        } else {
            for (NSDictionary *vEntry in [versions reverseObjectEnumerator]) {
                NSString *vStr = [vEntry[@"version"] isKindOfClass:[NSString class]] ? vEntry[@"version"] : @"";
                NSString *eStr = [vEntry[@"appExtVrsId"] isKindOfClass:[NSString class]] ? vEntry[@"appExtVrsId"] : @"";
                if ([vStr isEqualToString:targetVersion] || [eStr isEqualToString:targetVersion]) {
                    targetExtId = [vEntry[@"external_version_id"] unsignedLongLongValue];
                    resolvedTargetVersionString = vStr;
                    break;
                }
            }
            if (targetExtId == 0) {
                const char *digits = targetVersion.UTF8String;
                char *end = NULL;
                errno = 0;
                uint64_t parsedNum = digits ? strtoull(digits, &end, 10) : 0;
                if (digits && *digits >= '0' && *digits <= '9' && end && !*end && errno != ERANGE && parsedNum > 100000) {
                    targetExtId = parsedNum;
                }
            }
        }
        if (targetExtId == 0) {
            if (outError) *outError = [NSString stringWithFormat:@"Could not find appExtVrsId for version '%@'", targetVersion];
            return nil;
        }
    } else if (targetExtId == 0 && isDowngradeOp) {
        if (versions.count >= 2) {
            NSDictionary *prevEntry = versions[versions.count - 2];
            if (beforeExtId > 0) {
                for (NSUInteger i = 1; i < versions.count; i++) {
                    if ([versions[i][@"external_version_id"] unsignedLongLongValue] == beforeExtId) {
                        prevEntry = versions[i - 1];
                        break;
                    }
                }
            }
            targetExtId = [prevEntry[@"external_version_id"] unsignedLongLongValue];
            resolvedTargetVersionString = prevEntry[@"version"];
        } else {
            if (outError) *outError = @"No historical versions found to downgrade to";
            return nil;
        }
    } else if (targetExtId > 0 && !resolvedTargetVersionString.length) {
        for (NSDictionary *vEntry in versions) {
            if ([vEntry[@"external_version_id"] unsignedLongLongValue] == targetExtId) {
                resolvedTargetVersionString = vEntry[@"version"];
                break;
            }
        }
    }

    // Root container snapshot before downgrade
    NSString *sandboxBackupPath = nil;
    NSString *beforeDataContainer = [beforeInstallInfo[@"data_container_path"] isKindOfClass:[NSString class]]
        ? beforeInstallInfo[@"data_container_path"] : nil;
    if (wasInstalled && preserveData && (isDowngradeOp || targetExtId > 0)) {
        NSString *snapErr = nil;
        sandboxBackupPath = MCPSnapshotAppDataContainer(bundleId, beforeDataContainer, &snapErr);
        if (!sandboxBackupPath.length) {
            if (outError) *outError = snapErr ?: @"root_required or container snapshot failed; version change stopped";
            return nil;
        }
    }

    id ssAccountObj = nil;
    NSDictionary *accountInfo = MCPResolveActiveStoreAccount(&ssAccountObj);
    NSNumber *accountDSID = [accountInfo[@"dsid"] isKindOfClass:[NSNumber class]] ? accountInfo[@"dsid"] : nil;

    NSString *explicitPricing = [req[@"pricing_parameters"] isKindOfClass:[NSString class]] ? req[@"pricing_parameters"] : nil;
    NSArray<NSString *> *pricingOrder = explicitPricing.length
        ? @[explicitPricing]
        : ((wasInstalled || isDowngradeOp) ? @[@"STDRDL", @"STDQ"] : @[@"STDQ", @"STDRDL"]);

    // Pre-clean any stranded 0% jobs or IX placeholders for this bundle
    NSMutableArray<NSDictionary *> *recoveryEvents = [NSMutableArray array];
    NSMutableArray<NSString *> *clearedPlaceholders = [NSMutableArray array];
    if (!authSheetActive && bundleId.length > 0) {
        NSDictionary *initialDl = MCPQueryActiveStoreDownloads(bundleId);
        if ([initialDl[@"active_count"] integerValue] > 0) {
            NSDictionary *preCancel = MCPCancelStoreDownloadsForApp(bundleId, YES);
            if ([preCancel[@"cleared_ix_placeholders"] isKindOfClass:[NSArray class]]) {
                [clearedPlaceholders addObjectsFromArray:preCancel[@"cleared_ix_placeholders"]];
            }
            [recoveryEvents addObject:@{@"action": @"pre_clean_stale_placeholders", @"detail": preCancel}];
            [NSThread sleepForTimeInterval:0.5];
        }
    }

    // Dispatch Lane 1 purchase transaction (SKUI -> AMS -> ASD)
    NSDictionary *purchaseDispatch = nil;
    NSTimeInterval perEngineTimeout = MIN(MAX(timeoutSec * 0.25, 10.0), 25.0);
    for (NSString *pricing in pricingOrder) {
        purchaseDispatch = MCPDispatchPurchaseTransactionEx(adamId, bundleId, targetExtId, pricing, accountDSID, perEngineTimeout);
        if ([purchaseDispatch[@"ix_conflict"] boolValue] && bundleId.length > 0) {
            NSDictionary *ixFix = MCPCancelStoreDownloadsForApp(bundleId, YES);
            if ([ixFix[@"cleared_ix_placeholders"] isKindOfClass:[NSArray class]]) {
                [clearedPlaceholders addObjectsFromArray:ixFix[@"cleared_ix_placeholders"]];
            }
            [recoveryEvents addObject:@{@"action": @"ix_code_29_cancel_and_retry", @"detail": ixFix}];
            purchaseDispatch = MCPDispatchPurchaseTransactionEx(adamId, bundleId, targetExtId, pricing, accountDSID, perEngineTimeout);
        }
        if ([purchaseDispatch[@"dispatched"] boolValue]) break;
    }

    BOOL usedCleanReinstallFallback = NO;
    BOOL sandboxRestored = NO;
    BOOL completed = NO;
    BOOL stalledAborted = NO;
    NSDictionary *afterInstallInfo = beforeInstallInfo;

    if (waitForInstall && [purchaseDispatch[@"dispatched"] boolValue]) {
        NSProcessInfo *clock = [NSProcessInfo processInfo];
        NSTimeInterval start = clock.systemUptime;
        NSTimeInterval deadline = start + timeoutSec;
        NSTimeInterval lastProgressAt = start;
        NSTimeInterval resumeSentAt = 0.0;
        double bestProgress = -1.0;
        double maxObservedProgress = 0.0;
        BOOL triedResume = NO;
        BOOL sawActiveDownload = NO;

        while (clock.systemUptime < deadline) @autoreleasepool {
            NSTimeInterval left = deadline - clock.systemUptime;
            if (left <= 0.0) break;
            [NSThread sleepForTimeInterval:MIN(1.0, left)];

            afterInstallInfo = MCPInspectInstalledAppAndMetadata(bundleId, adamId);
            BOOL nowInstalled = [afterInstallInfo[@"installed"] boolValue];
            uint64_t nowExtId = [afterInstallInfo[@"installed_ext_vrs_id"] unsignedLongLongValue];
            NSString *nowVer = [afterInstallInfo[@"installed_version"] isKindOfClass:[NSString class]] ? afterInstallInfo[@"installed_version"] : nil;

            if (targetExtId > 0) {
                if (nowInstalled && (nowExtId == targetExtId ||
                    (resolvedTargetVersionString.length > 0 && [nowVer isEqualToString:resolvedTargetVersionString] && (!isDowngradeOp || ![nowVer isEqualToString:beforeVersion])))) {
                    completed = YES;
                    break;
                }
            } else if (nowInstalled) {
                completed = YES;
                break;
            }

            NSDictionary *dlState = MCPQueryActiveStoreDownloads(bundleId);
            double currentMaxPct = -1.0;
            NSInteger activeJobs = 0;
            for (NSDictionary *j in dlState[@"asd_jobs"]) {
                activeJobs++;
                double pct = [j[@"percent_complete"] doubleValue];
                if (pct > currentMaxPct) currentMaxPct = pct;
            }
            for (NSDictionary *d in dlState[@"ss_downloads"]) {
                activeJobs++;
                double pct = [d[@"percent_complete"] doubleValue];
                if (pct > currentMaxPct) currentMaxPct = pct;
            }
            if (activeJobs > 0 || [dlState[@"ix_placeholders"] count] > 0) sawActiveDownload = YES;
            if (currentMaxPct > maxObservedProgress) maxObservedProgress = currentMaxPct;
            if (currentMaxPct > bestProgress + 0.0005) {
                bestProgress = currentMaxPct;
                lastProgressAt = clock.systemUptime;
                triedResume = NO;
                resumeSentAt = 0.0;
            }

            if (authSheetActive) {
                lastProgressAt = clock.systemUptime;
                continue;
            }

            NSTimeInterval stalledSec = clock.systemUptime - lastProgressAt;
            double effectiveStallWindow = (bestProgress <= 0.005) ? stallTimeoutSec : MAX(25.0, stallTimeoutSec * 2.0);

            // 12s 0%-stall watchdog: 1 resume attempt -> wait 5s -> clean abort (ASD + SS + IX)
            if (!triedResume && stalledSec >= effectiveStallWindow) {
                triedResume = YES;
                resumeSentAt = clock.systemUptime;
                NSDictionary *resumed = MCPResumeStoreDownloadsForApp(bundleId);
                [recoveryEvents addObject:@{
                    @"action": @"stall_watchdog_resume",
                    @"stalled_seconds": @(stalledSec),
                    @"progress": @(MAX(bestProgress, 0.0)),
                    @"detail": resumed
                }];
            } else if (triedResume && (clock.systemUptime - resumeSentAt) >= MCP_AS_RESUME_WAIT_SEC &&
                       currentMaxPct <= MAX(bestProgress, 0.0) + 0.005) {
                NSDictionary *aborted = MCPCancelStoreDownloadsForApp(bundleId, YES);
                if ([aborted[@"cleared_ix_placeholders"] isKindOfClass:[NSArray class]]) {
                    [clearedPlaceholders addObjectsFromArray:aborted[@"cleared_ix_placeholders"]];
                }
                [recoveryEvents addObject:@{
                    @"action": @"stall_watchdog_clean_abort",
                    @"stalled_seconds": @(stalledSec),
                    @"detail": aborted
                }];
                stalledAborted = YES;
                break;
            }

            // Downgrade kMIEDowngradeError recovery: if bundle downloaded >=80% and finished without replacing newer version
            if (isDowngradeOp && wasInstalled && targetExtId > 0 && !usedCleanReinstallFallback &&
                sawActiveDownload && maxObservedProgress >= 0.80 && activeJobs == 0 &&
                ![dlState[@"query_incomplete"] boolValue] && nowExtId == beforeExtId) {
                usedCleanReinstallFallback = YES;
                NSString *unErr = nil;
                if (MCPUninstallAppBundleOnly(bundleId, &unErr)) {
                    for (NSString *pricing in @[@"STDRDL", @"STDQ"]) {
                        purchaseDispatch = MCPDispatchPurchaseTransactionEx(adamId, bundleId, targetExtId, pricing, accountDSID, perEngineTimeout);
                        if ([purchaseDispatch[@"dispatched"] boolValue]) break;
                    }
                    lastProgressAt = clock.systemUptime;
                    bestProgress = -1.0;
                    triedResume = NO;
                    resumeSentAt = 0.0;
                }
            }
        }

        if (!completed && !stalledAborted && bundleId.length > 0) {
            NSDictionary *cleanup = MCPCancelStoreDownloadsForApp(bundleId, YES);
            if ([cleanup[@"cleared_ix_placeholders"] isKindOfClass:[NSArray class]]) {
                [clearedPlaceholders addObjectsFromArray:cleanup[@"cleared_ix_placeholders"]];
            }
            [recoveryEvents addObject:@{@"action": @"deadline_placeholder_cleanup", @"detail": cleanup}];
        }

        afterInstallInfo = MCPInspectInstalledAppAndMetadata(bundleId, adamId);
        NSString *afterDataContainer = [afterInstallInfo[@"data_container_path"] isKindOfClass:[NSString class]]
            ? afterInstallInfo[@"data_container_path"] : nil;
        uint64_t finalExt = [afterInstallInfo[@"installed_ext_vrs_id"] unsignedLongLongValue];
        BOOL targetConfirmed = !targetExtId || finalExt == targetExtId ||
            (!finalExt && resolvedTargetVersionString.length && [afterInstallInfo[@"installed_version"] isEqual:resolvedTargetVersionString]);
        if (completed && targetConfirmed && sandboxBackupPath.length && afterDataContainer.length &&
            [afterInstallInfo[@"installed"] boolValue] && MCPRealDirectory(afterDataContainer)) {
            BOOL needsRestore = usedCleanReinstallFallback || ![afterDataContainer isEqualToString:beforeDataContainer];
            NSString *restErr = nil;
            sandboxRestored = needsRestore && MCPRestoreAppDataContainer(sandboxBackupPath, afterDataContainer, &restErr);
            if (!needsRestore || sandboxRestored) {
                NSString *finishedBackup = sandboxBackupPath;
                if (MCPRunWithEffectiveUIDEx(0, NULL, ^{
                    [NSFileManager.defaultManager removeItemAtPath:finishedBackup error:NULL];
                })) {
                    sandboxBackupPath = nil;
                }
            }
        }
    }

    NSMutableDictionary *result = [NSMutableDictionary dictionary];
    result[@"operation"] = isDowngradeOp ? @"downgrade" : @"install";
    result[@"adam_id"] = @(adamId);
    if (bundleId.length) result[@"bundle_id"] = bundleId;
    if (targetExtId > 0) {
        result[@"target_app_ext_vrs_id"] = [NSString stringWithFormat:@"%llu", targetExtId];
        result[@"target_external_version_id"] = @(targetExtId);
    }
    if (resolvedTargetVersionString.length) result[@"target_version"] = resolvedTargetVersionString;
    result[@"purchase_dispatch"] = purchaseDispatch ?: @{};
    result[@"before_install"] = beforeInstallInfo ?: @{};
    result[@"after_install"] = afterInstallInfo ?: @{};
    result[@"completed"] = @(completed);
    result[@"stalled_aborted"] = @(stalledAborted);
    result[@"cleared_ix_placeholders"] = clearedPlaceholders;
    result[@"clean_reinstall_fallback_used"] = @(usedCleanReinstallFallback);
    result[@"sandbox_data_preserved"] = @(preserveData && (sandboxRestored || (!usedCleanReinstallFallback && !sandboxBackupPath.length)));
    if (sandboxBackupPath.length) result[@"sandbox_backup_path"] = sandboxBackupPath;
    if (recoveryEvents.count > 0) result[@"queue_recovery_events"] = recoveryEvents;
    if (![purchaseDispatch[@"dispatched"] boolValue] && [purchaseDispatch[@"error"] length]) {
        result[@"error"] = purchaseDispatch[@"error"];
    } else if (stalledAborted) {
        result[@"error"] = [NSString stringWithFormat:@"Stalled at 0%% for %.0fs; resumed once and cleanly aborted with IX placeholder cleanup", stallTimeoutSec];
    }
    result[@"downloads"] = MCPQueryActiveStoreDownloads(bundleId);
    return result;
}

#pragma mark - Standalone CLI MZ Auth & Direct IPA Fetch (Keychain + AES-256 Encrypted Fallback)

typedef CCCryptorStatus (*MCPCLIGCMOneshotEnc)(CCAlgorithm, const void *, size_t, const void *, size_t, const void *, size_t, const void *, size_t, void *, void *, size_t *);
typedef CCCryptorStatus (*MCPCLIGCMOneshotDec)(CCAlgorithm, const void *, size_t, const void *, size_t, const void *, size_t, const void *, size_t, void *, const void *, size_t);

static NSString *MCPCLIMaskAcct(NSString *appleId) {
    if (!appleId.length) return @"";
    NSRange at = [appleId rangeOfString:@"@"];
    if (at.location != NSNotFound && at.location > 1) {
        return [NSString stringWithFormat:@"%@***%@", [appleId substringToIndex:1], [appleId substringFromIndex:at.location]];
    }
    return @"***";
}

static NSString *MCPCLIGenerateGUID(void) {
    uint8_t b[6] = {0};
    if (SecRandomCopyBytes(kSecRandomDefault, sizeof(b), b) != errSecSuccess) {
        for (int i = 0; i < 6; i++) b[i] = (uint8_t)arc4random_uniform(256);
    }
    return [MCPHexStringLocal(b, sizeof(b)) uppercaseString];
}

static NSData *MCPCLILoadKeychain(NSString *acct) {
    NSDictionary *q = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: MCP_AS_KEYCHAIN_SERVICE,
        (__bridge id)kSecAttrAccount: acct,
        (__bridge id)kSecReturnData: @YES,
        (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne
    };
    CFTypeRef item = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)q, &item) != errSecSuccess || !item) return nil;
    return CFBridgingRelease(item);
}

static OSStatus MCPCLISaveKeychain(NSString *acct, NSData *data) {
    NSDictionary *m = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: MCP_AS_KEYCHAIN_SERVICE,
        (__bridge id)kSecAttrAccount: acct
    };
    NSDictionary *a = @{
        (__bridge id)kSecValueData: data,
        (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    };
    OSStatus st = SecItemUpdate((__bridge CFDictionaryRef)m, (__bridge CFDictionaryRef)a);
    if (st == errSecItemNotFound) {
        NSMutableDictionary *add = [m mutableCopy];
        [add addEntriesFromDictionary:a];
        st = SecItemAdd((__bridge CFDictionaryRef)add, NULL);
    }
    return st;
}

static NSData *MCPCLIDeriveWrapKey(const uint8_t salt[16]) {
    NSData *seed = MCPCLILoadKeychain(MCP_AS_KEYCHAIN_ACCT_WRAPKEY);
    if (seed.length < 32) {
        NSMutableData *mat = [NSMutableData data];
        char buf[128] = {0};
        size_t blen = sizeof(buf);
        if (sysctlbyname("kern.hostname", buf, &blen, NULL, 0) == 0) [mat appendBytes:buf length:strnlen(buf, sizeof(buf))];
        memset(buf, 0, sizeof(buf)); blen = sizeof(buf);
        if (sysctlbyname("hw.machine", buf, &blen, NULL, 0) == 0) [mat appendBytes:buf length:strnlen(buf, sizeof(buf))];
        const char *tag = "com.witchan.ios-mcp.mz.session.v3";
        [mat appendBytes:tag length:strlen(tag)];
        seed = mat;
    }
    NSMutableData *key = [NSMutableData dataWithLength:32];
    if (CCKeyDerivationPBKDF(kCCPBKDF2, (const char *)seed.bytes, seed.length, salt, 16, kCCPRFHmacAlgSHA256, 100000, key.mutableBytes, 32) != kCCSuccess) {
        return nil;
    }
    return key;
}

static NSData *MCPCLIEncryptSession(NSData *plain) {
    uint8_t salt[16] = {0};
    if (SecRandomCopyBytes(kSecRandomDefault, 16, salt) != errSecSuccess) return nil;
    NSData *key = MCPCLIDeriveWrapKey(salt);
    if (key.length != 32) return nil;
    MCPCLIGCMOneshotEnc gcmEnc = (MCPCLIGCMOneshotEnc)dlsym(RTLD_DEFAULT, "CCCryptorGCMOneshotEncrypt");
    if (gcmEnc) {
        uint8_t iv[12] = {0}, tag[16] = {0};
        size_t tagLen = 16;
        if (SecRandomCopyBytes(kSecRandomDefault, 12, iv) != errSecSuccess) return nil;
        NSMutableData *ct = [NSMutableData dataWithLength:plain.length];
        if (gcmEnc(kCCAlgorithmAES, key.bytes, 32, iv, 12, "MZCG", 4, plain.bytes, plain.length, ct.mutableBytes, tag, &tagLen) == kCCSuccess && tagLen == 16) {
            NSMutableData *out = [NSMutableData data];
            [out appendBytes:"MZCG" length:4]; [out appendBytes:salt length:16];
            [out appendBytes:iv length:12]; [out appendBytes:tag length:16]; [out appendData:ct];
            return out;
        }
    }
    uint8_t iv[16] = {0};
    if (SecRandomCopyBytes(kSecRandomDefault, 16, iv) != errSecSuccess) return nil;
    NSMutableData *ct = [NSMutableData dataWithLength:plain.length + kCCBlockSizeAES128];
    size_t outLen = 0;
    if (CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, key.bytes, 32, iv, plain.bytes, plain.length, ct.mutableBytes, ct.length, &outLen) != kCCSuccess) return nil;
    ct.length = outLen;
    uint8_t mac[CC_SHA256_DIGEST_LENGTH];
    CCHmacContext ctx;
    CCHmacInit(&ctx, kCCHmacAlgSHA256, key.bytes, 32);
    CCHmacUpdate(&ctx, "MZCH", 4); CCHmacUpdate(&ctx, salt, 16);
    CCHmacUpdate(&ctx, iv, 16); CCHmacUpdate(&ctx, ct.bytes, ct.length);
    CCHmacFinal(&ctx, mac);
    NSMutableData *out = [NSMutableData data];
    [out appendBytes:"MZCH" length:4]; [out appendBytes:salt length:16];
    [out appendBytes:iv length:16]; [out appendBytes:mac length:CC_SHA256_DIGEST_LENGTH]; [out appendData:ct];
    return out;
}

static NSData *MCPCLIDecryptSession(NSData *blob) {
    if (blob.length < 48) return nil;
    const uint8_t *p = (const uint8_t *)blob.bytes;
    if (memcmp(p, "MZCG", 4) == 0) {
        NSData *key = MCPCLIDeriveWrapKey(p + 4);
        MCPCLIGCMOneshotDec gcmDec = (MCPCLIGCMOneshotDec)dlsym(RTLD_DEFAULT, "CCCryptorGCMOneshotDecrypt");
        if (!gcmDec || key.length != 32) return nil;
        size_t ctLen = blob.length - 48;
        NSMutableData *pt = [NSMutableData dataWithLength:ctLen];
        return (gcmDec(kCCAlgorithmAES, key.bytes, 32, p + 20, 12, "MZCG", 4, p + 48, ctLen, pt.mutableBytes, p + 32, 16) == kCCSuccess) ? pt : nil;
    }
    if (memcmp(p, "MZCH", 4) == 0 && blob.length >= 68) {
        NSData *key = MCPCLIDeriveWrapKey(p + 4);
        if (key.length != 32) return nil;
        size_t ctLen = blob.length - 68;
        uint8_t mac[CC_SHA256_DIGEST_LENGTH];
        CCHmacContext ctx;
        CCHmacInit(&ctx, kCCHmacAlgSHA256, key.bytes, 32);
        CCHmacUpdate(&ctx, "MZCH", 4); CCHmacUpdate(&ctx, p + 4, 16);
        CCHmacUpdate(&ctx, p + 20, 16); CCHmacUpdate(&ctx, p + 68, ctLen);
        CCHmacFinal(&ctx, mac);
        uint8_t diff = 0;
        for (size_t i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) diff |= (uint8_t)(mac[i] ^ p[36 + i]);
        if (diff != 0) return nil;
        NSMutableData *pt = [NSMutableData dataWithLength:ctLen + kCCBlockSizeAES128];
        size_t outLen = 0;
        if (CCCrypt(kCCDecrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, key.bytes, 32, p + 20, p + 68, ctLen, pt.mutableBytes, pt.length, &outLen) != kCCSuccess) return nil;
        pt.length = outLen;
        return pt;
    }
    return nil;
}

static NSDictionary *MCPCLILoadMZSession(NSString **outBackend) {
    if (outBackend) *outBackend = @"none";
    NSData *kc = MCPCLILoadKeychain(MCP_AS_KEYCHAIN_ACCT_SESSION);
    if (kc.length > 0) {
        NSDictionary *d = [NSJSONSerialization JSONObjectWithData:kc options:0 error:nil];
        if ([d isKindOfClass:[NSDictionary class]] && [d[@"password_token"] length] > 0) {
            if (outBackend) *outBackend = @"keychain_mz";
            return d;
        }
    }
    NSData *enc = [NSData dataWithContentsOfFile:MCPResolveJBPathLocal(MCP_AS_SESSION_FILE_REL)];
    NSData *plain = enc.length ? MCPCLIDecryptSession(enc) : nil;
    if (plain.length > 0) {
        NSDictionary *d = [NSJSONSerialization JSONObjectWithData:plain options:0 error:nil];
        if ([d isKindOfClass:[NSDictionary class]] && [d[@"password_token"] length] > 0) {
            if (outBackend) *outBackend = @"encrypted_file_mz";
            return d;
        }
    }
    return nil;
}

static BOOL MCPCLISaveMZSession(NSDictionary *sess, NSString **outBackend, NSString **outErr) {
    NSData *plain = [NSJSONSerialization dataWithJSONObject:sess options:0 error:nil];
    if (!plain) return NO;
    if (MCPCLISaveKeychain(MCP_AS_KEYCHAIN_ACCT_SESSION, plain) == errSecSuccess) {
        unlink(MCPResolveJBPathLocal(MCP_AS_SESSION_FILE_REL).fileSystemRepresentation);
        if (outBackend) *outBackend = @"keychain_mz";
        return YES;
    }
    NSData *enc = MCPCLIEncryptSession(plain);
    if (!enc) {
        if (outErr) *outErr = @"Failed to encrypt session";
        return NO;
    }
    NSString *path = MCPResolveJBPathLocal(MCP_AS_SESSION_FILE_REL);
    [[NSFileManager defaultManager] createDirectoryAtPath:[path stringByDeletingLastPathComponent]
                              withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions: @0700} error:nil];
    if (![enc writeToFile:path options:NSDataWritingAtomic error:nil]) {
        if (outErr) *outErr = @"Failed to write encrypted session file";
        return NO;
    }
    chmod(path.fileSystemRepresentation, 0600);
    if (outBackend) *outBackend = @"encrypted_file_mz";
    return YES;
}

static NSDictionary *MCPCLIPostPlist(NSDictionary *body, NSString *urlStr, NSDictionary *headers, NSHTTPURLResponse **outResp, NSString **outErr) {
    NSData *reqData = [NSPropertyListSerialization dataWithPropertyList:body format:NSPropertyListXMLFormat_v1_0 options:0 error:nil];
    if (!reqData) return nil;
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:urlStr]];
    req.HTTPMethod = @"POST";
    req.HTTPBody = reqData;
    [req setValue:@"application/x-apple-plist" forHTTPHeaderField:@"Content-Type"];
    [req setValue:MCP_AS_DEFAULT_UA forHTTPHeaderField:@"User-Agent"];
    [headers enumerateKeysAndObjectsUsingBlock:^(NSString *k, NSString *v, BOOL *stop) {
        if ([k isKindOfClass:[NSString class]] && [v isKindOfClass:[NSString class]]) [req setValue:v forHTTPHeaderField:k];
    }];
    id parsed = MCPFetchJSONSynchronously(req, outResp, 20.0, outErr);
    return [parsed isKindOfClass:[NSDictionary class]] ? (NSDictionary *)parsed : nil;
}

static NSDictionary *MCPHandleCLIAuthOp(NSDictionary *req, NSString **outError) {
    NSString *sub = [req[@"auth_action"] isKindOfClass:[NSString class]] ? [req[@"auth_action"] lowercaseString] :
                    ([req[@"action"] isKindOfClass:[NSString class]] ? [req[@"action"] lowercaseString] : @"status");
    if ([sub isEqualToString:@"status"]) {
        NSString *backend = @"none";
        NSDictionary *sess = MCPCLILoadMZSession(&backend);
        if (!sess) return @{@"authenticated": @NO, @"backend": @"none"};
        return @{
            @"authenticated": @YES,
            @"dsid": sess[@"dsid"] ?: @"",
            @"storefront": sess[@"storefront"] ?: @"143441-1,29",
            @"account_masked": MCPCLIMaskAcct(sess[@"apple_id"] ?: @""),
            @"backend": backend,
            @"has_kbsync": @([sess[@"kbsync_b64"] isKindOfClass:[NSString class]] && [sess[@"kbsync_b64"] length] > 0)
        };
    }
    if ([sub isEqualToString:@"logout"]) {
        NSDictionary *m = @{
            (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrService: MCP_AS_KEYCHAIN_SERVICE,
            (__bridge id)kSecAttrAccount: MCP_AS_KEYCHAIN_ACCT_SESSION
        };
        SecItemDelete((__bridge CFDictionaryRef)m);
        unlink(MCPResolveJBPathLocal(MCP_AS_SESSION_FILE_REL).fileSystemRepresentation);
        return @{@"authenticated": @NO, @"logged_out": @YES};
    }
    if ([sub isEqualToString:@"login"] || [sub isEqualToString:@"verify_2fa"]) {
        NSString *appleId = [req[@"apple_id"] isKindOfClass:[NSString class]] ? req[@"apple_id"] : nil;
        NSString *password = [req[@"password"] isKindOfClass:[NSString class]] ? req[@"password"] : nil;
        NSString *code = [req[@"code"] isKindOfClass:[NSString class]] ? req[@"code"] : nil;
        if (!appleId.length || !password.length) {
            if (outError) *outError = @"auth login/verify_2fa requires apple_id and password";
            return nil;
        }
        BOOL is2FA = [sub isEqualToString:@"verify_2fa"] && code.length > 0;
        NSString *guid = [req[@"guid"] isKindOfClass:[NSString class]] ? req[@"guid"] : MCPCLIGenerateGUID();
        NSDictionary *body = @{
            @"appleId": appleId,
            @"password": is2FA ? [password stringByAppendingString:code] : password,
            @"attempt": is2FA ? @"2" : @"1",
            @"createSession": @YES,
            @"guid": guid,
            @"rmp": @0,
            @"why": @"signIn"
        };
        NSHTTPURLResponse *httpResp = nil;
        NSDictionary *plist = MCPCLIPostPlist(body, [NSString stringWithFormat:@"%@?guid=%@", MCP_AS_AUTH_URL_FAST, guid], @{}, &httpResp, outError);
        if (!plist) {
            plist = MCPCLIPostPlist(body, [NSString stringWithFormat:@"%@?guid=%@", MCP_AS_AUTH_URL_LEGACY, guid], @{}, &httpResp, outError);
        }
        if (!plist) return nil;
        NSString *msg = [plist[@"customerMessage"] isKindOfClass:[NSString class]] ? plist[@"customerMessage"] : @"";
        if ([msg containsString:@"Configurator_message"] || [msg.lowercaseString containsString:@"verification code"]) {
            return @{@"authenticated": @NO, @"needs_2fa": @YES, @"guid": guid, @"message": msg};
        }
        NSString *dsid = plist[@"dsPersonId"] ? [plist[@"dsPersonId"] description] : @"";
        NSString *tok = [plist[@"passwordToken"] isKindOfClass:[NSString class]] ? plist[@"passwordToken"] : @"";
        if (!dsid.length || !tok.length) {
            if (outError) *outError = msg.length ? msg : @"Authentication rejected";
            return nil;
        }
        NSMutableDictionary *cookies = [NSMutableDictionary dictionary];
        if (httpResp && httpResp.URL) {
            for (NSHTTPCookie *c in [NSHTTPCookie cookiesWithResponseHeaderFields:httpResp.allHeaderFields forURL:httpResp.URL]) {
                if (c.name.length && c.value.length) cookies[c.name] = c.value;
            }
        }
        NSString *sf = [httpResp valueForHTTPHeaderField:@"X-Set-Apple-Store-Front"] ?: plist[@"storeFront"] ?: @"143441-1,29";
        NSMutableDictionary *sess = [@{
            @"apple_id": appleId, @"dsid": dsid, @"password_token": tok,
            @"storefront": sf, @"cookies": cookies, @"guid": guid,
            @"expires_at": @([[NSDate date] timeIntervalSince1970] + 86400.0 * 7.0)
        } mutableCopy];
        if ([req[@"kbsync_b64"] isKindOfClass:[NSString class]]) sess[@"kbsync_b64"] = req[@"kbsync_b64"];
        NSString *backend = @"none";
        if (!MCPCLISaveMZSession(sess, &backend, outError)) return nil;
        return @{@"authenticated": @YES, @"dsid": dsid, @"storefront": sf, @"account_masked": MCPCLIMaskAcct(appleId), @"backend": backend};
    }
    if (outError) *outError = [NSString stringWithFormat:@"Unsupported auth action '%@'", sub];
    return nil;
}

static NSDictionary *MCPHandleCLIIPAFetchOp(NSDictionary *req, NSString **outError) {
    uint64_t adamId = [req[@"adam_id"] unsignedLongLongValue];
    uint64_t extVrsId = [req[@"app_ext_vrs_id"] ?: req[@"external_version_id"] unsignedLongLongValue];
    if (adamId == 0) {
        if (outError) *outError = @"ipa_fetch requires adam_id";
        return nil;
    }
    NSDictionary *sess = MCPCLILoadMZSession(NULL);
    if (!sess) {
        if (outError) *outError = @"No MZ session; run auth login first";
        return nil;
    }
    NSString *guid = sess[@"guid"] ?: MCPCLIGenerateGUID();
    NSMutableDictionary *hdrs = [NSMutableDictionary dictionary];
    hdrs[@"X-Dsid"] = [sess[@"dsid"] description];
    hdrs[@"iCloud-DSID"] = [sess[@"dsid"] description];
    hdrs[@"X-Token"] = sess[@"password_token"];
    hdrs[@"X-Apple-Store-Front"] = sess[@"storefront"] ?: @"143441-1,29";
    NSDictionary *cookies = [sess[@"cookies"] isKindOfClass:[NSDictionary class]] ? sess[@"cookies"] : nil;
    if (cookies.count > 0) {
        NSMutableArray *pairs = [NSMutableArray array];
        [cookies enumerateKeysAndObjectsUsingBlock:^(id k, id v, BOOL *s) { [pairs addObject:[NSString stringWithFormat:@"%@=%@", k, v]]; }];
        hdrs[@"Cookie"] = [pairs componentsJoinedByString:@"; "];
    }

    NSMutableDictionary *body = [@{@"creditDisplay": @"", @"guid": guid, @"salableAdamId": [NSString stringWithFormat:@"%llu", adamId]} mutableCopy];
    if (extVrsId > 0) body[@"externalVersionId"] = [NSString stringWithFormat:@"%llu", extVrsId];
    NSString *dlURL = [NSString stringWithFormat:@"%@?guid=%@", MCP_AS_DOWNLOAD_URL, guid];
    NSDictionary *resp = MCPCLIPostPlist(body, dlURL, hdrs, NULL, outError);
    if (!resp) return nil;

    NSString *failType = [resp[@"failureType"] description] ?: @"";
    if ([failType isEqualToString:@"5002"] || [failType isEqualToString:@"9610"]) {
        NSMutableDictionary *buyBody = [@{
            @"appExtVrsId": extVrsId > 0 ? [NSString stringWithFormat:@"%llu", extVrsId] : @"0",
            @"buyAndCancel": @"false", @"guid": guid, @"hasAskedToFulfillPreorder": @"true",
            @"price": @"0", @"pricingParameters": @"STDQ", @"productType": @"C",
            @"salableAdamId": [NSString stringWithFormat:@"%llu", adamId]
        } mutableCopy];
        if ([sess[@"kbsync_b64"] isKindOfClass:[NSString class]]) {
            NSData *kb = [[NSData alloc] initWithBase64EncodedString:sess[@"kbsync_b64"] options:0];
            if (kb.length) buyBody[@"kbsync"] = kb;
        }
        NSDictionary *buyResp = MCPCLIPostPlist(buyBody, MCP_AS_BUY_URL, hdrs, NULL, outError);
        if (!buyResp || [([buyResp[@"failureType"] description] ?: @"") length] > 0) {
            if (outError && !*outError) *outError = buyResp[@"customerMessage"] ?: @"buyProduct failed (kbsync may be required)";
            return nil;
        }
        resp = MCPCLIPostPlist(body, dlURL, hdrs, NULL, outError);
        if (!resp) return nil;
    }

    NSArray *songList = [resp[@"songList"] isKindOfClass:[NSArray class]] ? resp[@"songList"] : nil;
    NSDictionary *item = [songList.firstObject isKindOfClass:[NSDictionary class]] ? songList.firstObject : nil;
    NSString *cdnURLStr = [item[@"URL"] isKindOfClass:[NSString class]] ? item[@"URL"] : nil;
    if (!cdnURLStr.length) {
        if (outError) *outError = resp[@"customerMessage"] ?: @"volumeStoreDownloadProduct missing songList[0].URL";
        return nil;
    }

    NSString *cacheDir = MCPResolveJBPathLocal(MCP_AS_IPA_CACHE_REL);
    [[NSFileManager defaultManager] createDirectoryAtPath:cacheDir withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *ipaPath = [cacheDir stringByAppendingPathComponent:[NSString stringWithFormat:@"%llu-%llu.ipa", adamId, extVrsId]];
    NSString *metaOutPath = [ipaPath stringByAppendingString:@".mz.plist"];

    // Download IPA via NSURLSession with CFRunLoop pump
    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cfg.timeoutIntervalForRequest = 30.0;
    cfg.timeoutIntervalForResource = 600.0;
    NSURLSession *session = [NSURLSession sessionWithConfiguration:cfg];
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block NSError *dlErr = nil;
    __block BOOL moved = NO;
    NSMutableURLRequest *dlReq = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:cdnURLStr]];
    [dlReq setValue:MCP_AS_DEFAULT_UA forHTTPHeaderField:@"User-Agent"];
    [[session downloadTaskWithRequest:dlReq completionHandler:^(NSURL *loc, __unused NSURLResponse *r, NSError *e) {
        dlErr = e;
        if (!e && loc) {
            [[NSFileManager defaultManager] removeItemAtPath:ipaPath error:nil];
            moved = [[NSFileManager defaultManager] moveItemAtURL:loc toURL:[NSURL fileURLWithPath:ipaPath] error:&dlErr];
        }
        dispatch_semaphore_signal(sem);
    }] resume];
    BOOL finished = MCPWaitForSemaphoreWithRunLoop(sem, 605.0);
    [session finishTasksAndInvalidate];
    if (!finished || !moved || dlErr) {
        if (outError) *outError = dlErr.localizedDescription ?: @"IPA download failed or timed out";
        return nil;
    }

    // Persist sidecar metadata+sinfs plist for SpringBoard MCPMZClient injector (zero libz link requirement in CLI)
    NSDictionary *sidecar = @{
        @"apple_id": sess[@"apple_id"] ?: @"",
        @"sinfs": [item[@"sinfs"] isKindOfClass:[NSArray class]] ? item[@"sinfs"] : @[],
        @"metadata": [item[@"metadata"] isKindOfClass:[NSDictionary class]] ? item[@"metadata"] : @{}
    };
    NSData *scData = [NSPropertyListSerialization dataWithPropertyList:sidecar format:NSPropertyListBinaryFormat_v1_0 options:0 error:nil];
    if (scData) [scData writeToFile:metaOutPath atomically:YES];

    NSDictionary *attrs = [[NSFileManager defaultManager] attributesOfItemAtPath:ipaPath error:nil];
    return @{
        @"ipa_path": ipaPath,
        @"sidecar_plist": scData ? metaOutPath : @"",
        @"size": attrs[NSFileSize] ?: @0,
        @"ext_vrs_id": @(extVrsId),
        @"sinf_count": @([sidecar[@"sinfs"] count]),
        @"has_metadata": @([sidecar[@"metadata"] count] > 0)
    };
}

#pragma mark - CLI Entry Point

static int MCPAppStoreMain(int argc, const char *argv[]) {
    @autoreleasepool {
        MCPAppStoreLoadPrivateFrameworks();

        NSDictionary *req = nil;
        if (argc == 3 && strcmp(argv[1], "--req") == 0) {
            NSString *reqPath = [NSString stringWithUTF8String:argv[2]];
            NSData *raw = reqPath ? [NSData dataWithContentsOfFile:reqPath] : nil;
            if (raw) req = [NSJSONSerialization JSONObjectWithData:raw options:0 error:NULL];
        } else if (argc == 3 && strcmp(argv[1], "--b64") == 0) {
            NSString *b64 = [NSString stringWithUTF8String:argv[2]];
            NSData *raw = b64 ? [[NSData alloc] initWithBase64EncodedString:b64 options:0] : nil;
            if (raw) req = [NSJSONSerialization JSONObjectWithData:raw options:0 error:NULL];
        } else if (argc >= 2) {
            NSString *subcmd = [NSString stringWithUTF8String:argv[1]];
            NSMutableDictionary *cliReq = [NSMutableDictionary dictionary];
            cliReq[@"op"] = subcmd;
            if (argc >= 3) {
                NSString *arg2 = [NSString stringWithUTF8String:argv[2]];
                if ([subcmd isEqualToString:@"search"]) {
                    cliReq[@"query"] = arg2;
                } else if ([subcmd isEqualToString:@"auth"]) {
                    cliReq[@"auth_action"] = arg2;
                } else {
                    uint64_t maybeAdam = strtoull(arg2.UTF8String ?: "", NULL, 10);
                    if (maybeAdam > 100000 && [arg2 rangeOfString:@"."].location == NSNotFound) {
                        cliReq[@"adam_id"] = @(maybeAdam);
                    } else {
                        cliReq[@"bundle_id"] = arg2;
                    }
                }
            }
            if (argc >= 4) {
                cliReq[@"version"] = [NSString stringWithUTF8String:argv[3]];
            }
            req = cliReq;
        }

        if (![req isKindOfClass:[NSDictionary class]]) {
            fputs("{\"ok\":false,\"error\":\"invalid mcp-appstore request\"}\n", stdout);
            return 1;
        }

        NSString *op = [req[@"op"] isKindOfClass:[NSString class]] ? req[@"op"]
            : ([req[@"action"] isKindOfClass:[NSString class]] ? req[@"action"] : @"search");
        NSString *errMsg = nil;
        NSDictionary *result = nil;

        if ([op isEqualToString:@"search"] || [op isEqualToString:@"versions"] || [op isEqualToString:@"search_and_versions"]) {
            NSString *query = [req[@"query"] isKindOfClass:[NSString class]] ? req[@"query"] : nil;
            NSString *bundleId = [req[@"bundle_id"] isKindOfClass:[NSString class]] ? req[@"bundle_id"] : nil;
            uint64_t adamId = [req[@"adam_id"] respondsToSelector:@selector(unsignedLongLongValue)]
                ? [req[@"adam_id"] unsignedLongLongValue]
                : ([req[@"track_id"] respondsToSelector:@selector(unsignedLongLongValue)] ? [req[@"track_id"] unsignedLongLongValue] : 0);
            NSString *country = [req[@"country"] isKindOfClass:[NSString class]] ? req[@"country"] : @"US";
            NSInteger limit = [req[@"limit"] respondsToSelector:@selector(integerValue)] ? [req[@"limit"] integerValue] : 10;
            if (limit < 1) limit = 1;
            if (limit > 50) limit = 50;
            BOOL includeVersions = (req[@"include_versions"] == nil) ? YES : [req[@"include_versions"] boolValue];

            if (bundleId.length > 0 || adamId > 0 || [op isEqualToString:@"versions"]) {
                result = MCPFetchVersionHistoryForApp(bundleId, adamId, country, &errMsg);
            } else if (query.length > 0) {
                NSString *escaped = [query stringByAddingPercentEncodingWithAllowedCharacters:[NSCharacterSet URLQueryAllowedCharacterSet]];
                NSString *searchURL = [NSString stringWithFormat:@"https://itunes.apple.com/search?term=%@&country=%@&entity=software&limit=%ld",
                                       escaped, country.uppercaseString, (long)limit];
                NSMutableURLRequest *httpReq = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:searchURL]];
                [httpReq setValue:@"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)" forHTTPHeaderField:@"User-Agent"];
                id json = MCPFetchJSONSynchronously(httpReq, NULL, 8.0, &errMsg);
                if ([json isKindOfClass:NSDictionary.class] && [json[@"results"] isKindOfClass:NSArray.class]) {
                    NSMutableArray *items = [NSMutableArray array];
                    for (id r in json[@"results"]) {
                        if ([r isKindOfClass:[NSDictionary class]]) [items addObject:MCPFormatITunesTrackItem(r)];
                    }
                    NSMutableDictionary *searchRes = [@{
                        @"query": query,
                        @"country": country.uppercaseString,
                        @"count": @(items.count),
                        @"results": items
                    } mutableCopy];
                    if (includeVersions && items.count > 0) {
                        NSDictionary *top = items.firstObject;
                        uint64_t topAdam = [top[@"adam_id"] unsignedLongLongValue];
                        if (topAdam > 0) {
                            NSDictionary *topHist = MCPFetchVersionHistoryForApp(top[@"bundle_id"], topAdam, country, NULL);
                            if (topHist) searchRes[@"top_match_version_history"] = topHist;
                        }
                    }
                    result = searchRes;
                } else if (!errMsg) {
                    errMsg = @"Malformed search response";
                }
            } else {
                errMsg = @"Provide query, bundle_id, or adam_id";
            }
        } else if ([op isEqualToString:@"install"]) {
            result = MCPPerformInstallOrDowngrade(req, NO, &errMsg);
        } else if ([op isEqualToString:@"downgrade"]) {
            result = MCPPerformInstallOrDowngrade(req, YES, &errMsg);
        } else if ([op isEqualToString:@"status"]) {
            NSString *bundleId = [req[@"bundle_id"] isKindOfClass:[NSString class]] ? req[@"bundle_id"] : nil;
            NSString *mzBackend = @"none";
            NSDictionary *mzSess = MCPCLILoadMZSession(&mzBackend);
            result = @{
                @"uid": @(getuid()),
                @"euid": @(geteuid()),
                @"store_account": MCPResolveActiveStoreAccount(NULL),
                @"downloads": MCPQueryActiveStoreDownloads(bundleId),
                @"mz_auth": @{
                    @"authenticated": @(mzSess != nil),
                    @"backend": mzBackend,
                    @"account_masked": mzSess ? MCPCLIMaskAcct(mzSess[@"apple_id"] ?: @"") : @""
                }
            };
        } else if ([op isEqualToString:@"cancel"] || [op isEqualToString:@"cancel_downloads"]) {
            NSString *bundleId = [req[@"bundle_id"] isKindOfClass:[NSString class]] ? req[@"bundle_id"] : nil;
            BOOL clearPlaceholders = (req[@"clear_placeholders"] == nil) ? YES : [req[@"clear_placeholders"] boolValue];
            result = MCPCancelStoreDownloadsForApp(bundleId, clearPlaceholders);
        } else if ([op isEqualToString:@"resume_downloads"]) {
            NSString *bundleId = [req[@"bundle_id"] isKindOfClass:[NSString class]] ? req[@"bundle_id"] : nil;
            result = MCPResumeStoreDownloadsForApp(bundleId);
        } else if ([op isEqualToString:@"auth"]) {
            result = MCPHandleCLIAuthOp(req, &errMsg);
        } else if ([op isEqualToString:@"ipa_fetch"]) {
            result = MCPHandleCLIIPAFetchOp(req, &errMsg);
        } else {
            errMsg = [NSString stringWithFormat:@"Unsupported mcp-appstore op: %@", op];
        }

        NSDictionary *response = result
            ? @{@"ok": @YES, @"result": result}
            : @{@"ok": @NO, @"error": errMsg ?: @"mcp-appstore operation failed"};

        NSData *outJSON = [NSJSONSerialization dataWithJSONObject:response options:0 error:NULL];
        if (!outJSON) return 2;
        fwrite(outJSON.bytes, 1, outJSON.length, stdout);
        fputc('\n', stdout);
        return [response[@"ok"] boolValue] ? 0 : 1;
    }
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        @try {
            return MCPAppStoreMain(argc, argv);
        } @catch (NSException *exception) {
            NSString *msg = exception.reason ?: exception.name ?: @"Unexpected mcp-appstore exception";
            NSDictionary *errObj = @{@"ok": @NO, @"error": msg, @"exception": exception.name ?: @"NSException"};
            NSData *data = [NSJSONSerialization dataWithJSONObject:errObj options:0 error:NULL];
            if (data) {
                fwrite(data.bytes, 1, data.length, stdout);
                fputc('\n', stdout);
            } else {
                fputs("{\"ok\":false,\"error\":\"Unhandled mcp-appstore exception\"}\n", stdout);
            }
            return 1;
        }
    }
}
