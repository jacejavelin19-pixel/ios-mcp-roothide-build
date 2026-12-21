#import "MCPAlertWatcher.h"
#import "AccessibilityManager.h"
#import "OCRManager.h"
#import "HIDManager.h"
#import "MCPLogger.h"
#import <UIKit/UIKit.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <math.h>

#define MCP_ALERT_HISTORY_CAP      100U
#define MCP_ALERT_DEFAULT_DURATION 120.0
#define MCP_ALERT_MAX_DURATION     1800.0
#define MCP_ALERT_MIN_DURATION     5.0
#define MCP_ALERT_AX_TIMEOUT_SEC   1.2
#define MCP_ALERT_POLL_INTERVAL    1.0

static id MCPAlertMsg0(id target, SEL sel) {
    if (!target || !sel || ![target respondsToSelector:sel]) return nil;
    return ((id (*)(id, SEL))objc_msgSend)(target, sel);
}

static void MCPAlertMsgVoid0(id target, SEL sel) {
    if (!target || !sel || ![target respondsToSelector:sel]) return;
    ((void (*)(id, SEL))objc_msgSend)(target, sel);
}

static void MCPAlertMsgVoidBool(id target, SEL sel, BOOL val) {
    if (!target || !sel || ![target respondsToSelector:sel]) return;
    ((void (*)(id, SEL, BOOL))objc_msgSend)(target, sel, val);
}

static BOOL MCPAlertHasDestructiveLabel(NSString *label) {
    if (!label.length) return NO;
    NSString *low = label.lowercaseString;
    NSArray<NSString *> *dangerWords = @[
        @"erase", @"delete", @"reset", @"remove all", @"factory", @"format", @"wipe", @"deactivate"
    ];
    for (NSString *w in dangerWords) {
        if ([low containsString:w]) return YES;
    }
    return NO;
}

static NSString *MCPAlertTrimLower(NSString *s) {
    if (![s isKindOfClass:[NSString class]]) return @"";
    return [[s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString];
}

static NSSet<NSString *> *MCPAlertSystemOverlayBundles(void) {
    static NSSet<NSString *> *sBundles = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        sBundles = [NSSet setWithArray:@[
            @"com.apple.springboard",
            @"com.apple.usernotificationcenter",
            @"com.apple.coreauthui",
            @"com.apple.authkituiservice",
            @"com.apple.storekituiservice",
            @"com.apple.passbookuiservice",
            @"com.apple.mobilesms"
        ]];
    });
    return sBundles;
}

static NSSet<NSString *> *MCPAlertStoreAuthBundles(void) {
    static NSSet<NSString *> *sStore = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        sStore = [NSSet setWithArray:@[
            @"com.apple.appstore",
            @"com.apple.storekituiservice",
            @"com.apple.authkituiservice",
            @"com.apple.passbookuiservice"
        ]];
    });
    return sStore;
}

static BOOL MCPAlertExtractTapPoint(NSDictionary *entry, CGPoint *outPoint) {
    if (![entry isKindOfClass:[NSDictionary class]] || !outPoint) return NO;
    NSDictionary *tap = [entry[@"tap"] isKindOfClass:[NSDictionary class]] ? entry[@"tap"] : nil;
    if ([tap[@"x"] respondsToSelector:@selector(doubleValue)] && [tap[@"y"] respondsToSelector:@selector(doubleValue)]) {
        double x = [tap[@"x"] doubleValue];
        double y = [tap[@"y"] doubleValue];
        if (isfinite(x) && isfinite(y) && (x > 0 || y > 0)) {
            *outPoint = CGPointMake((CGFloat)x, (CGFloat)y);
            return YES;
        }
    }
    NSDictionary *fr = [entry[@"frame"] isKindOfClass:[NSDictionary class]] ? entry[@"frame"] :
                       ([entry[@"rect"] isKindOfClass:[NSDictionary class]] ? entry[@"rect"] : nil);
    if (fr &&
        [fr[@"x"] respondsToSelector:@selector(doubleValue)] &&
        [fr[@"y"] respondsToSelector:@selector(doubleValue)] &&
        [fr[@"width"] respondsToSelector:@selector(doubleValue)] &&
        [fr[@"height"] respondsToSelector:@selector(doubleValue)]) {
        double w = [fr[@"width"] doubleValue];
        double h = [fr[@"height"] doubleValue];
        if (isfinite(w) && isfinite(h) && w > 1.0 && h > 1.0) {
            *outPoint = CGPointMake((CGFloat)([fr[@"x"] doubleValue] + w * 0.5),
                                    (CGFloat)([fr[@"y"] doubleValue] + h * 0.5));
            return YES;
        }
    }
    return NO;
}

@interface MCPAlertWatcher ()
@property (nonatomic, strong) NSLock *stateLock;
@property (nonatomic, strong) NSMutableArray<NSDictionary *> *historyRing;
@property (nonatomic, strong) dispatch_queue_t watcherQueue;
@property (nonatomic, strong, nullable) dispatch_source_t watcherTimer;
@property (nonatomic, assign) BOOL autoDismissEnabled;
@property (nonatomic, copy) NSString *activePolicy;
@property (nonatomic, copy) NSArray<NSDictionary *> *customRules;
@property (nonatomic, assign) BOOL preferAllowWhileUsing;
@property (nonatomic, assign) NSTimeInterval stopDeadlineUptime;
@property (nonatomic, copy, nullable) NSString *lastEmittedSignature;
@property (nonatomic, assign) NSTimeInterval lastActionUptime;
@property (nonatomic, assign) uint64_t eventSeq;
@end

@implementation MCPAlertWatcher

+ (instancetype)sharedInstance {
    static MCPAlertWatcher *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[MCPAlertWatcher alloc] init];
    });
    return instance;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _stateLock = [[NSLock alloc] init];
        _historyRing = [NSMutableArray arrayWithCapacity:MCP_ALERT_HISTORY_CAP];
        _watcherQueue = dispatch_queue_create("com.witchan.ios-mcp.alert-watcher", DISPATCH_QUEUE_SERIAL);
        _activePolicy = @"permissive";
        _customRules = @[];
        _preferAllowWhileUsing = YES;
        _autoDismissEnabled = NO;
    }
    return self;
}

+ (NSArray<NSDictionary *> *)toolDefinitions {
    return @[
        @{
            @"name": @"handle_system_alert",
            @"description": @"Inspect, accept, dismiss, or tap a specific button on an active iOS system alert, TCC prompt, SpringBoard dialog, StoreKit sheet, or AuthKit prompt (runtime + AX + Vision OCR fallback).",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"action": @{
                        @"type": @"string",
                        @"enum": @[@"inspect", @"accept", @"dismiss", @"tap_button"],
                        @"description": @"Action to perform on the visible alert."
                    },
                    @"button_text": @{
                        @"type": @"string",
                        @"description": @"Button title to tap when action='tap_button' (case-insensitive exact or substring match)."
                    },
                    @"prefer_allow_while_using": @{
                        @"type": @"boolean",
                        @"description": @"Prefer 'Allow While Using App' over 'Allow Once' / 'Always Allow' on location prompts (default true)."
                    }
                },
                @"required": @[@"action"]
            },
            @"annotations": @{
                @"title": @"Handle System Alert",
                @"readOnlyHint": @NO,
                @"destructiveHint": @NO,
                @"idempotentHint": @NO,
                @"openWorldHint": @NO
            }
        },
        @{
            @"name": @"auto_dismiss_popups",
            @"description": @"Enable or stop a bounded background SpringBoard watcher that automatically handles iOS popups/alerts under a permissive, privacy, or custom rule policy and records popup_history.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"enabled": @{
                        @"type": @"boolean",
                        @"description": @"Enable or disable automatic alert dismissal."
                    },
                    @"policy": @{
                        @"type": @"string",
                        @"enum": @[@"permissive", @"privacy", @"custom"],
                        @"description": @"Rule preset ('permissive', 'privacy', or 'custom')."
                    },
                    @"custom_rules": @{
                        @"type": @"array",
                        @"description": @"Array of {match: string, tap: string} rules used when policy='custom' (also evaluated first in other policies).",
                        @"items": @{
                            @"type": @"object",
                            @"properties": @{
                                @"match": @{@"type": @"string"},
                                @"tap": @{@"type": @"string"}
                            },
                            @"required": @[@"match", @"tap"]
                        }
                    },
                    @"duration_sec": @{
                        @"type": @"number",
                        @"description": @"Auto-stop timeout in seconds (default 120, min 5, max 1800)."
                    },
                    @"return_history": @{
                        @"type": @"boolean",
                        @"description": @"Include popup_history ring buffer entries in the response (default true)."
                    }
                }
            },
            @"annotations": @{
                @"title": @"Auto-Dismiss Popups",
                @"readOnlyHint": @NO,
                @"destructiveHint": @NO,
                @"idempotentHint": @NO,
                @"openWorldHint": @NO
            }
        }
    ];
}

#pragma mark - History & Event Emission

- (void)recordHistoryEntry:(NSDictionary *)entry {
    if (!entry) return;
    [_stateLock lock];
    if (_historyRing.count >= MCP_ALERT_HISTORY_CAP) {
        [_historyRing removeObjectAtIndex:0];
    }
    [_historyRing addObject:entry];
    [_stateLock unlock];
}

- (NSArray<NSDictionary *> *)popupHistory {
    [_stateLock lock];
    NSArray<NSDictionary *> *copy = [_historyRing copy];
    [_stateLock unlock];
    return copy;
}

- (void)emitAlertEvent:(NSDictionary *)alertPayload actionTaken:(NSString * _Nullable)actionTaken {
    MCPAlertEventHandler sink = self.onAlertEvent;
    if (!sink || !alertPayload) return;
    NSMutableDictionary *ev = [NSMutableDictionary dictionaryWithDictionary:alertPayload];
    if (actionTaken.length) ev[@"action_taken"] = actionTaken;
    ev[@"ts"] = @([[NSDate date] timeIntervalSince1970]);
    [_stateLock lock];
    ev[@"seq"] = @(++_eventSeq);
    [_stateLock unlock];
    @try {
        sink(@"alert_appeared", ev);
    } @catch (NSException *ex) {
        [MCPLogger log:@"[MCPAlertWatcher] event sink exception: %@", ex.reason ?: ex.name];
    }
}

#pragma mark - SpringBoard Runtime Inspection (Main Thread Safe)

- (void)runOnMainSyncTimeout:(NSTimeInterval)timeoutSec block:(dispatch_block_t)block {
    if (!block) return;
    if ([NSThread isMainThread]) {
        block();
        return;
    }
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            block();
        }
        dispatch_semaphore_signal(sem);
    });
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(MAX(0.2, timeoutSec) * NSEC_PER_SEC)));
}

- (UIAlertController *)findTopAlertControllerInViewController:(UIViewController *)vc depth:(NSUInteger)depth {
    if (!vc || depth > 12) return nil;
    if ([vc isKindOfClass:[UIAlertController class]]) return (UIAlertController *)vc;
    if (vc.presentedViewController) {
        UIAlertController *found = [self findTopAlertControllerInViewController:vc.presentedViewController depth:depth + 1];
        if (found) return found;
    }
    for (UIViewController *child in vc.childViewControllers) {
        UIAlertController *found = [self findTopAlertControllerInViewController:child depth:depth + 1];
        if (found) return found;
    }
    return nil;
}

- (NSDictionary *)inspectSpringBoardRuntimeAlertWithController:(id * _Nullable)outAlertItem
                                               alertController:(UIAlertController * __autoreleasing _Nullable * _Nullable)outUIAlert {
    __block id foundItem = nil;
    __block UIAlertController *foundCtrl = nil;
    __block NSString *title = nil;
    __block NSString *message = nil;
    __block NSString *source = nil;
    __block NSString *itemClass = nil;
    __block NSMutableArray<NSDictionary *> *buttons = [NSMutableArray array];

    [self runOnMainSyncTimeout:1.0 block:^{
        @try {
            Class sbCtrlCls = objc_getClass("SBAlertItemsController");
            id sbCtrl = sbCtrlCls ? MCPAlertMsg0(sbCtrlCls, NSSelectorFromString(@"sharedInstance")) : nil;
            id visibleItem = sbCtrl ? MCPAlertMsg0(sbCtrl, NSSelectorFromString(@"visibleAlertItem")) : nil;
            if (visibleItem) {
                foundItem = visibleItem;
                itemClass = NSStringFromClass([visibleItem class]) ?: @"SBAlertItem";
                source = @"SBAlertItemsController";
                id ac = MCPAlertMsg0(visibleItem, NSSelectorFromString(@"alertController"));
                if ([ac isKindOfClass:[UIAlertController class]]) {
                    foundCtrl = (UIAlertController *)ac;
                } else {
                    id sheet = MCPAlertMsg0(visibleItem, NSSelectorFromString(@"alertSheet"));
                    if ([sheet respondsToSelector:@selector(title)]) {
                        id t = MCPAlertMsg0(sheet, @selector(title));
                        if ([t isKindOfClass:[NSString class]]) title = t;
                    }
                    if ([sheet respondsToSelector:@selector(message)]) {
                        id m = MCPAlertMsg0(sheet, @selector(message));
                        if ([m isKindOfClass:[NSString class]]) message = m;
                    }
                    id btnTitles = MCPAlertMsg0(sheet, NSSelectorFromString(@"buttons"));
                    if ([btnTitles isKindOfClass:[NSArray class]]) {
                        for (NSUInteger i = 0; i < ((NSArray *)btnTitles).count; i++) {
                            id b = ((NSArray *)btnTitles)[i];
                            NSString *bt = [b isKindOfClass:[NSString class]] ? b :
                                           ([b respondsToSelector:@selector(currentTitle)] ? MCPAlertMsg0(b, @selector(currentTitle)) : nil);
                            if ([bt isKindOfClass:[NSString class]] && bt.length) {
                                [buttons addObject:@{@"title": bt, @"style": @"default", @"index": @(i)}];
                            }
                        }
                    }
                }
            }

            if (!foundCtrl) {
                UIApplication *app = [UIApplication sharedApplication];
                NSArray<UIWindow *> *windows = nil;
                if ([app respondsToSelector:@selector(windows)]) {
                    windows = app.windows;
                }
                for (UIWindow *w in windows) {
                    if (w.hidden || w.alpha <= 0.01) continue;
                    UIAlertController *ac = [self findTopAlertControllerInViewController:w.rootViewController depth:0];
                    if (ac) {
                        foundCtrl = ac;
                        if (!source) source = @"UIAlertController";
                        break;
                    }
                }
            }

            if (foundCtrl) {
                if (foundCtrl.title.length) title = foundCtrl.title;
                if (foundCtrl.message.length) message = foundCtrl.message;
                [buttons removeAllObjects];
                NSArray<UIAlertAction *> *actions = foundCtrl.actions ?: @[];
                for (NSUInteger i = 0; i < actions.count; i++) {
                    UIAlertAction *act = actions[i];
                    NSString *styleName = @"default";
                    if (act.style == UIAlertActionStyleCancel) styleName = @"cancel";
                    else if (act.style == UIAlertActionStyleDestructive) styleName = @"destructive";
                    [buttons addObject:@{
                        @"title": act.title ?: @"",
                        @"style": styleName,
                        @"enabled": @(act.enabled),
                        @"index": @(i)
                    }];
                }
            }
        } @catch (NSException *ex) {
            [MCPLogger log:@"[MCPAlertWatcher] runtime inspect exception: %@", ex.reason ?: ex.name];
        }
    }];

    if (outAlertItem) *outAlertItem = foundItem;
    if (outUIAlert) *outUIAlert = foundCtrl;

    if (!foundItem && !foundCtrl) return nil;

    return @{
        @"present": @YES,
        @"source": source ?: @"runtime",
        @"bundle_id": @"com.apple.springboard",
        @"class": itemClass ?: NSStringFromClass([foundCtrl class]) ?: @"UIAlertController",
        @"title": title ?: @"",
        @"message": message ?: @"",
        @"buttons": buttons,
        @"has_secure_field": @(foundCtrl.textFields.count > 0 && foundCtrl.textFields.firstObject.secureTextEntry)
    };
}

- (NSDictionary *)inspectAXAndOCRAlertWithAllowOCR:(BOOL)allowOCR {
    AccessibilityManager *ax = [AccessibilityManager sharedInstance];
    NSDictionary *front = [ax frontmostApplicationInfo] ?: @{};
    NSString *frontBundle = [[front[@"bundleId"] isKindOfClass:[NSString class]] ? front[@"bundleId"] : @"" lowercaseString];

    __block NSDictionary *axPayload = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    [ax getCompactUIElementsWithMaxElements:180
                                visibleOnly:YES
                              clickableOnly:NO
                                 completion:^(NSDictionary *payload, __unused NSString *error) {
        axPayload = payload;
        dispatch_semaphore_signal(sem);
    }];
    long axRc = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(MCP_ALERT_AX_TIMEOUT_SEC * NSEC_PER_SEC)));

    NSArray *elements = (axRc == 0 && [axPayload[@"elements"] isKindOfClass:[NSArray class]]) ? axPayload[@"elements"] : @[];
    BOOL isOverlayHost = [MCPAlertSystemOverlayBundles() containsObject:frontBundle];
    BOOL hasAlertRole = NO;
    BOOL hasSecureField = NO;
    NSMutableArray<NSString *> *textLines = [NSMutableArray array];
    NSMutableArray<NSDictionary *> *buttons = [NSMutableArray array];

    NSArray<NSString *> *knownBtnWords = @[
        @"allow while using app", @"allow once", @"always allow", @"allow", @"don't allow", @"dont allow",
        @"ask app not to track", @"allow tracking", @"ok", @"cancel", @"not now", @"continue", @"trust",
        @"don't trust", @"install", @"get", @"redownload", @"confirm", @"buy", @"sign in", @"dismiss", @"close"
    ];

    for (NSDictionary *el in elements) {
        if (![el isKindOfClass:[NSDictionary class]]) continue;
        NSString *role = MCPAlertTrimLower(el[@"type"] ?: el[@"role"]);
        NSString *label = [el[@"text"] isKindOfClass:[NSString class]] ? el[@"text"] :
                          ([el[@"label"] isKindOfClass:[NSString class]] ? el[@"label"] : @"");
        NSString *trimLabel = MCPAlertTrimLower(label);
        if ([role containsString:@"alert"] || [role containsString:@"sheet"] || [role containsString:@"dialog"]) {
            hasAlertRole = YES;
        }
        if ([role containsString:@"securetextfield"]) {
            hasSecureField = YES;
        }
        if (label.length > 0 && label.length <= 220 && ![textLines containsObject:label]) {
            [textLines addObject:label];
        }
        BOOL isButton = [role containsString:@"button"] || [knownBtnWords containsObject:trimLabel];
        if (isButton && label.length > 0 && label.length <= 64) {
            CGPoint pt = CGPointZero;
            BOOL hasTap = MCPAlertExtractTapPoint(el, &pt);
            if (hasTap) {
                [buttons addObject:@{
                    @"title": label,
                    @"style": ([trimLabel isEqualToString:@"cancel"] || [trimLabel hasPrefix:@"don't"]) ? @"cancel" : @"default",
                    @"source": @"ax",
                    @"tap": @{@"x": @(pt.x), @"y": @(pt.y)}
                }];
            }
        }
    }

    BOOL axLooksLikeAlert = hasAlertRole || (buttons.count >= 1 && (isOverlayHost || hasSecureField));
    if (axLooksLikeAlert && (buttons.count > 0 || hasSecureField)) {
        NSString *title = textLines.count > 0 ? textLines[0] : @"";
        NSString *msg = textLines.count > 1 ? [[textLines subarrayWithRange:NSMakeRange(1, MIN((NSUInteger)4, textLines.count - 1))] componentsJoinedByString:@" | "] : @"";
        return @{
            @"present": @YES,
            @"source": @"accessibility",
            @"bundle_id": frontBundle.length ? frontBundle : @"unknown",
            @"title": title,
            @"message": msg,
            @"buttons": buttons,
            @"has_secure_field": @(hasSecureField)
        };
    }

    if (!allowOCR) return nil;

    // Vision OCR fallback for out-of-process StoreKit / TCC / AuthKit sheets
    NSString *ocrErr = nil;
    NSDictionary *ocr = [[OCRManager sharedInstance] recognizeTextWithLanguages:@[@"en-US"]
                                                                  minConfidence:0.35
                                                                         region:nil
                                                                           fast:YES
                                                                         engine:@"vision"
                                                                          error:&ocrErr];
    NSArray *texts = [ocr[@"texts"] isKindOfClass:[NSArray class]] ? ocr[@"texts"] : @[];
    if (!texts.count) return nil;

    BOOL hasPromptPhrase = NO;
    BOOL hasPasswordCue = NO;
    NSMutableArray<NSString *> *ocrLines = [NSMutableArray array];
    NSMutableArray<NSDictionary *> *ocrBtns = [NSMutableArray array];

    for (NSDictionary *item in texts) {
        if (![item isKindOfClass:[NSDictionary class]]) continue;
        NSString *raw = [item[@"text"] isKindOfClass:[NSString class]] ? item[@"text"] : @"";
        NSString *low = MCPAlertTrimLower(raw);
        if (!low.length) continue;
        if (ocrLines.count < 16) [ocrLines addObject:raw];
        if ([low containsString:@"would like to"] || [low containsString:@"allow"] ||
            [low containsString:@"ask app not to track"] || [low containsString:@"trust this computer"] ||
            [low containsString:@"enter the password"] || [low containsString:@"apple account"] ||
            [low containsString:@"apple id"] || [low containsString:@"app store"] ||
            [low containsString:@"sign in to"]) {
            hasPromptPhrase = YES;
        }
        if ([low containsString:@"password"] || [low containsString:@"enter the password"]) {
            hasPasswordCue = YES;
        }
        if ([knownBtnWords containsObject:low]) {
            CGPoint pt = CGPointZero;
            if (MCPAlertExtractTapPoint(item, &pt) && pt.y >= 160.0) {
                [ocrBtns addObject:@{
                    @"title": raw,
                    @"style": ([low isEqualToString:@"cancel"] || [low hasPrefix:@"don't"]) ? @"cancel" : @"default",
                    @"source": @"ocr",
                    @"tap": @{@"x": @(pt.x), @"y": @(pt.y)}
                }];
            }
        }
    }

    if (!hasPromptPhrase || (ocrBtns.count == 0 && !hasPasswordCue)) return nil;

    return @{
        @"present": @YES,
        @"source": @"vision_ocr",
        @"bundle_id": frontBundle.length ? frontBundle : @"unknown",
        @"title": ocrLines.count > 0 ? ocrLines[0] : @"",
        @"message": ocrLines.count > 1 ? [[ocrLines subarrayWithRange:NSMakeRange(1, MIN((NSUInteger)4, ocrLines.count - 1))] componentsJoinedByString:@" | "] : @"",
        @"buttons": ocrBtns,
        @"has_secure_field": @(hasPasswordCue)
    };
}

- (NSDictionary *)inspectActiveAlert {
    id sbItem = nil;
    UIAlertController *uiAlert = nil;
    NSDictionary *rt = [self inspectSpringBoardRuntimeAlertWithController:&sbItem alertController:&uiAlert];
    if (rt) return rt;
    NSDictionary *axOcr = [self inspectAXAndOCRAlertWithAllowOCR:YES];
    if (axOcr) return axOcr;
    return @{@"present": @NO, @"buttons": @[]};
}

- (BOOL)isStoreAuthSheetActive:(NSDictionary * _Nullable *)outDetail {
    if (outDetail) *outDetail = nil;
    NSDictionary *front = [[AccessibilityManager sharedInstance] frontmostApplicationInfo] ?: @{};
    NSString *bid = MCPAlertTrimLower(front[@"bundleId"]);
    BOOL bundleMatch = [MCPAlertStoreAuthBundles() containsObject:bid];
    if (!bundleMatch) return NO;

    NSDictionary *alert = [self inspectAXAndOCRAlertWithAllowOCR:NO];
    BOOL active = [alert[@"present"] boolValue] ||
                  [bid isEqualToString:@"com.apple.storekituiservice"] ||
                  [bid isEqualToString:@"com.apple.authkituiservice"] ||
                  [bid isEqualToString:@"com.apple.passbookuiservice"];
    if (active && outDetail) {
        *outDetail = alert ?: @{@"present": @YES, @"bundle_id": bid, @"source": @"frontmost_bundle"};
    }
    return active;
}

#pragma mark - Button Selection & Execution

- (NSDictionary *)chooseButtonFromAlert:(NSDictionary *)alert
                                 action:(NSString *)action
                             buttonText:(NSString *)buttonText
                                 policy:(NSString *)policy
                            customRules:(NSArray<NSDictionary *> *)customRules
                  preferAllowWhileUsing:(BOOL)preferAllowWhileUsing {
    NSArray<NSDictionary *> *buttons = [alert[@"buttons"] isKindOfClass:[NSArray class]] ? alert[@"buttons"] : @[];
    if (!buttons.count) return nil;

    NSString *combinedText = [[NSString stringWithFormat:@"%@ %@", alert[@"title"] ?: @"", alert[@"message"] ?: @""] lowercaseString];

    // 1. Explicit button_text match
    if ([action isEqualToString:@"tap_button"] && buttonText.length > 0) {
        NSString *want = MCPAlertTrimLower(buttonText);
        for (NSDictionary *b in buttons) {
            if ([MCPAlertTrimLower(b[@"title"]) isEqualToString:want]) return b;
        }
        for (NSDictionary *b in buttons) {
            if ([MCPAlertTrimLower(b[@"title"]) containsString:want]) return b;
        }
        return nil;
    }

    // 2. Custom rules (highest priority when matching alert text)
    if (customRules.count > 0) {
        for (NSDictionary *rule in customRules) {
            if (![rule isKindOfClass:[NSDictionary class]]) continue;
            NSString *match = MCPAlertTrimLower(rule[@"match"]);
            NSString *tap = MCPAlertTrimLower(rule[@"tap"]);
            if (!match.length || !tap.length) continue;
            if (![combinedText containsString:match]) continue;
            for (NSDictionary *b in buttons) {
                NSString *bt = MCPAlertTrimLower(b[@"title"]);
                if ([bt isEqualToString:tap] || [bt containsString:tap]) return b;
            }
        }
        if ([policy isEqualToString:@"custom"]) return nil;
    }

    // 3. Policy preference list
    NSArray<NSString *> *preferred = nil;
    if ([action isEqualToString:@"dismiss"] || [policy isEqualToString:@"privacy"]) {
        preferred = @[
            @"ask app not to track", @"don't allow", @"dont allow", @"not now",
            @"cancel", @"no thanks", @"maybe later", @"dismiss", @"close", @"don't trust", @"no"
        ];
    } else {
        if (preferAllowWhileUsing) {
            preferred = @[
                @"allow while using app", @"allow while using", @"allow", @"always allow",
                @"allow once", @"ok", @"continue", @"trust", @"install", @"get",
                @"redownload", @"confirm", @"open", @"enable", @"turn on", @"yes"
            ];
        } else {
            preferred = @[
                @"always allow", @"allow", @"allow while using app", @"allow once",
                @"ok", @"continue", @"trust", @"install", @"get",
                @"redownload", @"confirm", @"open", @"enable", @"turn on", @"yes"
            ];
        }
    }

    for (NSString *cand in preferred) {
        for (NSDictionary *b in buttons) {
            NSString *title = MCPAlertTrimLower(b[@"title"]);
            if (MCPAlertHasDestructiveLabel(title) && ![action isEqualToString:@"tap_button"]) continue;
            if ([title isEqualToString:cand]) return b;
        }
    }
    for (NSString *cand in preferred) {
        for (NSDictionary *b in buttons) {
            NSString *title = MCPAlertTrimLower(b[@"title"]);
            if (MCPAlertHasDestructiveLabel(title) && ![action isEqualToString:@"tap_button"]) continue;
            if ([title containsString:cand]) return b;
        }
    }
    return nil;
}

- (BOOL)invokeRuntimeButton:(NSDictionary *)chosen
                  alertItem:(id)sbItem
            alertController:(UIAlertController *)uiAlert
                     action:(NSString *)action
                      error:(NSString **)error {
    __block BOOL invoked = NO;
    __block NSString *blockErr = nil;
    [self runOnMainSyncTimeout:1.5 block:^{
        @try {
            if (uiAlert && chosen) {
                NSInteger idx = [chosen[@"index"] respondsToSelector:@selector(integerValue)] ? [chosen[@"index"] integerValue] : -1;
                NSArray<UIAlertAction *> *actions = uiAlert.actions ?: @[];
                if (idx >= 0 && (NSUInteger)idx < actions.count) {
                    UIAlertAction *targetAct = actions[(NSUInteger)idx];
                    SEL trigSel = NSSelectorFromString(@"_triggerAction:");
                    if ([uiAlert respondsToSelector:trigSel]) {
                        ((void (*)(id, SEL, id))objc_msgSend)(uiAlert, trigSel, targetAct);
                        invoked = YES;
                    } else {
                        Ivar hIvar = class_getInstanceVariable([targetAct class], "_handler");
                        Class blockCls = NSClassFromString(@"NSBlock");
                        if (hIvar && blockCls) {
                            id raw = object_getIvar(targetAct, hIvar);
                            if (raw && [raw isKindOfClass:blockCls]) {
                                void (^handler)(UIAlertAction *) = (void (^)(UIAlertAction *))raw;
                                handler(targetAct);
                                invoked = YES;
                            }
                        }
                        if (invoked || [action isEqualToString:@"dismiss"]) {
                            [uiAlert dismissViewControllerAnimated:NO completion:nil];
                        }
                    }
                }
            }
            if (!invoked && sbItem && [action isEqualToString:@"dismiss"]) {
                SEL deactSel = NSSelectorFromString(@"deactivate");
                SEL dismissSel = NSSelectorFromString(@"dismiss:");
                if ([sbItem respondsToSelector:deactSel]) {
                    MCPAlertMsgVoid0(sbItem, deactSel);
                    invoked = YES;
                } else if ([sbItem respondsToSelector:dismissSel]) {
                    ((void (*)(id, SEL, int))objc_msgSend)(sbItem, dismissSel, 0);
                    invoked = YES;
                }
            }
            if (invoked && sbItem) {
                SEL deact = NSSelectorFromString(@"deactivate");
                if ([sbItem respondsToSelector:deact]) {
                    MCPAlertMsgVoid0(sbItem, deact);
                }
            }
        } @catch (NSException *ex) {
            blockErr = ex.reason ?: ex.name;
        }
    }];
    if (blockErr && error) *error = blockErr;
    return invoked;
}

- (BOOL)tapAlertButton:(NSDictionary *)chosen error:(NSString **)error {
    CGPoint pt = CGPointZero;
    if (!MCPAlertExtractTapPoint(chosen, &pt)) {
        if (error) *error = @"Chosen button has no tap coordinates";
        return NO;
    }
    __block BOOL tapped = NO;
    __block NSString *tapErr = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    [[IOSMCPHIDManager sharedInstance] tapAtPoint:pt completion:^(BOOL success, NSString *err) {
        tapped = success;
        tapErr = err;
        dispatch_semaphore_signal(sem);
    }];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.5 * NSEC_PER_SEC)));
    if (!tapped && error) *error = tapErr ?: @"HID tap timed out";
    return tapped;
}

#pragma mark - Public Tool Handlers

- (NSDictionary *)handleSystemAlertWithArgs:(NSDictionary *)args error:(NSString **)error {
    if (error) *error = nil;
    NSString *action = MCPAlertTrimLower(args[@"action"]);
    if (!action.length) action = @"inspect";
    NSString *buttonText = [args[@"button_text"] isKindOfClass:[NSString class]] ? args[@"button_text"] : nil;
    BOOL preferWhileUsing = (args[@"prefer_allow_while_using"] == nil) ? YES : [args[@"prefer_allow_while_using"] boolValue];

    if (![@[@"inspect", @"accept", @"dismiss", @"tap_button"] containsObject:action]) {
        if (error) *error = [NSString stringWithFormat:@"Invalid handle_system_alert action '%@'", action];
        return nil;
    }
    if ([action isEqualToString:@"tap_button"] && !buttonText.length) {
        if (error) *error = @"button_text is required when action='tap_button'";
        return nil;
    }

    id sbItem = nil;
    UIAlertController *uiAlert = nil;
    NSDictionary *alert = [self inspectSpringBoardRuntimeAlertWithController:&sbItem alertController:&uiAlert];
    BOOL isRuntime = (alert != nil);
    if (!alert) {
        alert = [self inspectAXAndOCRAlertWithAllowOCR:YES];
    }
    if (!alert || ![alert[@"present"] boolValue]) {
        return @{@"ok": @YES, @"present": @NO, @"action": action, @"handled": @NO, @"buttons": @[]};
    }

    if ([action isEqualToString:@"inspect"]) {
        [self emitAlertEvent:alert actionTaken:@"inspected"];
        return @{@"ok": @YES, @"present": @YES, @"action": @"inspect", @"handled": @NO, @"alert": alert};
    }

    NSDictionary *chosen = [self chooseButtonFromAlert:alert
                                                action:action
                                            buttonText:buttonText
                                                policy:([action isEqualToString:@"dismiss"] ? @"privacy" : @"permissive")
                                           customRules:@[]
                                 preferAllowWhileUsing:preferWhileUsing];

    if (!chosen && !(isRuntime && [action isEqualToString:@"dismiss"])) {
        return @{
            @"ok": @YES,
            @"present": @YES,
            @"action": action,
            @"handled": @NO,
            @"reason": @"no_matching_button",
            @"alert": alert
        };
    }

    NSString *actErr = nil;
    BOOL handled = NO;
    if (isRuntime) {
        handled = [self invokeRuntimeButton:chosen alertItem:sbItem alertController:uiAlert action:action error:&actErr];
    }
    if (!handled && chosen) {
        handled = [self tapAlertButton:chosen error:&actErr];
    }

    NSDictionary *hist = @{
        @"ts": @([[NSDate date] timeIntervalSince1970]),
        @"source": alert[@"source"] ?: @"unknown",
        @"bundle_id": alert[@"bundle_id"] ?: @"",
        @"title": alert[@"title"] ?: @"",
        @"action": action,
        @"button": chosen[@"title"] ?: @"deactivate",
        @"handled": @(handled),
        @"auto": @NO
    };
    [self recordHistoryEntry:hist];
    [self emitAlertEvent:alert actionTaken:(handled ? (chosen[@"title"] ?: action) : @"failed")];

    NSMutableDictionary *resp = [NSMutableDictionary dictionary];
    resp[@"ok"] = @YES;
    resp[@"present"] = @YES;
    resp[@"action"] = action;
    resp[@"handled"] = @(handled);
    resp[@"button"] = chosen[@"title"] ?: @"";
    resp[@"alert"] = alert;
    if (actErr.length && !handled) resp[@"error"] = actErr;
    return resp;
}

- (void)watcherTick {
    NSTimeInterval nowUptime = [NSProcessInfo processInfo].systemUptime;
    [_stateLock lock];
    BOOL enabled = _autoDismissEnabled;
    NSTimeInterval deadline = _stopDeadlineUptime;
    NSString *policy = [_activePolicy copy];
    NSArray<NSDictionary *> *rules = [_customRules copy];
    BOOL preferWhileUsing = _preferAllowWhileUsing;
    NSTimeInterval lastAct = _lastActionUptime;
    [_stateLock unlock];

    if (!enabled) return;
    if (deadline > 0.0 && nowUptime >= deadline) {
        [self stopAutoDismiss];
        return;
    }
    if (nowUptime - lastAct < 1.2) return;

    id sbItem = nil;
    UIAlertController *uiAlert = nil;
    NSDictionary *alert = [self inspectSpringBoardRuntimeAlertWithController:&sbItem alertController:&uiAlert];
    BOOL isRuntime = (alert != nil);
    if (!alert) {
        alert = [self inspectAXAndOCRAlertWithAllowOCR:NO];
    }
    if (!alert || ![alert[@"present"] boolValue]) return;

    NSString *sig = [NSString stringWithFormat:@"%@|%@|%@",
                     alert[@"bundle_id"] ?: @"",
                     alert[@"title"] ?: @"",
                     alert[@"message"] ?: @""];
    [_stateLock lock];
    BOOL isNewAlert = ![sig isEqualToString:_lastEmittedSignature];
    if (isNewAlert) _lastEmittedSignature = sig;
    [_stateLock unlock];

    // Never auto-submit password sheets from the generic popup watcher
    if ([alert[@"has_secure_field"] boolValue]) {
        if (isNewAlert) {
            [self emitAlertEvent:alert actionTaken:@"skipped_password_prompt"];
        }
        return;
    }

    NSString *actionKind = [policy isEqualToString:@"privacy"] ? @"dismiss" : @"accept";
    NSDictionary *chosen = [self chooseButtonFromAlert:alert
                                                action:actionKind
                                            buttonText:nil
                                                policy:policy
                                           customRules:rules
                                 preferAllowWhileUsing:preferWhileUsing];
    if (!chosen) {
        if (isNewAlert) {
            [self emitAlertEvent:alert actionTaken:@"unmatched"];
        }
        return;
    }

    NSString *actErr = nil;
    BOOL handled = isRuntime
        ? [self invokeRuntimeButton:chosen alertItem:sbItem alertController:uiAlert action:actionKind error:&actErr]
        : NO;
    if (!handled) {
        handled = [self tapAlertButton:chosen error:&actErr];
    }

    [_stateLock lock];
    _lastActionUptime = [NSProcessInfo processInfo].systemUptime;
    [_stateLock unlock];

    [self recordHistoryEntry:@{
        @"ts": @([[NSDate date] timeIntervalSince1970]),
        @"source": alert[@"source"] ?: @"unknown",
        @"bundle_id": alert[@"bundle_id"] ?: @"",
        @"title": alert[@"title"] ?: @"",
        @"policy": policy ?: @"permissive",
        @"button": chosen[@"title"] ?: @"",
        @"handled": @(handled),
        @"auto": @YES
    }];
    [self emitAlertEvent:alert actionTaken:(handled ? (chosen[@"title"] ?: @"tapped") : @"failed")];
}

- (void)stopAutoDismiss {
    [_stateLock lock];
    _autoDismissEnabled = NO;
    dispatch_source_t timer = _watcherTimer;
    _watcherTimer = nil;
    _stopDeadlineUptime = 0.0;
    [_stateLock unlock];
    if (timer) {
        dispatch_source_cancel(timer);
    }
}

- (NSDictionary *)autoDismissPopupsWithArgs:(NSDictionary *)args error:(NSString **)error {
    if (error) *error = nil;
    BOOL returnHistory = (args[@"return_history"] == nil) ? YES : [args[@"return_history"] boolValue];

    if (args[@"enabled"] != nil && ![args[@"enabled"] boolValue]) {
        [self stopAutoDismiss];
        NSMutableDictionary *resp = [NSMutableDictionary dictionary];
        resp[@"ok"] = @YES;
        resp[@"enabled"] = @NO;
        resp[@"policy"] = self.activePolicy ?: @"permissive";
        if (returnHistory) resp[@"popup_history"] = [self popupHistory];
        return resp;
    }

    NSString *policy = MCPAlertTrimLower(args[@"policy"]);
    if (!policy.length) policy = @"permissive";
    if (![@[@"permissive", @"privacy", @"custom"] containsObject:policy]) {
        if (error) *error = [NSString stringWithFormat:@"Invalid policy '%@' (use permissive, privacy, or custom)", policy];
        return nil;
    }

    NSArray *rawRules = [args[@"custom_rules"] isKindOfClass:[NSArray class]] ? args[@"custom_rules"] : @[];
    NSMutableArray<NSDictionary *> *cleanRules = [NSMutableArray array];
    for (id item in rawRules) {
        if (![item isKindOfClass:[NSDictionary class]]) continue;
        NSString *m = [item[@"match"] isKindOfClass:[NSString class]] ? item[@"match"] : @"";
        NSString *t = [item[@"tap"] isKindOfClass:[NSString class]] ? item[@"tap"] : @"";
        if (m.length && t.length) [cleanRules addObject:@{@"match": m, @"tap": t}];
    }

    double durationSec = [args[@"duration_sec"] respondsToSelector:@selector(doubleValue)]
        ? [args[@"duration_sec"] doubleValue] : MCP_ALERT_DEFAULT_DURATION;
    if (!isfinite(durationSec)) durationSec = MCP_ALERT_DEFAULT_DURATION;
    if (durationSec < MCP_ALERT_MIN_DURATION) durationSec = MCP_ALERT_MIN_DURATION;
    if (durationSec > MCP_ALERT_MAX_DURATION) durationSec = MCP_ALERT_MAX_DURATION;

    BOOL preferWhileUsing = (args[@"prefer_allow_while_using"] == nil) ? YES : [args[@"prefer_allow_while_using"] boolValue];

    dispatch_source_t oldTimer = nil;
    [_stateLock lock];
    _activePolicy = policy;
    _customRules = [cleanRules copy];
    _preferAllowWhileUsing = preferWhileUsing;
    _stopDeadlineUptime = [NSProcessInfo processInfo].systemUptime + durationSec;
    _lastEmittedSignature = nil;
    _autoDismissEnabled = YES;
    oldTimer = _watcherTimer;
    _watcherTimer = nil;

    dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, _watcherQueue);
    _watcherTimer = timer;
    [_stateLock unlock];

    if (oldTimer) dispatch_source_cancel(oldTimer);
    if (timer) {
        __weak typeof(self) weakSelf = self;
        dispatch_source_set_timer(timer,
                                  dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.4 * NSEC_PER_SEC)),
                                  (uint64_t)(MCP_ALERT_POLL_INTERVAL * NSEC_PER_SEC),
                                  (uint64_t)(200 * NSEC_PER_MSEC));
        dispatch_source_set_event_handler(timer, ^{
            @autoreleasepool {
                [weakSelf watcherTick];
            }
        });
        dispatch_resume(timer);
    }

    NSMutableDictionary *resp = [NSMutableDictionary dictionary];
    resp[@"ok"] = @YES;
    resp[@"enabled"] = @YES;
    resp[@"policy"] = policy;
    resp[@"custom_rule_count"] = @(cleanRules.count);
    resp[@"duration_sec"] = @(durationSec);
    if (returnHistory) resp[@"popup_history"] = [self popupHistory];
    return resp;
}

@end
