#import "MCPActionEngine.h"
#import "MCPObserveEngine.h"
#import "MCPGeometry.h"
#import "MCPAlertWatcher.h"
#import "../MCPTime.h"
#import "../../HIDManager.h"
#import "../../TextInputManager.h"
#import "../../AppManager.h"
#import "../../ScreenManager.h"
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const NSUInteger kMCPActionMaxBatchSteps = 50;
static const uint32_t kMCPActionDefaultBatchMs = 30000;
static const uint32_t kMCPActionMaxBatchMs = 60000;
static const uint32_t kMCPActionDefaultWaitMs = 8000;
static const uint32_t kMCPActionMinWaitMs = 200;
static const uint32_t kMCPActionMaxWaitMs = 60000;
static const uint32_t kMCPActionDefaultIntervalMs = 250;
static const uint32_t kMCPActionMinIntervalMs = 100;
static const uint32_t kMCPActionMaxIntervalMs = 2000;
static const uint32_t kMCPActionHIDTimeoutMs = 5000;
static const uint32_t kMCPActionTextTimeoutMs = 8000;

/// Thread-safe completion box preventing __block races after semaphore timeout.
@interface MCPActionResultBox : NSObject
@property (nonatomic, strong, readonly) dispatch_semaphore_t semaphore;
@property (nonatomic, assign) BOOL success;
@property (nonatomic, copy, nullable) NSString *errorMessage;
@end

@implementation MCPActionResultBox
- (instancetype)init {
    self = [super init];
    if (self) {
        _semaphore = dispatch_semaphore_create(0);
    }
    return self;
}
@end

static BOOL MCPActionAwaitBox(MCPActionResultBox *box, uint32_t timeoutMs, NSString * _Nullable *outError) {
    uint64_t deadline = MCPAfterMS(timeoutMs);
    if (dispatch_semaphore_wait(box.semaphore, MCPDispatchDeadline(deadline)) != 0) {
        if (outError) *outError = [NSString stringWithFormat:@"Action timed out after %ums", timeoutMs];
        return NO;
    }
    BOOL ok = NO;
    NSString *err = nil;
    @synchronized (box) {
        ok = box.success;
        err = box.errorMessage;
    }
    if (outError) *outError = err;
    return ok;
}

static BOOL MCPActionBoolArg(id raw, BOOL fallback) {
    if (!raw || raw == NSNull.null) return fallback;
    if ([raw respondsToSelector:@selector(boolValue)]) return [raw boolValue];
    return fallback;
}

static NSInteger MCPActionClampInt(id raw, NSInteger fallback, NSInteger minVal, NSInteger maxVal) {
    if (![raw respondsToSelector:@selector(integerValue)]) return fallback;
    NSInteger v = [raw integerValue];
    if (v < minVal) return minVal;
    if (v > maxVal) return maxVal;
    return v;
}

static double MCPActionClampDouble(id raw, double fallback, double minVal, double maxVal) {
    if (![raw respondsToSelector:@selector(doubleValue)]) return fallback;
    double v = [raw doubleValue];
    if (!isfinite(v)) return fallback;
    if (v < minVal) return minVal;
    if (v > maxVal) return maxVal;
    return v;
}

static NSString *MCPActionCleanString(id value) {
    if (![value isKindOfClass:[NSString class]]) return @"";
    return [(NSString *)value stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
}

static BOOL MCPActionExtractPoint(NSDictionary *dict, CGPoint *outPoint) {
    if (![dict isKindOfClass:[NSDictionary class]] || !outPoint) return NO;
    id xObj = dict[@"x"];
    id yObj = dict[@"y"];
    if (![xObj respondsToSelector:@selector(doubleValue)] ||
        ![yObj respondsToSelector:@selector(doubleValue)]) {
        return NO;
    }
    double x = [xObj doubleValue];
    double y = [yObj doubleValue];
    if (!isfinite(x) || !isfinite(y)) return NO;
    *outPoint = CGPointMake((CGFloat)x, (CGFloat)y);
    return YES;
}

static BOOL MCPActionExtractTargetTapPoint(NSDictionary *target, CGPoint *outPoint) {
    if (![target isKindOfClass:[NSDictionary class]] || !outPoint) return NO;
    if (MCPActionExtractPoint(target[@"tap"], outPoint)) return YES;
    NSDictionary *f = [target[@"frame"] isKindOfClass:[NSDictionary class]] ? target[@"frame"] : nil;
    if (f &&
        [f[@"x"] respondsToSelector:@selector(doubleValue)] &&
        [f[@"y"] respondsToSelector:@selector(doubleValue)] &&
        [f[@"width"] respondsToSelector:@selector(doubleValue)] &&
        [f[@"height"] respondsToSelector:@selector(doubleValue)]) {
        double w = [f[@"width"] doubleValue];
        double h = [f[@"height"] doubleValue];
        if (isfinite(w) && isfinite(h) && w > 0 && h > 0) {
            *outPoint = CGPointMake((CGFloat)([f[@"x"] doubleValue] + w * 0.5),
                                    (CGFloat)([f[@"y"] doubleValue] + h * 0.5));
            return YES;
        }
    }
    return NO;
}

static void MCPActionSleepBoundedNS(uint64_t sleepNS, uint64_t deadline) {
    uint64_t rem = MCPRemainingNS(MCPNow(), deadline);
    uint64_t actual = MIN(sleepNS, rem);
    if (actual > 0) {
        usleep((useconds_t)(actual / 1000ULL));
    }
}

static double MCPActionLevenshteinSimilarity(NSString *a, NSString *b) {
    NSUInteger la = a.length;
    NSUInteger lb = b.length;
    if (la == 0 && lb == 0) return 1.0;
    if (la == 0 || lb == 0) return 0.0;
    if (la > 128 || lb > 128) {
        return [b containsString:a] || [a containsString:b] ? 0.6 : 0.0;
    }

    NSUInteger *prev = (NSUInteger *)calloc(lb + 1, sizeof(NSUInteger));
    NSUInteger *curr = (NSUInteger *)calloc(lb + 1, sizeof(NSUInteger));
    if (!prev || !curr) {
        free(prev);
        free(curr);
        return 0.0;
    }

    for (NSUInteger j = 0; j <= lb; j++) prev[j] = j;
    for (NSUInteger i = 1; i <= la; i++) {
        curr[0] = i;
        unichar ca = [a characterAtIndex:i - 1];
        for (NSUInteger j = 1; j <= lb; j++) {
            unichar cb = [b characterAtIndex:j - 1];
            NSUInteger cost = (ca == cb) ? 0 : 1;
            NSUInteger del = prev[j] + 1;
            NSUInteger ins = curr[j - 1] + 1;
            NSUInteger sub = prev[j - 1] + cost;
            NSUInteger m = MIN(del, MIN(ins, sub));
            curr[j] = m;
        }
        NSUInteger *tmp = prev;
        prev = curr;
        curr = tmp;
    }
    NSUInteger dist = prev[lb];
    free(prev);
    free(curr);
    NSUInteger maxLen = MAX(la, lb);
    return 1.0 - ((double)dist / (double)maxLen);
}

static double MCPActionScoreCandidate(NSString *needle, NSString *candidate, NSString *matchMode) {
    if (!needle.length || !candidate.length) return 0.0;
    NSString *n = needle.lowercaseString;
    NSString *c = candidate.lowercaseString;

    if ([matchMode isEqualToString:@"exact"]) {
        return [c isEqualToString:n] ? 1.0 : 0.0;
    }
    if ([matchMode isEqualToString:@"contains"]) {
        if ([c isEqualToString:n]) return 1.0;
        return [c containsString:n] ? (0.72 + 0.18 * ((double)n.length / (double)MAX(c.length, 1U))) : 0.0;
    }
    // Fuzzy mode: exact > prefix > substring > token/edit similarity.
    if ([c isEqualToString:n]) return 1.0;
    if ([c hasPrefix:n]) return 0.92;
    if ([c containsString:n]) return 0.80 + 0.10 * ((double)n.length / (double)MAX(c.length, 1U));
    if ([n containsString:c] && c.length >= 3) return 0.65;
    double sim = MCPActionLevenshteinSimilarity(n, c);
    return sim >= 0.52 ? sim * 0.78 : 0.0;
}

static NSArray<NSString *> *MCPActionTargetStrings(NSDictionary *target) {
    NSMutableArray<NSString *> *list = [NSMutableArray array];
    for (NSString *k in @[@"text", @"label", @"ocr_text", @"value", @"accessibility_id"]) {
        NSString *s = MCPActionCleanString(target[k]);
        if (s.length > 0 && ![list containsObject:s]) [list addObject:s];
    }
    NSArray *aliases = [target[@"aliases"] isKindOfClass:[NSArray class]] ? target[@"aliases"] : nil;
    for (id a in aliases) {
        NSString *s = MCPActionCleanString(a);
        if (s.length > 0 && ![list containsObject:s]) [list addObject:s];
    }
    return list;
}

static BOOL MCPActionSourceAllowed(NSDictionary *target, NSString *sourcePriority) {
    NSString *src = [target[@"source"] isKindOfClass:[NSString class]] ? target[@"source"] : @"";
    if ([sourcePriority isEqualToString:@"ocr_only"]) {
        return [src containsString:@"ocr"];
    }
    if ([sourcePriority isEqualToString:@"ax_only"]) {
        return [src containsString:@"ax"];
    }
    return YES;
}

static NSDictionary *MCPActionMatchTarget(NSArray<NSDictionary *> *targets,
                                          NSString *accessibilityId,
                                          NSString *queryText,
                                          NSString *roleFilter,
                                          NSString *matchMode,
                                          NSString *sourcePriority,
                                          NSInteger matchIndex) {
    NSMutableArray<NSDictionary *> *scored = [NSMutableArray array];
    NSString *roleLower = roleFilter.lowercaseString;
    NSString *accLower = accessibilityId.lowercaseString;

    for (NSDictionary *t in targets) {
        if (![t isKindOfClass:[NSDictionary class]]) continue;
        if (!MCPActionSourceAllowed(t, sourcePriority)) continue;
        if (roleLower.length > 0) {
            NSString *tRole = MCPActionCleanString(t[@"role"]).lowercaseString;
            if (![tRole isEqualToString:roleLower] && ![tRole containsString:roleLower]) continue;
        }

        double bestScore = 0.0;
        if (accLower.length > 0) {
            NSString *tAcc = MCPActionCleanString(t[@"accessibility_id"]).lowercaseString;
            if (tAcc.length > 0 && [tAcc isEqualToString:accLower]) {
                bestScore = 1.05;
            } else if (tAcc.length > 0 && ![matchMode isEqualToString:@"exact"] && [tAcc containsString:accLower]) {
                bestScore = 0.88;
            } else if (!queryText.length) {
                continue;
            }
        }

        if (queryText.length > 0) {
            for (NSString *cand in MCPActionTargetStrings(t)) {
                double s = MCPActionScoreCandidate(queryText, cand, matchMode);
                if (s > bestScore) bestScore = s;
            }
        }

        if (bestScore <= 0.0) continue;

        // Slight tie-breaker favoring AX/fused sources when ax_then_ocr is active.
        NSString *src = t[@"source"] ?: @"";
        if ([sourcePriority isEqualToString:@"ax_then_ocr"] && [src containsString:@"ax"]) {
            bestScore += 0.02;
        }
        [scored addObject:@{@"score": @(bestScore), @"target": t}];
    }

    if (scored.count == 0) return nil;
    [scored sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        double sa = [a[@"score"] doubleValue];
        double sb = [b[@"score"] doubleValue];
        if (sa > sb) return NSOrderedAscending;
        if (sa < sb) return NSOrderedDescending;
        NSInteger ida = [a[@"target"][@"id"] integerValue];
        NSInteger idb = [b[@"target"][@"id"] integerValue];
        return ida < idb ? NSOrderedAscending : (ida > idb ? NSOrderedDescending : NSOrderedSame);
    }];

    NSInteger idx = MAX(0, matchIndex);
    if ((NSUInteger)idx >= scored.count) return nil;
    NSMutableDictionary *chosen = [scored[(NSUInteger)idx][@"target"] mutableCopy];
    chosen[@"match_score"] = @(round([scored[(NSUInteger)idx][@"score"] doubleValue] * 1000.0) / 1000.0);
    return [chosen copy];
}

static BOOL MCPActionHexToUInt64(NSString *hex, uint64_t *outVal) {
    if (![hex isKindOfClass:[NSString class]] || hex.length == 0 || hex.length > 16 || !outVal) return NO;
    NSCharacterSet *invalid = [NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdefABCDEF"].invertedSet;
    if ([hex rangeOfCharacterFromSet:invalid].location != NSNotFound) return NO;
    char *end = NULL;
    unsigned long long v = strtoull(hex.UTF8String, &end, 16);
    if (end == NULL || *end != '\0') return NO;
    *outVal = (uint64_t)v;
    return YES;
}

@implementation MCPActionEngine

+ (instancetype)sharedInstance {
    static MCPActionEngine *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[MCPActionEngine alloc] init];
    });
    return instance;
}

+ (NSArray<NSDictionary *> *)toolDefinitions {
    return @[
        @{
            @"name": @"tap_target",
            @"description": @"Tap a UI target in 1 turn by cached Set-of-Marks target_id/snapshot_id (<5ms lookup) or by accessibility_id/label/text with automatic AX->OCR fallback, optional auto-wake, alert dismissal, dHash change verification, and post-tap observe_screen.",
            @"annotations": @{
                @"title": @"Tap Target (SoM / AX / OCR)",
                @"readOnlyHint": @NO,
                @"destructiveHint": @NO,
                @"idempotentHint": @NO,
                @"openWorldHint": @NO
            },
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"target_id": @{@"type": @"integer", @"minimum": @1},
                    @"snapshot_id": @{@"type": @"string"},
                    @"text": @{@"type": @"string"},
                    @"label": @{@"type": @"string"},
                    @"accessibility_id": @{@"type": @"string"},
                    @"role": @{@"type": @"string"},
                    @"match": @{@"type": @"string", @"enum": @[@"fuzzy", @"contains", @"exact"], @"default": @"fuzzy"},
                    @"index": @{@"type": @"integer", @"minimum": @0, @"default": @0},
                    @"source_priority": @{@"type": @"string", @"enum": @[@"ax_then_ocr", @"ocr_only", @"ax_only"], @"default": @"ax_then_ocr"},
                    @"auto_wake": @{@"type": @"boolean", @"default": @YES},
                    @"dismiss_alerts": @{@"type": @"boolean", @"default": @NO},
                    @"observe_after": @{@"type": @"boolean", @"default": @NO},
                    @"verify_change_ms": @{@"type": @"integer", @"minimum": @0, @"maximum": @10000, @"default": @0}
                }
            }
        },
        @{
            @"name": @"fill_target",
            @"description": @"Atomically focus an input target via tap_target, wait 150ms, optionally clear existing text, enter text via input_text (with type_text fallback), optionally submit (enter/search/done), and optionally attach final_observation.",
            @"annotations": @{
                @"title": @"Fill Target Input",
                @"readOnlyHint": @NO,
                @"destructiveHint": @NO,
                @"idempotentHint": @NO,
                @"openWorldHint": @NO
            },
            @"inputSchema": @{
                @"type": @"object",
                @"required": @[@"text"],
                @"properties": @{
                    @"target_id": @{@"type": @"integer", @"minimum": @1},
                    @"snapshot_id": @{@"type": @"string"},
                    @"text_match": @{@"type": @"string"},
                    @"accessibility_id": @{@"type": @"string"},
                    @"text": @{@"type": @"string"},
                    @"clear_first": @{@"type": @"boolean", @"default": @NO},
                    @"submit": @{@"type": @"string", @"enum": @[@"none", @"enter", @"search", @"done"], @"default": @"none"},
                    @"use_fallback_typer": @{@"type": @"boolean", @"default": @YES},
                    @"observe_after": @{@"type": @"boolean", @"default": @NO}
                }
            }
        },
        @{
            @"name": @"batch_actions",
            @"description": @"Execute up to 50 UI automation steps locally in 1 RPC under a monotonic wall-clock cap (max 60000ms). Supports tap, tap_target, fill_target, swipe, type, key, wait, wait_condition, assert_text, dismiss_alert, launch, open_url, pause, inline auto_dismiss_popups, and optional final_observation.",
            @"annotations": @{
                @"title": @"Batch Actions Macro",
                @"readOnlyHint": @NO,
                @"destructiveHint": @NO,
                @"idempotentHint": @NO,
                @"openWorldHint": @NO
            },
            @"inputSchema": @{
                @"type": @"object",
                @"required": @[@"steps"],
                @"properties": @{
                    @"steps": @{
                        @"type": @"array",
                        @"minItems": @1,
                        @"maxItems": @50,
                        @"items": @{
                            @"type": @"object",
                            @"required": @[@"op"],
                            @"properties": @{
                                @"op": @{
                                    @"type": @"string",
                                    @"enum": @[@"tap", @"tap_target", @"fill_target", @"swipe", @"type", @"key", @"wait", @"wait_condition", @"assert_text", @"dismiss_alert", @"launch", @"open_url", @"pause"]
                                }
                            }
                        }
                    },
                    @"stop_on_error": @{@"type": @"boolean", @"default": @YES},
                    @"auto_dismiss_popups": @{@"type": @"boolean", @"default": @NO},
                    @"max_total_ms": @{@"type": @"integer", @"minimum": @500, @"maximum": @60000, @"default": @30000},
                    @"observe_after": @{@"type": @"boolean", @"default": @YES}
                }
            }
        },
        @{
            @"name": @"wait_for_condition",
            @"description": @"Wait server-side using a monotonic polling loop for text/element appearance or disappearance, frontmost app, screen_change/screen_stable (via 64-bit dHash diff), or alert appearance.",
            @"annotations": @{
                @"title": @"Wait For Screen Condition",
                @"readOnlyHint": @YES,
                @"destructiveHint": @NO,
                @"idempotentHint": @YES,
                @"openWorldHint": @NO
            },
            @"inputSchema": @{
                @"type": @"object",
                @"required": @[@"kind"],
                @"properties": @{
                    @"kind": @{
                        @"type": @"string",
                        @"enum": @[@"text_appear", @"text_disappear", @"element_appear", @"element_disappear", @"frontmost_app", @"screen_change", @"screen_stable", @"alert_appear"]
                    },
                    @"value": @{@"type": @"string"},
                    @"baseline_hash": @{@"type": @"string"},
                    @"diff_threshold": @{@"type": @"number", @"minimum": @0.0, @"maximum": @1.0, @"default": @0.04},
                    @"timeout_ms": @{@"type": @"integer", @"minimum": @200, @"maximum": @60000, @"default": @8000},
                    @"interval_ms": @{@"type": @"integer", @"minimum": @100, @"maximum": @2000, @"default": @250},
                    @"use_ocr_fallback": @{@"type": @"boolean", @"default": @YES},
                    @"observe_after": @{@"type": @"boolean", @"default": @NO}
                }
            }
        }
    ];
}

#pragma mark - Synchronous Hardware & Input Bridges

- (BOOL)performTapAtPoint:(CGPoint)point error:(NSString * _Nullable * _Nullable)outError {
    MCPActionResultBox *box = [MCPActionResultBox new];
    [[IOSMCPHIDManager sharedInstance] tapAtPoint:point completion:^(BOOL success, NSString *err) {
        @synchronized (box) {
            box.success = success;
            box.errorMessage = err;
        }
        dispatch_semaphore_signal(box.semaphore);
    }];
    return MCPActionAwaitBox(box, kMCPActionHIDTimeoutMs, outError);
}

- (BOOL)performSwipeFrom:(CGPoint)from
                      to:(CGPoint)to
              durationMs:(NSTimeInterval)durationMs
                   steps:(NSInteger)steps
                   error:(NSString * _Nullable * _Nullable)outError {
    MCPActionResultBox *box = [MCPActionResultBox new];
    [[IOSMCPHIDManager sharedInstance] swipeFromPoint:from
                                              toPoint:to
                                             duration:durationMs
                                                steps:steps
                                           completion:^(BOOL success, NSString *err) {
        @synchronized (box) {
            box.success = success;
            box.errorMessage = err;
        }
        dispatch_semaphore_signal(box.semaphore);
    }];
    uint32_t waitMs = (uint32_t)MIN(15000.0, MAX(3000.0, durationMs + 3000.0));
    return MCPActionAwaitBox(box, waitMs, outError);
}

- (BOOL)performButton:(HIDButtonType)button durationMs:(NSTimeInterval)durationMs error:(NSString * _Nullable * _Nullable)outError {
    MCPActionResultBox *box = [MCPActionResultBox new];
    [[IOSMCPHIDManager sharedInstance] pressButton:button duration:durationMs completion:^(BOOL success, NSString *err) {
        @synchronized (box) {
            box.success = success;
            box.errorMessage = err;
        }
        dispatch_semaphore_signal(box.semaphore);
    }];
    return MCPActionAwaitBox(box, kMCPActionHIDTimeoutMs, outError);
}

- (BOOL)performInputText:(NSString *)text useFallbackTyper:(BOOL)useFallback error:(NSString * _Nullable * _Nullable)outError {
    MCPActionResultBox *box = [MCPActionResultBox new];
    [[TextInputManager sharedInstance] inputText:text completion:^(BOOL success, NSString *err) {
        @synchronized (box) {
            box.success = success;
            box.errorMessage = err;
        }
        dispatch_semaphore_signal(box.semaphore);
    }];
    NSString *firstErr = nil;
    if (MCPActionAwaitBox(box, kMCPActionTextTimeoutMs, &firstErr)) {
        return YES;
    }
    if (!useFallback) {
        if (outError) *outError = firstErr ?: @"input_text failed";
        return NO;
    }
    MCPActionResultBox *fallbackBox = [MCPActionResultBox new];
    [[TextInputManager sharedInstance] typeText:text delayMs:25.0 completion:^(BOOL success, NSString *err) {
        @synchronized (fallbackBox) {
            fallbackBox.success = success;
            fallbackBox.errorMessage = err;
        }
        dispatch_semaphore_signal(fallbackBox.semaphore);
    }];
    NSString *secondErr = nil;
    if (MCPActionAwaitBox(fallbackBox, (uint32_t)MIN(20000.0, MAX(8000.0, text.length * 60.0 + 4000.0)), &secondErr)) {
        return YES;
    }
    if (outError) {
        *outError = [NSString stringWithFormat:@"input_text failed (%@); type_text fallback failed (%@)",
                     firstErr ?: @"unknown", secondErr ?: @"unknown"];
    }
    return NO;
}

- (BOOL)performPressKey:(NSString *)keyName error:(NSString * _Nullable * _Nullable)outError {
    NSString *normalized = MCPActionCleanString(keyName).lowercaseString;
    if ([normalized isEqualToString:@"search"] || [normalized isEqualToString:@"done"]) {
        normalized = @"enter";
    }
    if (!normalized.length) {
        if (outError) *outError = @"Missing key name";
        return NO;
    }
    MCPActionResultBox *box = [MCPActionResultBox new];
    [[TextInputManager sharedInstance] pressKey:normalized completion:^(BOOL success, NSString *err) {
        @synchronized (box) {
            box.success = success;
            box.errorMessage = err;
        }
        dispatch_semaphore_signal(box.semaphore);
    }];
    return MCPActionAwaitBox(box, kMCPActionHIDTimeoutMs, outError);
}

- (BOOL)ensureAwakeIfNeeded:(BOOL)autoWake deadline:(uint64_t)deadline didWake:(BOOL * _Nullable)outDidWake {
    if (outDidWake) *outDidWake = NO;
    NSDictionary *state = [[ScreenManager sharedInstance] deviceInteractionState] ?: @{};
    id screenOnObj = state[@"screen_on"];
    id lockedObj = state[@"locked"];
    BOOL screenOff = ([screenOnObj isKindOfClass:[NSNumber class]] && ![screenOnObj boolValue]);
    BOOL locked = ([lockedObj isKindOfClass:[NSNumber class]] && [lockedObj boolValue]);
    if (!screenOff && !locked) return YES;
    if (!autoWake) return NO;
    if (MCPNow() >= deadline) return NO;

    BOOL woke = NO;
    if (screenOff) {
        [self performButton:HIDButtonPower durationMs:120 error:nil];
        MCPActionSleepBoundedNS(450 * NSEC_PER_MSEC, deadline);
        woke = YES;
    }
    if (locked && MCPNow() < deadline) {
        NSDictionary *info = [[ScreenManager sharedInstance] screenInfo] ?: @{};
        CGFloat w = [info[@"width"] doubleValue] > 1.0 ? [info[@"width"] doubleValue] : 390.0;
        CGFloat h = [info[@"height"] doubleValue] > 1.0 ? [info[@"height"] doubleValue] : 844.0;
        [self performButton:HIDButtonHome durationMs:120 error:nil];
        MCPActionSleepBoundedNS(250 * NSEC_PER_MSEC, deadline);
        NSDictionary *afterHome = [[ScreenManager sharedInstance] deviceInteractionState] ?: @{};
        if ([afterHome[@"locked"] isKindOfClass:[NSNumber class]] && [afterHome[@"locked"] boolValue] && MCPNow() < deadline) {
            [self performSwipeFrom:CGPointMake(w * 0.5, h * 0.94)
                                to:CGPointMake(w * 0.5, h * 0.28)
                        durationMs:260
                             steps:12
                             error:nil];
            MCPActionSleepBoundedNS(350 * NSEC_PER_MSEC, deadline);
        }
        woke = YES;
    }
    if (outDidWake) *outDidWake = woke;
    NSDictionary *finalState = [[ScreenManager sharedInstance] deviceInteractionState] ?: @{};
    id finalOn = finalState[@"screen_on"];
    id finalLocked = finalState[@"locked"];
    BOOL stillOff = ([finalOn isKindOfClass:[NSNumber class]] && ![finalOn boolValue]);
    BOOL stillLocked = ([finalLocked isKindOfClass:[NSNumber class]] && [finalLocked boolValue]);
    return (!stillOff && !stillLocked);
}

- (NSDictionary * _Nullable)dismissActiveAlertIfPresent {
    NSDictionary *alert = [[MCPAlertWatcher sharedInstance] inspectActiveAlert];
    if (![alert isKindOfClass:[NSDictionary class]] || ![alert[@"present"] boolValue]) {
        return nil;
    }
    NSString *err = nil;
    NSDictionary *res = [[MCPAlertWatcher sharedInstance] handleSystemAlertWithArgs:@{
        @"action": @"accept",
        @"prefer_allow_while_using": @YES
    } error:&err];
    if (res) return res;
    return @{@"present": @YES, @"dismissed": @NO, @"error": err ?: @"alert_dismiss_failed"};
}

- (NSDictionary * _Nullable)attachObservation:(BOOL)shouldObserve
                                         args:(NSDictionary *)args
                                      outJPEG:(NSData * _Nullable * _Nullable)outJPEG {
    if (!shouldObserve) return nil;
    BOOL includeImage = args[@"include_image"] ? MCPActionBoolArg(args[@"include_image"], NO) : (outJPEG != NULL);
    NSString *mode = MCPActionCleanString(args[@"observe_mode"]);
    if (!mode.length) mode = @"compact";
    NSDictionary *obsArgs = @{
        @"mode": mode,
        @"include_image": @(includeImage),
        @"annotate_som": @(includeImage)
    };
    return [[MCPObserveEngine sharedInstance] observeScreenWithArgs:obsArgs outJPEGData:outJPEG error:nil];
}

#pragma mark - tap_target

- (nullable NSDictionary *)tapTargetWithArgs:(NSDictionary *)args
                                 outJPEGData:(NSData * _Nullable * _Nullable)outJPEG
                                       error:(NSString * _Nullable * _Nullable)error {
    uint64_t startNS = MCPNow();
    if (outJPEG) *outJPEG = nil;
    if (error) *error = nil;
    if (![args isKindOfClass:[NSDictionary class]]) args = @{};

    BOOL autoWake = MCPActionBoolArg(args[@"auto_wake"], YES);
    BOOL dismissAlerts = MCPActionBoolArg(args[@"dismiss_alerts"], NO);
    BOOL observeAfter = MCPActionBoolArg(args[@"observe_after"], NO);
    NSInteger verifyChangeMs = MCPActionClampInt(args[@"verify_change_ms"], 0, 0, 10000);
    NSInteger targetId = [args[@"target_id"] respondsToSelector:@selector(integerValue)] ? [args[@"target_id"] integerValue] : 0;
    NSString *snapshotId = MCPActionCleanString(args[@"snapshot_id"]);
    NSString *accessibilityId = MCPActionCleanString(args[@"accessibility_id"]);
    NSString *queryText = MCPActionCleanString(args[@"text"]);
    if (!queryText.length) queryText = MCPActionCleanString(args[@"label"]);
    NSString *roleFilter = MCPActionCleanString(args[@"role"]);
    NSString *matchMode = MCPActionCleanString(args[@"match"]).lowercaseString;
    if (!matchMode.length) matchMode = @"fuzzy";
    NSString *sourcePriority = MCPActionCleanString(args[@"source_priority"]).lowercaseString;
    if (!sourcePriority.length) sourcePriority = @"ax_then_ocr";
    NSInteger matchIndex = MCPActionClampInt(args[@"index"], 0, 0, 250);

    if (targetId <= 0 && !accessibilityId.length && !queryText.length) {
        if (error) *error = @"tap_target requires target_id, accessibility_id, label, or text";
        return nil;
    }

    uint64_t opDeadline = MCPAfterMS(15000);
    BOOL didWake = NO;
    [self ensureAwakeIfNeeded:autoWake deadline:opDeadline didWake:&didWake];

    NSDictionary *dismissedAlert = nil;
    if (dismissAlerts) {
        dismissedAlert = [self dismissActiveAlertIfPresent];
        if (dismissedAlert) {
            MCPActionSleepBoundedNS(250 * NSEC_PER_MSEC, opDeadline);
        }
    }

    NSDictionary *resolvedTarget = nil;
    NSString *resolutionPath = nil;

    // Fast path: <5ms cached Set-of-Marks lookup.
    if (targetId > 0) {
        resolvedTarget = [[MCPObserveEngine sharedInstance] resolveTargetInSnapshot:(snapshotId.length ? snapshotId : nil)
                                                                           targetId:targetId];
        if (resolvedTarget) {
            resolutionPath = @"snapshot_cache";
        } else if (!accessibilityId.length && !queryText.length) {
            if (error) *error = [NSString stringWithFormat:@"target_id %ld not found in snapshot cache (expired or invalid snapshot_id)", (long)targetId];
            return nil;
        }
    }

    // Fallback: fresh observation (no JPEG needed unless observe_after requests it).
    if (!resolvedTarget) {
        NSMutableDictionary *obsArgs = [@{
            @"mode": [sourcePriority isEqualToString:@"ocr_only"] ? @"compact" : @"full",
            @"include_image": @NO,
            @"annotate_som": @NO,
            @"max_targets": @150,
            @"ax_timeout_ms": @1200,
            @"skip_alerts": @YES
        } mutableCopy];
        if ([sourcePriority isEqualToString:@"ocr_only"]) {
            obsArgs[@"skip_ax"] = @YES;
        }
        NSString *obsErr = nil;
        NSDictionary *obs = [[MCPObserveEngine sharedInstance] observeScreenWithArgs:obsArgs outJPEGData:NULL error:&obsErr];
        if (!obs) {
            if (error) *error = obsErr ?: @"Failed to observe screen for tap_target";
            return nil;
        }
        NSArray *targets = [obs[@"targets"] isKindOfClass:[NSArray class]] ? obs[@"targets"] : @[];
        if (targetId > 0 && !accessibilityId.length && !queryText.length) {
            resolvedTarget = [[MCPObserveEngine sharedInstance] resolveTargetInSnapshot:obs[@"snapshot_id"] targetId:targetId];
            resolutionPath = @"fresh_observe_id";
        } else {
            resolvedTarget = MCPActionMatchTarget(targets, accessibilityId, queryText, roleFilter, matchMode, sourcePriority, matchIndex);
            if (resolvedTarget) {
                NSMutableDictionary *m = [resolvedTarget mutableCopy];
                if (obs[@"snapshot_id"]) m[@"snapshot_id"] = obs[@"snapshot_id"];
                resolvedTarget = m;
                resolutionPath = [NSString stringWithFormat:@"fresh_observe_%@", matchMode];
            }
        }
    }

    if (!resolvedTarget) {
        if (error) {
            *error = [NSString stringWithFormat:@"No matching target found (accessibility_id='%@', text='%@', role='%@', source='%@')",
                      accessibilityId, queryText, roleFilter, sourcePriority];
        }
        return nil;
    }

    CGPoint tapPoint = CGPointZero;
    if (!MCPActionExtractTargetTapPoint(resolvedTarget, &tapPoint)) {
        if (error) *error = @"Resolved target has no valid tap point or frame";
        return nil;
    }

    uint64_t baselineHash = 0;
    BOOL hasBaselineHash = NO;
    if (verifyChangeMs > 0) {
        NSString *hex = [[MCPObserveEngine sharedInstance] currentScreenDHashHex];
        if (hex.length > 0 && MCPActionHexToUInt64(hex, &baselineHash)) {
            hasBaselineHash = YES;
        }
    }

    NSString *tapErr = nil;
    if (![self performTapAtPoint:tapPoint error:&tapErr]) {
        if (error) *error = tapErr ?: @"HID tap failed";
        return nil;
    }

    BOOL screenChanged = NO;
    unsigned dhashDist = 0;
    double verifyWaitedMs = 0.0;
    if (verifyChangeMs > 0 && hasBaselineHash) {
        uint64_t vStart = MCPNow();
        uint64_t vDeadline = MCPDeadlineNS(vStart, (uint32_t)verifyChangeMs);
        while (MCPNow() < vDeadline) {
            MCPActionSleepBoundedNS(100 * NSEC_PER_MSEC, vDeadline);
            NSString *nowHex = [[MCPObserveEngine sharedInstance] currentScreenDHashHex];
            uint64_t nowHash = 0;
            if (nowHex.length > 0 && MCPActionHexToUInt64(nowHex, &nowHash)) {
                dhashDist = MCPBitDistance(baselineHash, nowHash);
                if (dhashDist >= 3) {
                    screenChanged = YES;
                    break;
                }
            }
        }
        verifyWaitedMs = (MCPNow() - vStart) / 1000000.0;
    }

    NSDictionary *finalObs = [self attachObservation:observeAfter args:args outJPEG:outJPEG];
    double elapsedMs = (MCPNow() - startNS) / 1000000.0;

    NSMutableDictionary *result = [@{
        @"ok": @YES,
        @"tapped": @YES,
        @"tap": @{@"x": @((NSInteger)lrint(tapPoint.x)), @"y": @((NSInteger)lrint(tapPoint.y))},
        @"target": resolvedTarget,
        @"resolution": resolutionPath ?: @"unknown",
        @"auto_woke": @(didWake),
        @"elapsed_ms": @(round(elapsedMs * 100.0) / 100.0)
    } mutableCopy];
    if (dismissedAlert) result[@"dismissed_alert"] = dismissedAlert;
    if (verifyChangeMs > 0) {
        result[@"screen_changed"] = @(screenChanged);
        result[@"dhash_distance"] = @(dhashDist);
        result[@"verify_waited_ms"] = @(round(verifyWaitedMs * 100.0) / 100.0);
    }
    if (finalObs) result[@"final_observation"] = finalObs;
    return result;
}

#pragma mark - fill_target

- (nullable NSDictionary *)fillTargetWithArgs:(NSDictionary *)args
                                  outJPEGData:(NSData * _Nullable * _Nullable)outJPEG
                                        error:(NSString * _Nullable * _Nullable)error {
    uint64_t startNS = MCPNow();
    if (outJPEG) *outJPEG = nil;
    if (error) *error = nil;
    if (![args isKindOfClass:[NSDictionary class]]) {
        if (error) *error = @"Invalid arguments for fill_target";
        return nil;
    }

    NSString *textToEnter = [args[@"text"] isKindOfClass:[NSString class]] ? args[@"text"] : nil;
    if (!textToEnter) {
        if (error) *error = @"fill_target requires string parameter 'text'";
        return nil;
    }
    BOOL clearFirst = MCPActionBoolArg(args[@"clear_first"], NO);
    BOOL useFallbackTyper = MCPActionBoolArg(args[@"use_fallback_typer"], YES);
    BOOL observeAfter = MCPActionBoolArg(args[@"observe_after"], NO);
    NSString *submit = MCPActionCleanString(args[@"submit"]).lowercaseString;
    if (!submit.length) submit = @"none";
    if (![@[@"none", @"enter", @"search", @"done"] containsObject:submit]) {
        if (error) *error = @"Invalid submit value: expected 'none', 'enter', 'search', or 'done'";
        return nil;
    }

    NSMutableDictionary *tapArgs = [NSMutableDictionary dictionary];
    if (args[@"target_id"]) tapArgs[@"target_id"] = args[@"target_id"];
    if (args[@"snapshot_id"]) tapArgs[@"snapshot_id"] = args[@"snapshot_id"];
    if (args[@"accessibility_id"]) tapArgs[@"accessibility_id"] = args[@"accessibility_id"];
    if (args[@"text_match"]) tapArgs[@"text"] = args[@"text_match"];
    if (args[@"label"]) tapArgs[@"label"] = args[@"label"];
    if (args[@"role"]) tapArgs[@"role"] = args[@"role"];
    if (args[@"match"]) tapArgs[@"match"] = args[@"match"];
    tapArgs[@"auto_wake"] = args[@"auto_wake"] ?: @YES;
    tapArgs[@"observe_after"] = @NO;

    NSString *tapErr = nil;
    NSDictionary *tapResult = [self tapTargetWithArgs:tapArgs outJPEGData:NULL error:&tapErr];
    if (!tapResult) {
        if (error) *error = tapErr ?: @"Failed to focus target field";
        return nil;
    }

    uint64_t fillDeadline = MCPAfterMS(20000);
    MCPActionSleepBoundedNS(150 * NSEC_PER_MSEC, fillDeadline);

    BOOL cleared = NO;
    NSString *clearMethod = @"none";
    if (clearFirst) {
        // First look for an on-screen Clear button inside/near the target row.
        NSDictionary *clearTap = nil;
        NSDictionary *focusedTarget = [tapResult[@"target"] isKindOfClass:[NSDictionary class]] ? tapResult[@"target"] : nil;
        NSDictionary *snap = [[MCPObserveEngine sharedInstance] snapshotInfoForId:focusedTarget[@"snapshot_id"]];
        NSArray *allTargets = [snap[@"targets"] isKindOfClass:[NSArray class]] ? snap[@"targets"] : @[];
        NSDictionary *tf = [focusedTarget[@"frame"] isKindOfClass:[NSDictionary class]] ? focusedTarget[@"frame"] : nil;
        if (tf) {
            double fyMid = [tf[@"y"] doubleValue] + [tf[@"height"] doubleValue] * 0.5;
            double fLeft = [tf[@"x"] doubleValue] - 4.0;
            double fRight = [tf[@"x"] doubleValue] + [tf[@"width"] doubleValue] + 40.0;
            for (NSDictionary *cand in allTargets) {
                NSString *lbl = MCPActionCleanString(cand[@"label"]).lowercaseString;
                if ([lbl isEqualToString:@"clear text"] || [lbl isEqualToString:@"clear"]) {
                    CGPoint cp = CGPointZero;
                    if (MCPActionExtractTargetTapPoint(cand, &cp) &&
                        fabs(cp.y - fyMid) <= MAX(24.0, [tf[@"height"] doubleValue]) &&
                        cp.x >= fLeft && cp.x <= fRight) {
                        if ([self performTapAtPoint:cp error:nil]) {
                            cleared = YES;
                            clearMethod = @"clear_button";
                            clearTap = cand;
                            MCPActionSleepBoundedNS(100 * NSEC_PER_MSEC, fillDeadline);
                            break;
                        }
                    }
                }
            }
        }
        (void)clearTap;
        if (!cleared) {
            // Move caret near the trailing edge of the field, then issue bounded backspaces.
            if (tf && [tf[@"width"] doubleValue] > 12.0) {
                CGPoint endPt = CGPointMake((CGFloat)([tf[@"x"] doubleValue] + [tf[@"width"] doubleValue] - 8.0),
                                            (CGFloat)([tf[@"y"] doubleValue] + [tf[@"height"] doubleValue] * 0.5));
                [self performTapAtPoint:endPt error:nil];
                MCPActionSleepBoundedNS(80 * NSEC_PER_MSEC, fillDeadline);
            }
            NSString *existing = MCPActionCleanString(focusedTarget[@"value"]);
            if (!existing.length) existing = MCPActionCleanString(focusedTarget[@"text"]);
            NSUInteger backspaces = MIN((NSUInteger)64, MAX((NSUInteger)12, existing.length + 4));
            for (NSUInteger i = 0; i < backspaces && MCPNow() < fillDeadline; i++) {
                if (![self performPressKey:@"backspace" error:nil]) break;
            }
            cleared = YES;
            clearMethod = @"backspace_burst";
        }
    }

    if (textToEnter.length > 0) {
        NSString *typeErr = nil;
        if (![self performInputText:textToEnter useFallbackTyper:useFallbackTyper error:&typeErr]) {
            if (error) *error = typeErr ?: @"Failed to input text";
            return nil;
        }
    }

    BOOL submitted = NO;
    if (![submit isEqualToString:@"none"]) {
        MCPActionSleepBoundedNS(80 * NSEC_PER_MSEC, fillDeadline);
        NSString *keyErr = nil;
        submitted = [self performPressKey:submit error:&keyErr];
        if (!submitted && error) {
            *error = keyErr ?: @"Submit key failed";
            return nil;
        }
    }

    NSDictionary *finalObs = [self attachObservation:observeAfter args:args outJPEG:outJPEG];
    double elapsedMs = (MCPNow() - startNS) / 1000000.0;

    NSMutableDictionary *result = [@{
        @"ok": @YES,
        @"focused_target": tapResult[@"target"] ?: @{},
        @"text_length": @(textToEnter.length),
        @"cleared": @(cleared),
        @"clear_method": clearMethod,
        @"submitted": @(submitted),
        @"submit": submit,
        @"elapsed_ms": @(round(elapsedMs * 100.0) / 100.0)
    } mutableCopy];
    if (finalObs) result[@"final_observation"] = finalObs;
    return result;
}

#pragma mark - wait_for_condition

- (nullable NSDictionary *)waitForConditionWithArgs:(NSDictionary *)args
                                        outJPEGData:(NSData * _Nullable * _Nullable)outJPEG
                                              error:(NSString * _Nullable * _Nullable)error {
    uint64_t startNS = MCPNow();
    if (outJPEG) *outJPEG = nil;
    if (error) *error = nil;
    if (![args isKindOfClass:[NSDictionary class]]) args = @{};

    NSString *kind = MCPActionCleanString(args[@"kind"]).lowercaseString;
    NSSet *validKinds = [NSSet setWithArray:@[
        @"text_appear", @"text_disappear",
        @"element_appear", @"element_disappear",
        @"frontmost_app", @"screen_change", @"screen_stable", @"alert_appear"
    ]];
    if (![validKinds containsObject:kind]) {
        if (error) *error = [NSString stringWithFormat:@"Invalid condition kind '%@'", kind];
        return nil;
    }

    NSString *value = MCPActionCleanString(args[@"value"]);
    BOOL needsValue = [@[@"text_appear", @"text_disappear", @"element_appear", @"element_disappear", @"frontmost_app"] containsObject:kind];
    if (needsValue && !value.length) {
        if (error) *error = [NSString stringWithFormat:@"Condition '%@' requires non-empty 'value'", kind];
        return nil;
    }

    uint32_t timeoutMs = (uint32_t)MCPActionClampInt(args[@"timeout_ms"],
                                                     kMCPActionDefaultWaitMs,
                                                     kMCPActionMinWaitMs,
                                                     kMCPActionMaxWaitMs);
    uint32_t intervalMs = (uint32_t)MCPActionClampInt(args[@"interval_ms"],
                                                      kMCPActionDefaultIntervalMs,
                                                      kMCPActionMinIntervalMs,
                                                      kMCPActionMaxIntervalMs);
    double diffThreshold = MCPActionClampDouble(args[@"diff_threshold"], 0.04, 0.0, 1.0);
    BOOL useOCRFallback = MCPActionBoolArg(args[@"use_ocr_fallback"], YES);
    BOOL observeAfter = MCPActionBoolArg(args[@"observe_after"], NO);

    uint64_t baselineHash = 0;
    BOOL hasBaseline = NO;
    NSString *baselineHex = MCPActionCleanString(args[@"baseline_hash"]);
    if (baselineHex.length > 0 && MCPActionHexToUInt64(baselineHex, &baselineHash)) {
        hasBaseline = YES;
    } else if ([kind isEqualToString:@"screen_change"] || [kind isEqualToString:@"screen_stable"]) {
        NSString *nowHex = [[MCPObserveEngine sharedInstance] currentScreenDHashHex];
        if (nowHex.length > 0 && MCPActionHexToUInt64(nowHex, &baselineHash)) {
            hasBaseline = YES;
        }
    }

    uint64_t deadline = MCPDeadlineNS(startNS, timeoutMs);
    uint64_t lastStableHash = baselineHash;
    BOOL hasLastStableHash = hasBaseline;
    NSUInteger stableCount = 0;
    NSUInteger polls = 0;
    BOOL met = NO;
    id valueObserved = [NSNull null];
    NSString *lastHashHex = hasBaseline ? [NSString stringWithFormat:@"%016llx", (unsigned long long)baselineHash] : @"";

    while (YES) {
        @autoreleasepool {
            polls++;
            if ([kind isEqualToString:@"screen_change"] || [kind isEqualToString:@"screen_stable"]) {
                NSString *curHex = [[MCPObserveEngine sharedInstance] currentScreenDHashHex];
                uint64_t curHash = 0;
                if (curHex.length > 0 && MCPActionHexToUInt64(curHex, &curHash)) {
                    lastHashHex = curHex;
                    if ([kind isEqualToString:@"screen_change"]) {
                        if (!hasBaseline) {
                            baselineHash = curHash;
                            hasBaseline = YES;
                        } else {
                            double ratio = (double)MCPBitDistance(baselineHash, curHash) / 64.0;
                            valueObserved = @(round(ratio * 10000.0) / 10000.0);
                            if (ratio >= diffThreshold) {
                                met = YES;
                            }
                        }
                    } else {
                        if (!hasLastStableHash) {
                            lastStableHash = curHash;
                            hasLastStableHash = YES;
                            stableCount = 0;
                        } else {
                            double ratio = (double)MCPBitDistance(lastStableHash, curHash) / 64.0;
                            valueObserved = @(round(ratio * 10000.0) / 10000.0);
                            if (ratio < diffThreshold) {
                                stableCount++;
                                if (stableCount >= 2) {
                                    met = YES;
                                }
                            } else {
                                stableCount = 0;
                                lastStableHash = curHash;
                            }
                        }
                    }
                }
            } else if ([kind isEqualToString:@"frontmost_app"]) {
                NSDictionary *front = [[AppManager sharedInstance] getFrontmostApp] ?: @{};
                NSString *bid = MCPActionCleanString(front[@"bundleId"] ?: front[@"bundle_id"]);
                NSString *name = MCPActionCleanString(front[@"name"] ?: front[@"processName"]);
                valueObserved = bid.length ? bid : name;
                if ([bid caseInsensitiveCompare:value] == NSOrderedSame ||
                    [bid.lowercaseString containsString:value.lowercaseString] ||
                    [name caseInsensitiveCompare:value] == NSOrderedSame) {
                    met = YES;
                }
            } else if ([kind isEqualToString:@"alert_appear"]) {
                NSDictionary *alert = [[MCPAlertWatcher sharedInstance] inspectActiveAlert];
                BOOL present = ([alert isKindOfClass:[NSDictionary class]] && [alert[@"present"] boolValue]);
                if (present) {
                    NSString *title = MCPActionCleanString(alert[@"title"]);
                    valueObserved = alert;
                    if (!value.length ||
                        [title.lowercaseString containsString:value.lowercaseString] ||
                        [[alert.description lowercaseString] containsString:value.lowercaseString]) {
                        met = YES;
                    }
                } else {
                    valueObserved = @{@"present": @NO};
                }
            } else {
                // text_appear / text_disappear / element_appear / element_disappear
                BOOL isElement = [kind hasPrefix:@"element_"];
                BOOL wantAppear = [kind hasSuffix:@"_appear"];
                uint64_t remMs = MCPRemainingNS(MCPNow(), deadline) / 1000000ULL;
                NSUInteger axBudget = (NSUInteger)MIN((uint64_t)800, MAX((uint64_t)200, remMs));
                NSDictionary *obs = [[MCPObserveEngine sharedInstance] observeScreenWithArgs:@{
                    @"mode": (useOCRFallback && !isElement) ? @"full" : @"minimal",
                    @"include_image": @NO,
                    @"annotate_som": @NO,
                    @"ax_timeout_ms": @(axBudget),
                    @"max_targets": @120,
                    @"skip_alerts": @YES
                } outJPEGData:NULL error:nil];
                if (obs) {
                    NSString *hx = obs[@"screen"][@"hash_dhash"];
                    if ([hx isKindOfClass:[NSString class]] && hx.length > 0) lastHashHex = hx;
                    NSArray *targets = [obs[@"targets"] isKindOfClass:[NSArray class]] ? obs[@"targets"] : @[];
                    NSString *priority = isElement ? (useOCRFallback ? @"ax_then_ocr" : @"ax_only") : @"ax_then_ocr";
                    NSDictionary *hit = MCPActionMatchTarget(targets,
                                                             isElement ? value : @"",
                                                             value,
                                                             @"",
                                                             isElement ? @"contains" : @"contains",
                                                             priority,
                                                             0);
                    BOOL found = (hit != nil);
                    valueObserved = found ? (hit[@"text"] ?: hit[@"accessibility_id"] ?: value) : [NSNull null];
                    met = wantAppear ? found : !found;
                }
            }
        }

        if (met || MCPNow() >= deadline) break;
        MCPActionSleepBoundedNS((uint64_t)intervalMs * NSEC_PER_MSEC, deadline);
    }

    NSDictionary *finalObs = [self attachObservation:observeAfter args:args outJPEG:outJPEG];
    double waitedMs = (MCPNow() - startNS) / 1000000.0;

    NSMutableDictionary *result = [@{
        @"ok": @YES,
        @"met": @(met),
        @"kind": kind,
        @"waited_ms": @(round(waitedMs * 100.0) / 100.0),
        @"polls": @(polls),
        @"value_observed": valueObserved ?: [NSNull null],
        @"screen_hash": lastHashHex ?: @""
    } mutableCopy];
    if (finalObs) result[@"final_observation"] = finalObs;
    return result;
}

#pragma mark - batch_actions

- (nullable NSDictionary *)batchActionsWithArgs:(NSDictionary *)args
                                    outJPEGData:(NSData * _Nullable * _Nullable)outJPEG
                                          error:(NSString * _Nullable * _Nullable)error {
    uint64_t startNS = MCPNow();
    if (outJPEG) *outJPEG = nil;
    if (error) *error = nil;
    if (![args isKindOfClass:[NSDictionary class]]) {
        if (error) *error = @"Invalid arguments for batch_actions";
        return nil;
    }

    NSArray *steps = [args[@"steps"] isKindOfClass:[NSArray class]] ? args[@"steps"] : nil;
    if (!steps.count || steps.count > kMCPActionMaxBatchSteps) {
        if (error) *error = [NSString stringWithFormat:@"batch_actions requires 1..%lu steps", (unsigned long)kMCPActionMaxBatchSteps];
        return nil;
    }

    BOOL stopOnError = MCPActionBoolArg(args[@"stop_on_error"], YES);
    BOOL autoDismissPopups = MCPActionBoolArg(args[@"auto_dismiss_popups"], NO);
    uint32_t maxTotalMs = (uint32_t)MCPActionClampInt(args[@"max_total_ms"],
                                                      kMCPActionDefaultBatchMs,
                                                      500,
                                                      kMCPActionMaxBatchMs);
    BOOL observeAfter = MCPActionBoolArg(args[@"observe_after"], YES);
    uint64_t deadline = MCPDeadlineNS(startNS, maxTotalMs);

    NSMutableArray<NSDictionary *> *stepResults = [NSMutableArray arrayWithCapacity:steps.count];
    BOOL allOK = YES;

    for (NSUInteger idx = 0; idx < steps.count; idx++) {
        if (MCPNow() >= deadline) {
            allOK = NO;
            [stepResults addObject:@{
                @"idx": @(idx),
                @"op": @"deadline",
                @"ok": @NO,
                @"ms": @0,
                @"detail": @{@"error": @"batch max_total_ms deadline exceeded"}
            }];
            break;
        }

        if (autoDismissPopups) {
            NSDictionary *pop = [self dismissActiveAlertIfPresent];
            if (pop) {
                MCPActionSleepBoundedNS(200 * NSEC_PER_MSEC, deadline);
            }
        }

        NSDictionary *step = [steps[idx] isKindOfClass:[NSDictionary class]] ? steps[idx] : nil;
        NSString *op = MCPActionCleanString(step[@"op"]).lowercaseString;
        uint64_t stepStart = MCPNow();
        BOOL stepOK = NO;
        id detail = @{};

        if (!step || !op.length) {
            detail = @{@"error": @"Step must be an object with non-empty 'op'"};
        } else if ([op isEqualToString:@"tap"]) {
            CGPoint pt = CGPointZero;
            if (!MCPActionExtractPoint(step, &pt)) {
                detail = @{@"error": @"tap requires numeric x and y"};
            } else {
                NSString *err = nil;
                stepOK = [self performTapAtPoint:pt error:&err];
                detail = stepOK ? @{@"x": @(lrint(pt.x)), @"y": @(lrint(pt.y))} : @{@"error": err ?: @"tap_failed"};
            }
        } else if ([op isEqualToString:@"tap_target"]) {
            NSString *err = nil;
            NSDictionary *res = [self tapTargetWithArgs:step outJPEGData:NULL error:&err];
            stepOK = (res != nil);
            detail = res ?: @{@"error": err ?: @"tap_target_failed"};
        } else if ([op isEqualToString:@"fill_target"]) {
            NSString *err = nil;
            NSDictionary *res = [self fillTargetWithArgs:step outJPEGData:NULL error:&err];
            stepOK = (res != nil);
            detail = res ?: @{@"error": err ?: @"fill_target_failed"};
        } else if ([op isEqualToString:@"swipe"]) {
            CGPoint from = CGPointZero;
            CGPoint to = CGPointZero;
            BOOL hasPts = MCPActionExtractPoint(step[@"from"], &from) && MCPActionExtractPoint(step[@"to"], &to);
            if (!hasPts &&
                [step[@"from_x"] respondsToSelector:@selector(doubleValue)] &&
                [step[@"from_y"] respondsToSelector:@selector(doubleValue)] &&
                [step[@"to_x"] respondsToSelector:@selector(doubleValue)] &&
                [step[@"to_y"] respondsToSelector:@selector(doubleValue)]) {
                from = CGPointMake([step[@"from_x"] doubleValue], [step[@"from_y"] doubleValue]);
                to = CGPointMake([step[@"to_x"] doubleValue], [step[@"to_y"] doubleValue]);
                hasPts = YES;
            }
            if (!hasPts) {
                detail = @{@"error": @"swipe requires from/to {x,y} or from_x/from_y/to_x/to_y"};
            } else {
                NSTimeInterval dur = [step[@"duration_ms"] respondsToSelector:@selector(doubleValue)]
                    ? MAX(50.0, MIN(5000.0, [step[@"duration_ms"] doubleValue])) : 300.0;
                NSInteger numSteps = MCPActionClampInt(step[@"steps"], 12, 2, 100);
                NSString *err = nil;
                stepOK = [self performSwipeFrom:from to:to durationMs:dur steps:numSteps error:&err];
                detail = stepOK ? @{@"duration_ms": @(dur)} : @{@"error": err ?: @"swipe_failed"};
            }
        } else if ([op isEqualToString:@"type"]) {
            NSString *txt = [step[@"text"] isKindOfClass:[NSString class]] ? step[@"text"] : nil;
            if (!txt.length) {
                detail = @{@"error": @"type requires non-empty 'text'"};
            } else {
                BOOL useFallback = MCPActionBoolArg(step[@"use_fallback_typer"], YES);
                NSString *err = nil;
                stepOK = [self performInputText:txt useFallbackTyper:useFallback error:&err];
                detail = stepOK ? @{@"text_length": @(txt.length)} : @{@"error": err ?: @"type_failed"};
            }
        } else if ([op isEqualToString:@"key"]) {
            NSString *keyName = MCPActionCleanString(step[@"key"] ?: step[@"name"]);
            NSString *err = nil;
            stepOK = [self performPressKey:keyName error:&err];
            detail = stepOK ? @{@"key": keyName} : @{@"error": err ?: @"key_failed"};
        } else if ([op isEqualToString:@"wait"] || [op isEqualToString:@"pause"]) {
            uint64_t ms = (uint64_t)MCPActionClampInt(step[@"ms"] ?: step[@"duration_ms"], 500, 0, 30000);
            MCPActionSleepBoundedNS(ms * NSEC_PER_MSEC, deadline);
            stepOK = YES;
            detail = @{@"waited_ms": @(ms)};
        } else if ([op isEqualToString:@"wait_condition"]) {
            NSMutableDictionary *condArgs = [step mutableCopy];
            uint64_t remMs = MCPRemainingNS(MCPNow(), deadline) / 1000000ULL;
            NSUInteger reqTimeout = (NSUInteger)MCPActionClampInt(step[@"timeout_ms"], 5000, 200, 60000);
            condArgs[@"timeout_ms"] = @((NSUInteger)MIN((uint64_t)reqTimeout, MAX((uint64_t)200, remMs)));
            condArgs[@"observe_after"] = @NO;
            NSString *err = nil;
            NSDictionary *res = [self waitForConditionWithArgs:condArgs outJPEGData:NULL error:&err];
            stepOK = (res != nil && [res[@"met"] boolValue]);
            detail = res ?: @{@"error": err ?: @"wait_condition_failed"};
        } else if ([op isEqualToString:@"assert_text"]) {
            NSString *expected = MCPActionCleanString(step[@"text"] ?: step[@"value"]);
            if (!expected.length) {
                detail = @{@"error": @"assert_text requires 'text' or 'value'"};
            } else {
                NSDictionary *obs = [[MCPObserveEngine sharedInstance] observeScreenWithArgs:@{
                    @"mode": @"full",
                    @"include_image": @NO,
                    @"annotate_som": @NO,
                    @"ax_timeout_ms": @800,
                    @"skip_alerts": @YES
                } outJPEGData:NULL error:nil];
                NSArray *targets = [obs[@"targets"] isKindOfClass:[NSArray class]] ? obs[@"targets"] : @[];
                NSString *mode = MCPActionCleanString(step[@"match"]).lowercaseString;
                if (!mode.length) mode = @"contains";
                NSDictionary *hit = MCPActionMatchTarget(targets, @"", expected, @"", mode, @"ax_then_ocr", 0);
                stepOK = (hit != nil);
                detail = stepOK ? @{@"found": expected, @"target": hit} : @{@"error": [NSString stringWithFormat:@"Text not found: %@", expected]};
            }
        } else if ([op isEqualToString:@"dismiss_alert"]) {
            NSString *action = MCPActionCleanString(step[@"action"]);
            if (!action.length) action = @"accept";
            NSMutableDictionary *alertArgs = [step mutableCopy];
            alertArgs[@"action"] = action;
            NSString *err = nil;
            NSDictionary *res = [[MCPAlertWatcher sharedInstance] handleSystemAlertWithArgs:alertArgs error:&err];
            stepOK = (res != nil);
            detail = res ?: @{@"error": err ?: @"dismiss_alert_failed"};
        } else if ([op isEqualToString:@"launch"]) {
            NSString *bid = MCPActionCleanString(step[@"bundle_id"] ?: step[@"bundleId"]);
            NSString *err = nil;
            stepOK = bid.length > 0 && [[AppManager sharedInstance] launchApp:bid error:&err];
            detail = stepOK ? @{@"bundle_id": bid} : @{@"error": err ?: @"launch_failed"};
        } else if ([op isEqualToString:@"open_url"]) {
            NSString *url = MCPActionCleanString(step[@"url"]);
            NSString *err = nil;
            stepOK = url.length > 0 && [[AppManager sharedInstance] openURL:url error:&err];
            detail = stepOK ? @{@"url": url} : @{@"error": err ?: @"open_url_failed"};
        } else {
            detail = @{@"error": [NSString stringWithFormat:@"Unsupported batch op '%@'", op]};
        }

        double stepMs = (MCPNow() - stepStart) / 1000000.0;
        [stepResults addObject:@{
            @"idx": @(idx),
            @"op": op ?: @"",
            @"ok": @(stepOK),
            @"ms": @(round(stepMs * 100.0) / 100.0),
            @"detail": detail ?: @{}
        }];

        if (!stepOK) {
            allOK = NO;
            if (stopOnError) break;
        }
    }

    NSDictionary *finalObs = [self attachObservation:observeAfter args:args outJPEG:outJPEG];
    double elapsedMs = (MCPNow() - startNS) / 1000000.0;

    NSMutableDictionary *result = [@{
        @"ok": @(allOK),
        @"steps_executed": @(stepResults.count),
        @"step_results": stepResults,
        @"elapsed_ms": @(round(elapsedMs * 100.0) / 100.0)
    } mutableCopy];
    if (finalObs) result[@"final_observation"] = finalObs;
    return result;
}

@end
