#import "MCPNotificationWatcher.h"
#import "ClipboardManager.h"
#import "SQLiteQueryManager.h"
#import "MCPLogger.h"
#import <UIKit/UIKit.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <sqlite3.h>
#include <math.h>
#include <string.h>

#define MCP_NOTIF_MAX_BUFFER_CAP    200U
#define MCP_NOTIF_MIN_BUFFER_CAP    10U
#define MCP_NOTIF_MAX_TITLE_CHARS   128U
#define MCP_NOTIF_MAX_SUB_CHARS     128U
#define MCP_NOTIF_MAX_BODY_CHARS    512U
#define MCP_NOTIF_MAX_DEFAULT_LIMIT 30U
#define MCP_NOTIF_SMS_DB_PATH       "/var/mobile/Library/SMS/sms.db"
#define MCP_APPLE_EPOCH_OFFSET      978307200.0

static NSString *MCPNotifTruncate(NSString *s, NSUInteger maxLen) {
    if (![s isKindOfClass:[NSString class]] || s.length == 0) return @"";
    if (s.length <= maxLen) return s;
    return [s substringToIndex:maxLen];
}

static id MCPNotifSafeMsg0(id target, SEL sel) {
    if (!target || !sel || ![target respondsToSelector:sel]) return nil;
    return ((id (*)(id, SEL))objc_msgSend)(target, sel);
}

static BOOL MCPNotifHasOTPContext(NSString *text) {
    if (!text.length) return NO;
    NSString *low = text.lowercaseString;
    NSArray<NSString *> *cues = @[
        @"code", @"otp", @"verification", @"verify", @"passcode", @"pin",
        @"login", @"log in", @"sign in", @"sign-in", @"2fa", @"mfa",
        @"one-time", @"one time", @"security", @"auth", @"confirm",
        @"token", @"secret", @"access code", @"sms"
    ];
    for (NSString *cue in cues) {
        if ([low containsString:cue]) return YES;
    }
    return NO;
}

static BOOL MCPNotifIsLikelyCalendarYear(NSString *digits, NSString *fullLower) {
    if (digits.length != 4) return NO;
    NSInteger v = [digits integerValue];
    if (v < 1990 || v > 2039) return NO;
    // Allow 4-digit year-range numbers only when directly next to code/otp/pin cues
    NSString *nearPattern = [NSString stringWithFormat:@"(code|otp|pin|passcode)\\D{0,10}%@", digits];
    NSRegularExpression *rx = [NSRegularExpression regularExpressionWithPattern:nearPattern
                                                                        options:NSRegularExpressionCaseInsensitive
                                                                          error:nil];
    return [rx firstMatchInString:fullLower options:0 range:NSMakeRange(0, fullLower.length)] == nil;
}

static void (*gOrigNCReceiveNotification)(id, SEL, id, id) = NULL;
static void (*gOrigBBPublishBulletin)(id, SEL, id, NSUInteger) = NULL;

static void MCPNotifExtractFromNCRequest(id req) {
    if (!req) return;
    @try {
        NSString *bundleId = MCPNotifSafeMsg0(req, NSSelectorFromString(@"sectionIdentifier"));
        id content = MCPNotifSafeMsg0(req, NSSelectorFromString(@"content"));
        NSString *title = content ? MCPNotifSafeMsg0(content, NSSelectorFromString(@"title")) : nil;
        NSString *subtitle = content ? MCPNotifSafeMsg0(content, NSSelectorFromString(@"subtitle")) : nil;
        NSString *body = content ? MCPNotifSafeMsg0(content, NSSelectorFromString(@"message")) : nil;
        NSString *category = content ? MCPNotifSafeMsg0(content, NSSelectorFromString(@"categoryIdentifier")) : nil;
        if (![bundleId isKindOfClass:[NSString class]]) bundleId = @"";
        if (![title isKindOfClass:[NSString class]]) title = @"";
        if (![subtitle isKindOfClass:[NSString class]]) subtitle = @"";
        if (![body isKindOfClass:[NSString class]]) body = @"";
        if (![category isKindOfClass:[NSString class]]) category = @"";
        if (title.length || body.length || subtitle.length) {
            [[MCPNotificationWatcher sharedInstance] ingestNotificationWithBundleId:bundleId
                                                                              title:title
                                                                           subtitle:subtitle
                                                                               body:body
                                                                           category:category
                                                                             source:@"notification"];
        }
    } @catch (NSException *ex) {
        [MCPLogger log:@"[MCPNotificationWatcher] NC hook extract error: %@", ex.reason ?: ex.name];
    }
}

static void MCPNotifExtractFromBulletin(id bulletin) {
    if (!bulletin) return;
    @try {
        NSString *bundleId = MCPNotifSafeMsg0(bulletin, NSSelectorFromString(@"sectionID"));
        NSString *title = MCPNotifSafeMsg0(bulletin, NSSelectorFromString(@"title"));
        NSString *subtitle = MCPNotifSafeMsg0(bulletin, NSSelectorFromString(@"subtitle"));
        NSString *body = MCPNotifSafeMsg0(bulletin, NSSelectorFromString(@"message"));
        NSString *category = MCPNotifSafeMsg0(bulletin, NSSelectorFromString(@"categoryID"));
        if (![bundleId isKindOfClass:[NSString class]]) bundleId = @"";
        if (![title isKindOfClass:[NSString class]]) title = @"";
        if (![subtitle isKindOfClass:[NSString class]]) subtitle = @"";
        if (![body isKindOfClass:[NSString class]]) body = @"";
        if (![category isKindOfClass:[NSString class]]) category = @"";
        if (title.length || body.length || subtitle.length) {
            [[MCPNotificationWatcher sharedInstance] ingestNotificationWithBundleId:bundleId
                                                                              title:title
                                                                           subtitle:subtitle
                                                                               body:body
                                                                           category:category
                                                                             source:@"notification"];
        }
    } @catch (NSException *ex) {
        [MCPLogger log:@"[MCPNotificationWatcher] BB hook extract error: %@", ex.reason ?: ex.name];
    }
}

static void MCPHookNCReceiveNotification(id self, SEL _cmd, id req, id dests) {
    if (gOrigNCReceiveNotification) {
        gOrigNCReceiveNotification(self, _cmd, req, dests);
    }
    MCPNotifExtractFromNCRequest(req);
}

static void MCPHookBBPublishBulletin(id self, SEL _cmd, id bulletin, NSUInteger dests) {
    if (gOrigBBPublishBulletin) {
        gOrigBBPublishBulletin(self, _cmd, bulletin, dests);
    }
    MCPNotifExtractFromBulletin(bulletin);
}

@interface MCPNotificationWatcher ()
@property (nonatomic, strong) NSCondition *cond;
@property (nonatomic, strong) NSMutableArray<NSDictionary *> *ringBuffer;
@property (nonatomic, assign) NSUInteger maxBuffer;
@property (nonatomic, assign) BOOL watching;
@property (nonatomic, assign) BOOL watchClipboard;
@property (nonatomic, strong) NSSet<NSString *> *bundleFilter;
@property (nonatomic, assign) uint64_t latestSeq;
@property (nonatomic, assign) NSInteger lastPasteChangeCount;
@property (nonatomic, copy, nullable) NSString *lastClipboardDigest;
@property (nonatomic, assign) BOOL hooksInstalled;
@property (nonatomic, assign) BOOL pasteObserverInstalled;
@property (nonatomic, assign) BOOL bbObserverInstalled;
@end

@implementation MCPNotificationWatcher

+ (instancetype)sharedInstance {
    static MCPNotificationWatcher *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[MCPNotificationWatcher alloc] init];
    });
    return instance;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _cond = [[NSCondition alloc] init];
        _maxBuffer = MCP_NOTIF_MAX_BUFFER_CAP;
        _ringBuffer = [NSMutableArray arrayWithCapacity:MCP_NOTIF_MAX_BUFFER_CAP];
        _bundleFilter = [NSSet set];
        _watchClipboard = YES;
        _watching = NO;
        _latestSeq = 0;
        _lastPasteChangeCount = -1;
    }
    return self;
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

+ (NSArray<NSDictionary *> *)toolDefinitions {
    return @[
        @{
            @"name": @"watch_notifications",
            @"description": @"Enable or configure passive SpringBoard notification & clipboard observation into a bounded 200-entry in-memory ring buffer (<256 KB RAM) and publish notification_received events.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"enabled": @{@"type": @"boolean", @"description": @"Enable or pause passive capture (default true)."},
                    @"bundle_ids": @{
                        @"type": @"array",
                        @"items": @{@"type": @"string"},
                        @"description": @"Optional allow-list of source bundle IDs (empty = capture all)."
                    },
                    @"max_buffer": @{@"type": @"integer", @"description": @"Ring buffer capacity (10..200, default 200)."},
                    @"watch_clipboard": @{@"type": @"boolean", @"description": @"Also observe UIPasteboardChangedNotification (default true)."}
                }
            },
            @"annotations": @{
                @"title": @"Watch Notifications",
                @"readOnlyHint": @NO,
                @"destructiveHint": @NO,
                @"idempotentHint": @YES,
                @"openWorldHint": @NO
            }
        },
        @{
            @"name": @"get_notifications",
            @"description": @"Read buffered notifications and clipboard captures with optional sequence cursor, bundle filter, substring query, and extracted OTP codes.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"since_seq": @{@"type": @"integer", @"description": @"Return only entries with seq > since_seq (default 0)."},
                    @"bundle_id": @{@"type": @"string", @"description": @"Optional bundle ID filter."},
                    @"query": @{@"type": @"string", @"description": @"Optional case-insensitive substring filter across title/subtitle/body."},
                    @"limit": @{@"type": @"integer", @"description": @"Max entries returned (1..200, default 30)."},
                    @"include_clipboard": @{@"type": @"boolean", @"description": @"Include clipboard-sourced entries (default true)."}
                }
            },
            @"annotations": @{
                @"title": @"Get Notifications",
                @"readOnlyHint": @YES,
                @"destructiveHint": @NO,
                @"idempotentHint": @YES,
                @"openWorldHint": @NO
            }
        },
        @{
            @"name": @"wait_for_otp",
            @"description": @"Block server-side until a matching 4-8 digit OTP code arrives via live notifications, clipboard change, or read-only SMS database fallback (/var/mobile/Library/SMS/sms.db).",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"sender_or_bundle": @{@"type": @"string", @"description": @"Optional sender phone/handle or bundle ID substring filter."},
                    @"pattern": @{@"type": @"string", @"description": @"Optional custom regex pattern (first capture group or full match)."},
                    @"since_seq": @{@"type": @"integer", @"description": @"Ignore ring-buffer entries with seq <= since_seq (default 0, scans buffered entries too)."},
                    @"timeout_ms": @{@"type": @"number", @"description": @"Maximum wait time in ms (default 60000, min 500, max 300000)."},
                    @"mark_clipboard": @{@"type": @"boolean", @"description": @"Copy the matched OTP code to UIPasteboard when found (default false)."}
                }
            },
            @"annotations": @{
                @"title": @"Wait For OTP",
                @"readOnlyHint": @YES,
                @"destructiveHint": @NO,
                @"idempotentHint": @YES,
                @"openWorldHint": @NO
            }
        }
    ];
}

#pragma mark - OTP Extraction

+ (NSArray<NSString *> *)extractOTPCodesFromText:(NSString *)text pattern:(NSString *)customPattern {
    if (![text isKindOfClass:[NSString class]] || text.length == 0) return @[];

    NSMutableOrderedSet<NSString *> *codes = [NSMutableOrderedSet orderedSet];
    if (customPattern.length > 0) {
        NSError *rxErr = nil;
        NSRegularExpression *rx = [NSRegularExpression regularExpressionWithPattern:customPattern options:0 error:&rxErr];
        if (!rx) return @[];
        NSArray<NSTextCheckingResult *> *matches = [rx matchesInString:text options:0 range:NSMakeRange(0, text.length)];
        for (NSTextCheckingResult *m in matches) {
            NSRange r = (m.numberOfRanges > 1 && m.range.location != NSNotFound && [m rangeAtIndex:1].location != NSNotFound)
                ? [m rangeAtIndex:1] : m.range;
            if (r.location != NSNotFound && r.length > 0) {
                [codes addObject:[text substringWithRange:r]];
            }
        }
        return [codes array];
    }

    if (!MCPNotifHasOTPContext(text)) return @[];

    NSString *lower = text.lowercaseString;
    NSRegularExpression *rx = [NSRegularExpression regularExpressionWithPattern:@"\\b(\\d{4,8})\\b"
                                                                        options:0
                                                                          error:nil];
    if (!rx) return @[];
    NSArray<NSTextCheckingResult *> *matches = [rx matchesInString:text options:0 range:NSMakeRange(0, text.length)];
    for (NSTextCheckingResult *m in matches) {
        NSRange r = [m rangeAtIndex:1];
        if (r.location == NSNotFound || r.length < 4 || r.length > 8) continue;
        NSString *candidate = [text substringWithRange:r];
        if (MCPNotifIsLikelyCalendarYear(candidate, lower)) continue;
        [codes addObject:candidate];
    }
    return [codes array];
}

#pragma mark - Runtime Hooks (Safe iOS 13-18 Probing)

- (void)installRuntimeHooksIfAvailable {
    if (_hooksInstalled) return;
    _hooksInstalled = YES;

    @try {
        Class ncCls = objc_getClass("NCNotificationDispatcher");
        if (ncCls) {
            SEL ncSel = NSSelectorFromString(@"postNotificationWithRequest:toDestinations:");
            if (![ncCls instancesRespondToSelector:ncSel]) {
                ncSel = NSSelectorFromString(@"postNotificationWithRequest:forDestinations:");
            }
            Method m = class_getInstanceMethod(ncCls, ncSel);
            if (m && method_getNumberOfArguments(m) == 4) {
                const char *enc = method_getTypeEncoding(m);
                char arg2[16] = {0}, arg3[16] = {0};
                method_getArgumentType(m, 2, arg2, sizeof(arg2));
                method_getArgumentType(m, 3, arg3, sizeof(arg3));
                if (enc && enc[0] == 'v' && arg2[0] == '@' && arg3[0] == '@') {
                    gOrigNCReceiveNotification = (void (*)(id, SEL, id, id))method_getImplementation(m);
                    method_setImplementation(m, (IMP)MCPHookNCReceiveNotification);
                }
            }
        }
    } @catch (NSException *ex) {
        [MCPLogger log:@"[MCPNotificationWatcher] NC hook install skipped: %@", ex.reason ?: ex.name];
    }

    @try {
        Class bbCls = objc_getClass("BBServer");
        if (bbCls) {
            SEL bbSel = NSSelectorFromString(@"publishBulletin:destinations:");
            Method m = class_getInstanceMethod(bbCls, bbSel);
            if (m && method_getNumberOfArguments(m) == 4) {
                const char *enc = method_getTypeEncoding(m);
                char arg2[16] = {0}, arg3[16] = {0};
                method_getArgumentType(m, 2, arg2, sizeof(arg2));
                method_getArgumentType(m, 3, arg3, sizeof(arg3));
                BOOL intArg = (arg3[0] == 'Q' || arg3[0] == 'L' || arg3[0] == 'I' || arg3[0] == 'q' || arg3[0] == 'l' || arg3[0] == 'i');
                if (enc && enc[0] == 'v' && arg2[0] == '@' && intArg) {
                    gOrigBBPublishBulletin = (void (*)(id, SEL, id, NSUInteger))method_getImplementation(m);
                    method_setImplementation(m, (IMP)MCPHookBBPublishBulletin);
                }
            }
        }
    } @catch (NSException *ex) {
        [MCPLogger log:@"[MCPNotificationWatcher] BB hook install skipped: %@", ex.reason ?: ex.name];
    }
}

- (void)ensureObserversRegistered {
    [_cond lock];
    BOOL needPaste = !_pasteObserverInstalled;
    BOOL needBB = !_bbObserverInstalled;
    _pasteObserverInstalled = YES;
    _bbObserverInstalled = YES;
    [_cond unlock];

    NSNotificationCenter *center = [NSNotificationCenter defaultCenter];
    if (needPaste) {
        [center addObserver:self
                   selector:@selector(handlePasteboardChanged:)
                       name:UIPasteboardChangedNotification
                     object:nil];
    }
    if (needBB) {
        [center addObserver:self
                   selector:@selector(handleGenericNotificationPosted:)
                       name:@"BBServerDidPublishBulletinNotification"
                     object:nil];
    }
}

- (void)handlePasteboardChanged:(NSNotification *)note {
    (void)note;
    [_cond lock];
    BOOL active = _watching && _watchClipboard;
    [_cond unlock];
    if (!active) return;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        @autoreleasepool {
            NSDictionary *clip = [[ClipboardManager sharedInstance] readClipboard];
            NSString *text = [clip[@"text"] isKindOfClass:[NSString class]] ? clip[@"text"] : @"";
            if (!text.length) return;
            NSString *digest = [NSString stringWithFormat:@"%lu:%lu", (unsigned long)text.length, (unsigned long)[text hash]];
            [self.cond lock];
            BOOL dup = [digest isEqualToString:self.lastClipboardDigest];
            if (!dup) self.lastClipboardDigest = digest;
            [self.cond unlock];
            if (dup) return;

            [self ingestNotificationWithBundleId:@"clipboard"
                                           title:@"Clipboard Changed"
                                        subtitle:@""
                                            body:text
                                        category:@"clipboard"
                                          source:@"clipboard"];
        }
    });
}

- (void)handleGenericNotificationPosted:(NSNotification *)note {
    NSDictionary *userInfo = [note.userInfo isKindOfClass:[NSDictionary class]] ? note.userInfo : nil;
    if (!userInfo) return;
    id bulletin = userInfo[@"bulletin"];
    if (bulletin) {
        MCPNotifExtractFromBulletin(bulletin);
        return;
    }
    NSString *bid = [userInfo[@"sectionID"] isKindOfClass:[NSString class]] ? userInfo[@"sectionID"] : @"";
    NSString *title = [userInfo[@"title"] isKindOfClass:[NSString class]] ? userInfo[@"title"] : @"";
    NSString *body = [userInfo[@"message"] isKindOfClass:[NSString class]] ? userInfo[@"message"] : @"";
    if (title.length || body.length) {
        [self ingestNotificationWithBundleId:bid title:title subtitle:@"" body:body category:@"" source:@"notification"];
    }
}

#pragma mark - Ingestion & Event Bus Hook

- (void)ingestNotificationWithBundleId:(NSString *)bundleId
                                 title:(NSString *)title
                              subtitle:(NSString *)subtitle
                                  body:(NSString *)body
                              category:(NSString *)category
                                source:(NSString *)source {
    NSString *cleanBundle = MCPNotifTruncate(bundleId ?: @"", 96);
    NSString *cleanTitle = MCPNotifTruncate(title ?: @"", MCP_NOTIF_MAX_TITLE_CHARS);
    NSString *cleanSub = MCPNotifTruncate(subtitle ?: @"", MCP_NOTIF_MAX_SUB_CHARS);
    NSString *cleanBody = MCPNotifTruncate(body ?: @"", MCP_NOTIF_MAX_BODY_CHARS);
    NSString *cleanCat = MCPNotifTruncate(category ?: @"", 64);
    NSString *cleanSource = source.length ? source : @"notification";

    NSString *combined = [NSString stringWithFormat:@"%@ %@ %@", cleanTitle, cleanSub, cleanBody];
    NSArray<NSString *> *otpCodes = [MCPNotificationWatcher extractOTPCodesFromText:combined pattern:nil];

    NSDictionary *entry = nil;
    BOOL accepted = NO;
    [_cond lock];
    if (_watching) {
        BOOL allowed = (_bundleFilter.count == 0) ||
                       [cleanSource isEqualToString:@"clipboard"] ||
                       [_bundleFilter containsObject:cleanBundle.lowercaseString];
        if (allowed) {
            uint64_t nextSeq = ++_latestSeq;
            entry = @{
                @"seq": @(nextSeq),
                @"ts": @([[NSDate date] timeIntervalSince1970]),
                @"bundle_id": cleanBundle,
                @"title": cleanTitle,
                @"subtitle": cleanSub,
                @"body": cleanBody,
                @"category": cleanCat,
                @"source": cleanSource,
                @"otp_codes": otpCodes ?: @[]
            };
            while (_ringBuffer.count >= _maxBuffer && _ringBuffer.count > 0) {
                [_ringBuffer removeObjectAtIndex:0];
            }
            [_ringBuffer addObject:entry];
            accepted = YES;
            [_cond broadcast];
        }
    }
    [_cond unlock];

    if (accepted && entry) {
        MCPNotificationEventHandler sink = self.onNotificationEvent;
        if (sink) {
            @try {
                sink(@"notification_received", entry);
            } @catch (NSException *ex) {
                [MCPLogger log:@"[MCPNotificationWatcher] event sink error: %@", ex.reason ?: ex.name];
            }
        }
    }
}

#pragma mark - Read-Only SMS DB Fallback

- (NSArray<NSDictionary *> *)queryRecentSMSRowsSinceEpoch:(NSTimeInterval)minEpoch senderFilter:(NSString *)senderFilter {
    NSString *dbPath = @MCP_NOTIF_SMS_DB_PATH;
    if (![[NSFileManager defaultManager] isReadableFileAtPath:dbPath]) {
        return @[];
    }
    int64_t minAppleNs = (int64_t)((MAX(minEpoch, MCP_APPLE_EPOCH_OFFSET) - MCP_APPLE_EPOCH_OFFSET) * 1e9);
    int64_t minAppleSec = (int64_t)(MAX(minEpoch, MCP_APPLE_EPOCH_OFFSET) - MCP_APPLE_EPOCH_OFFSET);

    // Try direct sqlite3_open_v2(SQLITE_OPEN_READONLY) with 1500ms busy timeout first
    NSMutableArray<NSDictionary *> *results = [NSMutableArray array];
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(dbPath.fileSystemRepresentation, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK && db) {
        sqlite3_busy_timeout(db, 1500);
        const char *sql =
            "SELECT m.ROWID, m.text, m.date, COALESCE(h.id, '') AS sender "
            "FROM message m "
            "LEFT JOIN handle h ON m.handle_id = h.ROWID "
            "WHERE m.is_from_me = 0 AND m.text IS NOT NULL AND m.text != '' "
            "AND (m.date >= ?1 OR (m.date > 0 AND m.date < 1000000000000 AND m.date >= ?2)) "
            "ORDER BY m.ROWID DESC LIMIT 20";
        sqlite3_stmt *stmt = NULL;
        if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK && stmt) {
            sqlite3_bind_int64(stmt, 1, minAppleNs);
            sqlite3_bind_int64(stmt, 2, minAppleSec);
            while (sqlite3_step(stmt) == SQLITE_ROW) {
                int64_t rowId = sqlite3_column_int64(stmt, 0);
                const unsigned char *txtBytes = sqlite3_column_text(stmt, 1);
                int txtLen = sqlite3_column_bytes(stmt, 1);
                const unsigned char *sndBytes = sqlite3_column_text(stmt, 3);
                int sndLen = sqlite3_column_bytes(stmt, 3);
                NSString *txt = txtBytes ? [[NSString alloc] initWithBytes:txtBytes length:(NSUInteger)MAX(txtLen, 0) encoding:NSUTF8StringEncoding] : @"";
                NSString *sender = sndBytes ? [[NSString alloc] initWithBytes:sndBytes length:(NSUInteger)MAX(sndLen, 0) encoding:NSUTF8StringEncoding] : @"";
                if (!txt.length) continue;
                if (senderFilter.length && ![sender.lowercaseString containsString:senderFilter.lowercaseString] &&
                    ![senderFilter.lowercaseString isEqualToString:@"com.apple.mobilesms"]) {
                    continue;
                }
                [results addObject:@{
                    @"rowid": @(rowId),
                    @"sender": sender ?: @"",
                    @"text": MCPNotifTruncate(txt, MCP_NOTIF_MAX_BODY_CHARS)
                }];
            }
            sqlite3_finalize(stmt);
        }
        sqlite3_close(db);
        return results;
    }
    if (db) sqlite3_close(db);

    // Fallback through SQLiteQueryManager if direct read failed
    NSString *sqlStr = [NSString stringWithFormat:
        @"SELECT m.ROWID, m.text, COALESCE(h.id, '') AS sender FROM message m "
         "LEFT JOIN handle h ON m.handle_id = h.ROWID "
         "WHERE m.is_from_me = 0 AND m.text IS NOT NULL AND m.text != '' "
         "AND (m.date >= %lld OR (m.date > 0 AND m.date < 1000000000000 AND m.date >= %lld)) "
         "ORDER BY m.ROWID DESC LIMIT 20", minAppleNs, minAppleSec];
    NSDictionary *qr = [[SQLiteQueryManager sharedInstance] queryDatabaseAtPath:dbPath sql:sqlStr limit:20 error:nil];
    NSArray *rows = [qr[@"rows"] isKindOfClass:[NSArray class]] ? qr[@"rows"] : @[];
    for (NSDictionary *row in rows) {
        if (![row isKindOfClass:[NSDictionary class]]) continue;
        NSString *txt = [row[@"text"] isKindOfClass:[NSString class]] ? row[@"text"] : @"";
        NSString *sender = [row[@"sender"] isKindOfClass:[NSString class]] ? row[@"sender"] : @"";
        if (!txt.length) continue;
        if (senderFilter.length && ![sender.lowercaseString containsString:senderFilter.lowercaseString] &&
            ![senderFilter.lowercaseString isEqualToString:@"com.apple.mobilesms"]) {
            continue;
        }
        [results addObject:@{
            @"rowid": row[@"ROWID"] ?: @0,
            @"sender": sender,
            @"text": MCPNotifTruncate(txt, MCP_NOTIF_MAX_BODY_CHARS)
        }];
    }
    return results;
}

#pragma mark - Public Tool Methods

- (NSDictionary *)watchNotificationsWithArgs:(NSDictionary *)args error:(NSString **)error {
    if (error) *error = nil;
    BOOL enabled = (args[@"enabled"] == nil) ? YES : [args[@"enabled"] boolValue];
    BOOL watchClip = (args[@"watch_clipboard"] == nil) ? YES : [args[@"watch_clipboard"] boolValue];
    NSInteger maxBufReq = [args[@"max_buffer"] respondsToSelector:@selector(integerValue)]
        ? [args[@"max_buffer"] integerValue] : (NSInteger)MCP_NOTIF_MAX_BUFFER_CAP;
    if (maxBufReq < (NSInteger)MCP_NOTIF_MIN_BUFFER_CAP) maxBufReq = (NSInteger)MCP_NOTIF_MIN_BUFFER_CAP;
    if (maxBufReq > (NSInteger)MCP_NOTIF_MAX_BUFFER_CAP) maxBufReq = (NSInteger)MCP_NOTIF_MAX_BUFFER_CAP;

    NSMutableSet<NSString *> *filter = [NSMutableSet set];
    if ([args[@"bundle_ids"] isKindOfClass:[NSArray class]]) {
        for (id b in args[@"bundle_ids"]) {
            if ([b isKindOfClass:[NSString class]] && [b length] > 0) {
                [filter addObject:[b lowercaseString]];
            }
        }
    }

    if (enabled) {
        [self installRuntimeHooksIfAvailable];
        [self ensureObserversRegistered];
    }

    [_cond lock];
    _watching = enabled;
    _watchClipboard = watchClip;
    _maxBuffer = (NSUInteger)maxBufReq;
    _bundleFilter = [filter copy];
    while (_ringBuffer.count > _maxBuffer && _ringBuffer.count > 0) {
        [_ringBuffer removeObjectAtIndex:0];
    }
    uint64_t seq = _latestSeq;
    NSUInteger buffered = _ringBuffer.count;
    [_cond unlock];

    return @{
        @"ok": @YES,
        @"enabled": @(enabled),
        @"watch_clipboard": @(watchClip),
        @"max_buffer": @((NSUInteger)maxBufReq),
        @"buffered_count": @(buffered),
        @"latest_seq": @(seq),
        @"bundle_filter": [filter.allObjects sortedArrayUsingSelector:@selector(compare:)],
        @"hooks_installed": @(self.hooksInstalled)
    };
}

- (NSDictionary *)getNotificationsWithArgs:(NSDictionary *)args error:(NSString **)error {
    if (error) *error = nil;
    uint64_t sinceSeq = [args[@"since_seq"] respondsToSelector:@selector(unsignedLongLongValue)]
        ? [args[@"since_seq"] unsignedLongLongValue] : 0;
    NSString *bundleFilter = [args[@"bundle_id"] isKindOfClass:[NSString class]] ? [args[@"bundle_id"] lowercaseString] : nil;
    NSString *query = [args[@"query"] isKindOfClass:[NSString class]] ? [args[@"query"] lowercaseString] : nil;
    NSInteger limitReq = [args[@"limit"] respondsToSelector:@selector(integerValue)]
        ? [args[@"limit"] integerValue] : (NSInteger)MCP_NOTIF_MAX_DEFAULT_LIMIT;
    if (limitReq < 1) limitReq = 1;
    if (limitReq > (NSInteger)MCP_NOTIF_MAX_BUFFER_CAP) limitReq = (NSInteger)MCP_NOTIF_MAX_BUFFER_CAP;
    BOOL includeClip = (args[@"include_clipboard"] == nil) ? YES : [args[@"include_clipboard"] boolValue];

    [_cond lock];
    NSArray<NSDictionary *> *snapshot = [_ringBuffer copy];
    uint64_t latest = _latestSeq;
    BOOL watching = _watching;
    [_cond unlock];

    NSMutableArray<NSDictionary *> *matched = [NSMutableArray array];
    for (NSDictionary *entry in snapshot) {
        if ([entry[@"seq"] unsignedLongLongValue] <= sinceSeq) continue;
        if (!includeClip && [entry[@"source"] isEqualToString:@"clipboard"]) continue;
        if (bundleFilter.length) {
            NSString *eb = [entry[@"bundle_id"] isKindOfClass:[NSString class]] ? [entry[@"bundle_id"] lowercaseString] : @"";
            if (![eb isEqualToString:bundleFilter] && ![eb containsString:bundleFilter]) continue;
        }
        if (query.length) {
            NSString *hay = [[NSString stringWithFormat:@"%@ %@ %@",
                              entry[@"title"] ?: @"", entry[@"subtitle"] ?: @"", entry[@"body"] ?: @""] lowercaseString];
            if (![hay containsString:query]) continue;
        }
        [matched addObject:entry];
    }

    if ((NSInteger)matched.count > limitReq) {
        NSRange tail = NSMakeRange(matched.count - (NSUInteger)limitReq, (NSUInteger)limitReq);
        matched = [[matched subarrayWithRange:tail] mutableCopy];
    }

    return @{
        @"ok": @YES,
        @"watching": @(watching),
        @"latest_seq": @(latest),
        @"count": @(matched.count),
        @"notifications": matched
    };
}

- (NSDictionary *)waitForOTPWithArgs:(NSDictionary *)args error:(NSString **)error {
    if (error) *error = nil;
    NSString *senderOrBundle = [args[@"sender_or_bundle"] isKindOfClass:[NSString class]] ? args[@"sender_or_bundle"] : nil;
    NSString *pattern = [args[@"pattern"] isKindOfClass:[NSString class]] ? args[@"pattern"] : nil;
    uint64_t sinceSeq = [args[@"since_seq"] respondsToSelector:@selector(unsignedLongLongValue)]
        ? [args[@"since_seq"] unsignedLongLongValue] : 0;
    double timeoutMs = [args[@"timeout_ms"] respondsToSelector:@selector(doubleValue)]
        ? [args[@"timeout_ms"] doubleValue] : 60000.0;
    if (!isfinite(timeoutMs)) timeoutMs = 60000.0;
    if (timeoutMs < 500.0) timeoutMs = 500.0;
    if (timeoutMs > 300000.0) timeoutMs = 300000.0;
    BOOL markClipboard = [args[@"mark_clipboard"] boolValue];

    if (pattern.length > 0) {
        NSError *rxErr = nil;
        if (![NSRegularExpression regularExpressionWithPattern:pattern options:0 error:&rxErr]) {
            if (error) *error = [NSString stringWithFormat:@"Invalid OTP regex pattern: %@", rxErr.localizedDescription ?: @"syntax error"];
            return nil;
        }
    }

    // Ensure passive capture is armed during wait_for_otp
    [self installRuntimeHooksIfAvailable];
    [self ensureObserversRegistered];
    [_cond lock];
    if (!_watching) {
        _watching = YES;
    }
    [_cond unlock];

    NSString *filterLow = senderOrBundle.lowercaseString;
    NSTimeInterval startEpoch = [[NSDate date] timeIntervalSince1970];
    NSTimeInterval startUptime = [NSProcessInfo processInfo].systemUptime;
    NSTimeInterval deadlineUptime = startUptime + (timeoutMs / 1000.0);
    NSTimeInterval nextSMSPollUptime = startUptime;
    NSString *initialClipText = nil;
    NSDictionary *initialClip = [[ClipboardManager sharedInstance] readClipboard];
    if ([initialClip[@"text"] isKindOfClass:[NSString class]]) {
        initialClipText = initialClip[@"text"];
    }

    uint64_t cursorSeq = sinceSeq;
    NSMutableSet<NSNumber *> *seenSMSRowIDs = [NSMutableSet set];
    while ([NSProcessInfo processInfo].systemUptime < deadlineUptime) @autoreleasepool {
        // 1. Check live notification/clipboard ring buffer
        [_cond lock];
        NSArray<NSDictionary *> *snap = [_ringBuffer copy];
        [_cond unlock];

        for (NSDictionary *entry in snap) {
            uint64_t seq = [entry[@"seq"] unsignedLongLongValue];
            if (seq <= cursorSeq) continue;
            cursorSeq = seq;

            if (filterLow.length) {
                NSString *eb = [entry[@"bundle_id"] isKindOfClass:[NSString class]] ? [entry[@"bundle_id"] lowercaseString] : @"";
                NSString *et = [entry[@"title"] isKindOfClass:[NSString class]] ? [entry[@"title"] lowercaseString] : @"";
                BOOL isClip = [entry[@"source"] isEqualToString:@"clipboard"];
                if (!isClip && ![eb containsString:filterLow] && ![et containsString:filterLow]) continue;
            }

            NSString *full = [NSString stringWithFormat:@"%@ %@ %@",
                              entry[@"title"] ?: @"", entry[@"subtitle"] ?: @"", entry[@"body"] ?: @""];
            NSArray<NSString *> *codes = [MCPNotificationWatcher extractOTPCodesFromText:full pattern:pattern];
            if (codes.count > 0) {
                NSString *code = codes.firstObject;
                if (markClipboard) [[ClipboardManager sharedInstance] writeText:code];
                double waitedMs = ([NSProcessInfo processInfo].systemUptime - startUptime) * 1000.0;
                return @{
                    @"ok": @YES,
                    @"found": @YES,
                    @"code": code,
                    @"source": entry[@"source"] ?: @"notification",
                    @"bundle_id": entry[@"bundle_id"] ?: @"",
                    @"seq": @(seq),
                    @"message_preview": MCPNotifTruncate(entry[@"body"] ?: entry[@"title"] ?: @"", 180),
                    @"waited_ms": @(waitedMs)
                };
            }
        }

        // 2. Check clipboard change directly (handles polling even if UIPasteboardChangedNotification was coalesced)
        NSDictionary *clip = [[ClipboardManager sharedInstance] readClipboard];
        NSString *clipText = [clip[@"text"] isKindOfClass:[NSString class]] ? clip[@"text"] : nil;
        if (clipText.length && ![clipText isEqualToString:initialClipText]) {
            initialClipText = clipText;
            NSArray<NSString *> *clipCodes = [MCPNotificationWatcher extractOTPCodesFromText:clipText pattern:pattern];
            if (clipCodes.count > 0) {
                NSString *code = clipCodes.firstObject;
                if (markClipboard) [[ClipboardManager sharedInstance] writeText:code];
                double waitedMs = ([NSProcessInfo processInfo].systemUptime - startUptime) * 1000.0;
                return @{
                    @"ok": @YES,
                    @"found": @YES,
                    @"code": code,
                    @"source": @"clipboard",
                    @"message_preview": MCPNotifTruncate(clipText, 180),
                    @"waited_ms": @(waitedMs)
                };
            }
        }

        // 3. Periodic read-only sms.db fallback (every 1.5s)
        NSTimeInterval nowUp = [NSProcessInfo processInfo].systemUptime;
        if (nowUp >= nextSMSPollUptime) {
            nextSMSPollUptime = nowUp + 1.5;
            NSArray<NSDictionary *> *smsRows = [self queryRecentSMSRowsSinceEpoch:(startEpoch - 30.0)
                                                                     senderFilter:senderOrBundle];
            for (NSDictionary *row in smsRows) {
                NSNumber *rid = [row[@"rowid"] isKindOfClass:[NSNumber class]] ? row[@"rowid"] : nil;
                if (rid && [seenSMSRowIDs containsObject:rid]) continue;
                if (rid) [seenSMSRowIDs addObject:rid];
                NSString *txt = row[@"text"] ?: @"";
                NSArray<NSString *> *smsCodes = [MCPNotificationWatcher extractOTPCodesFromText:txt pattern:pattern];
                if (smsCodes.count > 0) {
                    NSString *code = smsCodes.firstObject;
                    if (markClipboard) [[ClipboardManager sharedInstance] writeText:code];
                    double waitedMs = ([NSProcessInfo processInfo].systemUptime - startUptime) * 1000.0;
                    return @{
                        @"ok": @YES,
                        @"found": @YES,
                        @"code": code,
                        @"source": @"sms_db",
                        @"sender": row[@"sender"] ?: @"",
                        @"message_preview": MCPNotifTruncate(txt, 180),
                        @"waited_ms": @(waitedMs)
                    };
                }
            }
        }

        // Sleep on NSCondition so incoming live notifications wake us immediately
        NSTimeInterval remain = deadlineUptime - [NSProcessInfo processInfo].systemUptime;
        if (remain <= 0.0) break;
        [_cond lock];
        if (_latestSeq <= cursorSeq) {
            [_cond waitUntilDate:[NSDate dateWithTimeIntervalSinceNow:MIN(remain, 0.5)]];
        }
        [_cond unlock];
    }

    double waitedMs = ([NSProcessInfo processInfo].systemUptime - startUptime) * 1000.0;
    return @{
        @"ok": @YES,
        @"found": @NO,
        @"code": @"",
        @"source": @"timeout",
        @"waited_ms": @(waitedMs)
    };
}

@end
