#import "MCPObserveEngine.h"
#import "MCPGeometry.h"
#import "MCPAlertWatcher.h"
#import "../MCPTime.h"
#import "../../ScreenManager.h"
#import "../../AccessibilityManager.h"
#import "../../OCRManager.h"
#import "../../AppManager.h"
#include <math.h>
#include <stdlib.h>

static const NSUInteger kMCPObserveMaxSnapshots = 8;
static const uint32_t kMCPObserveSnapshotTTLMs = 30000;
static const double kMCPObserveFusionIoUThreshold = 0.50;
static const NSInteger kMCPObserveDefaultImageMaxWidth = 540;
static const NSInteger kMCPObserveMinImageMaxWidth = 160;
static const NSInteger kMCPObserveMaxImageMaxWidth = 1440;
static const double kMCPObserveDefaultImageQuality = 0.55;
static const NSUInteger kMCPObserveDefaultAXTimeoutMs = 1200;
static const NSUInteger kMCPObserveDefaultMaxTargets = 80;
static const NSUInteger kMCPObserveMinTargets = 1;
static const NSUInteger kMCPObserveMaxTargets = 250;
static const double kMCPObserveDefaultMinConfidence = 0.35;

static NSInteger MCPObserveClampInt(id raw, NSInteger fallback, NSInteger minVal, NSInteger maxVal) {
    if (![raw respondsToSelector:@selector(integerValue)]) return fallback;
    NSInteger v = [raw integerValue];
    if (v < minVal) return minVal;
    if (v > maxVal) return maxVal;
    return v;
}

static double MCPObserveClampDouble(id raw, double fallback, double minVal, double maxVal) {
    if (![raw respondsToSelector:@selector(doubleValue)]) return fallback;
    double v = [raw doubleValue];
    if (!isfinite(v)) return fallback;
    if (v < minVal) return minVal;
    if (v > maxVal) return maxVal;
    return v;
}

static BOOL MCPObserveBoolArg(id raw, BOOL fallback) {
    if (!raw || raw == NSNull.null) return fallback;
    if ([raw respondsToSelector:@selector(boolValue)]) return [raw boolValue];
    return fallback;
}

static NSString *MCPObserveCleanString(id value) {
    if (![value isKindOfClass:[NSString class]]) return @"";
    return [(NSString *)value stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
}

static BOOL MCPObserveExtractRect(NSDictionary *dict, CGRect *outRect) {
    if (![dict isKindOfClass:[NSDictionary class]] || !outRect) return NO;
    id xObj = dict[@"x"];
    id yObj = dict[@"y"];
    id wObj = dict[@"width"] ?: dict[@"w"];
    id hObj = dict[@"height"] ?: dict[@"h"];
    if (![xObj respondsToSelector:@selector(doubleValue)] ||
        ![yObj respondsToSelector:@selector(doubleValue)] ||
        ![wObj respondsToSelector:@selector(doubleValue)] ||
        ![hObj respondsToSelector:@selector(doubleValue)]) {
        return NO;
    }
    double x = [xObj doubleValue];
    double y = [yObj doubleValue];
    double w = [wObj doubleValue];
    double h = [hObj doubleValue];
    if (!isfinite(x) || !isfinite(y) || !isfinite(w) || !isfinite(h) || w <= 0.5 || h <= 0.5) {
        return NO;
    }
    *outRect = CGRectMake((CGFloat)x, (CGFloat)y, (CGFloat)w, (CGFloat)h);
    return YES;
}

static BOOL MCPObserveExtractPoint(NSDictionary *dict, CGPoint *outPoint) {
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

static NSDictionary *MCPObserveFrameDict(CGRect r) {
    return @{
        @"x": @((NSInteger)lrint(CGRectGetMinX(r))),
        @"y": @((NSInteger)lrint(CGRectGetMinY(r))),
        @"width": @((NSInteger)lrint(CGRectGetWidth(r))),
        @"height": @((NSInteger)lrint(CGRectGetHeight(r)))
    };
}

static NSDictionary *MCPObservePointDict(CGPoint p) {
    return @{
        @"x": @((NSInteger)lrint(p.x)),
        @"y": @((NSInteger)lrint(p.y))
    };
}

static NSString *MCPObserveInferRoleFromAX(NSDictionary *raw) {
    NSString *role = MCPObserveCleanString(raw[@"role"]);
    if (role.length > 0) return role.lowercaseString;
    NSString *type = MCPObserveCleanString(raw[@"type"]);
    if (type.length > 0) return type.lowercaseString;
    return @"element";
}

static NSMutableDictionary *MCPObserveNormalizeAXElement(NSDictionary *raw, CGRect screenBounds) {
    if (![raw isKindOfClass:[NSDictionary class]]) return nil;
    CGRect frame = CGRectZero;
    if (!MCPObserveExtractRect(raw[@"visible_rect"], &frame) &&
        !MCPObserveExtractRect(raw[@"rect"], &frame) &&
        !MCPObserveExtractRect(raw[@"frame"], &frame)) {
        return nil;
    }
    if (!CGRectIsEmpty(screenBounds)) {
        CGRect clipped = CGRectIntersection(screenBounds, frame);
        if (CGRectIsNull(clipped) || CGRectIsEmpty(clipped)) return nil;
        frame = clipped;
    }

    CGPoint tap = CGPointMake(CGRectGetMidX(frame), CGRectGetMidY(frame));
    CGPoint rawTap = CGPointZero;
    if ((MCPObserveExtractPoint(raw[@"tap"], &rawTap) ||
         MCPObserveExtractPoint(raw[@"center_point"], &rawTap)) &&
        CGRectContainsPoint(CGRectInset(frame, -2.0, -2.0), rawTap)) {
        tap = rawTap;
    }

    NSString *text = MCPObserveCleanString(raw[@"text"]);
    NSString *label = MCPObserveCleanString(raw[@"label"]);
    NSString *value = MCPObserveCleanString(raw[@"value"]);
    NSString *ident = MCPObserveCleanString(raw[@"accessibility_id"]);
    if (!ident.length) ident = MCPObserveCleanString(raw[@"identifier"]);
    if (!text.length) text = label.length ? label : value;
    if (!label.length) label = text;

    BOOL clickable = raw[@"clickable"] ? [raw[@"clickable"] boolValue] : NO;
    NSMutableDictionary *item = [NSMutableDictionary dictionary];
    item[@"text"] = text;
    item[@"label"] = label;
    if (ident.length > 0) item[@"accessibility_id"] = ident;
    if (value.length > 0 && ![value isEqualToString:text]) item[@"value"] = value;
    NSArray *aliases = [raw[@"aliases"] isKindOfClass:[NSArray class]] ? raw[@"aliases"] : nil;
    if (aliases.count > 0) item[@"aliases"] = aliases;
    item[@"role"] = MCPObserveInferRoleFromAX(raw);
    item[@"source"] = @"ax";
    item[@"frame"] = MCPObserveFrameDict(frame);
    item[@"tap"] = MCPObservePointDict(tap);
    item[@"clickable"] = @(clickable);
    item[@"confidence"] = @1.0;
    return item;
}

static NSMutableDictionary *MCPObserveNormalizeOCRBlock(NSDictionary *raw, CGRect screenBounds) {
    if (![raw isKindOfClass:[NSDictionary class]]) return nil;
    NSString *text = MCPObserveCleanString(raw[@"text"]);
    if (!text.length || text.length > 512) return nil;

    CGRect frame = CGRectZero;
    if (!MCPObserveExtractRect(raw[@"rect"], &frame) &&
        !MCPObserveExtractRect(raw[@"frame"], &frame)) {
        return nil;
    }
    if (!CGRectIsEmpty(screenBounds)) {
        CGRect clipped = CGRectIntersection(screenBounds, frame);
        if (CGRectIsNull(clipped) || CGRectIsEmpty(clipped)) return nil;
        frame = clipped;
    }

    CGPoint tap = CGPointMake(CGRectGetMidX(frame), CGRectGetMidY(frame));
    CGPoint rawTap = CGPointZero;
    if (MCPObserveExtractPoint(raw[@"tap"], &rawTap) &&
        CGRectContainsPoint(CGRectInset(frame, -2.0, -2.0), rawTap)) {
        tap = rawTap;
    }

    double conf = [raw[@"confidence"] respondsToSelector:@selector(doubleValue)]
        ? [raw[@"confidence"] doubleValue] : 0.0;
    if (!isfinite(conf)) conf = 0.0;
    conf = MAX(0.0, MIN(1.0, conf));

    NSMutableDictionary *item = [NSMutableDictionary dictionary];
    item[@"text"] = text;
    item[@"label"] = text;
    item[@"role"] = @"text";
    item[@"source"] = @"ocr";
    item[@"frame"] = MCPObserveFrameDict(frame);
    item[@"tap"] = MCPObservePointDict(tap);
    item[@"clickable"] = @NO;
    item[@"confidence"] = @(round(conf * 100.0) / 100.0);
    return item;
}

static MCPBox MCPObserveBoxFromTarget(NSDictionary *target) {
    CGRect r = CGRectZero;
    if (!MCPObserveExtractRect(target[@"frame"], &r)) {
        return (MCPBox){0, 0, 0, 0};
    }
    return (MCPBox){r.origin.x, r.origin.y, r.size.width, r.size.height};
}

static NSArray<NSDictionary *> *MCPObserveFuseTargets(NSArray<NSMutableDictionary *> *axTargets,
                                                      NSArray<NSMutableDictionary *> *ocrTargets,
                                                      NSUInteger maxTargets,
                                                      NSString *ocrEngine) {
    NSMutableArray<NSMutableDictionary *> *merged = [NSMutableArray arrayWithCapacity:MIN(maxTargets, axTargets.count + ocrTargets.count)];
    NSUInteger boxCapacity = MAX((NSUInteger)1, axTargets.count + ocrTargets.count);
    MCPBox *boxes = (MCPBox *)calloc(boxCapacity, sizeof(MCPBox));
    if (!boxes) return @[];

    NSUInteger boxCount = 0;
    @try {
        for (NSMutableDictionary *axItem in axTargets) {
            if (boxCount >= boxCapacity) break;
            boxes[boxCount++] = MCPObserveBoxFromTarget(axItem);
            [merged addObject:axItem];
        }

        for (NSMutableDictionary *ocrItem in ocrTargets) {
            MCPBox ob = MCPObserveBoxFromTarget(ocrItem);
            if (ob.w <= 0 || ob.h <= 0) continue;
            ptrdiff_t hit = MCPBestOverlap(ob, boxes, boxCount, kMCPObserveFusionIoUThreshold);
            if (hit >= 0) {
                NSMutableDictionary *existing = merged[(NSUInteger)hit];
                existing[@"source"] = @"ax+ocr";
                NSString *ocrText = ocrItem[@"text"] ?: @"";
                if (ocrText.length > 0) {
                    existing[@"ocr_text"] = ocrText;
                    if ([existing[@"text"] length] == 0) {
                        existing[@"text"] = ocrText;
                    }
                    if ([existing[@"label"] length] == 0) {
                        existing[@"label"] = ocrText;
                    }
                }
                double prevConf = [existing[@"confidence"] doubleValue];
                double ocrConf = [ocrItem[@"confidence"] doubleValue];
                existing[@"confidence"] = @(MAX(prevConf, ocrConf));
                if (ocrEngine.length > 0) existing[@"ocr_engine"] = ocrEngine;
            } else if (boxCount < boxCapacity) {
                if (ocrEngine.length > 0) ocrItem[@"ocr_engine"] = ocrEngine;
                boxes[boxCount++] = ob;
                [merged addObject:ocrItem];
            }
        }
    } @finally {
        free(boxes);
    }

    // Sort top-to-bottom (12pt row bucket so same-row controls stay left-to-right), then left-to-right.
    [merged sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        NSDictionary *fa = a[@"frame"];
        NSDictionary *fb = b[@"frame"];
        NSInteger ay = [fa[@"y"] integerValue];
        NSInteger by = [fb[@"y"] integerValue];
        NSInteger aBucket = ay / 12;
        NSInteger bBucket = by / 12;
        if (aBucket != bBucket) return aBucket < bBucket ? NSOrderedAscending : NSOrderedDescending;
        NSInteger ax = [fa[@"x"] integerValue];
        NSInteger bx = [fb[@"x"] integerValue];
        if (ax != bx) return ax < bx ? NSOrderedAscending : NSOrderedDescending;
        return ay < by ? NSOrderedAscending : (ay > by ? NSOrderedDescending : NSOrderedSame);
    }];

    NSUInteger finalCount = MIN(merged.count, maxTargets);
    NSMutableArray<NSDictionary *> *numbered = [NSMutableArray arrayWithCapacity:finalCount];
    for (NSUInteger i = 0; i < finalCount; i++) {
        NSMutableDictionary *item = merged[i];
        item[@"id"] = @(i + 1);
        [numbered addObject:[item copy]];
    }
    return numbered;
}

static NSData *MCPObserveRenderJPEG(UIImage *image,
                                    CGSize screenPointSize,
                                    NSArray<NSDictionary *> *targets,
                                    BOOL annotateSoM,
                                    NSInteger maxWidth,
                                    double quality,
                                    CGSize *outPixelSize) {
    if (!image) return nil;
    CGImageRef cg = image.CGImage;
    CGSize srcPx = cg ? CGSizeMake((CGFloat)CGImageGetWidth(cg), (CGFloat)CGImageGetHeight(cg))
                      : CGSizeMake(image.size.width * MAX(image.scale, 1.0),
                                   image.size.height * MAX(image.scale, 1.0));
    if (srcPx.width < 1.0 || srcPx.height < 1.0) return nil;

    CGFloat scaleFactor = (srcPx.width > (CGFloat)maxWidth) ? ((CGFloat)maxWidth / srcPx.width) : 1.0;
    CGSize outSize = CGSizeMake(MAX(1.0, round(srcPx.width * scaleFactor)),
                                MAX(1.0, round(srcPx.height * scaleFactor)));
    if (outPixelSize) *outPixelSize = outSize;

    CGFloat ptW = (screenPointSize.width > 1.0) ? screenPointSize.width : image.size.width;
    CGFloat ptH = (screenPointSize.height > 1.0) ? screenPointSize.height : image.size.height;
    if (ptW < 1.0) ptW = outSize.width;
    if (ptH < 1.0) ptH = outSize.height;
    CGFloat sx = outSize.width / ptW;
    CGFloat sy = outSize.height / ptH;

    UIGraphicsImageRendererFormat *format = [UIGraphicsImageRendererFormat defaultFormat];
    format.scale = 1.0;
    format.opaque = YES;
    if (@available(iOS 12.0, *)) {
        format.preferredRange = UIGraphicsImageRendererFormatRangeStandard;
    }

    UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithSize:outSize format:format];
    NSData *jpeg = [renderer JPEGDataWithCompressionQuality:(CGFloat)quality actions:^(UIGraphicsImageRendererContext *ctx) {
        [image drawInRect:CGRectMake(0, 0, outSize.width, outSize.height)];
        if (!annotateSoM || targets.count == 0) return;

        CGContextRef c = ctx.CGContext;
        UIFont *badgeFont = [UIFont boldSystemFontOfSize:10.5];
        NSDictionary *textAttrs = @{
            NSFontAttributeName: badgeFont,
            NSForegroundColorAttributeName: UIColor.whiteColor
        };

        NSMutableArray<NSValue *> *placedBadges = [NSMutableArray arrayWithCapacity:targets.count];

        for (NSDictionary *target in targets) {
            CGRect ptRect = CGRectZero;
            if (!MCPObserveExtractRect(target[@"frame"], &ptRect)) continue;

            CGRect drawRect = CGRectMake(ptRect.origin.x * sx,
                                         ptRect.origin.y * sy,
                                         MAX(2.0, ptRect.size.width * sx),
                                         MAX(2.0, ptRect.size.height * sy));
            drawRect = CGRectIntersection(drawRect, CGRectMake(0, 0, outSize.width, outSize.height));
            if (CGRectIsNull(drawRect) || CGRectIsEmpty(drawRect)) continue;

            NSString *source = target[@"source"] ?: @"";
            BOOL isFused = [source isEqualToString:@"ax+ocr"];
            BOOL isOCR = [source isEqualToString:@"ocr"];

            UIColor *strokeColor;
            UIColor *badgeColor;
            if (isFused) {
                strokeColor = [UIColor colorWithRed:0.04 green:0.78 blue:0.46 alpha:0.95];
                badgeColor = [UIColor colorWithRed:0.02 green:0.46 blue:0.26 alpha:0.94];
            } else if (isOCR) {
                strokeColor = [UIColor colorWithRed:0.98 green:0.55 blue:0.08 alpha:0.95];
                badgeColor = [UIColor colorWithRed:0.76 green:0.32 blue:0.02 alpha:0.94];
            } else {
                strokeColor = [UIColor colorWithRed:0.08 green:0.52 blue:0.98 alpha:0.95];
                badgeColor = [UIColor colorWithRed:0.04 green:0.26 blue:0.64 alpha:0.94];
            }

            // Dark outer halo improves legibility on white backgrounds without washing out dark UI.
            CGContextSaveGState(c);
            UIBezierPath *boxPath = [UIBezierPath bezierPathWithRoundedRect:drawRect cornerRadius:3.0];
            CGContextSetRGBStrokeColor(c, 0, 0, 0, 0.55);
            CGContextSetLineWidth(c, 2.5);
            CGContextAddPath(c, boxPath.CGPath);
            CGContextStrokePath(c);

            CGContextSetStrokeColorWithColor(c, strokeColor.CGColor);
            CGContextSetLineWidth(c, 1.3);
            CGContextAddPath(c, boxPath.CGPath);
            CGContextStrokePath(c);
            CGContextRestoreGState(c);

            NSString *badgeLabel = [NSString stringWithFormat:@"%@", target[@"id"] ?: @0];
            CGSize labelSize = [badgeLabel sizeWithAttributes:textAttrs];
            CGFloat bw = ceil(labelSize.width) + 6.0;
            CGFloat bh = ceil(labelSize.height) + 2.0;
            CGFloat bx = drawRect.origin.x;
            CGFloat by = drawRect.origin.y - bh - 1.0;
            if (by < 1.0) by = drawRect.origin.y + 1.0;
            bx = MAX(1.0, MIN(bx, outSize.width - bw - 1.0));
            by = MAX(1.0, MIN(by, outSize.height - bh - 1.0));
            CGRect badgeRect = CGRectMake(bx, by, bw, bh);

            // Light nudge right if this pill collides directly with an already drawn pill.
            for (int attempt = 0; attempt < 3; attempt++) {
                BOOL collides = NO;
                for (NSValue *prevVal in placedBadges) {
                    if (CGRectIntersectsRect(badgeRect, prevVal.CGRectValue)) {
                        collides = YES;
                        break;
                    }
                }
                if (!collides) break;
                CGFloat nextX = badgeRect.origin.x + bw + 2.0;
                if (nextX + bw <= outSize.width - 1.0) {
                    badgeRect.origin.x = nextX;
                } else {
                    badgeRect.origin.y = MIN(badgeRect.origin.y + bh + 1.0, outSize.height - bh - 1.0);
                    badgeRect.origin.x = bx;
                }
            }
            [placedBadges addObject:[NSValue valueWithCGRect:badgeRect]];

            CGContextSaveGState(c);
            UIBezierPath *pill = [UIBezierPath bezierPathWithRoundedRect:badgeRect cornerRadius:3.5];
            CGContextSetFillColorWithColor(c, badgeColor.CGColor);
            CGContextAddPath(c, pill.CGPath);
            CGContextFillPath(c);
            CGContextSetRGBStrokeColor(c, 1.0, 1.0, 1.0, 0.85);
            CGContextSetLineWidth(c, 0.75);
            CGContextAddPath(c, pill.CGPath);
            CGContextStrokePath(c);
            CGContextRestoreGState(c);

            [badgeLabel drawAtPoint:CGPointMake(badgeRect.origin.x + 3.0, badgeRect.origin.y + 1.0)
                     withAttributes:textAttrs];
        }
    }];
    return jpeg;
}

@implementation MCPObserveEngine {
    NSMutableDictionary<NSString *, NSDictionary *> *_snapshots;
    NSMutableArray<NSString *> *_snapshotOrder;
}

+ (instancetype)sharedInstance {
    static MCPObserveEngine *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[MCPObserveEngine alloc] init];
    });
    return instance;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _snapshots = [NSMutableDictionary dictionaryWithCapacity:kMCPObserveMaxSnapshots];
        _snapshotOrder = [NSMutableArray arrayWithCapacity:kMCPObserveMaxSnapshots];
    }
    return self;
}

+ (NSArray<NSDictionary *> *)toolDefinitions {
    return @[
        @{
            @"name": @"observe_screen",
            @"description": @"Capture the current screen in a single turn: fuses bounded Accessibility UI elements with automatic Vision/PaddleOCR fallback, assigns numbered Set-of-Marks badges [1]..[N] on a scaled JPEG image, computes a 64-bit screen dHash, reports frontmost app/lock/screen_on/active alerts, and caches target IDs under snapshot_id (30s TTL) for fast tap_target/fill_target.",
            @"annotations": @{
                @"title": @"Observe Screen (Fused AX + OCR + SoM)",
                @"readOnlyHint": @YES,
                @"destructiveHint": @NO,
                @"idempotentHint": @YES,
                @"openWorldHint": @NO
            },
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"mode": @{
                        @"type": @"string",
                        @"enum": @[@"compact", @"full", @"minimal"],
                        @"default": @"compact",
                        @"description": @"compact: balanced fused output + OCR fallback; full: always run OCR alongside AX with extra metadata; minimal: leanest output skipping OCR unless AX returns 0."
                    },
                    @"include_image": @{
                        @"type": @"boolean",
                        @"default": @YES,
                        @"description": @"Attach a scaled JPEG screenshot to the MCP response."
                    },
                    @"annotate_som": @{
                        @"type": @"boolean",
                        @"default": @YES,
                        @"description": @"Draw numbered Set-of-Marks bounding boxes and pill badges [1]..[N] onto the returned JPEG."
                    },
                    @"image_max_width": @{
                        @"type": @"integer",
                        @"minimum": @160,
                        @"maximum": @1440,
                        @"default": @540,
                        @"description": @"Maximum output JPEG width in pixels (160..1440)."
                    },
                    @"image_quality": @{
                        @"type": @"number",
                        @"minimum": @0.1,
                        @"maximum": @0.95,
                        @"default": @0.55,
                        @"description": @"JPEG compression quality (0.1..0.95)."
                    },
                    @"ocr_engine": @{
                        @"type": @"string",
                        @"enum": @[@"vision", @"paddleocr"],
                        @"default": @"vision",
                        @"description": @"OCR backend when OCR runs."
                    },
                    @"ax_timeout_ms": @{
                        @"type": @"integer",
                        @"minimum": @200,
                        @"maximum": @10000,
                        @"default": @1200,
                        @"description": @"Monotonic timeout in ms for the Accessibility query before falling back to OCR."
                    },
                    @"max_targets": @{
                        @"type": @"integer",
                        @"minimum": @1,
                        @"maximum": @250,
                        @"default": @80,
                        @"description": @"Maximum fused targets to number and return."
                    }
                }
            }
        }
    ];
}

+ (uint64_t)dHashForImage:(nullable UIImage *)image {
    if (!image) return 0;
    CGImageRef cg = image.CGImage;
    if (!cg) return 0;
    uint8_t rows[8][9];
    memset(rows, 0, sizeof(rows));
    CGColorSpaceRef gray = CGColorSpaceCreateDeviceGray();
    if (!gray) return 0;
    CGContextRef ctx = CGBitmapContextCreate(rows, 9, 8, 8, 9, gray, (CGBitmapInfo)kCGImageAlphaNone);
    CGColorSpaceRelease(gray);
    if (!ctx) return 0;
    CGContextSetInterpolationQuality(ctx, kCGInterpolationHigh);
    CGContextDrawImage(ctx, CGRectMake(0, 0, 9, 8), cg);
    CGContextRelease(ctx);
    return MCPDHash64(&rows[0][0], 9);
}

- (void)pruneSnapshotsLocked:(uint64_t)now {
    NSUInteger idx = 0;
    while (idx < _snapshotOrder.count) {
        NSString *sid = _snapshotOrder[idx];
        NSDictionary *entry = _snapshots[sid];
        uint64_t expires = [entry[@"expires"] unsignedLongLongValue];
        if (!entry || expires <= now) {
            [_snapshots removeObjectForKey:sid];
            [_snapshotOrder removeObjectAtIndex:idx];
        } else {
            idx++;
        }
    }
    while (_snapshotOrder.count > kMCPObserveMaxSnapshots) {
        NSString *oldest = _snapshotOrder.firstObject;
        if (oldest) [_snapshots removeObjectForKey:oldest];
        [_snapshotOrder removeObjectAtIndex:0];
    }
}

- (void)invalidateSnapshots {
    @synchronized (self) {
        [_snapshots removeAllObjects];
        [_snapshotOrder removeAllObjects];
    }
}

- (nullable NSDictionary *)snapshotInfoForId:(nullable NSString *)snapshotId {
    uint64_t now = MCPNow();
    @synchronized (self) {
        [self pruneSnapshotsLocked:now];
        NSString *key = (snapshotId.length > 0) ? snapshotId : _snapshotOrder.lastObject;
        if (!key.length) return nil;
        NSDictionary *entry = _snapshots[key];
        if (!entry) return nil;
        // Promote on hit to preserve LRU semantics.
        [_snapshotOrder removeObject:key];
        [_snapshotOrder addObject:key];
        return entry;
    }
}

- (nullable NSDictionary *)resolveTargetInSnapshot:(nullable NSString *)snapshotId
                                          targetId:(NSInteger)targetId {
    if (targetId <= 0) return nil;
    NSDictionary *entry = [self snapshotInfoForId:snapshotId];
    if (!entry) return nil;
    NSDictionary *byId = entry[@"targets_by_id"];
    if ([byId isKindOfClass:[NSDictionary class]]) {
        NSDictionary *target = byId[@(targetId)];
        if ([target isKindOfClass:[NSDictionary class]]) {
            NSMutableDictionary *enriched = [target mutableCopy];
            if (entry[@"snapshot_id"]) enriched[@"snapshot_id"] = entry[@"snapshot_id"];
            return [enriched copy];
        }
    }
    return nil;
}

- (uint64_t)currentScreenDHash {
    UIImage *image = [[ScreenManager sharedInstance] captureScreenImage];
    if (!image) return 0;
    return [MCPObserveEngine dHashForImage:image];
}

- (nullable NSString *)currentScreenDHashHex {
    UIImage *image = [[ScreenManager sharedInstance] captureScreenImage];
    if (!image || !image.CGImage) return nil;
    uint64_t hash = [MCPObserveEngine dHashForImage:image];
    return [NSString stringWithFormat:@"%016llx", (unsigned long long)hash];
}

- (nullable NSDictionary *)observeScreenWithArgs:(NSDictionary *)args
                                     outJPEGData:(NSData * _Nullable * _Nullable)outJPEG
                                           error:(NSString * _Nullable * _Nullable)error {
    uint64_t startNS = MCPNow();
    if (outJPEG) *outJPEG = nil;
    if (error) *error = nil;
    if (![args isKindOfClass:[NSDictionary class]]) args = @{};

    NSString *mode = MCPObserveCleanString(args[@"mode"]).lowercaseString;
    if (!mode.length) mode = @"compact";
    if (![mode isEqualToString:@"compact"] &&
        ![mode isEqualToString:@"full"] &&
        ![mode isEqualToString:@"minimal"]) {
        if (error) *error = @"Invalid mode: expected 'compact', 'full', or 'minimal'";
        return nil;
    }

    BOOL includeImage = MCPObserveBoolArg(args[@"include_image"], YES);
    BOOL annotateSoM = MCPObserveBoolArg(args[@"annotate_som"], YES);
    NSInteger imageMaxWidth = MCPObserveClampInt(args[@"image_max_width"],
                                                 kMCPObserveDefaultImageMaxWidth,
                                                 kMCPObserveMinImageMaxWidth,
                                                 kMCPObserveMaxImageMaxWidth);
    double imageQuality = MCPObserveClampDouble(args[@"image_quality"],
                                                kMCPObserveDefaultImageQuality,
                                                0.1, 0.95);
    NSString *ocrEngine = MCPObserveCleanString(args[@"ocr_engine"]).lowercaseString;
    if (!ocrEngine.length) ocrEngine = @"vision";
    NSString *engineErr = nil;
    if (![OCRManager validateEngine:ocrEngine error:&engineErr]) {
        if (error) *error = engineErr ?: @"Invalid ocr_engine";
        return nil;
    }
    NSUInteger axTimeoutMs = (NSUInteger)MCPObserveClampInt(args[@"ax_timeout_ms"],
                                                            (NSInteger)kMCPObserveDefaultAXTimeoutMs,
                                                            200, 10000);
    NSUInteger maxTargets = (NSUInteger)MCPObserveClampInt(args[@"max_targets"],
                                                           (NSInteger)kMCPObserveDefaultMaxTargets,
                                                           (NSInteger)kMCPObserveMinTargets,
                                                           (NSInteger)kMCPObserveMaxTargets);
    double minConfidence = MCPObserveClampDouble(args[@"min_confidence"],
                                                 kMCPObserveDefaultMinConfidence,
                                                 0.0, 1.0);
    NSArray<NSString *> *languages = [args[@"languages"] isKindOfClass:[NSArray class]] ? args[@"languages"] : nil;
    BOOL skipAX = MCPObserveBoolArg(args[@"skip_ax"], NO);
    BOOL skipAlerts = MCPObserveBoolArg(args[@"skip_alerts"], NO);
    BOOL ocrFast = args[@"ocr_fast"] ? MCPObserveBoolArg(args[@"ocr_fast"], YES) : ![mode isEqualToString:@"full"];

    // 1. Capture screen + geometry once so image, dHash, and coordinate normalization stay aligned.
    MCPScreenGeometry geometry;
    memset(&geometry, 0, sizeof(geometry));
    UIImage *screenImage = [[ScreenManager sharedInstance] captureScreenImageWithGeometry:&geometry];
    CGRect screenBounds = geometry.fixedBounds;
    if (CGRectIsEmpty(screenBounds) && screenImage) {
        screenBounds = CGRectMake(0, 0, screenImage.size.width, screenImage.size.height);
    }

    BOOL hasDHash = (screenImage != nil && screenImage.CGImage != NULL);
    uint64_t dhashValue = hasDHash ? [MCPObserveEngine dHashForImage:screenImage] : 0;
    NSString *dhashHex = hasDHash
        ? [NSString stringWithFormat:@"%016llx", (unsigned long long)dhashValue]
        : @"";

    // 2. Read device state, frontmost app, and active system alerts.
    NSDictionary *interactionState = [[ScreenManager sharedInstance] deviceInteractionState] ?: @{};
    NSDictionary *frontmostRaw = [[AppManager sharedInstance] getFrontmostApp] ?: @{};
    if (frontmostRaw.count == 0) {
        frontmostRaw = [[AccessibilityManager sharedInstance] frontmostApplicationInfo] ?: @{};
    }
    NSMutableDictionary *frontmost = [NSMutableDictionary dictionary];
    NSString *bid = frontmostRaw[@"bundleId"] ?: frontmostRaw[@"bundle_id"] ?: @"";
    NSString *appName = frontmostRaw[@"name"] ?: frontmostRaw[@"processName"] ?: @"";
    if (bid.length > 0) frontmost[@"bundle_id"] = bid;
    if (appName.length > 0) frontmost[@"name"] = appName;
    if (frontmostRaw[@"pid"]) frontmost[@"pid"] = frontmostRaw[@"pid"];

    NSArray *alerts = @[];
    if (!skipAlerts) {
        NSDictionary *alertInfo = [[MCPAlertWatcher sharedInstance] inspectActiveAlert];
        if ([alertInfo isKindOfClass:[NSDictionary class]] && [alertInfo[@"present"] boolValue]) {
            alerts = @[alertInfo];
        }
    }

    // 3. Bounded Accessibility query.
    NSMutableArray<NSMutableDictionary *> *axTargets = [NSMutableArray array];
    NSString *axStatus = @"skipped";
    double axElapsedMs = 0.0;
    NSString *axRuntimeMode = [[AccessibilityManager sharedInstance] cachedAXRuntimeMode];
    if (!skipAX) {
        uint64_t axStart = MCPNow();
        NSDictionary *axResult = [[AccessibilityManager sharedInstance] getUIElementsWithOptions:@{
            @"max_elements": @(maxTargets),
            @"visible_only": @YES,
            @"clickable_only": @NO,
            @"include_frontmost": @NO
        } timeoutMs:axTimeoutMs];
        axElapsedMs = (MCPNow() - axStart) / 1000000.0;
        if ([axResult[@"ax_status"] isKindOfClass:[NSString class]]) {
            axStatus = axResult[@"ax_status"];
        } else {
            axStatus = [axResult[@"ok"] boolValue] ? @"ok" : @"error";
        }
        if ([axResult[@"axRuntimeMode"] isKindOfClass:[NSString class]]) {
            axRuntimeMode = axResult[@"axRuntimeMode"];
        }
        NSArray *rawElements = [axResult[@"elements"] isKindOfClass:[NSArray class]] ? axResult[@"elements"] : @[];
        for (NSDictionary *raw in rawElements) {
            NSMutableDictionary *norm = MCPObserveNormalizeAXElement(raw, screenBounds);
            if (norm) [axTargets addObject:norm];
        }
    }

    // 4. Automatic OCR fallback when AX is inactive/timed_out/sparse or mode == "full".
    BOOL shouldRunOCR = (screenImage != nil) &&
                        (skipAX ||
                         [mode isEqualToString:@"full"] ||
                         (![axStatus isEqualToString:@"ok"] && !([mode isEqualToString:@"minimal"] && axTargets.count > 0)) ||
                         (![mode isEqualToString:@"minimal"] && axTargets.count < 4));

    NSMutableArray<NSMutableDictionary *> *ocrTargets = [NSMutableArray array];
    NSString *ocrStatus = @"skipped";
    double ocrElapsedMs = 0.0;
    NSString *ocrErrorMsg = nil;
    if (shouldRunOCR) {
        uint64_t ocrStart = MCPNow();
        NSString *ocrErr = nil;
        NSDictionary *ocrResult = [[OCRManager sharedInstance] recognizeTextWithLanguages:languages
                                                                            minConfidence:minConfidence
                                                                                   region:nil
                                                                                     fast:ocrFast
                                                                                   engine:ocrEngine
                                                                                    error:&ocrErr];
        ocrElapsedMs = (MCPNow() - ocrStart) / 1000000.0;
        if ([ocrResult isKindOfClass:[NSDictionary class]]) {
            NSArray *texts = [ocrResult[@"texts"] isKindOfClass:[NSArray class]] ? ocrResult[@"texts"] : @[];
            for (NSDictionary *block in texts) {
                NSMutableDictionary *norm = MCPObserveNormalizeOCRBlock(block, screenBounds);
                if (norm) [ocrTargets addObject:norm];
            }
            ocrStatus = ocrTargets.count > 0 ? @"ok" : @"empty";
        } else {
            ocrStatus = @"error";
            ocrErrorMsg = ocrErr;
        }
    }

    // 5. Fuse AX + OCR with Astra's MCPBestOverlap (IoU >= 0.50).
    NSArray<NSDictionary *> *targets = MCPObserveFuseTargets(axTargets, ocrTargets, maxTargets, ocrEngine);

    // 6. Optional scaled / SoM-annotated JPEG.
    NSData *jpegData = nil;
    CGSize outImageSize = CGSizeZero;
    if (includeImage && screenImage) {
        jpegData = MCPObserveRenderJPEG(screenImage,
                                        screenBounds.size,
                                        targets,
                                        annotateSoM,
                                        imageMaxWidth,
                                        imageQuality,
                                        &outImageSize);
        if (outJPEG && jpegData.length > 0) {
            *outJPEG = jpegData;
        }
    }

    // 7. Build screen info dictionary.
    NSMutableDictionary *screenInfo = [NSMutableDictionary dictionary];
    screenInfo[@"width"] = @((NSInteger)lrint(CGRectGetWidth(screenBounds)));
    screenInfo[@"height"] = @((NSInteger)lrint(CGRectGetHeight(screenBounds)));
    screenInfo[@"orientation"] = MCPInterfaceOrientationName(geometry.interfaceOrientation);
    screenInfo[@"locked"] = interactionState[@"locked"] ?: [NSNull null];
    screenInfo[@"screen_on"] = interactionState[@"screen_on"] ?: [NSNull null];
    if (dhashHex.length > 0) {
        screenInfo[@"hash_dhash"] = dhashHex;
    }

    // 8. Cache snapshot target map under UUID (bounded LRU: max 8, 30s TTL).
    NSString *snapshotId = [NSUUID UUID].UUIDString;
    NSMutableDictionary<NSNumber *, NSDictionary *> *byId = [NSMutableDictionary dictionaryWithCapacity:targets.count];
    for (NSDictionary *t in targets) {
        NSNumber *tid = t[@"id"];
        if (tid) byId[tid] = t;
    }
    uint64_t expires = MCPAfterMS(kMCPObserveSnapshotTTLMs);
    NSDictionary *cachedEntry = @{
        @"snapshot_id": snapshotId,
        @"targets": targets,
        @"targets_by_id": [byId copy],
        @"dhash": @(dhashValue),
        @"hash_dhash": dhashHex,
        @"frontmost": [frontmost copy],
        @"screen": [screenInfo copy],
        @"expires": @(expires)
    };
    @synchronized (self) {
        [self pruneSnapshotsLocked:MCPNow()];
        while (_snapshotOrder.count >= kMCPObserveMaxSnapshots) {
            NSString *oldest = _snapshotOrder.firstObject;
            if (oldest) [_snapshots removeObjectForKey:oldest];
            [_snapshotOrder removeObjectAtIndex:0];
        }
        _snapshots[snapshotId] = cachedEntry;
        [_snapshotOrder addObject:snapshotId];
    }

    double totalElapsedMs = (MCPNow() - startNS) / 1000000.0;
    NSMutableDictionary *response = [NSMutableDictionary dictionary];
    response[@"ok"] = @YES;
    response[@"snapshot_id"] = snapshotId;
    response[@"ttl_ms"] = @(kMCPObserveSnapshotTTLMs);
    response[@"mode"] = mode;
    response[@"targets"] = targets;
    response[@"count"] = @(targets.count);
    response[@"frontmost"] = frontmost;
    response[@"screen"] = screenInfo;
    response[@"alerts"] = alerts;
    response[@"ax_status"] = axStatus;
    response[@"ocr_status"] = ocrStatus;
    response[@"image_included"] = @(jpegData.length > 0);
    response[@"som_annotated"] = @(annotateSoM && jpegData.length > 0);
    response[@"elapsed_ms"] = @(round(totalElapsedMs * 100.0) / 100.0);

    if (![mode isEqualToString:@"minimal"]) {
        response[@"ax_elapsed_ms"] = @(round(axElapsedMs * 100.0) / 100.0);
        response[@"ax_runtime_mode"] = axRuntimeMode ?: @"unknown";
        response[@"ax_count"] = @(axTargets.count);
        response[@"ocr_engine"] = ocrEngine;
        response[@"ocr_elapsed_ms"] = @(round(ocrElapsedMs * 100.0) / 100.0);
        response[@"ocr_count"] = @(ocrTargets.count);
        if (ocrErrorMsg.length > 0) response[@"ocr_error"] = ocrErrorMsg;
        if (jpegData.length > 0) {
            response[@"image_size"] = @{
                @"width": @((NSInteger)lrint(outImageSize.width)),
                @"height": @((NSInteger)lrint(outImageSize.height)),
                @"bytes": @(jpegData.length)
            };
        }
    }

    return response;
}

@end
