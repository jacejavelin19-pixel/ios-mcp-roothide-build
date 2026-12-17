#import "ScreenStreamer.h"
#import "ScreenManager.h"
#include <sys/socket.h>
#include <unistd.h>
#include <errno.h>

@implementation ScreenStreamer

+ (instancetype)sharedInstance {
    static ScreenStreamer *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[ScreenStreamer alloc] init];
    });
    return instance;
}

static BOOL MCPStreamWriteAll(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t rem = len;
    while (rem > 0) {
        ssize_t w = send(fd, p, rem, 0);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return NO;
        p += (size_t)w;
        rem -= (size_t)w;
    }
    return YES;
}

- (void)streamMJPEGToSocket:(int)clientSocket
                        fps:(NSInteger)fps
                    quality:(CGFloat)quality
                  maxFrames:(NSInteger)maxFrames {
    if (clientSocket < 0) return;
    int one = 1;
    if (setsockopt(clientSocket, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) < 0) return;
    NSInteger clampedFPS = MAX(1, MIN(fps > 0 ? fps : 15, 60));
    CGFloat clampedQuality = (quality > 0.05 && quality <= 1.0) ? quality : 0.65;
    NSInteger limitFrames = maxFrames > 0 ? maxFrames : 1800;

    NSString *header =
        @"HTTP/1.1 200 OK\r\n"
        @"Content-Type: multipart/x-mixed-replace; boundary=mcpframe\r\n"
        @"Cache-Control: no-cache, no-store, must-revalidate\r\n"
        @"Pragma: no-cache\r\n"
        @"Connection: close\r\n\r\n";
    NSData *hdrData = [header dataUsingEncoding:NSUTF8StringEncoding];
    if (!MCPStreamWriteAll(clientSocket, hdrData.bytes, hdrData.length)) {
        return;
    }

    NSTimeInterval interval = 1.0 / clampedFPS;
    for (NSInteger i = 0; i < limitFrames; i++) {
        NSTimeInterval next = NSProcessInfo.processInfo.systemUptime + interval;
        @autoreleasepool {
            UIImage *img = [[ScreenManager sharedInstance] captureScreenImage];
            NSData *jpeg = img ? UIImageJPEGRepresentation(img, clampedQuality) : nil;
            if (!jpeg.length) {
                NSDictionary *payload = [[ScreenManager sharedInstance] takeScreenshotPayload];
                NSString *b64 = payload[@"data"];
                if (b64.length) {
                    jpeg = [[NSData alloc] initWithBase64EncodedString:b64 options:0];
                }
            }
            if (!jpeg.length) break;

            NSString *partHdr = [NSString stringWithFormat:
                @"--mcpframe\r\n"
                @"Content-Type: image/jpeg\r\n"
                @"Content-Length: %lu\r\n\r\n",
                (unsigned long)jpeg.length];
            NSData *partHdrData = [partHdr dataUsingEncoding:NSUTF8StringEncoding];
            if (!MCPStreamWriteAll(clientSocket, partHdrData.bytes, partHdrData.length) ||
                !MCPStreamWriteAll(clientSocket, jpeg.bytes, jpeg.length) ||
                !MCPStreamWriteAll(clientSocket, "\r\n", 2)) {
                break;
            }
        }
        NSTimeInterval delay = next - NSProcessInfo.processInfo.systemUptime;
        if (i + 1 < limitFrames && delay > 0) [NSThread sleepForTimeInterval:delay];
    }
}

- (NSDictionary *)captureBurstFrames:(NSInteger)frameCount
                                 fps:(NSInteger)fps
                             quality:(CGFloat)quality {
    NSInteger count = MAX(1, MIN(frameCount > 0 ? frameCount : 3, 15));
    NSInteger clampedFPS = MAX(1, MIN(fps > 0 ? fps : 15, 60));
    CGFloat clampedQuality = (quality > 0.05 && quality <= 1.0) ? quality : 0.65;
    NSTimeInterval interval = 1.0 / clampedFPS;

    NSMutableArray *frames = [NSMutableArray arrayWithCapacity:(NSUInteger)count];
    for (NSInteger i = 0; i < count; i++) {
        NSTimeInterval next = NSProcessInfo.processInfo.systemUptime + interval;
        @autoreleasepool {
            CFAbsoluteTime ts = CFAbsoluteTimeGetCurrent();
            UIImage *img = [[ScreenManager sharedInstance] captureScreenImage];
            NSData *jpeg = img ? UIImageJPEGRepresentation(img, clampedQuality) : nil;
            NSString *b64 = jpeg ? [jpeg base64EncodedStringWithOptions:0] : nil;
            NSUInteger bytes = jpeg.length;
            if (!b64.length) {
                NSDictionary *payload = [[ScreenManager sharedInstance] takeScreenshotPayload];
                b64 = payload[@"data"];
                if (b64.length >= 4 && b64.length % 4 == 0) {
                    NSUInteger padding = [b64 hasSuffix:@"=="] ? 2 : ([b64 hasSuffix:@"="] ? 1 : 0);
                    bytes = b64.length / 4 * 3 - padding;
                }
            }
            if (b64.length) {
                [frames addObject:@{
                    @"index": @(i),
                    @"ts": @(ts),
                    @"bytes": @(bytes),
                    @"jpeg_base64": b64
                }];
            }
        }
        NSTimeInterval delay = next - NSProcessInfo.processInfo.systemUptime;
        if (i + 1 < count && delay > 0) [NSThread sleepForTimeInterval:delay];
    }
    return @{
        @"fps": @(clampedFPS),
        @"quality": @(clampedQuality),
        @"frame_count": @(frames.count),
        @"stream_endpoint": @"/stream.mjpeg",
        @"frames": frames
    };
}

@end
