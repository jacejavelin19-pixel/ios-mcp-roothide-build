#include "MCPGeometry.h"
#include <math.h>

static int valid(MCPBox a) {
    return a.w > 0 && a.h > 0 && isfinite(a.w * a.h) &&
           isfinite(a.x + a.w) && isfinite(a.y + a.h);
}

double MCPIoU(MCPBox a, MCPBox b) {
    if (!valid(a) || !valid(b)) return 0;
    double w = fmin(a.x + a.w, b.x + b.w) - fmax(a.x, b.x);
    double h = fmin(a.y + a.h, b.y + b.h) - fmax(a.y, b.y);
    if (w <= 0 || h <= 0) return 0;
    double overlap = w * h, area = a.w*a.h + b.w*b.h - overlap;
    return area > 0 ? fmin(1, overlap / area) : 0;
}

ptrdiff_t MCPBestOverlap(MCPBox a, const MCPBox *boxes, size_t n, double threshold) {
    ptrdiff_t winner = -1;
    double best = 0;
    for (size_t i = 0; i < n; ++i) {
        double score = MCPIoU(a, boxes[i]);
        if (score >= threshold && score > best) {
            best = score;
            winner = (ptrdiff_t)i;
        }
    }
    return winner;
}

uint64_t MCPDHash64(const uint8_t *p, size_t stride) {
    uint64_t result = 0;
    for (size_t y = 0; y < 8; ++y) {
        const uint8_t *row = p + y * stride;
        for (size_t x = 0; x < 8; ++x)
            result = (result << 1) | (uint64_t)(row[x] > row[x + 1]);
    }
    return result;
}

unsigned MCPBitDistance(uint64_t a, uint64_t b) {
    unsigned count = 0;
    for (uint64_t bits = a ^ b; bits; bits &= bits - 1) ++count;
    return count;
}

uint64_t MCPDeadlineNS(uint64_t now, uint32_t milliseconds) {
    uint64_t delta = (uint64_t)milliseconds * 1000000;
    return UINT64_MAX - now < delta ? UINT64_MAX : now + delta;
}

uint64_t MCPRemainingNS(uint64_t now, uint64_t end) {
    return end > now ? end - now : 0;
}
