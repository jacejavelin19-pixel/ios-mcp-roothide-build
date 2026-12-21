#include "../src/vision/MCPGeometry.h"
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    uint8_t rows[8][12];
    memset(rows, 0, sizeof rows);
    assert(MCPDHash64(&rows[0][0], sizeof rows[0]) == 0);
    for (unsigned y = 0; y < 8; ++y)
        for (unsigned x = 0; x < 9; ++x) rows[y][x] = 9 - x;
    assert(MCPDHash64(&rows[0][0], 12) == UINT64_MAX);
    memset(rows, 0, sizeof rows);
    rows[0][0] = 9;
    rows[7][7] = 9;
    assert(MCPDHash64(&rows[0][0], 12) == UINT64_C(0x8000000000000001));
    assert(MCPBitDistance(0, UINT64_MAX) == 64);
    assert(MCPBitDistance(0xa000, 0x3000) == 2);
    MCPBox a = {0, 0, 10, 10}, b = {5, 0, 10, 10};
    assert(fabs(MCPIoU(a,b) - 1.0/3.0) < 1e-12);
    assert(MCPIoU(a,a) == 1);
    assert(MCPIoU(a,(MCPBox){NAN, 0, 10, 10}) == 0);
    assert(MCPIoU(a,(MCPBox){10, 0, 10, 10}) == 0);
    assert(MCPIoU(a,(MCPBox){0, 0, -10, 10}) == 0);
    MCPBox v[] = {a,b};
    assert(MCPBestOverlap(b,v,2,0.25) == 1);
    assert(MCPBestOverlap(a,v,0,0.25) == -1);
    assert(MCPBestOverlap(a,v+1,1,0.5) == -1);
    assert(MCPDeadlineNS(123, 5) == 5000123);
    assert(MCPDeadlineNS(UINT64_MAX-5, 1) == UINT64_MAX);
    assert(MCPRemainingNS(9, 10) == 1);
    assert(MCPRemainingNS(10, 10) == 0);
    assert(MCPRemainingNS(11, 10) == 0);
    puts("geometry, fusion, time, hash OK");
    return 0;
}
