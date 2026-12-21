#pragma once
#include <stdint.h>
#include <stddef.h>

typedef struct { double x, y, w, h; } MCPBox;
double MCPIoU(MCPBox a, MCPBox b);
ptrdiff_t MCPBestOverlap(MCPBox a, const MCPBox *boxes, size_t count, double threshold);
// First comparison in the top row is the most significant bit.
uint64_t MCPDHash64(const uint8_t *grayscale9x8, size_t stride);
unsigned MCPBitDistance(uint64_t a, uint64_t b);
uint64_t MCPDeadlineNS(uint64_t now, uint32_t milliseconds);
uint64_t MCPRemainingNS(uint64_t now, uint64_t end);
