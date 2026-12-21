#pragma once
#import <Foundation/Foundation.h>
#include <time.h>
#include "vision/MCPGeometry.h"

static inline uint64_t MCPNow(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * NSEC_PER_SEC + (uint64_t)t.tv_nsec;
}

static inline uint64_t MCPAfterMS(uint32_t ms) {
    return MCPDeadlineNS(MCPNow(), ms);
}

static inline dispatch_time_t MCPDispatchDeadline(uint64_t deadline) {
    uint64_t left = MCPRemainingNS(MCPNow(), deadline);
    return dispatch_time(DISPATCH_TIME_NOW, (int64_t)MIN(left, (uint64_t)INT64_MAX));
}
