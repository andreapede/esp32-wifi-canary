#pragma once
#include <stdint.h>

namespace canary {
struct BleHealth {
    uint16_t listenTenths;
    uint16_t restarts;
    uint8_t incidents, profiles, changed, failures, unavailable;
};

struct ListenMeter {
    uint32_t previousMs, previousRx;
    uint16_t value;
    bool started;

    uint16_t sample(uint32_t now, uint32_t rx) {
        const uint32_t elapsed = now - previousMs;
        if (started && elapsed < 30000u) return value;
        if (started) {
            const uint32_t delta = rx - previousRx;
            value = delta >= elapsed ? 1000 : (1000ULL * delta + elapsed / 2) / elapsed;
        }
        started = true;
        previousMs = now;
        previousRx = rx;
        return value;
    }
};

// Repeat score and AP count so BTHome assigns the same count indices in
// both packets. All signed-byte counts are bounded by MAX_APS (96).
inline void encodeHealth(uint8_t (&out)[24], uint8_t id, uint8_t score,
                         uint16_t aps, const BleHealth& h) {
    out[0] = 0x40; out[1] = 0; out[2] = id;
    out[3] = 0x09; out[4] = score;
    unsigned pos = 5;
    const uint16_t words[] = {aps, h.listenTenths, h.restarts};
    for (auto v : words) {
        out[pos++] = 0x3D;
        out[pos++] = v & 255;
        out[pos++] = v >> 8;
    }
    const uint8_t counts[] = {h.incidents, h.profiles, h.changed, h.failures, h.unavailable};
    for (auto v : counts) {
        out[pos++] = 0x59;
        out[pos++] = v;
    }
}
}
