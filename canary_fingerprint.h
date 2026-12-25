#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>

namespace canary {

// Evaluate once per normal scan interval. Require actual baseline traffic
// before skipping a scan. Unsigned elapsed time survives millis() rollover.
struct BeaconCoverage {
    bool heard;
    bool verify;
    uint32_t checks;
    uint32_t skipped;

    bool needScan(uint32_t now, uint32_t lastScan) {
        ++checks;
        const bool due = !heard || verify || now - lastScan >= 180000u;
        heard = verify = false;
        if (!due) ++skipped;
        return due;
    }
};

enum ProfileDifference : uint8_t {
    PROFILE_TIMING = 1, PROFILE_CAPS = 2, PROFILE_RATES = 4,
    PROFILE_SECURITY = 8, PROFILE_PHY = 16
};

struct BeaconProfile {
    uint16_t interval, capabilities;
    uint32_t rates, security, phy;

    uint8_t differences(const BeaconProfile& other) const {
        return (interval != other.interval ? PROFILE_TIMING : 0) |
               (capabilities != other.capabilities ? PROFILE_CAPS : 0) |
               (rates != other.rates ? PROFILE_RATES : 0) |
               (security != other.security ? PROFILE_SECURITY : 0) |
               (phy != other.phy ? PROFILE_PHY : 0);
    }
};

// Non-cryptographic summaries of selected, bounded information elements.
inline uint32_t profileHash(const uint8_t* data, size_t length) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < length; ++i) h = (h ^ data[i]) * 16777619u;
    return h;
}

inline uint16_t beaconWord(const uint8_t* p) {
    return p[0] | (uint16_t(p[1]) << 8);
}

// Input excludes FCS. Ignore TSF, sequence, TIM, operating channel and load.
inline bool parseBeaconProfile(const uint8_t* p, size_t len, BeaconProfile& out) {
    if (!p || len < 36 || p[0] != 0x80 || (p[1] & 0x43)) return false;
    BeaconProfile b = {};
    b.interval = beaconWord(p + 32);
    b.capabilities = beaconWord(p + 34) & 0x0013; // ESS, IBSS, privacy
    if (!b.interval || !(b.capabilities & 1)) return false;
    bool ssid = false, rates = false;
    uint32_t seen = 0;
    for (size_t pos = 36; pos < len;) {
        if (len - pos < 2) return false;
        const uint8_t id = p[pos], n = p[pos + 1];
        if (n > len - pos - 2) return false;
        const uint8_t* data = p + pos + 2;
        uint32_t flag = 0;
        if (id == 0) {
            if (n > 32) return false;
            ssid = true;
            flag = 1;
        } else if (id == 1 || id == 50) {
            if (!n || (id == 1 && n > 8)) return false;
            if (id == 1) rates = true;
            flag = id == 1 ? 2 : 4;
            b.rates ^= profileHash(p + pos, n + 2);
        } else if (id == 48) {
            // RSN version, group cipher, pairwise and AKM suites, PMF bits.
            if (n < 8 || beaconWord(data) != 1) return false;
            size_t end = 6;
            for (int list = 0; list < 2; ++list) {
                if (n - end < 2) return false;
                const size_t count = beaconWord(data + end);
                end += 2;
                if (!count || count > (n - end) / 4) return false;
                end += 4 * count;
            }
            if (n - end == 1) return false;
            const uint8_t pmf = n > end ? data[end] & 0xc0 : 0;
            b.security ^= profileHash(data, end) ^ pmf;
            flag = 8;
        } else if (id == 221 && n >= 4 && data[0] == 0 && data[1] == 0x50 &&
                   data[2] == 0xf2 && data[3] == 1) {
            if (n < 6) return false;
            b.security ^= profileHash(data, n);
            flag = 16;
        } else if (id == 45 || id == 191 || (id == 255 && n && data[0] == 35)) {
            if ((id == 45 && n != 26) || (id == 191 && n != 12) ||
                (id == 255 && n < 22)) return false;
            flag = id == 45 ? 32 : id == 191 ? 64 : 128;
            b.phy ^= profileHash(p + pos, n + 2);
        }
        if (seen & flag) return false;
        seen |= flag;
        pos += 2 + n;
    }
    if (!ssid || !rates) return false;
    out = b;
    return true;
}

struct ProfileTracker {
    BeaconProfile reference;
    bool learned;
    uint8_t reported;

    // Freeze the first valid learning sample. Emit only changes of state.
    bool observe(const BeaconProfile& sample, bool learning) {
        if (!learned && learning) {
            reference = sample;
            learned = true;
        }
        if (!learned || learning) return false;
        const uint8_t diff = reference.differences(sample);
        if (diff == reported) return false;
        reported = diff;
        return true;
    }
};

} // namespace canary
