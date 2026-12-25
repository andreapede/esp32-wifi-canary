#pragma once
#include <stdint.h>

namespace canary {
struct RadioRecovery {
    uint32_t attempts;
    uint32_t lastAttempt;
    uint8_t failures;

    bool unavailable() const { return failures >= 3; }

    bool record(bool usable, uint32_t now) {
        if (usable) {
            failures = 0;
            return false;
        }
        if (failures < 3) ++failures;
        if (!unavailable() || (attempts && now - lastAttempt < 60000u)) return false;
        ++attempts;
        lastAttempt = now;
        return true;
    }
};
}
