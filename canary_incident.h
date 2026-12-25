#pragma once
#include <stdint.h>
#include <stdio.h>
#include "canary_core.h"

namespace canary {

// One instance per immutable baseline AP. A scan and a beacon can describe
// the same security change, so the resulting incident adds no score.
enum Signal : uint8_t { BURST, SECURITY_IE, DOWNGRADE, OPEN_AP, CLONE, SIGNAL_COUNT };
enum class IncidentStep : uint8_t { None, Start, Update, End };

struct Incident {
    uint32_t observed[SIGNAL_COUNT];
    uint8_t present;
    uint8_t reported;

    static constexpr uint8_t signalMask(Signal s) { return 1u << s; }

    void note(Signal s, uint32_t now) {
        observed[s] = now;
        present |= signalMask(s);
    }

    void clear(Signal s) { present &= ~signalMask(s); }

    void beginScan() {
        clear(DOWNGRADE);
        clear(OPEN_AP);
        clear(CLONE);
    }

    IncidentStep evaluate(uint32_t now, uint32_t window) {
        for (unsigned i = 0; i < SIGNAL_COUNT; ++i)
            if (now - observed[i] >= window) present &= ~(1u << i);

        const uint8_t security = present & (signalMask(DOWNGRADE) | signalMask(OPEN_AP));
        const bool changed = present & signalMask(SECURITY_IE);
        const bool burst = present & signalMask(BURST);
        // A new BSSID cannot corroborate a fingerprint on the original.
        const bool linked = (burst && (security || changed || (present & signalMask(CLONE)))) ||
                            (changed && security);
        uint8_t next = linked ? present : 0;
        if (!burst) next &= ~signalMask(CLONE);
        const uint8_t previous = reported;
        reported = next;
        if (previous == next) return IncidentStep::None;
        if (!next) return IncidentStep::End;
        return previous ? IncidentStep::Update : IncidentStep::Start;
    }
};

struct IncidentView {
    unsigned count;
    unsigned index;
    uint8_t mask;

    void include(unsigned ap, uint8_t signals) {
        if (!signals) return;
        ++count;
        // Prefer a burst, then the lowest baseline index in table order.
        if (!mask || ((signals & 1) && !(mask & 1))) {
            index = ap;
            mask = signals;
        }
    }

    void format(char* lcd, size_t lcdSize, char* ble, size_t bleSize) const {
        lcd[0] = ble[0] = 0;
        if (!count) return;
        char codes[SIGNAL_COUNT + 1] = {};
        const char* labels[] = {" burst", " profile", " downgrade", " open", " clone"};
        size_t used = 0;
        snprintf(lcd, lcdSize, "%u active | AP #%u:", count, index);
        for (unsigned i = 0; i < SIGNAL_COUNT; ++i) {
            if (!(mask & (1u << i))) continue;
            codes[used++] = "BPDOC"[i];
            const size_t pos = strlen(lcd);
            snprintf(lcd + pos, lcdSize - pos, "%s", labels[i]);
        }
        snprintf(ble, bleSize, "INC %u AP%u %s", count, index, codes);
    }
};

inline bool attributableBurst(const uint8_t* source, const uint8_t* bssid,
                              uint8_t channel, uint8_t expected) {
    return channel && channel == expected && bytesEqual(source, bssid, 6);
}

} // namespace canary
