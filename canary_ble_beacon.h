#pragma once

#include <Arduino.h>
#include <stdint.h>

#include "canary_core.h"
#include "canary_event.h"

#if defined(CANARY_BLE_BEACON)
  #include <NimBLEDevice.h>
#endif

namespace canary {

#if defined(CANARY_BLE_BEACON)

constexpr const char* kBleBeaconName = "WiFiCanary";
constexpr uint16_t kBthomeServiceUuid = 0xFCD2;
constexpr uint16_t kBleDefaultBurstMs = 500;
constexpr uint16_t kBleAlertBurstMs = 800;

static bool g_bleReady = false;
static uint8_t g_blePacketId = 0;

inline void bleBeaconBegin() {
    if (g_bleReady) return;
    NimBLEDevice::init("");
    NimBLEDevice::setPower(9, NimBLETxPowerType::Advertise);
    g_bleReady = true;
    Serial.printf("[canary] ble beacon ready: addr=%s name=%s (BTHome v2)\n",
                  NimBLEDevice::getAddress().toString().c_str(), kBleBeaconName);
}

inline void bleBeaconBroadcast(CanaryState state, int score, int apCount,
                               uint16_t burstMs = kBleDefaultBurstMs) {
    if (!g_bleReady) return;

    const uint8_t pktId = ++g_blePacketId;
    const uint8_t clampedScore =
        score < 0 ? 0 : (score > 255 ? 255 : static_cast<uint8_t>(score));
    const uint16_t clampedAps =
        apCount < 0 ? 0 : (apCount > 65535 ? 65535 : static_cast<uint16_t>(apCount));
    const uint8_t problem = state >= STATE_CAUTION ? 1 : 0;
    const uint8_t safety = state >= STATE_ALERT ? 1 : 0;

    // BTHome v2 unencrypted service data (object IDs in strict ascending order).
    // Total legacy AD packet: 3 (flags) + 12 (name "WiFiCanary") + 16 (service data) = 31 bytes.
    const uint8_t bthome[12] = {
        0x40,                                                // BTHome v2, unencrypted
        0x00, pktId,                                         // 0x00: packet_id (uint8)
        0x09, clampedScore,                                  // 0x09: count (uint8) = threat score
        0x26, problem,                                       // 0x26: problem (0=OK, 1=caution/alert)
        0x28, safety,                                        // 0x28: safety (0=safe, 1=alert)
        0x3D, static_cast<uint8_t>(clampedAps & 0xFF),       // 0x3D: count (uint16 LE) = AP count
              static_cast<uint8_t>((clampedAps >> 8) & 0xFF),
    };

    NimBLEAdvertisementData advData;
    advData.setFlags(BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP);
    advData.setName(kBleBeaconName, true);
    advData.setServiceData(NimBLEUUID(kBthomeServiceUuid), bthome, sizeof(bthome));

    NimBLEAdvertising* adv = NimBLEDevice::getAdvertising();
    adv->stop();
    adv->setConnectableMode(BLE_GAP_CONN_MODE_NON);
    adv->enableScanResponse(false);
    adv->setMinInterval(32);   // 20 ms
    adv->setMaxInterval(48);   // 30 ms
    adv->setAdvertisementData(advData);

    if (adv->start(0)) {
        delay(burstMs);
        adv->stop();
        Serial.printf("[canary] ble beacon: seq=%u state=%s score=%u aps=%u problem=%u safety=%u\n",
                      pktId, stateName(state), clampedScore, clampedAps, problem, safety);
    } else {
        Serial.println("[canary] ble beacon: adv start failed");
    }
}

#else

inline void bleBeaconBegin() {}
inline void bleBeaconBroadcast(CanaryState, int, int, uint16_t = 0) {}

#endif

}  // namespace canary
