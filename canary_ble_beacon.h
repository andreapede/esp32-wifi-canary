#pragma once

#include <Arduino.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "canary_core.h"
#include "canary_ble_health.h"
#include "canary_event.h"

#if defined(CANARY_BLE_BEACON)
  #include <NimBLEDevice.h>
#endif

namespace canary {

#if defined(CANARY_BLE_BEACON)

constexpr const char* kBleBeaconName = "WiFiCanary";
constexpr uint16_t kBthomeServiceUuid = 0xFCD2;
constexpr uint16_t kBleDefaultBurstMs = 350;  // half of 700 ms total
constexpr uint16_t kBleAlertBurstMs = 450;    // half of 900 ms total
constexpr size_t kBleMaxTextLen = 19;         // 31 - 3(flags) - 4(svc hdr) - 1(0x40) - 2(pktId) - 2(0x53+len)

static bool g_bleReady = false;
static uint8_t g_blePacketId = 0;

inline void bleFormatSummary(char* out, size_t cap, CanaryState state,
                             const char* reason, const char* ssid,
                             uint8_t baseDone, uint8_t baseTarget) {
    if (!out || cap == 0) return;
    const char* safeSsid = (ssid && ssid[0]) ? ssid : "";
    if (reason && reason[0]) {
        if (strstr(reason, "pwnagotchi") && strstr(reason, "ACTIVE")) {
            snprintf(out, cap, "Pwnagotchi DEAUTH");
        } else if (strstr(reason, "pwnagotchi")) {
            snprintf(out, cap, "Pwnagotchi passive");
        } else if (strstr(reason, "Pineapple")) {
            if (safeSsid[0]) snprintf(out, cap, "Pineapple:%s", safeSsid);
            else snprintf(out, cap, "WiFi Pineapple");
        } else if (strstr(reason, "original AP gone")) {
            if (safeSsid[0]) snprintf(out, cap, "AP Gone:%s", safeSsid);
            else snprintf(out, cap, "Orig AP Gone+Clone");
        } else if (strstr(reason, "open clone")) {
            if (safeSsid[0]) snprintf(out, cap, "OpenClone:%s", safeSsid);
            else snprintf(out, cap, "Open Clone");
        } else if (strstr(reason, "security downgrade")) {
            if (safeSsid[0]) snprintf(out, cap, "Downgrade:%s", safeSsid);
            else snprintf(out, cap, "Sec Downgrade");
        } else if (strstr(reason, "dup SSID")) {
            if (safeSsid[0]) snprintf(out, cap, "DupVendor:%s", safeSsid);
            else snprintf(out, cap, "Dup SSID Vendor");
        } else if (strstr(reason, "broadcast deauth")) {
            snprintf(out, cap, "Broadcast Deauth");
        } else if (strstr(reason, "deauth/disassoc") && strstr(reason, "alert")) {
            snprintf(out, cap, "Deauth ALERT");
        } else if (strstr(reason, "deauth/disassoc")) {
            snprintf(out, cap, "Deauth Burst");
        } else if (strstr(reason, "probe request") && strstr(reason, "attack")) {
            snprintf(out, cap, "Probe Flood ALERT");
        } else if (strstr(reason, "probe request")) {
            snprintf(out, cap, "Probe Flood");
        } else if (strstr(reason, "beacon/SSID flood") && strstr(reason, "very high")) {
            snprintf(out, cap, "Beacon Flood ALERT");
        } else if (strstr(reason, "beacon/SSID flood")) {
            snprintf(out, cap, "Beacon Flood");
        } else {
            snprintf(out, cap, "%s", reason);
        }
    } else if (state == STATE_STARTUP) {
        snprintf(out, cap, "Learning %u/%u", baseDone, baseTarget ? baseTarget : 3);
    } else {
        snprintf(out, cap, "Normal");
    }
    if (strlen(out) > kBleMaxTextLen) {
        out[kBleMaxTextLen] = '\0';
    }
}

inline bool bleAdvertisePacket(const NimBLEAdvertisementData& advData, uint16_t burstMs) {
    NimBLEAdvertising* adv = NimBLEDevice::getAdvertising();
    adv->stop();
    adv->setConnectableMode(BLE_GAP_CONN_MODE_NON);
    adv->enableScanResponse(false);
    adv->setMinInterval(32);  // 20 ms
    adv->setMaxInterval(48);  // 30 ms
    adv->setAdvertisementData(advData);
    if (!adv->start(0)) return false;
    delay(burstMs);
    adv->stop();
    return true;
}

inline void bleBeaconBegin() {
    if (g_bleReady) return;
    NimBLEDevice::init("");
    NimBLEDevice::setPower(9, NimBLETxPowerType::Advertise);
    g_bleReady = true;
    Serial.printf("[canary] ble beacon ready: addr=%s name=%s (BTHome v2 + Text)\n",
                  NimBLEDevice::getAddress().toString().c_str(), kBleBeaconName);
}

inline void bleBeaconBroadcast(CanaryState state, int score, int apCount,
                               const char* reason, const char* ssid,
                               uint8_t baseDone, uint8_t baseTarget, const BleHealth& health,
                               uint16_t burstMs = kBleDefaultBurstMs, const char* incident = nullptr) {
    if (!g_bleReady) return;

    // Packet 1: BTHome v2 Text (0x53) so HA updates text BEFORE Problem/Safety trigger fires.
    char textBuf[kBleMaxTextLen + 1];
    if (incident && *incident) snprintf(textBuf, sizeof(textBuf), "%s", incident);
    else bleFormatSummary(textBuf, sizeof(textBuf), state, reason, ssid, baseDone, baseTarget);
    const uint8_t textLen = static_cast<uint8_t>(strlen(textBuf));
    const uint8_t textPktId = ++g_blePacketId;

    uint8_t textPayload[5 + kBleMaxTextLen];
    textPayload[0] = 0x40;        // BTHome v2, unencrypted
    textPayload[1] = 0x00;        // 0x00: packet_id
    textPayload[2] = textPktId;
    textPayload[3] = 0x53;        // 0x53: text (UTF-8)
    textPayload[4] = textLen;
    memcpy(textPayload + 5, textBuf, textLen);

    NimBLEAdvertisementData textAdv;
    textAdv.setFlags(BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP);
    textAdv.setServiceData(NimBLEUUID(kBthomeServiceUuid), textPayload, 5 + textLen);
    const uint16_t slot = 2 * burstMs / 3;
    const bool textOk = bleAdvertisePacket(textAdv, slot);

    // Packet 2: Name + numeric/binary BTHome v2 sensors (31 bytes exact).
    const uint8_t sensorPktId = ++g_blePacketId;
    const uint8_t clampedScore =
        score < 0 ? 0 : (score > 255 ? 255 : static_cast<uint8_t>(score));
    const uint16_t clampedAps =
        apCount < 0 ? 0 : (apCount > 65535 ? 65535 : static_cast<uint16_t>(apCount));
    const uint8_t problem = state >= STATE_CAUTION ? 1 : 0;
    const uint8_t safety = state >= STATE_ALERT ? 1 : 0;

    const uint8_t sensorPayload[12] = {
        0x40,                                                // BTHome v2, unencrypted
        0x00, sensorPktId,                                   // 0x00: packet_id (uint8)
        0x09, clampedScore,                                  // 0x09: count (uint8) = threat score
        0x26, problem,                                       // 0x26: problem (0=OK, 1=caution/alert)
        0x28, safety,                                        // 0x28: safety (0=safe, 1=alert)
        0x3D, static_cast<uint8_t>(clampedAps & 0xFF),       // 0x3D: count (uint16 LE) = AP count
              static_cast<uint8_t>((clampedAps >> 8) & 0xFF),
    };

    NimBLEAdvertisementData sensorAdv;
    sensorAdv.setFlags(BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP);
    sensorAdv.setName(kBleBeaconName, true);
    sensorAdv.setServiceData(NimBLEUUID(kBthomeServiceUuid), sensorPayload, sizeof(sensorPayload));
    const bool sensorOk = bleAdvertisePacket(sensorAdv, slot);

    uint8_t payload[24];
    encodeHealth(payload, ++g_blePacketId, clampedScore, clampedAps, health);
    NimBLEAdvertisementData diag;
    diag.setFlags(BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP);
    diag.setServiceData(NimBLEUUID(kBthomeServiceUuid), payload, sizeof(payload));
    const bool healthOk = bleAdvertisePacket(diag, 2 * (burstMs - slot));

    if (textOk && sensorOk && healthOk) {
        Serial.printf("[canary] ble beacon: seq=%u/%u/%u state=%s score=%u aps=%u text=\"%s\"\n",
                      textPktId, sensorPktId, g_blePacketId, stateName(state), clampedScore, clampedAps, textBuf);
    } else {
        Serial.println("[canary] ble beacon: adv start failed");
    }
}

#else

inline void bleBeaconBegin() {}
inline void bleBeaconBroadcast(CanaryState, int, int, const char*, const char*,
                               uint8_t, uint8_t, const BleHealth&, uint16_t = 0, const char* = nullptr) {}

#endif

}  // namespace canary
