/*
 * Travel WiFi Canary
 * Target:  M5Stack Atom Lite  (ESP32, single SK6812 RGB LED on GPIO27)
 * Purpose: Passive 2.4 GHz WiFi awareness sensor.
 *
 * Detection engines:
 *   1. Deauth/disassoc burst  — 802.11 mgmt subtype 10/12 rate analysis
 *   2. Probe request flood    — subtype 4 rate analysis
 *   3. Pwnagotchi detector    — beacon from de:ad:be:ef:de:ad + deauth policy
 *   4. WiFi Pineapple OUI     — BSSID bytes [1:2] == 13:37
 *   5. Open clone / evil twin — same SSID appears as OPEN after encrypted baseline
 *   6. Original AP absent + open clone present
 *   7. Security downgrade     — same SSID with weaker encryption
 *   8. Duplicate SSID diff vendor (OUI mismatch)
 *   9. Beacon / SSID flood    — new SSIDs per 30 s window
 *
 * LED legend:
 *   Blue  (pulse)  — startup / baseline learning
 *   Green (solid)  — environment looks normal
 *   Yellow (solid) — caution: suspicious pattern
 *   Red   (pulse)  — alert: higher-confidence threat
 */

#include <Arduino.h>
#include <WiFi.h>
#include "esp_wifi.h"
#include "canary_core.h"
#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
#include "canary_fingerprint.h"
#include "canary_incident.h"
#include "canary_recovery.h"
#endif
#include "canary_event.h"
#include "canary_config.h"
#include "canary_storage.h"
#include "canary_event_log.h"
#include "canary_board.h"
#include "canary_ble_beacon.h"

using namespace canary;

// ============================================================
// CONFIGURATION
// ============================================================

// Baseline learning
#define BASELINE_SCAN_INTERVAL_MS  8000

// Normal operation
#define SCAN_INTERVAL_MS          20000

// Channel hop (promiscuous mode)
static ChannelPlan g_plan = {{1, 6, 11}, 3};
#define CHANNEL_DWELL_MS           300

// ── Deauth / disassoc burst ───────────────────────────────────
#define DEAUTH_WINDOW_MS            5000
#define DEAUTH_CAUTION_THRESHOLD       kDeauthCautionThreshold
#define DEAUTH_ALERT_THRESHOLD         kDeauthAlertThreshold
#define DEAUTH_BROADCAST_THRESHOLD     kDeauthBroadcastThreshold
#define MAX_DEAUTH_SOURCES            24

// ── Probe request flood ───────────────────────────────────────
// Counts 802.11 probe-request frames in a rolling window.
// A sudden flood correlates with deauth attacks (clients scanning
// for alternatives) or aggressive scanning tools.
#define PROBE_WINDOW_MS           10000
#define PROBE_CAUTION_THRESHOLD      kProbeCautionThreshold
#define PROBE_ALERT_THRESHOLD        kProbeAlertThreshold

// ── Pwnagotchi detector ───────────────────────────────────────
// Pwnagotchi devices broadcast beacon frames from MAC de:ad:be:ef:de:ad.
// The SSID is a JSON string containing device metadata including whether
// the deauth attack policy is enabled.
#define PWNA_SEEN_TIMEOUT_MS     60000   // forget pwnagotchi after 60 s quiet
#define PWNA_QUEUE_SIZE              4
#define PWNA_SSID_SNAP              96   // bytes of SSID to copy per event

// ── WiFi Pineapple OUI ────────────────────────────────────────
// Hak5 WiFi Pineapple devices use BSSIDs where bytes [1] and [2]
// are 0x13 and 0x37 ("1337"). Detected via passive scan.

// ── AP table ─────────────────────────────────────────────────
#define MAX_APS                   96
#define SSID_LEN                  33

// ── Beacon / SSID spam ────────────────────────────────────────
#define SPAM_WINDOW_MS           30000
#define SPAM_CAUTION_THRESHOLD      kSpamCautionThreshold
#define SPAM_ALERT_THRESHOLD        kSpamAlertThreshold
#define MAX_SPAM_SSIDS_TRACKED      64

// ── RSSI ─────────────────────────────────────────────────────
#define RSSI_MIN                   -95
#define RSSI_STRONGER_BY            kRssiStrongerBy

// ── Confidence scoring ────────────────────────────────────────
#define SCORE_CAUTION               kScoreCaution
#define SCORE_ALERT                 kScoreAlert
#define SCORE_MAX                   kScoreMax
#define SCORE_DECAY_INTERVAL_MS  60000
#define SCORE_DECAY_AMOUNT           1

// ── Misc ──────────────────────────────────────────────────────
#define HEARTBEAT_MS             30000
#define BLE_BEACON_INTERVAL_MS   30000

// ============================================================
// DEVICE STATE
// ============================================================

static CanaryState   g_state          = STATE_STARTUP;
static unsigned long g_stateChangedAt = 0;

// ============================================================
// AP TABLE
// ============================================================

typedef struct {
    char          ssid[SSID_LEN];
    uint8_t       bssid[6];
    int8_t        rssi;
    uint8_t       channel;
    AuthStrength  auth;
    bool          inBaseline;
    bool          activeScan;
#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
    ProfileTracker profile;
    Incident incident;
#endif
    unsigned long firstSeen;
    unsigned long lastSeen;
} KnownAP;

static KnownAP g_aps[MAX_APS];
static int     g_apCount          = 0;
static bool    g_baselineLearned   = false;
static int     g_baselineScansDone = 0;

// ============================================================
// DEAUTH QUEUE  (callback → loop, lock-free ring)
// ============================================================

#define DEAUTH_QUEUE_SIZE  64

typedef struct {
    uint8_t src[6];
    uint8_t dst[6];
#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
    uint8_t bssid[6];
#endif
    uint8_t subtype;
    int8_t  rssi;
    uint8_t channel;
} DeauthFrame;

static volatile DeauthFrame g_deauthQ[DEAUTH_QUEUE_SIZE];
static volatile size_t      g_dqHead = 0;
static volatile size_t      g_dqTail = 0;
static volatile uint32_t    g_dqDrops = 0;
static portMUX_TYPE         g_dqMux  = portMUX_INITIALIZER_UNLOCKED;

typedef struct {
    uint8_t       src[6];
    uint32_t      count;
    uint32_t      broadcastCount;
    unsigned long windowStart;
    int8_t        lastRssi;
    uint8_t       lastChannel;
#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
    uint32_t      attributed;
#endif
    Evidence      burst;
    Evidence      broadcast;
    bool          inUse;
} DeauthSrc;

static DeauthSrc g_deauthSrc[MAX_DEAUTH_SOURCES];

// ============================================================
// PROBE REQUEST FLOOD
// Counts 802.11 probe-request frames (subtype 4) in promiscuous
// mode. A flood indicates aggressive scanning or post-deauth
// client thrashing.
// ============================================================

static volatile uint32_t g_probeCount      = 0;
static portMUX_TYPE      g_probeMux        = portMUX_INITIALIZER_UNLOCKED;
static uint32_t          g_probeSampled    = 0;
static unsigned long     g_probeWindowStart = 0;

// ============================================================
// PWNAGOTCHI DETECTION
// Pwnagotchi transmits beacon frames from de:ad:be:ef:de:ad.
// The SSID field carries JSON with name, version, policy.deauth.
// ============================================================

typedef struct {
    uint8_t  ssidSnap[PWNA_SSID_SNAP];
    uint8_t  ssidLen;
    int8_t   rssi;
    uint8_t  channel;
} PwnaRawEvent;

static volatile PwnaRawEvent g_pwnaQ[PWNA_QUEUE_SIZE];
static volatile size_t       g_pwnaHead = 0;
static volatile size_t       g_pwnaTail = 0;
static volatile uint32_t     g_pwnaDrops = 0;
static portMUX_TYPE          g_pwnaMux  = portMUX_INITIALIZER_UNLOCKED;

static bool          g_pwnaDetected = false;
static bool          g_pwnaDeauth   = false;
static char          g_pwnaName[32] = "";
static int8_t        g_pwnaRssi     = -100;
static uint8_t       g_pwnaChannel  = 0;
static unsigned long g_pwnaLastSeen = 0;

// Pwnagotchi's well-known fixed MAC address
static const uint8_t PWNA_MAC[6] = {0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD};

static void macStr(const uint8_t* m, char* buf);

// ============================================================
// BEACON / SSID SPAM TRACKER
// ============================================================

static char          g_spamSSIDs[MAX_SPAM_SSIDS_TRACKED][SSID_LEN];
static int           g_spamCount       = 0;
static int           g_spamNew         = 0;
static unsigned long g_spamWindowStart = 0;

// ============================================================
// CONFIDENCE SCORE
// ============================================================

static int           g_score       = 0;
static char          g_scoreReason[72] = "";
static unsigned long g_lastDecay   = 0;
static uint8_t       g_curChannel  = 1;
static char          g_deviceId[17] = "unknown";
static char          g_lastSource[18] = "";
static char          g_lastSsid[SSID_LEN] = "";
static int           g_lastEventChannel = -1;
static int           g_lastEventRssi = -127;
static CanaryConfig  g_config = defaultConfig();
static EventLog      g_eventLog;
static uint32_t      g_scanDurationMs = 0;
static uint32_t      g_captureGapMs = 0;
static volatile uint32_t g_parserRejects = 0;
static volatile uint32_t g_channelFrames[15] = {};
static uint32_t      g_minFreeHeap = UINT32_MAX;

#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
static RadioRecovery g_recovery = {};
static const char* const kRadioStatus = "WiFi unavailable";
#endif

static CanaryState currentState() {
    const CanaryState state = stateFor(g_baselineLearned, g_score);
#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
    if (g_recovery.unavailable() && state == STATE_NORMAL) return STATE_STARTUP;
#endif
    return state;
}

static void emitEvent(const char* eventType, const char* detectorId,
                      int scoreDelta, const char* reason,
                      const char* ssid = nullptr, const char* bssid = nullptr,
                      int channel = -1, int rssi = -127) {
    char output[768];
    const EventRecord event = {
        g_deviceId,
        kFirmwareVersion,
        boardId(),
        millis(),
        eventType,
        detectorId,
        scoreDelta,
        g_score,
        currentState(),
        reason,
        ssid,
        bssid,
        channel,
        rssi,
        {
            g_apCount,
            g_probeSampled,
            g_curChannel,
            static_cast<uint32_t>(g_dqDrops),
            static_cast<uint32_t>(g_pwnaDrops),
            g_scanDurationMs,
            g_captureGapMs,
            g_parserRejects,
            g_eventLog.losses(),
            ESP.getFreeHeap(),
            g_minFreeHeap == UINT32_MAX ? ESP.getFreeHeap() : g_minFreeHeap,
            static_cast<int>(esp_reset_reason()),
            g_curChannel < 15 ? static_cast<uint32_t>(g_channelFrames[g_curChannel]) : 0,
            static_cast<uint8_t>(g_baselineScansDone),
            g_config.baselineScans,
            g_baselineLearned,
        },
    };
    if (formatEventJson(output, sizeof(output), event)) {
        Serial.println(output);
        if (!strcmp(eventType, "boot") || !strcmp(eventType, "detection"))
            g_eventLog.append(output);
    } else {
        Serial.println("[canary] event serialization failed");
    }
}

static Evidence g_pwnaEvidence = {};
static Evidence g_scanEvidence[9] = {};

static void scoreAdd(int pts, const char* detectorId, const char* reason,
                     const char* ssid = nullptr, const char* bssid = nullptr,
                     int channel = -1, int rssi = -127, Evidence* evidence = nullptr) {
    if (pts <= 0 || !detectorEnabled(g_config, detectorId)) return;
    pts = sensitivityAdjusted(g_config, pts);
    const uint8_t bit = detectorBit(detectorId);
    if (!evidence && (bit == 1 || (bit >= 4 && bit <= 8)))
        evidence = &g_scanEvidence[bit];
    if (evidence) pts = evidence->observe(pts);
    if (!pts) return;
    g_lastDecay = millis();
    g_score = canary::addScore(g_score, pts);
    if (reason && reason[0]) {
        strncpy(g_scoreReason, reason, sizeof(g_scoreReason) - 1);
        g_scoreReason[sizeof(g_scoreReason) - 1] = '\0';
    }
    strncpy(g_lastSource, bssid ? bssid : "", sizeof(g_lastSource) - 1);
    g_lastSource[sizeof(g_lastSource) - 1] = '\0';
    strncpy(g_lastSsid, ssid ? ssid : "", sizeof(g_lastSsid) - 1);
    g_lastSsid[sizeof(g_lastSsid) - 1] = '\0';
    g_lastEventChannel = channel;
    g_lastEventRssi = rssi;
    Serial.printf("[canary] score +%d → %d  \"%s\"\n", pts, g_score, reason ? reason : "");
    emitEvent("detection", detectorId, pts, reason, ssid, bssid, channel, rssi);
}

static void scoreDecay() {
    if (millis() - g_lastDecay < SCORE_DECAY_INTERVAL_MS) return;
    g_lastDecay = millis();
    int floor = g_pwnaEvidence.peak;
    for (const auto& e : g_scanEvidence) floor += e.peak;
    if (g_score > floor) {
        g_score = canary::decayScore(g_score, SCORE_DECAY_AMOUNT);
        Serial.printf("[canary] score decay → %d\n", g_score);
        emitEvent("decay", "score_decay", -SCORE_DECAY_AMOUNT,
                  "quiet-period score decay");
    }
}

// ============================================================
// PROMISCUOUS MODE
// ============================================================

static bool          g_promisc    = false;
static size_t        g_hopIdx     = 0;
static unsigned long g_lastHop    = 0;

#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
// One Wi-Fi task produces, one loop consumes. Do not release a slot until
// parsing finishes. A full ring drops only the fingerprint sample.
struct BeaconSample {
    uint8_t bytes[768];
    uint16_t length;
    uint8_t channel;
    int8_t rssi;
};
static constexpr size_t kBeaconSlots = 8;
static BeaconSample g_beacons[kBeaconSlots];
static size_t g_beaconHead = 0, g_beaconTail = 0;
static uint32_t g_beaconDrops = 0, g_beaconOversize = 0, g_beaconInvalid = 0;
static uint32_t g_profileSamples = 0, g_profileChanges = 0;
static portMUX_TYPE g_beaconMux = portMUX_INITIALIZER_UNLOCKED;
static BeaconCoverage g_coverage = {};
static uint32_t g_lastCheck = 0;
static bool trackSsid(const char* ssid);
static void scoreSpam();

// Beacons can precede their first scan result, especially with a one-scan
// baseline. Only promote a cached profile when the scan confirms its BSSID.
struct PendingProfile {
    uint8_t bssid[6];
    BeaconProfile profile;
};
static PendingProfile g_pending[MAX_APS];
static size_t g_pendingCount = 0;

static void rememberPending(const uint8_t* bssid, const BeaconProfile& profile) {
    for (size_t i = 0; i < g_pendingCount; ++i)
        if (bytesEqual(g_pending[i].bssid, bssid, 6)) return;
    if (g_pendingCount >= MAX_APS) return;
    auto& entry = g_pending[g_pendingCount++];
    memcpy(entry.bssid, bssid, 6);
    entry.profile = profile;
}

static void IRAM_ATTR queueBeacon(const wifi_promiscuous_pkt_t* pkt) {
    const size_t len = pkt->rx_ctrl.sig_len;
    if (len < 40) return;
    portENTER_CRITICAL_ISR(&g_beaconMux);
    const size_t head = g_beaconHead;
    const size_t next = (head + 1) % kBeaconSlots;
    if (len - 4 > sizeof(g_beacons[0].bytes) || next == g_beaconTail) {
        if (len - 4 > sizeof(g_beacons[0].bytes)) ++g_beaconOversize;
        else ++g_beaconDrops;
        portEXIT_CRITICAL_ISR(&g_beaconMux);
        return;
    }
    portEXIT_CRITICAL_ISR(&g_beaconMux);
    auto& sample = g_beacons[head];
    sample.length = len - 4; // RX length includes FCS
    sample.channel = pkt->rx_ctrl.channel;
    sample.rssi = pkt->rx_ctrl.rssi;
    memcpy(sample.bytes, pkt->payload, sample.length);
    portENTER_CRITICAL_ISR(&g_beaconMux);
    g_beaconHead = next;
    portEXIT_CRITICAL_ISR(&g_beaconMux);
}
#endif

// Promiscuous callback — IRAM, no Serial, no malloc, no blocking.
// Handles four management frame subtypes:
//   4  = probe request  → probe flood counter
//   8  = beacon         → pwnagotchi check
//   10 = disassociation → deauth queue
//   12 = deauthentication → deauth queue
static void IRAM_ATTR wifiSniffer(void* buf, wifi_promiscuous_pkt_type_t type) {
    if (!buf || type != WIFI_PKT_MGMT) return;

    wifi_promiscuous_pkt_t* pkt = (wifi_promiscuous_pkt_t*)buf;
    if (pkt->rx_ctrl.channel < 15) ++g_channelFrames[pkt->rx_ctrl.channel];
    ParsedMgmtFrame frame;
    if (!parseManagementFrame(pkt->payload, pkt->rx_ctrl.sig_len, &frame)) {
        ++g_parserRejects;
        return;
    }

    int8_t rssi = pkt->rx_ctrl.rssi;
    if (rssi < RSSI_MIN) return;

    const uint8_t subtype = frame.subtype;

    // ── Probe request flood counter (subtype 4) ──────────────
    if (subtype == 4) {
        portENTER_CRITICAL_ISR(&g_probeMux);
        g_probeCount++;
        portEXIT_CRITICAL_ISR(&g_probeMux);
        return;
    }

    // ── Pwnagotchi beacon detector (subtype 8) ────────────────
    // Pwnagotchi beacons from de:ad:be:ef:de:ad; SSID = JSON payload
    if (subtype == 8) {
#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
        if (bytesEqual(frame.addr2, frame.addr3, 6)) queueBeacon(pkt);
#endif
        if (bytesEqual(frame.addr2, PWNA_MAC, 6)) {
            uint8_t ssid[PWNA_SSID_SNAP];
            size_t ssidLength = 0;
            const size_t frameLength = pkt->rx_ctrl.sig_len > 4 ? pkt->rx_ctrl.sig_len - 4 : 0;
            if (extractBeaconSsid(pkt->payload, frameLength, ssid, sizeof(ssid), &ssidLength)) {
                portENTER_CRITICAL_ISR(&g_pwnaMux);
                const size_t next = ringNext(g_pwnaHead, PWNA_QUEUE_SIZE);
                if (ringHasSpace(g_pwnaHead, g_pwnaTail, PWNA_QUEUE_SIZE)) {
                    PwnaRawEvent* e = (PwnaRawEvent*)&g_pwnaQ[g_pwnaHead];
                    memcpy((void*)e->ssidSnap, ssid, ssidLength);
                    e->ssidLen = static_cast<uint8_t>(ssidLength);
                    e->rssi = rssi;
                    e->channel = static_cast<uint8_t>(pkt->rx_ctrl.channel);
                    g_pwnaHead = next;
                } else {
                    ++g_pwnaDrops;
                }
                portEXIT_CRITICAL_ISR(&g_pwnaMux);
            }
        }
        return;
    }

    // ── Deauth / disassoc (subtypes 10 and 12) ────────────────
    if (subtype != 10 && subtype != 12) return;

    portENTER_CRITICAL_ISR(&g_dqMux);
    size_t next = ringNext(g_dqHead, DEAUTH_QUEUE_SIZE);
    if (ringHasSpace(g_dqHead, g_dqTail, DEAUTH_QUEUE_SIZE)) {
        DeauthFrame* f = (DeauthFrame*)&g_deauthQ[g_dqHead];
        memcpy((void*)f->src, frame.addr2, 6);
        memcpy((void*)f->dst, frame.addr1, 6);
#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
        memcpy((void*)f->bssid, frame.addr3, 6);
#endif
        f->subtype = subtype;
        f->rssi    = rssi;
        f->channel = (uint8_t)pkt->rx_ctrl.channel;
        g_dqHead   = next;
    } else {
        ++g_dqDrops;
    }
    portEXIT_CRITICAL_ISR(&g_dqMux);
}

static uint32_t g_listenStarted = 0;
static uint32_t g_listenMs = 0;
static uint32_t g_hopErrors = 0;

static uint32_t listenClock() {
    return g_listenMs + (g_promisc ? millis() - g_listenStarted : 0);
}

static void tuneChannel() {
    const uint8_t target = g_plan.channels[g_hopIdx];
    if (esp_wifi_set_channel(target, WIFI_SECOND_CHAN_NONE) == ESP_OK)
        g_curChannel = target;
    else {
        ++g_hopErrors;
        g_curChannel = 0;
    }
    g_lastHop = millis();
}

static void promiscStart() {
    if (g_promisc) return;
    WiFi.mode(WIFI_STA);
    wifi_promiscuous_filter_t filt = { .filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT };
    if (esp_wifi_set_promiscuous_filter(&filt) != ESP_OK ||
        esp_wifi_set_promiscuous_rx_cb(&wifiSniffer) != ESP_OK) {
        Serial.println("[canary] passive capture setup failed");
        return;
    }
    tuneChannel();
    if (esp_wifi_set_promiscuous(true) != ESP_OK) {
        Serial.println("[canary] passive capture unavailable");
        return;
    }
    g_listenStarted = millis();
    g_promisc    = true;
}

static void promiscStop() {
    if (!g_promisc) return;
    g_listenMs = listenClock();
    esp_wifi_set_promiscuous(false);
    g_promisc = false;
}

static void channelHop() {
    if (!g_promisc) return;
    if (millis() - g_lastHop < CHANNEL_DWELL_MS) return;
    g_hopIdx = (g_hopIdx + 1) % g_plan.count;
    tuneChannel();
}

// ============================================================
// DEAUTH ANALYSIS
// ============================================================

#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
static KnownAP* findByBSSID(const uint8_t* bssid);
static unsigned g_activeIncidents = 0;
static char g_incidentDisplay[72] = {};
static char g_incidentText[20] = {};
static char g_lastIncidentText[20] = {};
static uint32_t g_incidentStarts = 0;

static void evaluateIncidents() {
    const uint32_t now = millis();
    IncidentView view = {};
    for (int i = 0; i < g_apCount; ++i) {
        auto& ap = g_aps[i];
        if (!ap.inBaseline || (!ap.incident.present && !ap.incident.reported)) continue;
        const auto step = ap.incident.evaluate(now, SCORE_DECAY_INTERVAL_MS);
        const uint8_t mask = ap.incident.reported;
        view.include(i, mask);
        if (step == IncidentStep::None) continue;
        if (step == IncidentStep::Start) ++g_incidentStarts;
        char reason[72];
        snprintf(reason, sizeof(reason), "AP #%d %s%s%s%s%s%s", i,
                 step == IncidentStep::Start ? "start" :
                 step == IncidentStep::Update ? "update" : "end",
                 mask & Incident::signalMask(BURST) ? " burst" : "",
                 mask & Incident::signalMask(SECURITY_IE) ? " profile" : "",
                 mask & Incident::signalMask(DOWNGRADE) ? " downgrade" : "",
                 mask & Incident::signalMask(OPEN_AP) ? " open" : "",
                 mask & Incident::signalMask(CLONE) ? " clone" : "");
        emitEvent("incident", "ap_correlation", 0, reason);
    }
    if (view.count || g_activeIncidents)
        view.format(g_incidentDisplay, sizeof(g_incidentDisplay), g_incidentText, sizeof(g_incidentText));
    g_activeIncidents = view.count;
}
#endif

static void drainDeauthQueue() {
    while (true) {
        portENTER_CRITICAL(&g_dqMux);
        bool empty = (g_dqHead == g_dqTail);
        portEXIT_CRITICAL(&g_dqMux);
        if (empty) break;

        DeauthFrame frame;
        portENTER_CRITICAL(&g_dqMux);
        memcpy(&frame, (void*)&g_deauthQ[g_dqTail], sizeof(DeauthFrame));
        g_dqTail = ringNext(g_dqTail, DEAUTH_QUEUE_SIZE);
        portEXIT_CRITICAL(&g_dqMux);

        unsigned long now = millis();
        DeauthSrc* slot = nullptr;
        for (int i = 0; i < MAX_DEAUTH_SOURCES; i++) {
            if (g_deauthSrc[i].inUse && memcmp(g_deauthSrc[i].src, frame.src, 6) == 0) {
                slot = &g_deauthSrc[i];
                break;
            }
        }
        if (!slot) {
            for (int i = 0; i < MAX_DEAUTH_SOURCES; i++) {
                if (!g_deauthSrc[i].inUse || now - g_deauthSrc[i].windowStart > DEAUTH_WINDOW_MS) {
                    slot = &g_deauthSrc[i];
                    *slot = {};
                    memcpy(slot->src, frame.src, 6);
                    slot->count = slot->broadcastCount = 0;
                    slot->windowStart = now;
                    slot->inUse = true;
                    break;
                }
            }
        }
        if (!slot) continue;

        if (now - slot->windowStart > DEAUTH_WINDOW_MS) {
#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
            slot->attributed = 0;
#endif
            slot->burst = {};
            slot->broadcast = {};
            slot->count = slot->broadcastCount = 0;
            slot->windowStart = now;
        }
#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
        if (g_baselineLearned && detectorEnabled(g_config, "deauth_burst")) {
            KnownAP* ap = findByBSSID(frame.src);
            if (ap && ap->inBaseline &&
                attributableBurst(frame.src, frame.bssid, frame.channel, ap->channel) &&
                ++slot->attributed == kDeauthCautionThreshold) {
                ap->incident.note(BURST, now);
                g_coverage.verify = true;
            }
        }
#endif
        slot->count++;
        slot->lastRssi = frame.rssi;
        slot->lastChannel = frame.channel;
        if (isBroadcastMac(frame.dst)) slot->broadcastCount++;
    }
}

static void analyzeDeauthSources() {
    unsigned long now = millis();
    for (int i = 0; i < MAX_DEAUTH_SOURCES; i++) {
        if (!g_deauthSrc[i].inUse) continue;
        if (now - g_deauthSrc[i].windowStart > DEAUTH_WINDOW_MS) continue;
        uint32_t cnt  = g_deauthSrc[i].count;
        uint32_t bcnt = g_deauthSrc[i].broadcastCount;
        auto& source = g_deauthSrc[i];
        if (!cnt || !detectorEnabled(g_config, "deauth_burst")) continue;
        char sourceBuf[18];
        macStr(g_deauthSrc[i].src, sourceBuf);
        const int burstPoints = deauthBurstPoints(cnt);
        if (burstPoints == 4 && source.burst.peak < sensitivityAdjusted(g_config, burstPoints)) {
            scoreAdd(burstPoints, "deauth_burst",
                     "deauth/disassoc burst (alert-level rate)",
                     nullptr, sourceBuf, source.lastChannel, source.lastRssi, &source.burst);
            Serial.printf("[canary] DEAUTH ALERT: %lu f/5s src=%02x:%02x:%02x:...\n",
                          (unsigned long)cnt,
                          g_deauthSrc[i].src[0], g_deauthSrc[i].src[1], g_deauthSrc[i].src[2]);
        } else if (burstPoints == 2 && !source.burst.peak) {
            scoreAdd(burstPoints, "deauth_burst",
                     "deauth/disassoc burst (elevated rate)",
                     nullptr, sourceBuf, source.lastChannel, source.lastRssi, &source.burst);
            Serial.printf("[canary] DEAUTH caution: %lu f/5s src=%02x:%02x:%02x:...\n",
                          (unsigned long)cnt,
                          g_deauthSrc[i].src[0], g_deauthSrc[i].src[1], g_deauthSrc[i].src[2]);
        }
        const int broadcastPoints = broadcastDeauthPoints(bcnt);
        if (broadcastPoints > 0 && !source.broadcast.peak) {
            scoreAdd(broadcastPoints, "broadcast_deauth",
                     "broadcast deauth frames observed",
                     nullptr, sourceBuf, source.lastChannel, source.lastRssi, &source.broadcast);
        }
    }
}

// ============================================================
// PROBE REQUEST FLOOD ANALYSIS
// ============================================================

static void analyzeProbeFlood() {
    unsigned long now = listenClock();
    if (now - g_probeWindowStart < PROBE_WINDOW_MS) return;

    portENTER_CRITICAL(&g_probeMux);
    g_probeSampled = g_probeCount;
    g_probeCount   = 0;
    portEXIT_CRITICAL(&g_probeMux);
    g_probeWindowStart = now;

    if (g_probeSampled == 0) return;

    const int points = probeFloodPoints(g_probeSampled);
    if (points == 3) {
        scoreAdd(points, "probe_flood", "probe request flood (attack-tool level)",
                 nullptr, nullptr, g_curChannel);
        Serial.printf("[canary] PROBE FLOOD ALERT: %lu probes/10s\n",
                      (unsigned long)g_probeSampled);
    } else if (points == 1) {
        scoreAdd(points, "probe_flood", "probe request flood (elevated)",
                 nullptr, nullptr, g_curChannel);
        Serial.printf("[canary] PROBE FLOOD caution: %lu probes/10s\n",
                      (unsigned long)g_probeSampled);
    }
}

// ============================================================
// PWNAGOTCHI DETECTION
// Parse raw SSID bytes from the callback queue.
// Avoids JSON library by using simple byte-pattern search.
// ============================================================

static void drainPwnaQueue() {
    while (true) {
        portENTER_CRITICAL(&g_pwnaMux);
        bool empty = (g_pwnaHead == g_pwnaTail);
        portEXIT_CRITICAL(&g_pwnaMux);
        if (empty) break;

        PwnaRawEvent ev;
        portENTER_CRITICAL(&g_pwnaMux);
        memcpy(&ev, (void*)&g_pwnaQ[g_pwnaTail], sizeof(PwnaRawEvent));
        g_pwnaTail = ringNext(g_pwnaTail, PWNA_QUEUE_SIZE);
        portEXIT_CRITICAL(&g_pwnaMux);

        const uint8_t* data = ev.ssidSnap;
        int dlen = ev.ssidLen;

        const PwnagotchiMetadata metadata = parsePwnagotchiMetadata(data, dlen);
        if (!metadata.valid) continue;
        if (metadata.name[0]) {
            strncpy(g_pwnaName, metadata.name, sizeof(g_pwnaName) - 1);
            g_pwnaName[sizeof(g_pwnaName) - 1] = '\0';
        }
        const bool deauthOn = metadata.deauth;

        g_pwnaDetected = true;
        g_pwnaDeauth   = deauthOn;
        g_pwnaRssi     = ev.rssi;
        g_pwnaChannel  = ev.channel;
        g_pwnaLastSeen = millis();

        Serial.printf("[canary] PWNAGOTCHI: name='%s' deauth=%s rssi=%d\n",
                      g_pwnaName[0] ? g_pwnaName : "?",
                      deauthOn ? "YES" : "no",
                      ev.rssi);
    }
}

static void analyzePwnagotchi() {
    if (!g_pwnaDetected) return;
    unsigned long now = millis();

    if (now - g_pwnaLastSeen > PWNA_SEEN_TIMEOUT_MS) {
        g_pwnaEvidence = {};
        g_pwnaDetected = false;
        g_pwnaDeauth   = false;
        g_pwnaName[0]  = '\0';
        return;
    }

    if (g_pwnaEvidence.peak >= sensitivityAdjusted(g_config, pwnagotchiPoints(g_pwnaDeauth)) ||
        !detectorEnabled(g_config, "pwnagotchi")) return;
    if (g_pwnaDeauth) {
        char bssid[18];
        macStr(PWNA_MAC, bssid);
        scoreAdd(pwnagotchiPoints(true), "pwnagotchi",
                 "pwnagotchi detected: deauth policy ACTIVE",
                 g_pwnaName, bssid, g_pwnaChannel, g_pwnaRssi, &g_pwnaEvidence);
        Serial.printf("[canary] PWNAGOTCHI ALERT: '%s' advertises deauth=true rssi=%d\n",
                      g_pwnaName[0] ? g_pwnaName : "?", g_pwnaRssi);
    } else {
        char bssid[18];
        macStr(PWNA_MAC, bssid);
        scoreAdd(pwnagotchiPoints(false), "pwnagotchi",
                 "pwnagotchi detected (passive mode)",
                 g_pwnaName, bssid, g_pwnaChannel, g_pwnaRssi, &g_pwnaEvidence);
        Serial.printf("[canary] PWNAGOTCHI caution: '%s' rssi=%d (passive/harvesting)\n",
                      g_pwnaName[0] ? g_pwnaName : "?", g_pwnaRssi);
    }
}

// ============================================================
// AP TABLE HELPERS
// ============================================================

static AuthStrength mapAuth(wifi_auth_mode_t m) {
    switch (m) {
        case WIFI_AUTH_OPEN:            return AUTH_OPEN;
        case WIFI_AUTH_WEP:             return AUTH_WEP;
        case WIFI_AUTH_WPA_PSK:         return AUTH_WPA;
        case WIFI_AUTH_WPA2_PSK:        return AUTH_WPA2;
        case WIFI_AUTH_WPA_WPA2_PSK:    return AUTH_WPA2;
        case WIFI_AUTH_WPA2_WPA3_PSK:   return AUTH_WPA2;
        case WIFI_AUTH_WPA3_PSK:        return AUTH_WPA3;
        case WIFI_AUTH_WPA2_ENTERPRISE: return AUTH_WPA2E;
        default:                        return AUTH_UNKNOWN;
    }
}

static const char* authStr(AuthStrength a) {
    switch (a) {
        case AUTH_OPEN:  return "OPEN";
        case AUTH_WEP:   return "WEP";
        case AUTH_WPA:   return "WPA";
        case AUTH_WPA2:  return "WPA2";
        case AUTH_WPA3:  return "WPA3";
        case AUTH_WPA2E: return "WPA2-ENT";
        default:         return "?";
    }
}

static void macStr(const uint8_t* m, char* buf) {
    snprintf(buf, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
             m[0], m[1], m[2], m[3], m[4], m[5]);
}

static KnownAP* findByBSSID(const uint8_t* bssid) {
    for (int i = 0; i < g_apCount; i++)
        if (memcmp(g_aps[i].bssid, bssid, 6) == 0) return &g_aps[i];
    return nullptr;
}

#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
static void drainBeacons() {
    for (size_t i = 0; i < kBeaconSlots; ++i) {
        portENTER_CRITICAL(&g_beaconMux);
        const size_t tail = g_beaconTail;
        const bool empty = tail == g_beaconHead;
        portEXIT_CRITICAL(&g_beaconMux);
        if (empty) break;
        const auto& sample = g_beacons[tail];
        KnownAP* ap = findByBSSID(sample.bytes + 16);
        {
            BeaconProfile profile = {};
            if (!parseBeaconProfile(sample.bytes, sample.length, profile)) {
                ++g_beaconInvalid;
            } else {
                if (g_baselineLearned) {
                    char name[SSID_LEN] = {};
                    size_t length = 0;
                    const bool named = extractBeaconSsid(sample.bytes, sample.length,
                        reinterpret_cast<uint8_t*>(name), sizeof(name), &length) &&
                        length == strlen(name);
                    if (named && trackSsid(name)) scoreSpam();
                    if (ap && named && sameSsid(ap->ssid, name)) {
                        ap->lastSeen = millis();
                        if (ap->inBaseline) {
                            g_coverage.heard = true;
                            if (ap->profile.learned) {
                                const uint8_t diff = ap->profile.reference.differences(profile);
                                if (diff & (PROFILE_SECURITY | PROFILE_CAPS))
                                    ap->incident.note(SECURITY_IE, millis());
                                else ap->incident.clear(SECURITY_IE);
                            }
                            if ((!ap->profile.learned && ap->auth != AUTH_UNKNOWN) &&
                                protectedAuth(ap->auth) != bool(profile.capabilities & 0x10))
                                g_coverage.verify = true;
                        }
                    } else if (named) {
                        for (int j = 0; j < g_apCount; ++j) {
                            if (g_aps[j].inBaseline && sameSsid(g_aps[j].ssid, name)) {
                                g_coverage.verify = true;
                                break;
                            }
                        }
                    }
                    if (!ap && isPineappleBssid(sample.bytes + 16)) g_coverage.verify = true;
                }
                if (!g_baselineLearned || (ap && ap->inBaseline && ap->profile.learned))
                    ++g_profileSamples;
                if (!ap && !g_baselineLearned) {
                    rememberPending(sample.bytes + 16, profile);
                } else if (ap && ap->profile.observe(profile, !g_baselineLearned)) {
                    const unsigned mask = ap->profile.reported;
                    if (mask) ++g_profileChanges;
                    g_coverage.verify = true;
                    char reason[72];
                    snprintf(reason, sizeof(reason), "AP profile #%u diff=%u",
                             static_cast<unsigned>(ap - g_aps), mask);
                    emitEvent("observation", "ap_fingerprint", 0, reason,
                              nullptr, nullptr, sample.channel, sample.rssi);
                }
            }
        }
        portENTER_CRITICAL(&g_beaconMux);
        g_beaconTail = (tail + 1) % kBeaconSlots;
        portEXIT_CRITICAL(&g_beaconMux);
    }
}
#endif

static KnownAP* upsertAP(const char* ssid, const uint8_t* bssid,
                          int8_t rssi, uint8_t ch, AuthStrength auth) {
    unsigned long now = millis();
    KnownAP* e = findByBSSID(bssid);
    if (e) {
        // Keep the learned identity, auth and signal reference immutable.
        if (e->inBaseline) {
            e->lastSeen = now;
            e->activeScan = true;
            return e;
        }
        e->rssi = rssi; e->channel = ch; e->auth = auth;
        e->lastSeen = now; e->activeScan = true;
        if (!e->ssid[0] && ssid && ssid[0]) strncpy(e->ssid, ssid, SSID_LEN - 1);
        return e;
    }
    KnownAP* ap = nullptr;
    if (g_apCount < MAX_APS) {
        ap = &g_aps[g_apCount++];
    } else {
        for (auto& entry : g_aps) {
            if (entry.inBaseline || entry.activeScan) continue;
            if (!ap || now - entry.lastSeen > now - ap->lastSeen) ap = &entry;
        }
        if (!ap) return nullptr;
    }
    memset(ap, 0, sizeof(KnownAP));
    if (ssid) strncpy(ap->ssid, ssid, SSID_LEN - 1);
    memcpy(ap->bssid, bssid, 6);
    ap->rssi = rssi; ap->channel = ch; ap->auth = auth;
    ap->inBaseline = false; ap->activeScan = true;
    ap->firstSeen = ap->lastSeen = now;
    return ap;
}

static void markAllInactive() {
    for (int i = 0; i < g_apCount; i++) g_aps[i].activeScan = false;
}

// ============================================================
// BEACON / SSID SPAM TRACKER
// ============================================================

static void expireSpamWindow() {
    const unsigned long now = millis();
    if (now - g_spamWindowStart <= SPAM_WINDOW_MS) return;
    g_spamWindowStart = now;
    g_spamNew = g_spamCount = 0;
#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
    g_scanEvidence[detectorBit("beacon_flood")].finishScan();
#endif
}

static bool trackSsid(const char* ssid) {
    if (!ssid || !ssid[0] || g_spamCount >= MAX_SPAM_SSIDS_TRACKED) return false;
    for (int j = 0; j < g_spamCount; ++j)
        if (!strcmp(g_spamSSIDs[j], ssid)) return false;
    for (int j = 0; j < g_apCount; ++j)
        if (g_aps[j].inBaseline && sameSsid(g_aps[j].ssid, ssid)) return false;
    strncpy(g_spamSSIDs[g_spamCount++], ssid, SSID_LEN - 1);
    ++g_spamNew;
    return true;
}

static void scoreSpam() {
    const int points = beaconFloodPoints(g_spamNew);
    if (points == 3) {
        scoreAdd(points, "beacon_flood", "beacon/SSID flood: very high new-SSID count");
        Serial.printf("[canary] SPAM ALERT: %d new SSIDs/%ds\n",
                      g_spamNew, SPAM_WINDOW_MS / 1000);
    } else if (points == 2) {
        scoreAdd(points, "beacon_flood", "beacon/SSID flood: elevated new-SSID count");
        Serial.printf("[canary] SPAM caution: %d new SSIDs/%ds\n",
                      g_spamNew, SPAM_WINDOW_MS / 1000);
    }
}

// ============================================================
// SCAN-BASED THREAT ANALYSIS
// ============================================================

static void updateSpamTracker(int scanCount) {
    expireSpamWindow();
    for (int i = 0; i < scanCount; ++i) trackSsid(WiFi.SSID(i).c_str());
    scoreSpam();
}

static void analyzeScanThreats(int scanCount) {
#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
    for (int j = 0; j < g_apCount; ++j) g_aps[j].incident.beginScan();
#endif
    for (int i = 0; i < scanCount; i++) {
        String ssidStr = WiFi.SSID(i);
        const char*  ssid  = ssidStr.c_str();
        uint8_t*     bssid = WiFi.BSSID(i);
        int8_t       rssi  = (int8_t)WiFi.RSSI(i);
        AuthStrength auth  = mapAuth(WiFi.encryptionType(i));
        if (!bssid) continue;

        char bssidBuf[18];
        macStr(bssid, bssidBuf);

        // ── WiFi Pineapple OUI check ──────────────────────────
        // Hak5 WiFi Pineapple uses "1337" hex in BSSID bytes [1:2]
        if (isPineappleBssid(bssid)) {
            char reason[72];
            snprintf(reason, sizeof(reason),
                     "WiFi Pineapple OUI: SSID='%.28s'", ssid);
            scoreAdd(4, "wifi_pineapple", reason, ssid, bssidBuf,
                     WiFi.channel(i), rssi);
            Serial.printf("[canary] PINEAPPLE ALERT: SSID='%s' bssid=%s rssi=%d\n",
                          ssid, bssidBuf, rssi);
        }

        if (ssidStr.length() == 0) continue;

        KnownAP* thisEntry = findByBSSID(bssid);
        bool bssidIsNew = (!thisEntry || !thisEntry->inBaseline);

        KnownAP* baseAP = nullptr;
        for (int j = 0; j < g_apCount; j++) {
            if (!g_aps[j].inBaseline) continue;
            if (!sameSsid(g_aps[j].ssid, ssid)) continue;
            if (&g_aps[j] == thisEntry) {
                baseAP = thisEntry;
                break;
            }
            // A previously mixed network is not an encrypted-only SSID.
            if (auth == AUTH_OPEN && g_aps[j].auth == AUTH_OPEN && bssidIsNew) {
                baseAP = nullptr;
                break;
            }
            if (g_aps[j].auth == AUTH_UNKNOWN) continue;
            if (!baseAP || g_aps[j].rssi > baseAP->rssi) baseAP = &g_aps[j];
        }
        if (!baseAP) continue;

        const AccessPointView baseline = {
            baseAP->ssid, baseAP->bssid, baseAP->rssi, baseAP->auth
        };
        const AccessPointView observed = {ssid, bssid, rssi, auth};
        const AccessPointThreat threat = evaluateAccessPointThreat(
            baseline, observed, bssidIsNew);

        // ── Open clone of known encrypted SSID ───────────────
        if (threat.openClonePoints > 0) {
#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
            if (detectorEnabled(g_config, "open_clone")) {
                if (baseAP == thisEntry) baseAP->incident.note(OPEN_AP, millis());
                else if (bssidIsNew) {
                    int matches = 0;
                    for (int k = 0; k < g_apCount; ++k)
                        if (g_aps[k].inBaseline && sameSsid(g_aps[k].ssid, ssid)) ++matches;
                    if (matches == 1) baseAP->incident.note(CLONE, millis());
                }
            }
#endif
            char reason[72];
            snprintf(reason, sizeof(reason),
                     "open clone of encrypted SSID '%.28s'", ssid);
            scoreAdd(threat.openClonePoints, "open_clone", reason, ssid, bssidBuf,
                     WiFi.channel(i), rssi);
            Serial.printf("[canary] OPEN CLONE: SSID='%s' baseline=%s clone=OPEN "
                          "bssid=%s rssi=%d/%d\n",
                          ssid, authStr(baseAP->auth), bssidBuf, rssi, baseAP->rssi);
            continue;
        }

        // ── Security downgrade ────────────────────────────────
        if (threat.downgradePoints > 0) {
#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
            if (baseAP == thisEntry && detectorEnabled(g_config, "security_downgrade"))
                baseAP->incident.note(DOWNGRADE, millis());
#endif
            char reason[72];
            snprintf(reason, sizeof(reason),
                     "security downgrade '%.24s': %s→%s",
                     ssid, authStr(baseAP->auth), authStr(auth));
            scoreAdd(threat.downgradePoints, "security_downgrade", reason,
                     ssid, bssidBuf, WiFi.channel(i), rssi);
            Serial.printf("[canary] SEC DOWNGRADE: SSID='%s' was=%s now=%s bssid=%s\n",
                          ssid, authStr(baseAP->auth), authStr(auth), bssidBuf);
        }

        // ── Duplicate SSID with unexpected vendor OUI ─────────
        if (threat.duplicateVendorPoints > 0) {
            char reason[72];
            snprintf(reason, sizeof(reason),
                     "dup SSID diff vendor: '%.30s'", ssid);
            scoreAdd(threat.duplicateVendorPoints, "duplicate_ssid_vendor", reason,
                     ssid, bssidBuf, WiFi.channel(i), rssi);
            Serial.printf("[canary] DUP SSID: SSID='%s' known=%02x:%02x:%02x "
                          "new=%02x:%02x:%02x rssi=%d/%d\n",
                          ssid,
                          baseAP->bssid[0], baseAP->bssid[1], baseAP->bssid[2],
                          bssid[0], bssid[1], bssid[2],
                          rssi, baseAP->rssi);
        }
    }


    // ── Original encrypted AP absent + open clone present ────
    for (int j = 0; j < g_apCount; j++) {
        if (!g_aps[j].inBaseline)       continue;
        if (!protectedAuth(g_aps[j].auth)) continue;
        bool otherPresentOrOpen = false;
        for (int k = 0; k < g_apCount; ++k) {
            const auto& peer = g_aps[k];
            if (peer.inBaseline && sameSsid(peer.ssid, g_aps[j].ssid) &&
                (peer.activeScan || peer.auth == AUTH_OPEN)) {
                otherPresentOrOpen = true;
                break;
            }
        }
        if (otherPresentOrOpen) continue;
        if (g_aps[j].activeScan)        continue;
        for (int i = 0; i < scanCount; i++) {
            uint8_t* observedBssid = WiFi.BSSID(i);
            if (!observedBssid) continue;
            const AccessPointView baseline = {
                g_aps[j].ssid, g_aps[j].bssid, g_aps[j].rssi, g_aps[j].auth
            };
            const String observedSsid = WiFi.SSID(i);
            const AccessPointView observed = {
                observedSsid.c_str(), observedBssid, static_cast<int8_t>(WiFi.RSSI(i)),
                mapAuth(WiFi.encryptionType(i))
            };
            const int points = missingOriginalOpenClonePoints(
                baseline, observed, g_aps[j].activeScan);
            if (points == 0) continue;
            char reason[72];
            snprintf(reason, sizeof(reason),
                     "original AP gone, open clone present: '%.26s'", g_aps[j].ssid);
            char bssidBuf[18];
            macStr(observedBssid, bssidBuf);
            scoreAdd(points, "missing_original_open_clone", reason,
                     observedSsid.c_str(), bssidBuf, WiFi.channel(i), WiFi.RSSI(i));
            Serial.printf("[canary] ABSENT+CLONE: original '%s' gone, open clone present\n",
                          g_aps[j].ssid);
        }
    }
}

// ============================================================
// WIFI SCAN
// ============================================================

static unsigned long g_lastScan = 0;
static bool g_radio2gReady = true;

#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
static bool acceptScan(int count) {
    bool found = false;
    for (int i = 0; i < count; ++i) {
        if (WiFi.BSSID(i)) { found = true; break; }
    }
    const bool lost = g_recovery.unavailable();
    if (found) promiscStart();
    const bool usable = found && g_promisc;
    const bool restart = g_recovery.record(usable, millis());
    if (usable) {
        if (lost) emitEvent("observation", "radio_recovery", 0, "WiFi capture restored");
        return true;
    }

    // Never use a failed scan as evidence of absence or baseline progress.
    WiFi.scanDelete();
    g_coverage.verify = true;
    Serial.printf("[canary] unusable scan result=%d failures=%u\n", count, g_recovery.failures);
    if (restart) {
        const esp_err_t stopped = esp_wifi_stop();
        const esp_err_t started = esp_wifi_start();
        Serial.printf("[canary] radio restart #%lu stop=%d start=%d\n",
                      (unsigned long)g_recovery.attempts, (int)stopped, (int)started);
        emitEvent("observation", "radio_recovery", 0,
                  started == ESP_OK ? "WiFi restart pending verification" : "WiFi restart failed");
    }
    promiscStart();
    return false;
}
#endif

static void performScan(bool isBaseline) {
    if (!g_radio2gReady) {
        g_lastScan = millis();
        return;
    }
    const unsigned long scanStarted = millis();
    promiscStop();
    boardShowScan();
    Serial.printf("[canary] %s scan (aps=%d score=%d)\n",
                  isBaseline ? "baseline" : "normal", g_apCount, g_score);

    int n = WiFi.scanNetworks(false, true, true, 300);
#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
    g_lastCheck = millis();
    g_coverage.heard = false;
    g_coverage.verify = n < 0;
#endif
    g_lastScan = millis();
    g_scanDurationMs = g_lastScan - scanStarted;
    g_captureGapMs += g_scanDurationMs;

#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
    if (!acceptScan(n)) return;
#else
    if (n < 0) {
        Serial.printf("[canary] scan error: %d\n", n);
        promiscStart();
        return;
    }
#endif
    markAllInactive();
    Serial.printf("[canary] scan found %d APs\n", n);

    for (int i = 0; i < n; i++) {
        uint8_t* bssid = WiFi.BSSID(i);
        if (!bssid) continue;
        upsertAP(WiFi.SSID(i).c_str(), bssid,
                 (int8_t)WiFi.RSSI(i),
                 (uint8_t)WiFi.channel(i),
                 mapAuth(WiFi.encryptionType(i)));
    }

    if (isBaseline) {
#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
        for (size_t i = 0; i < g_pendingCount; ++i) {
            KnownAP* ap = findByBSSID(g_pending[i].bssid);
            if (ap) ap->profile.observe(g_pending[i].profile, true);
        }
        g_pendingCount = 0;
#endif
        g_baselineScansDone++;
        if (g_baselineScansDone >= g_config.baselineScans) {
            g_baselineLearned = true;
            for (int i = 0; i < g_apCount; i++) g_aps[i].inBaseline = true;
            Serial.printf("[canary] baseline complete: %d APs\n", g_apCount);
            for (int i = 0; i < g_apCount; i++) {
                char b[18]; macStr(g_aps[i].bssid, b);
                Serial.printf("  [%02d] %-32s %s ch%02u %-8s %d dBm\n",
                              i, g_aps[i].ssid, b,
                              g_aps[i].channel, authStr(g_aps[i].auth), g_aps[i].rssi);
            }
        } else {
            Serial.printf("[canary] baseline scan %d/%d\n",
                          g_baselineScansDone, g_config.baselineScans);
        }
    } else {
        updateSpamTracker(n);
        analyzeScanThreats(n);
        for (size_t i = 0; i < 9; ++i) {
#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
            if (i == detectorBit("beacon_flood")) continue;
#endif
            g_scanEvidence[i].finishScan();
        }
    }

    if (isBaseline) emitEvent("baseline", nullptr, 0, "baseline scan complete");

    WiFi.scanDelete();
    promiscStart();
}

// ============================================================
// STATE UPDATE
// ============================================================

static void updateState() {
    const CanaryState next = currentState();
    if (next != g_state) {
        static const char* n[] = { "STARTUP","NORMAL","CAUTION","ALERT" };
        Serial.printf("[canary] %s → %s  (score=%d  \"%s\")\n",
                      n[g_state], n[next], g_score, g_scoreReason);
        boardNotifyState(g_state, next);
        g_state = next;
        g_stateChangedAt = millis();
        emitEvent("state", nullptr, 0, g_scoreReason);
    }
}

// ============================================================
// HEARTBEAT & BLE BEACON
// ============================================================

static unsigned long g_lastHeartbeat = 0;
static unsigned long g_lastBleBeacon = 0;
static int           g_lastBleScore  = -1;
static CanaryState   g_lastBleState  = STATE_STARTUP;
static char          g_lastBleReason[72] = "";

#if defined(CANARY_BLE_BEACON)
static const char* bleOverride() {
    return g_recovery.unavailable() && g_state == STATE_STARTUP ? kRadioStatus : g_incidentText;
}

static void sendBleBeaconBurst(uint16_t burstMs = kBleDefaultBurstMs) {
    const bool wasPromisc = g_promisc;
    if (wasPromisc) promiscStop();
    static ListenMeter meter = {};
    static_assert(MAX_APS <= 127, "BLE diagnostic counts must fit int8");
    BleHealth health = {};
    health.listenTenths = meter.sample(millis(), listenClock());
    health.restarts = g_recovery.attempts > 65535 ? 65535 : g_recovery.attempts;
    health.incidents = g_activeIncidents;
    health.failures = g_recovery.failures;
    health.unavailable = g_recovery.unavailable();
    for (int i = 0; i < g_apCount; ++i) {
        if (g_aps[i].profile.learned) ++health.profiles;
        if (g_aps[i].profile.reported) ++health.changed;
    }
    Serial.printf("[canary] ble health: rx10=%u restarts=%u active=%u profiles=%u changed=%u failures=%u unavailable=%u\n",
                  health.listenTenths, health.restarts, health.incidents, health.profiles,
                  health.changed, health.failures, health.unavailable);
    bleBeaconBroadcast(g_state, g_score, g_apCount, g_scoreReason, g_lastSsid,
                       static_cast<uint8_t>(g_baselineScansDone),
                       g_config.baselineScans, health, burstMs, bleOverride());
    snprintf(g_lastIncidentText, sizeof(g_lastIncidentText), "%s", bleOverride());
    g_lastBleBeacon = millis();
    g_lastBleScore = g_score;
    g_lastBleState = g_state;
    strncpy(g_lastBleReason, g_scoreReason, sizeof(g_lastBleReason) - 1);
    g_lastBleReason[sizeof(g_lastBleReason) - 1] = '\0';
    if (wasPromisc) promiscStart();
}
#endif

static void tickBleBeacon() {
#if defined(CANARY_BLE_BEACON)
    const unsigned long now = millis();
    const bool changed = strcmp(bleOverride(), g_lastIncidentText) != 0 ||
                         (g_state != g_lastBleState) ||
                         (g_score != g_lastBleScore) ||
                         (strcmp(g_scoreReason, g_lastBleReason) != 0);
    if (!changed && now - g_lastBleBeacon < BLE_BEACON_INTERVAL_MS) return;
    sendBleBeaconBurst(changed ? kBleAlertBurstMs : kBleDefaultBurstMs);
#endif
}

static void printHeartbeat() {
    if (millis() - g_lastHeartbeat < HEARTBEAT_MS) return;
    g_lastHeartbeat = millis();
    static const char* n[] = { "STARTUP","NORMAL","CAUTION","ALERT" };
    Serial.printf("[canary] hb: state=%s score=%d reason=\"%s\" "
                  "aps=%d probes=%lu ch=%u pwna=%s\n",
                  n[g_state], g_score, g_scoreReason,
                  g_apCount, (unsigned long)g_probeSampled,
                  g_curChannel,
                  g_pwnaDetected ? (g_pwnaDeauth ? "ACTIVE" : "passive") : "none");
    Serial.printf("[canary] listen_ms=%lu hop_errors=%lu plan_slots=%u\n",
                  (unsigned long)listenClock(), (unsigned long)g_hopErrors, (unsigned)g_plan.count);
#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
    Serial.printf("[canary] incidents_active=%u incidents_started=%lu\n",
                  g_activeIncidents, (unsigned long)g_incidentStarts);
    Serial.printf("[canary] radio_restarts=%lu scan_failures=%u\n",
                  (unsigned long)g_recovery.attempts, g_recovery.failures);
    unsigned recent = 0;
    const unsigned long stamp = millis();
    for (int i = 0; i < g_apCount; ++i)
        if (g_aps[i].inBaseline && stamp - g_aps[i].lastSeen <= SCAN_INTERVAL_MS) ++recent;
    Serial.printf("[canary] recent_aps=%u checks=%lu skipped=%lu\n", recent,
                  (unsigned long)g_coverage.checks, (unsigned long)g_coverage.skipped);
    unsigned learned = 0, changed = 0;
    for (int i = 0; i < g_apCount; ++i) {
        if (g_aps[i].profile.learned) ++learned;
        if (g_aps[i].profile.reported) ++changed;
    }
    portENTER_CRITICAL(&g_beaconMux);
    const uint32_t drops = g_beaconDrops, oversize = g_beaconOversize;
    portEXIT_CRITICAL(&g_beaconMux);
    Serial.printf("[canary] profiles=%u changed=%u samples=%lu changes=%lu "
                  "fp_drops=%lu fp_oversize=%lu fp_invalid=%lu\n",
                  learned, changed, (unsigned long)g_profileSamples, (unsigned long)g_profileChanges,
                  (unsigned long)drops, (unsigned long)oversize, (unsigned long)g_beaconInvalid);
#endif
    emitEvent("status", nullptr, 0, g_scoreReason);
}

// ============================================================
// BUTTON — dump AP table + reset score
// ============================================================

static void handleButton() {
    if (boardButtonPressed()) {
        Serial.println("[canary] button: AP table dump + score reset");
        for (int i = 0; i < g_apCount; i++) {
            char b[18]; macStr(g_aps[i].bssid, b);
            Serial.printf("  ap[%02d] %-32s %s ch%02u %-8s %3d dBm %s\n",
                          i, g_aps[i].ssid, b,
                          g_aps[i].channel, authStr(g_aps[i].auth), g_aps[i].rssi,
                          g_aps[i].inBaseline ? "[baseline]" : "");
        }
        if (g_pwnaDetected) {
            Serial.printf("[canary] pwnagotchi: '%s' deauth=%s rssi=%d\n",
                          g_pwnaName, g_pwnaDeauth ? "YES" : "no", g_pwnaRssi);
        }
        const int clearedScore = g_score;
        g_score = 0;
#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
        for (auto& ap : g_aps) ap.incident = {};
        g_activeIncidents = 0;
        g_incidentText[0] = g_incidentDisplay[0] = 0;
#endif
        for (auto& e : g_scanEvidence) e = {};
        g_pwnaEvidence = {};
        g_pwnaDetected = false;
        memset(g_deauthSrc, 0, sizeof(g_deauthSrc));
        g_scoreReason[0] = '\0';
        g_lastSource[0] = '\0';
        g_lastSsid[0] = '\0';
        g_lastEventChannel = -1;
        g_lastEventRssi = -127;
        Serial.println("[canary] score reset to 0");
        emitEvent("reset", "button", -clearedScore, "button score reset");
    }
}

static void handleSerialCommands() {
    static char command[16];
    static size_t used = 0;
    while (Serial.available()) {
        const char value = static_cast<char>(Serial.read());
        if (value == '\r') continue;
        if (value == '\n') {
            command[used] = '\0';
            if (!strcmp(command, "dumplog")) {
                g_eventLog.dump(Serial);
                Serial.println("[canary] replay complete");
            }
            else if (!strcmp(command, "clearlog"))
                Serial.println(g_eventLog.clear() ? "[canary] log cleared" : "[canary] log clear failed");
            used = 0;
        } else if (used + 1 < sizeof(command)) command[used++] = value;
        else used = 0;
    }
}

// ============================================================
// SETUP
// ============================================================

static void initDeviceId() {
    const uint64_t mac = ESP.getEfuseMac();
    snprintf(g_deviceId, sizeof(g_deviceId), "%04x%08x",
             static_cast<unsigned int>((mac >> 32) & 0xFFFF),
             static_cast<unsigned int>(mac & 0xFFFFFFFF));
}

void setup() {
    Serial.begin(115200);
    delay(500);
    Serial.println();
    Serial.println("================================");
    Serial.printf(" Travel WiFi Canary v%s\n", kFirmwareVersion);
    Serial.println(" Passive 2.4 GHz awareness");
    Serial.println("================================");

    initDeviceId();
    Serial.printf("[canary] event schema=%d device=%s firmware=%s board=%s\n",
                  kEventSchema, g_deviceId, kFirmwareVersion, boardId());

    const bool configValid = loadConfigPartition(&g_config);
    g_eventLog.begin();
    boardConfigure(g_config);
    boardBegin();
    Serial.printf("[canary] config=%s sensitivity=%u baseline_scans=%u engines=0x%03x\n",
                  configValid ? "stored" : "defaults", g_config.sensitivity,
                  g_config.baselineScans, g_config.engineMask);

    WiFi.mode(WIFI_STA);
    WiFi.disconnect();
#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
    wifi_country_t country = {};
    if (esp_wifi_get_country(&country) == ESP_OK) {
        ChannelPlan plan = {};
        plan.configure(country.schan, country.nchan);
        if (plan.count) g_plan = plan;
    }
#endif
    bleBeaconBegin();
#if defined(CANARY_BOARD_T_DONGLE_C5)
    g_radio2gReady = esp_wifi_set_band_mode(WIFI_BAND_MODE_2G_ONLY) == ESP_OK;
    if (!g_radio2gReady)
        Serial.println("[canary] 2.4 GHz band lock failed; scanning disabled");
#endif
    delay(100);

    memset(g_aps,       0, sizeof(g_aps));
    memset(g_deauthSrc, 0, sizeof(g_deauthSrc));
    memset(g_spamSSIDs, 0, sizeof(g_spamSSIDs));
    memset(g_pwnaName,  0, sizeof(g_pwnaName));

    g_apCount           = 0;
    g_baselineLearned   = false;
    g_baselineScansDone = 0;
    g_score             = 0;
    g_pwnaDetected      = false;
    g_probeWindowStart  = listenClock();
    g_spamWindowStart   = millis();
    g_lastDecay         = millis();
    g_lastScan          = 0;
    g_lastHeartbeat     = millis();

    Serial.println("[canary] setup done — starting baseline learning");
    emitEvent("boot", nullptr, 0, "starting baseline learning");
#if defined(CANARY_BLE_BEACON)
    sendBleBeaconBurst();
#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
    promiscStart();
#endif
#endif
}

// ============================================================
// LOOP
// ============================================================

void loop() {
    unsigned long now = millis();
    const uint32_t freeHeap = ESP.getFreeHeap();
    if (freeHeap < g_minFreeHeap) g_minFreeHeap = freeHeap;

    const BoardTelemetry telemetry = {
        g_apCount,
        g_curChannel,
        g_probeSampled,
        static_cast<uint8_t>(g_baselineScansDone),
        g_config.baselineScans,
        false,
    };
#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
    if (g_recovery.unavailable() && g_state == STATE_STARTUP)
        boardTick(g_state, g_score, kRadioStatus, nullptr, nullptr,
                  -1, -127, false, &telemetry);
    else if (g_activeIncidents)
        boardTick(g_state, g_score, g_incidentDisplay, nullptr, nullptr,
                  -1, -127, g_baselineLearned, &telemetry, true);
    else
#endif
    boardTick(g_state, g_score, g_scoreReason, g_lastSource, g_lastSsid,
              g_lastEventChannel, g_lastEventRssi, g_baselineLearned, &telemetry);
    channelHop();
    drainDeauthQueue();
    drainPwnaQueue();
#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
    expireSpamWindow();
    drainBeacons();
#endif

    if (g_baselineLearned) {
        analyzeDeauthSources();
        analyzeProbeFlood();
        analyzePwnagotchi();
#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
        evaluateIncidents();
#endif
    }

    scoreDecay();
    updateState();
    tickBleBeacon();
    printHeartbeat();
    handleButton();
    handleSerialCommands();

    if (!g_baselineLearned) {
        if (now - g_lastScan >= BASELINE_SCAN_INTERVAL_MS)
            performScan(true);
    } else {
#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
        if (now - g_lastCheck >= SCAN_INTERVAL_MS) {
            g_lastCheck = now;
            // Keep checking confirmed threats at the original cadence.
            for (size_t bit = 1; bit <= 7; ++bit)
                if (g_scanEvidence[bit].peak) g_coverage.verify = true;
            if (g_recovery.failures || !g_promisc) g_coverage.verify = true;
            if (g_coverage.needScan(now, g_lastScan)) performScan(false);
        }
#else
        if (now - g_lastScan >= SCAN_INTERVAL_MS) performScan(false);
#endif
    }

    delay(10);
}
