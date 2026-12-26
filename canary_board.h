#pragma once

#include <Arduino.h>
#include <string.h>

#include "canary_board_profile.h"
#include "canary_config.h"
#include "canary_core.h"
#include "canary_event.h"

#if defined(CANARY_BOARD_ATOM_LITE) || defined(CANARY_BOARD_ATOM_ECHO) || \
    defined(CANARY_BOARD_ATOM_VOICE) || defined(CANARY_BOARD_T_DONGLE_C5) || \
    defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
  #include <Adafruit_NeoPixel.h>
  #define CANARY_NEOPIXEL 1
#endif

#if defined(CANARY_BOARD_ATOM_VOICE) || defined(CANARY_BOARD_M5STACK_BASIC) || \
    defined(CANARY_BOARD_CORE2_AWS) || defined(CANARY_BOARD_M5STICKC_PLUS_SE)
  #include <M5Unified.h>
  #define CANARY_M5UNIFIED 1
#endif

#if defined(CANARY_BOARD_T_DONGLE_C5)
  #include <Adafruit_GFX.h>
  #include <Adafruit_ST7735.h>
#elif defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
  #include <SPI.h>
  #include <Adafruit_GFX.h>
  #include <Adafruit_ST7789.h>
#endif

namespace canary {

#if defined(CANARY_BOARD_ATOM_LITE)
constexpr BoardKind kActiveBoard = BOARD_ATOM_LITE;
#elif defined(CANARY_BOARD_ATOM_ECHO)
constexpr BoardKind kActiveBoard = BOARD_ATOM_ECHO;
#elif defined(CANARY_BOARD_ATOM_VOICE)
constexpr BoardKind kActiveBoard = BOARD_ATOM_VOICE;
#elif defined(CANARY_BOARD_M5STACK_BASIC)
constexpr BoardKind kActiveBoard = BOARD_M5STACK_BASIC;
#elif defined(CANARY_BOARD_CORE2_AWS)
constexpr BoardKind kActiveBoard = BOARD_CORE2_AWS;
#elif defined(CANARY_BOARD_M5STICKC_PLUS_SE)
constexpr BoardKind kActiveBoard = BOARD_M5STICKC_PLUS_SE;
#elif defined(CANARY_BOARD_T_DONGLE_C5)
constexpr BoardKind kActiveBoard = BOARD_T_DONGLE_C5;
#elif defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
constexpr BoardKind kActiveBoard = BOARD_WAVESHARE_C6_LCD_147;
#else
constexpr BoardKind kActiveBoard = BOARD_ESP32DEV;
#endif

constexpr BoardProfile kBoardProfile = profileFor(kActiveBoard);

struct BoardTelemetry {
    int apCount;
    uint8_t curChannel;
    uint32_t probeCount;
    uint8_t baselineDone;
    uint8_t baselineTarget;
    bool scanning;
};

inline const char* boardId() {
    return kBoardProfile.id;
}

#if defined(CANARY_NEOPIXEL)
  #if defined(CANARY_BOARD_T_DONGLE_C5)
constexpr uint8_t kPixelPin = 11;
constexpr neoPixelType kPixelOrder = NEO_GRB + NEO_KHZ800;
  #elif defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
constexpr uint8_t kPixelPin = 8;
constexpr neoPixelType kPixelOrder = NEO_RGB + NEO_KHZ800;
  #else
constexpr uint8_t kPixelPin = 27;
constexpr neoPixelType kPixelOrder = NEO_GRB + NEO_KHZ800;
  #endif
static Adafruit_NeoPixel g_boardPixel(1, kPixelPin, kPixelOrder);
#endif

#if defined(CANARY_BOARD_T_DONGLE_C5)
static Adafruit_ST7735 g_boardTft(4, 2, 6, 5, 3);
#elif defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
constexpr uint8_t kC6LcdSclk = 7;
constexpr uint8_t kC6LcdMiso = 5;
constexpr uint8_t kC6LcdMosi = 6;
constexpr uint8_t kC6LcdCs   = 14;
constexpr uint8_t kC6LcdDc   = 15;
constexpr uint8_t kC6LcdRst  = 21;
constexpr uint8_t kC6LcdBl   = 22;
constexpr uint8_t kC6LcdBacklightPwm = 160;
static Adafruit_ST7789 g_boardTft(&SPI, kC6LcdCs, kC6LcdDc, kC6LcdRst);

constexpr uint16_t kC6Bg      = 0x0841;  // deep charcoal
constexpr uint16_t kC6CardBg  = 0x10A2;  // dark slate
constexpr uint16_t kC6Border  = 0x2965;  // muted slate border
constexpr uint16_t kC6Muted   = 0x8C71;  // secondary label gray
constexpr uint16_t kC6Cyan    = 0x3D9F;
constexpr uint16_t kC6Green   = 0x2FE6;
constexpr uint16_t kC6Amber   = 0xFD80;
constexpr uint16_t kC6Red     = 0xF8A2;

static bool g_c6FrameInit = false;
static int g_c6PrevState = -1;
static int g_c6PrevScore = -1;
static int g_c6PrevAps = -1;
static int g_c6PrevCh = -1;
static uint32_t g_c6PrevProbes = UINT32_MAX;
static uint8_t g_c6PrevBaseDone = 255;
static bool g_c6PrevBaseline = false;
static bool g_c6PrevScanning = false;
static unsigned long g_c6PrevHoldSec = ULONG_MAX;
static unsigned long g_c6PrevUptimeSec = ULONG_MAX;
static char g_c6PrevReason[72] = "";
static char g_c6PrevSsid[33] = "";
static char g_c6PrevSource[18] = "";
static int g_c6PrevEvCh = -99;
static int g_c6PrevEvRssi = -999;

inline uint16_t c6BannerColor(CanaryState state) {
    switch (state) {
        case STATE_STARTUP: return 0x0256;
        case STATE_NORMAL:  return 0x0360;
        case STATE_CAUTION: return 0x8320;
        case STATE_ALERT:   return 0x9000;
        default:            return 0x2104;
    }
}

inline uint16_t c6AccentColor(CanaryState state) {
    switch (state) {
        case STATE_STARTUP: return kC6Cyan;
        case STATE_NORMAL:  return kC6Green;
        case STATE_CAUTION: return kC6Amber;
        case STATE_ALERT:   return kC6Red;
        default:            return ST77XX_WHITE;
    }
}

inline const char* c6StateLabel(CanaryState state) {
    switch (state) {
        case STATE_STARTUP: return "LEARNING";
        case STATE_NORMAL:  return "NORMAL";
        case STATE_CAUTION: return "CAUTION";
        case STATE_ALERT:   return "ALERT";
        default:            return "UNKNOWN";
    }
}

inline void c6DrawFooter(bool scanning) {
    g_boardTft.fillRect(0, 150, 320, 22, kC6Bg);
    g_boardTft.drawFastHLine(0, 149, 320, kC6Border);
    g_boardTft.setTextWrap(false);
    g_boardTft.setTextSize(1);
    if (scanning) {
        g_boardTft.setTextColor(kC6Cyan, kC6Bg);
        g_boardTft.setCursor(8, 157);
        g_boardTft.print("SCANNING 2.4GHz...");
    } else {
        const unsigned long totalSec = millis() / 1000UL;
        const unsigned long hrs = totalSec / 3600UL;
        const unsigned long mins = (totalSec % 3600UL) / 60UL;
        const unsigned long secs = totalSec % 60UL;
        g_boardTft.setTextColor(kC6Muted, kC6Bg);
        g_boardTft.setCursor(8, 157);
        g_boardTft.printf("UP %02lu:%02lu:%02lu  WiFi Canary", hrs, mins, secs);
    }
    g_boardTft.setTextColor(kC6Muted, kC6Bg);
    g_boardTft.setCursor(206, 157);
    g_boardTft.print("[BOOT] Reset/Dump");
}
#endif

static unsigned long g_boardLastDraw = 0;
static unsigned long g_boardAlertUntil = 0;
static unsigned long g_boardVibrationUntil = 0;
static int g_boardLastScore = -1;
static char g_boardLastReason[72] = "";
static uint8_t g_boardBrightness = 120;
static uint8_t g_boardOutputFlags = OUTPUT_LIGHT | OUTPUT_DISPLAY | OUTPUT_AUDIO | OUTPUT_HAPTIC;
static unsigned long g_boardAlertHoldMs = 15000;

inline void boardConfigure(const CanaryConfig& config) {
    g_boardBrightness = config.ledBrightness;
    g_boardOutputFlags = config.outputFlags;
    g_boardAlertHoldMs = static_cast<unsigned long>(config.alertHoldSeconds) * 1000UL;
}

inline void boardSetRgb(uint8_t red, uint8_t green, uint8_t blue) {
    if (!(g_boardOutputFlags & OUTPUT_LIGHT)) return;
#if defined(CANARY_NEOPIXEL)
    g_boardPixel.setPixelColor(0, g_boardPixel.Color(red, green, blue));
    g_boardPixel.show();
#elif defined(CANARY_BOARD_ESP32DEV)
    digitalWrite(2, (red | green | blue) ? HIGH : LOW);
#else
    (void)red;
    (void)green;
    (void)blue;
#endif
}

inline void boardApplyStateLight(CanaryState state) {
    static unsigned long lastUpdate = 0;
    const unsigned long now = millis();
    if (now - lastUpdate < 80) return;
    lastUpdate = now;
    switch (state) {
        case STATE_STARTUP: {
            const unsigned long phase = now % 2000;
            const unsigned long triangle = phase < 1000 ? phase : 2000 - phase;
            boardSetRgb(0, 0, static_cast<uint8_t>(15 + 45 * triangle / 1000));
            break;
        }
        case STATE_NORMAL: boardSetRgb(0, 40, 0); break;
        case STATE_CAUTION: boardSetRgb(70, 35, 0); break;
        case STATE_ALERT: {
            const unsigned long phase = now % 800;
            const unsigned long triangle = phase < 400 ? phase : 800 - phase;
            boardSetRgb(static_cast<uint8_t>(38 + 72 * triangle / 400), 0, 0);
            break;
        }
    }
}

inline void boardBegin() {
#if defined(CANARY_NEOPIXEL)
    g_boardPixel.begin();
    g_boardPixel.setBrightness(g_boardBrightness);
#endif
#if defined(CANARY_BOARD_ESP32DEV)
    pinMode(2, OUTPUT);
#endif
#if defined(CANARY_M5UNIFIED)
    auto config = M5.config();
  #if defined(CANARY_BOARD_M5STICKC_PLUS_SE)
    config.internal_spk = false;
  #endif
    M5.begin(config);
  #if defined(CANARY_BOARD_ATOM_VOICE) || defined(CANARY_BOARD_M5STACK_BASIC) || \
      defined(CANARY_BOARD_CORE2_AWS)
    M5.Speaker.setVolume(160);
  #endif
  #if defined(CANARY_BOARD_M5STACK_BASIC) || defined(CANARY_BOARD_CORE2_AWS)
    M5.Display.setRotation(1);
    M5.Display.setTextSize(2);
    M5.Display.fillScreen(TFT_BLACK);
  #elif defined(CANARY_BOARD_M5STICKC_PLUS_SE)
    M5.Display.setRotation(3);
    M5.Display.setTextSize(1);
    M5.Display.fillScreen(TFT_BLACK);
    pinMode(2, OUTPUT);
  #endif
#endif
#if defined(CANARY_BOARD_T_DONGLE_C5)
    pinMode(1, OUTPUT);
    digitalWrite(1, HIGH);
    g_boardTft.initR(INITR_MINI160x80_PLUGIN);
    g_boardTft.setRotation(1);
    g_boardTft.fillScreen(ST77XX_BLACK);
#elif defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
    pinMode(kC6LcdBl, OUTPUT);
    ledcAttach(kC6LcdBl, 5000, 8);
    ledcWrite(kC6LcdBl, kC6LcdBacklightPwm);
    SPI.begin(kC6LcdSclk, kC6LcdMiso, kC6LcdMosi, kC6LcdCs);
    g_boardTft.init(172, 320);
    g_boardTft.setSPISpeed(40000000);
    g_boardTft.setRotation(3);
    g_boardTft.setTextWrap(false);
    g_boardTft.fillScreen(kC6Bg);
    g_c6FrameInit = false;
#endif
#if defined(CANARY_BOARD_ATOM_LITE) || defined(CANARY_BOARD_ATOM_ECHO) || \
    defined(CANARY_BOARD_ATOM_VOICE)
    pinMode(39, INPUT_PULLUP);
#elif defined(CANARY_BOARD_T_DONGLE_C5) || defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
    pinMode(9, INPUT_PULLUP);
#endif
    boardApplyStateLight(STATE_STARTUP);
}

inline void boardShowScan() {
    boardSetRgb(0, 30, 40);
#if defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
    if (g_boardOutputFlags & OUTPUT_DISPLAY) {
        g_c6PrevScanning = true;
        c6DrawFooter(true);
    }
#endif
}

inline void boardNotifyState(CanaryState previous, CanaryState next) {
    if (next <= previous || next < STATE_CAUTION) return;
    if (next == STATE_ALERT) g_boardAlertUntil = millis() + g_boardAlertHoldMs;

#if defined(CANARY_BOARD_ATOM_VOICE) || defined(CANARY_BOARD_M5STACK_BASIC) || \
    defined(CANARY_BOARD_CORE2_AWS)
    if (g_boardOutputFlags & OUTPUT_AUDIO)
        M5.Speaker.tone(next == STATE_ALERT ? 2093 : 880, next == STATE_ALERT ? 240 : 130);
#elif defined(CANARY_BOARD_M5STICKC_PLUS_SE)
    if (g_boardOutputFlags & OUTPUT_AUDIO)
        tone(2, next == STATE_ALERT ? 2093 : 880, next == STATE_ALERT ? 240 : 130);
#endif

#if defined(CANARY_BOARD_CORE2_AWS)
    if (g_boardOutputFlags & OUTPUT_HAPTIC) {
        M5.Power.setVibration(next == STATE_ALERT ? 200 : 120);
        g_boardVibrationUntil = millis() + (next == STATE_ALERT ? 400 : 180);
    }
#endif
}

inline bool boardButtonPressed() {
#if defined(CANARY_BOARD_M5STACK_BASIC) || defined(CANARY_BOARD_CORE2_AWS) || \
    defined(CANARY_BOARD_M5STICKC_PLUS_SE)
    return M5.BtnA.wasPressed();
#elif defined(CANARY_BOARD_ATOM_LITE) || defined(CANARY_BOARD_ATOM_ECHO) || \
      defined(CANARY_BOARD_ATOM_VOICE) || defined(CANARY_BOARD_T_DONGLE_C5) || \
      defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
  #if defined(CANARY_BOARD_T_DONGLE_C5) || defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
    constexpr uint8_t kButtonPin = 9;
  #else
    constexpr uint8_t kButtonPin = 39;
  #endif
    static bool previous = true;
    static unsigned long lastChange = 0;
    const bool current = digitalRead(kButtonPin) == LOW;
    const bool pressed = current && !previous && millis() - lastChange > 50;
    if (current != previous) lastChange = millis();
    previous = current;
    return pressed;
#else
    return false;
#endif
}

inline void boardDrawDisplay(CanaryState state, int score, const char* reason,
                             const char* source, const char* ssid,
                             int channel, int rssi, bool baselineLearned,
                             const BoardTelemetry* telemetry = nullptr, bool incident = false) {
    if (!(g_boardOutputFlags & OUTPUT_DISPLAY)) return;
#if defined(CANARY_BOARD_M5STACK_BASIC) || defined(CANARY_BOARD_CORE2_AWS) || \
    defined(CANARY_BOARD_M5STICKC_PLUS_SE)
    (void)telemetry;
    const uint16_t background = state == STATE_ALERT ? TFT_MAROON :
                                state == STATE_CAUTION ? 0x8400 : TFT_BLACK;
    M5.Display.fillScreen(background);
    M5.Display.setTextColor(state == STATE_ALERT ? TFT_RED :
                            state == STATE_CAUTION ? TFT_YELLOW : TFT_GREEN,
                            background);
    M5.Display.setCursor(4, 4);
    M5.Display.printf("%s  SCORE %d", stateName(state), score);
    M5.Display.setTextColor(TFT_WHITE, background);
    M5.Display.setCursor(4, 28);
    M5.Display.printf("%.30s", reason && reason[0] ? reason :
                      (baselineLearned ? "Monitoring" : "Learning baseline"));
    M5.Display.setCursor(4, 52);
    M5.Display.printf("%.24s", ssid && ssid[0] ? ssid : (source ? source : ""));
    M5.Display.setCursor(4, 76);
    M5.Display.printf("CH %d  RSSI %d", channel, rssi);
    if (state == STATE_ALERT && static_cast<long>(g_boardAlertUntil - millis()) > 0) {
        M5.Display.setCursor(4, 100);
        M5.Display.printf("Alert hold %lus", (g_boardAlertUntil - millis() + 999) / 1000);
    }
#elif defined(CANARY_BOARD_T_DONGLE_C5)
    (void)telemetry;
    const uint16_t background = state == STATE_ALERT ? 0x8000 :
                                state == STATE_CAUTION ? 0x8400 : ST77XX_BLACK;
    g_boardTft.fillScreen(background);
    g_boardTft.setTextSize(1);
    g_boardTft.setTextColor(state == STATE_ALERT ? ST77XX_RED :
                            state == STATE_CAUTION ? ST77XX_YELLOW : ST77XX_GREEN);
    g_boardTft.setCursor(3, 3);
    g_boardTft.printf("%s %d", stateName(state), score);
    g_boardTft.setTextColor(ST77XX_WHITE);
    g_boardTft.setCursor(3, 18);
    g_boardTft.printf("%.22s", reason && reason[0] ? reason :
                      (baselineLearned ? "Monitoring" : "Learning baseline"));
    g_boardTft.setCursor(3, 42);
    g_boardTft.printf("%.20s", ssid && ssid[0] ? ssid : (source ? source : ""));
    g_boardTft.setCursor(3, 58);
    g_boardTft.printf("CH%d %ddBm", channel, rssi);
#elif defined(CANARY_BOARD_WAVESHARE_C6_LCD_147)
    const BoardTelemetry t = telemetry ? *telemetry : BoardTelemetry{0, 1, 0, 0, 3, false};
    const char* safeReason = reason ? reason : "";
    const char* safeSsid = ssid ? ssid : "";
    const char* safeSource = source ? source : "";
    const unsigned long holdRemMs = (state == STATE_ALERT &&
                                     static_cast<long>(g_boardAlertUntil - millis()) > 0)
                                        ? (g_boardAlertUntil - millis())
                                        : 0;
    const unsigned long holdSec = holdRemMs ? ((holdRemMs + 999UL) / 1000UL) : 0;
    const unsigned long uptimeSec = millis() / 1000UL;

    const bool fullRedraw = !g_c6FrameInit;
    if (fullRedraw) {
        g_boardTft.fillScreen(kC6Bg);
        g_c6FrameInit = true;
    }

    const uint16_t banner = c6BannerColor(state);
    const uint16_t accent = c6AccentColor(state);

    // 1. Header bar (state + score)
    if (fullRedraw || g_c6PrevState != static_cast<int>(state) || g_c6PrevScore != score) {
        g_boardTft.fillRect(0, 0, 320, 34, banner);
        g_boardTft.fillRect(0, 34, 320, 2, accent);
        g_boardTft.setTextWrap(false);
        g_boardTft.setTextSize(2);
        g_boardTft.setTextColor(ST77XX_WHITE, banner);
        g_boardTft.setCursor(10, 9);
        g_boardTft.print(c6StateLabel(state));
        g_boardTft.setTextColor(accent, banner);
        g_boardTft.setCursor(210, 9);
        g_boardTft.printf("SCORE %2d", score);
    }

    // 2. Radio telemetry strip (APs, CH, Probes)
    if (fullRedraw || g_c6PrevAps != t.apCount) {
        g_boardTft.fillRoundRect(6, 40, 98, 26, 4, kC6CardBg);
        g_boardTft.drawRoundRect(6, 40, 98, 26, 4, kC6Border);
        g_boardTft.setTextSize(1);
        g_boardTft.setTextColor(kC6Muted, kC6CardBg);
        g_boardTft.setCursor(12, 49);
        g_boardTft.print("APs");
        g_boardTft.setTextSize(2);
        g_boardTft.setTextColor(ST77XX_WHITE, kC6CardBg);
        g_boardTft.setCursor(44, 45);
        g_boardTft.printf("%d", t.apCount);
        g_c6PrevAps = t.apCount;
    }

    if (fullRedraw || g_c6PrevCh != static_cast<int>(t.curChannel)) {
        g_boardTft.fillRoundRect(110, 40, 100, 26, 4, kC6CardBg);
        g_boardTft.drawRoundRect(110, 40, 100, 26, 4, kC6Border);
        g_boardTft.setTextSize(1);
        g_boardTft.setTextColor(kC6Muted, kC6CardBg);
        g_boardTft.setCursor(116, 49);
        g_boardTft.print("CH");
        g_boardTft.setTextSize(2);
        g_boardTft.setTextColor(kC6Cyan, kC6CardBg);
        g_boardTft.setCursor(138, 45);
        g_boardTft.printf("%02u", static_cast<unsigned>(t.curChannel));
        g_boardTft.setTextSize(1);
        g_boardTft.setTextColor(kC6Muted, kC6CardBg);
        g_boardTft.setCursor(176, 49);
        g_boardTft.print("2.4G");
        g_c6PrevCh = static_cast<int>(t.curChannel);
    }

    if (fullRedraw || g_c6PrevProbes != t.probeCount) {
        g_boardTft.fillRoundRect(216, 40, 98, 26, 4, kC6CardBg);
        g_boardTft.drawRoundRect(216, 40, 98, 26, 4, kC6Border);
        g_boardTft.setTextSize(1);
        g_boardTft.setTextColor(kC6Muted, kC6CardBg);
        g_boardTft.setCursor(222, 49);
        g_boardTft.print("PRB");
        g_boardTft.setTextSize(2);
        g_boardTft.setTextColor(ST77XX_WHITE, kC6CardBg);
        g_boardTft.setCursor(248, 45);
        g_boardTft.printf("%lu", static_cast<unsigned long>(t.probeCount > 9999 ? 9999 : t.probeCount));
        g_c6PrevProbes = t.probeCount;
    }

    // 3. Main status / threat card
    const bool cardDirty = fullRedraw ||
                           g_c6PrevState != static_cast<int>(state) ||
                           g_c6PrevBaseline != baselineLearned ||
                           g_c6PrevBaseDone != t.baselineDone ||
                           g_c6PrevHoldSec != holdSec ||
                           g_c6PrevEvCh != channel ||
                           g_c6PrevEvRssi != rssi ||
                           strcmp(g_c6PrevReason, safeReason) != 0 ||
                           strcmp(g_c6PrevSsid, safeSsid) != 0 ||
                           strcmp(g_c6PrevSource, safeSource) != 0;

    if (cardDirty) {
        const uint16_t cardBorder = (state >= STATE_CAUTION) ? accent : kC6Border;
        g_boardTft.fillRoundRect(6, 72, 308, 72, 5, kC6CardBg);
        g_boardTft.drawRoundRect(6, 72, 308, 72, 5, cardBorder);
        g_boardTft.setTextWrap(false);
        g_boardTft.setTextSize(1);

        // Card header row
        g_boardTft.setTextColor(accent, kC6CardBg);
        g_boardTft.setCursor(14, 79);
        if (safeReason[0]) {
            g_boardTft.print(!baselineLearned ? "RADIO RECOVERY" : (incident ? "CORRELATED INCIDENT" : "LAST DETECTION"));
        } else if (!baselineLearned) {
            g_boardTft.print("BASELINE LEARNING");
        } else {
            g_boardTft.print("PASSIVE MONITOR");
        }

        if (holdSec > 0) {
            g_boardTft.setTextColor(kC6Red, kC6CardBg);
            g_boardTft.setCursor(242, 79);
            g_boardTft.printf("HOLD %lus", holdSec);
        } else if (!baselineLearned) {
            g_boardTft.setTextColor(kC6Cyan, kC6CardBg);
            g_boardTft.setCursor(244, 79);
            g_boardTft.printf("SCAN %u/%u", t.baselineDone, t.baselineTarget ? t.baselineTarget : 3);
        } else {
            g_boardTft.setTextColor(kC6Muted, kC6CardBg);
            g_boardTft.setCursor(238, 79);
            g_boardTft.print("9 DETECTORS");
        }

        // Card main text
        if (safeReason[0]) {
            g_boardTft.setTextSize(1);
            g_boardTft.setTextColor(ST77XX_WHITE, kC6CardBg);
            const size_t len = strlen(safeReason);
            char line1[47];
            const size_t n1 = len > 46 ? 46 : len;
            memcpy(line1, safeReason, n1);
            line1[n1] = '\0';
            g_boardTft.setCursor(14, 94);
            g_boardTft.print(line1);
            if (len > 46) {
                g_boardTft.setCursor(14, 106);
                g_boardTft.printf("%.46s", safeReason + 46);
            }
        } else if (!baselineLearned) {
            g_boardTft.setTextSize(2);
            g_boardTft.setTextColor(ST77XX_WHITE, kC6CardBg);
            g_boardTft.setCursor(14, 96);
            g_boardTft.print("Mapping local APs...");
        } else {
            g_boardTft.setTextSize(2);
            g_boardTft.setTextColor(kC6Green, kC6CardBg);
            g_boardTft.setCursor(14, 96);
            g_boardTft.print("Environment Normal");
        }

        // Card bottom detail row / progress bar
        if (!baselineLearned && !safeReason[0]) {
            const uint8_t target = t.baselineTarget ? t.baselineTarget : 3;
            const uint8_t done = t.baselineDone > target ? target : t.baselineDone;
            g_boardTft.drawRect(14, 126, 292, 10, kC6Border);
            const int fillW = (288 * static_cast<int>(done)) / static_cast<int>(target);
            if (fillW > 0) {
                g_boardTft.fillRect(16, 128, fillW, 6, kC6Cyan);
            }
        } else if (safeSsid[0] || safeSource[0]) {
            g_boardTft.setTextSize(1);
            g_boardTft.setTextColor(kC6Cyan, kC6CardBg);
            g_boardTft.setCursor(14, 128);
            if (safeSsid[0] && channel >= 0 && rssi > -127) {
                g_boardTft.printf("SSID:%.20s  CH%d %ddBm", safeSsid, channel, rssi);
            } else if (safeSsid[0]) {
                g_boardTft.printf("SSID: %.38s", safeSsid);
            } else if (channel >= 0 && rssi > -127) {
                g_boardTft.printf("SRC: %s  CH%d %ddBm", safeSource, channel, rssi);
            } else {
                g_boardTft.printf("SRC: %.38s", safeSource);
            }
        } else {
            g_boardTft.setTextSize(1);
            g_boardTft.setTextColor(kC6Muted, kC6CardBg);
            g_boardTft.setCursor(14, 128);
            g_boardTft.print("Passive 802.11 mgmt sniff (TX disabled)");
        }

        g_c6PrevBaseline = baselineLearned;
        g_c6PrevBaseDone = t.baselineDone;
        g_c6PrevHoldSec = holdSec;
        g_c6PrevEvCh = channel;
        g_c6PrevEvRssi = rssi;
        strncpy(g_c6PrevReason, safeReason, sizeof(g_c6PrevReason) - 1);
        g_c6PrevReason[sizeof(g_c6PrevReason) - 1] = '\0';
        strncpy(g_c6PrevSsid, safeSsid, sizeof(g_c6PrevSsid) - 1);
        g_c6PrevSsid[sizeof(g_c6PrevSsid) - 1] = '\0';
        strncpy(g_c6PrevSource, safeSource, sizeof(g_c6PrevSource) - 1);
        g_c6PrevSource[sizeof(g_c6PrevSource) - 1] = '\0';
    }

    // 4. Footer bar
    if (fullRedraw || g_c6PrevScanning != t.scanning || g_c6PrevUptimeSec != uptimeSec) {
        c6DrawFooter(t.scanning);
        g_c6PrevScanning = t.scanning;
        g_c6PrevUptimeSec = uptimeSec;
    }

    g_c6PrevState = static_cast<int>(state);
    g_c6PrevScore = score;
#else
    (void)state;
    (void)score;
    (void)reason;
    (void)source;
    (void)ssid;
    (void)channel;
    (void)rssi;
    (void)baselineLearned;
    (void)telemetry;
#endif
}

inline void boardTick(CanaryState state, int score, const char* reason,
                      const char* source, const char* ssid,
                      int channel, int rssi, bool baselineLearned,
                      const BoardTelemetry* telemetry = nullptr, bool incident = false) {
#if defined(CANARY_M5UNIFIED)
    M5.update();
#endif
#if defined(CANARY_BOARD_CORE2_AWS)
    if (g_boardVibrationUntil && static_cast<long>(millis() - g_boardVibrationUntil) >= 0) {
        M5.Power.setVibration(0);
        g_boardVibrationUntil = 0;
    }
#endif
    boardApplyStateLight(state);

    const bool changed = score != g_boardLastScore ||
                         strncmp(reason ? reason : "", g_boardLastReason,
                                 sizeof(g_boardLastReason)) != 0;
    if (!changed && millis() - g_boardLastDraw < 1000) return;
    g_boardLastScore = score;
    strncpy(g_boardLastReason, reason ? reason : "", sizeof(g_boardLastReason) - 1);
    g_boardLastReason[sizeof(g_boardLastReason) - 1] = '\0';
    g_boardLastDraw = millis();
    boardDrawDisplay(state, score, reason, source, ssid, channel, rssi, baselineLearned, telemetry, incident);
}

}  // namespace canary
