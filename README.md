# Travel WiFi Canary

> **Fork Notice:** This repository is a fork of [simeononsecurity/esp32-wifi-canary](https://github.com/simeononsecurity/esp32-wifi-canary), extending the upstream passive 2.4 GHz WiFi Canary firmware with native support and a live landscape 320×172 ST7789 dashboard for the **Waveshare ESP32-C6-LCD-1.47 (-H)**.

A local WiFi threat-awareness sensor for ESP32 boards. Atom Lite stays the primary target.

Plug it in. It learns your environment. It watches quietly. The RGB LED tells you what it sees.

---

## What It Does

Monitors the 2.4 GHz WiFi environment and lights the RGB LED when it observes patterns
associated with common wireless threats: evil-twin access points, deauthentication attacks,
Pwnagotchi wardrivers, WiFi Pineapple hardware, security downgrades, and beacon floods.

It **does not**:
- Connect to any network
- Capture or store credentials
- Transmit Wi-Fi frames (the C6 uses BLE for status)
- Perform deauthentication
- Decrypt or inspect traffic

It **does**:
- Passively scan nearby APs and build a local baseline
- Monitor 802.11 management frames for deauth/disassoc/probe/beacon activity
- Compare new scans against baseline to detect attack-tool signatures and evil-twin patterns
- Score detected signals with a confidence model to reduce false positives
- Express results on a single RGB LED

---

## LED Colors

| Color | Meaning |
|-------|---------|
| 🔵 Blue (slow pulse) | Startup — building baseline reference table |
| 🟢 Green (solid) | Normal — no high-confidence issues detected |
| 🟡 Yellow (solid) | Caution — suspicious pattern observed |
| 🔴 Red (fast pulse) | Alert — higher-confidence threat pattern detected |

The default baseline needs three scans. Allow 8 seconds of listening before each
scan plus the scan itself. On the tested C6 this took about 37 seconds. Empty
scans extend startup. See [C6 Wi-Fi recovery](#c6-wi-fi-recovery).

---

## Detection Engines

### 1. Pwnagotchi Detector
Pwnagotchi wardriving devices broadcast 802.11 beacon frames from the hardcoded MAC
`de:ad:be:ef:de:ad`. The SSID carries a JSON payload with device name, version, networks
captured, and active attack policy. Parsed with a lightweight byte-search — no JSON library.

| Condition | Score |
|-----------|-------|
| Pwnagotchi detected, passive (deauth=false) | +2 |
| Pwnagotchi detected, **deauth policy ON** | +4 |

The advertised policy is a hint. Actual deauthentication frames are counted separately.

```
[canary] PWNAGOTCHI: name='pwn0' deauth=YES rssi=-62
[canary] PWNAGOTCHI ALERT: 'pwn0' advertises deauth=true rssi=-62
```

---

### 2. WiFi Pineapple OUI Detector
Hak5 WiFi Pineapple devices use BSSIDs where bytes `[1]` and `[2]` are `0x13` and `0x37`
(the "1337" pattern). Checked against every AP found in each scan.

| Condition | Score |
|-----------|-------|
| Pineapple BSSID pattern detected | +4 |

Unrelated devices may also match this two-byte pattern.

```
[canary] PINEAPPLE ALERT: SSID='FreeAirport_WiFi' bssid=aa:13:37:xx:xx:xx rssi=-55
```

---

### 3. Probe Request Flood
Counts 802.11 probe request frames (management subtype 4) in promiscuous mode in a
10-second capture window excluding scan and BLE pauses. A high-rate flood correlates with:
- Post-deauth client thrashing (clients frantically probing after being disconnected)
- Aggressive scanning tools (Pineapple, aircrack-ng, etc.)

| Condition | Score |
|-----------|-------|
| ≥ 100 probes / 10 s | +1 |
| ≥ 200 probes / 10 s | +3 |

Intentionally lower-scored because busy venues and dense residential areas (~25–30 nearby APs)
regularly generate 40–80 legitimate probe requests per 10 s (14.5 h hardware capture showed
median 47, p90 72, sporadic peaks up to 120). Raising the thresholds from 40/80 to 100/200
avoids chronic false alerts while still flagging sustained attack-tool floods and post-deauth
client thrashing (trade-off: mild probe spikes between 40 and 99/10 s are ignored). Most
meaningful when combined with other signals.

---

### 4. Deauthentication / Disassociation Burst
Counts 802.11 deauth (subtype 12) and disassoc (subtype 10) frames per source in a 5-second
fixed window.

| Condition | Score |
|-----------|-------|
| ≥ 8 frames/window from same source | +2 |
| ≥ 20 frames/window from same source | +4 |
| ≥ 5 broadcast deauth frames | +1 |

A handful of deauth frames around a normal roam event will not trigger. Sustained bursts
from a single source — the signature of a deauth attack tool — will.

---

### 5. Open Clone of Known Encrypted Network
After baseline learning, if a previously WPA/WPA2/WPA3-only SSID appears as an open
(unencrypted) network — a classic evil-twin pattern.

| Condition | Score |
|-----------|-------|
| Same SSID, now OPEN, baseline was encrypted | +3 |
| BSSID not in baseline | +1 |
| Clone signal > 10 dB stronger than known AP | +1 |

A clone alone contributes at most +5 at standard sensitivity (yellow from zero).

---

### 6. Original AP Missing + Open Clone Present
If a baseline encrypted AP disappears **and** a matching open AP appears in its place,
the real AP may have been pushed off-air by a stronger attacker clone.

| Condition | Score |
|-----------|-------|
| Original gone, open version present | +3 |

---

### 7. Security Downgrade
Same SSID as a baseline AP but with weaker encryption observed.

| Condition | Score |
|-----------|-------|
| WPA2 → WPA (one rank) | +1 |
| 2+ rank drop (e.g. WPA3 → WPA2) | +3 |

Open downgrades are scored by detection engine 5 instead.

---

### 8. Duplicate SSID from Unexpected Vendor
Same SSID and same security as a baseline AP, but from a BSSID with a different vendor OUI
(first 3 bytes). Common in enterprise/mesh — intentionally scored low; useful as a
corroborating signal.

| Condition | Score |
|-----------|-------|
| Different vendor OUI | +1 |
| Also > 10 dB stronger than known AP | +2 total |

---

### 9. Beacon / SSID Flood
Counts new SSIDs (not in baseline) within a 30-second window. The C6 combines valid beacon names with scan results and expires the window in the main loop. Other boards update on scans.

| Condition | Score |
|-----------|-------|
| ≥ 15 new SSIDs / 30 s | +2 |
| ≥ 30 new SSIDs / 30 s | +3 |

---

## Confidence Scoring

All nine engines feed a single integer score. The LED state is driven by thresholds:

| Score | LED State |
|-------|-----------|
| 0–2 | Green (normal) |
| 3–5 | Yellow (caution) |
| 6+ | Red (alert) |

Point values assume standard sensitivity. A deauth source scores once per five-second
window, plus any increase in severity. Broadcast evidence counts separately.
Pwnagotchi evidence expires after 60 seconds without a valid observation.
Each scan detector contributes its highest value across all APs during consecutive
positive scans. A successful full scan without that AP finding rearms the detector.
This limits repeated alerts in dense networks but can combine distinct incidents.
The score decays by one per quiet minute down to the sum of remaining scan and
Pwnagotchi peaks. The button clears these peaks.

Baseline SSID, security, channel and RSSI are frozen after learning. Matching uses
the exact nonempty SSID and prefers the original BSSID. Unknown authentication
does not establish encryption. WPA2/WPA3 transition mode is treated as WPA2.
A new open AP on an already mixed open/encrypted SSID does not score as a clone.
Missing-original points require all baseline APs for that SSID to be absent.
The 96-slot table reuses the oldest inactive non-baseline entry when full.
The flood tracker counts up to 64 distinct new SSIDs per window.

### C6 passive coverage

The Waveshare C6 interleaves channels 1, 6 and 11 with the other 2.4 GHz channels
in the driver country range using 300 ms slots. If the range is unavailable the
fallback is 1/6/11. Other profiles retain 1/6/11. Scans and BLE pauses preserve
the schedule position. Wider coverage increases revisit times and can miss short
bursts. Serial heartbeats include cumulative capture time (`listen_ms`), channel
selection failures (`hop_errors`) and schedule length (`plan_slots`).

The C6 starts capture before the first baseline scan and resumes it before
processing scan results. All scans use 300 ms per channel. After learning, every
20 seconds the C6 checks whether a valid beacon matched a baseline BSSID and
its exact nonempty SSID. Such beacons refresh last-seen time without modifying
the reference. If at least one match was heard, a quiet check skips scanning.
The full passive sweep remains mandatory after 180 seconds. Missing coverage,
a changed fingerprint, an unfamiliar BSSID advertising a baseline name,
a new Pineapple pattern or an active scan-based AP finding can trigger an
earlier sweep. A failed scan is retried at the next check. Only scan results
establish missing-original evidence and rearm scan-based AP findings.

Serial heartbeats show baseline APs seen by scan or beacon in the past 20 seconds
(`recent_aps`), periodic decisions (`checks`) and avoided sweeps (`skipped`).
A single matching AP does not guarantee coverage of every channel. Weak, hidden,
oversized or unprofiled beacons can delay discovery until the next sweep.
Measure steady-state coverage over several cycles as
the change in `listen_ms` divided by the change in `uptime_ms`. BLE still pauses RX.

### C6 Wi-Fi recovery

Only a passive scan with at least one BSSID and a working promiscuous receiver
advances learning. Empty or failed scans preserve existing APs and do not
count as missing-original evidence. The C6 retries at the next scheduled check.
After three consecutive unusable scans it stops and starts the Wi-Fi driver.
Retries are limited to one driver restart per minute. A later usable scan
clears the failure state. No board reboot or configuration erase is required.

During recovery the LCD and BTHome Text show `WiFi unavailable` in place of
normal status. Existing caution and alert states take priority. A location
with no visible APs can also trigger recovery. Serial observation events use
`radio_recovery`. Heartbeats include cumulative `radio_restarts` and consecutive
`scan_failures` (saturated at three).

**Home Assistant.** Use the **WiFi unavailable** binary sensor from the
[diagnostics package](#c6-home-assistant-diagnostics) for recovery alerts.
It follows Count 9 even when a threat takes priority on the display. Problem
and Safety follow the threat score and can both remain off during recovery.

**Troubleshooting:** Open the serial monitor at 115200 baud. After a successful
recovery, `scan_failures` returns to zero and `radio_restarts` retains its value
until reboot. If restarts continue, check that a known 2.4 GHz AP is nearby.
A quiet location and a receiver fault can produce the same symptoms.

#### C6 hardware test results

Firmware `91e97b5` passed 35 host tests and compiled for Atom Lite, ESP32 DevKit
and Waveshare C6. Two separate runs on the C6 checked recovery and normal use.

| Run | Observed result |
| --- | --- |
| Controlled recovery | A temporary test build treated the first three scans as empty. Learning stayed at 0/3. The Wi-Fi driver restarted once without rebooting the board. A BLE receiver observed `WiFi unavailable`, `Learning 1/3`, then `Normal` after three usable scans with nine APs in the baseline. |
| Final firmware | The unmodified build learned 10 APs in 37.1 seconds and profiled nine. It avoided a scan at nine of ten scheduled checks. No radio restarts or scan failures occurred. |

The final run recorded 171.561 seconds of listening over 180.017 seconds after
learning **(95.30%)**, including one full scan. This measures time in receive
mode across all channels. It does not measure packet delivery or guarantee
that any particular channel was covered. The controlled test exercised the
recovery path. The original intermittent fault was not reproduced.

### C6 AP fingerprints

During learning the first valid beacon profile for a scan-confirmed BSSID becomes
its reference in RAM. APs without a learning sample remain unprofiled until restart.
The Wi-Fi callback queues up to seven beacons of at most 768 bytes excluding FCS.
The main loop compares stable fields and ignores timestamps, traffic indications,
sequence numbers, RSSI and channel changes. No raw beacon is written to flash.

A changed set of fields emits a serial JSON `observation` with detector
`ap_fingerprint` and zero score delta. The reason identifies a boot-local AP
index and a bit mask. Add the values for simultaneous differences.

| Bit value | Field |
| --- | --- |
| 1 | Beacon interval |
| 2 | ESS, IBSS and privacy flags |
| 4 | Supported and extended rates |
| 8 | RSN suites, PMF flags or legacy WPA element |
| 16 | HT, VHT or HE capabilities |

A zero mask indicates recovery. Repeated identical masks are suppressed.
Configuration changes and reordered suites can trigger observations. Matching
profiles cannot authenticate an AP. This diagnostic leaves thresholds, LED,
BLE and the persistent detection log unchanged. Serial heartbeats show
`profiles`, `changed` (last observed differing profiles), `samples`, `changes`,
`fp_drops`, `fp_oversize` and `fp_invalid`.

### C6 event correlation

Each baseline AP has a separate 60-second evidence window in RAM. The C6 emits
one serial JSON `incident` when a combination first matches, an update when
the contributing signals change and an end when the combination no longer holds.

- A deauth/disassociation burst must meet the existing caution threshold with
  both transmitter and BSSID equal to the baseline AP on its learned channel.
  It requests a passive scan at the next check. It can corroborate a security
  profile change, an open or weaker mode on that AP, or an open clone on a
  new BSSID when exactly one baseline AP has that SSID.
- A security profile change can also corroborate a scan showing the same BSSID
  and exact SSID with open or downgraded security. Rate and timing changes alone
  do not qualify. Scan results replace prior scan evidence. A matching security
  profile clears the beacon evidence.
- Incident reports use a boot-local AP index. They add no points and leave LED, Problem and Safety thresholds unchanged. Coincidence is possible after legitimate network
  changes. Spoofed headers cannot establish who transmitted the frames.

While incidents are active the C6 display shows **CORRELATED INCIDENT**, the
active count, one AP index and the linked signals. It prioritizes bursts, then
the lowest AP index. The existing Home Assistant BTHome Text entity shows
the same selection. For example, `INC 2 AP12 BC` means two active incidents,
with a burst and clone associated with AP #12. Codes are B (burst), P (security
profile), D (downgrade), O (open on the original AP) and C (new open clone).
When the last incident ends, the normal summaries return. A change to this
summary triggers the existing BLE burst and briefly pauses Wi-Fi reception.

For automations, use **Active incidents** (Count 5) from the
[diagnostics package](#c6-home-assistant-diagnostics). Trigger when the value
rises above zero. The Text entity describes only one of the active incidents.

Heartbeats include `incidents_active` and cumulative `incidents_started`.
The reset button clears pending evidence and active incidents. The cumulative
counter lasts until reboot.

**Backlog — LilyGO T-Dongle C5.** Keep the experimental target on 2.4 GHz until
hardware is available to validate passive band switching, per-band coverage and
cross-band security comparisons.

---

## Hardware

**Primary target:** M5Stack Atom Lite

| Component | Detail |
|-----------|--------|
| MCU | ESP32-PICO-D4 |
| LED | Single SK6812 RGB NeoPixel (GPIO 27) |
| Button | GPIO 39, active-low |
| USB | CP2104 → `/dev/tty.usbserial-*` on macOS |
| Power | USB-C, ~80–120 mA scanning |

No external components required.

Seven more profiles share the same detection core. See `docs/hardware-matrix.md` for build status and `docs/context/target-devices-and-pins.md` for pins, libraries, and target order. The sibling-repository PlatformIO comparison is in `docs/context/`. Hardware results below apply to the Waveshare C6 only. See the matrix for the other profiles.

### Waveshare ESP32-C6-LCD-1.47 (-H) *(hardware-verified in this fork)*

| Component | Detail |
|-----------|--------|
| MCU | ESP32-C6 (RISC-V 160 MHz, 2.4 GHz Wi-Fi 6). The tested board reported ESP32-C6FH8 with 8 MB flash. The build uses the 4 MB partition layout. |
| Display | 1.47" IPS ST7789 (172×320, landscape 320×172 via SPI: `SCK=7`, `MISO=5`, `MOSI=6`, `CS=14`, `DC=15`, `RST=21`, `BL=22` PWM) |
| LED | Onboard WS2812 RGB LED (`GPIO 8`, `NEO_RGB`) |
| Button | Onboard `BOOT` button (`GPIO 9`, active-low — AP dump + score reset) |
| USB | Native ESP32-C6 USB Serial/JTAG (`ARDUINO_USB_MODE=1`, `ARDUINO_USB_CDC_ON_BOOT=1`) |

The landscape dashboard shows live threat state and score, AP count, current hopping channel (driver-configured 2.4 GHz range), probe counter, baseline progress bar, last detection details, scan indicator, and uptime with flicker-free partial updates.

#### Display States Preview (320×172 Landscape ST7789 + Onboard RGB LED)

![Waveshare ESP32-C6-LCD-1.47 Alert States Overview](docs/images/c6-screens-overview.png)

| State | Screen & RGB LED Render | Trigger / Score | Home Assistant (BTHome v2) |
|-------|-------------------------|-----------------|----------------------------|
| **LEARNING** (Startup) | ![Learning Screen](docs/images/c6-screen-learning.png) | Baseline learning (3 usable scans by default, ~37 s in testing). Blue pulsing LED + progress bar. | `Problem: OK`, `Safety: Safe`, `Text: Learning X/3` |
| **NORMAL** | ![Normal Screen](docs/images/c6-screen-normal.png) | Score `0–2`. Solid green LED; all 9 passive detectors active. | `Problem: OK`, `Safety: Safe`, `Text: Normal` |
| **CAUTION** | ![Caution Screen](docs/images/c6-screen-caution.png) | Score `3–5` (e.g. open clone, elevated deauth/probe/beacon rate). Solid yellow/amber LED. | `Problem: Problem` (`on`), `Safety: Safe`, `Text: OpenClone:<SSID>` |
| **ALERT** | ![Alert Screen](docs/images/c6-screen-alert.png) | Score `6+` (e.g. deauth flood, evil twin, Pwnagotchi active, Pineapple OUI). Fast pulsing red LED + `HOLD` countdown. | `Problem: Problem` (`on`), `Safety: Unsafe` (`on`), `Text: Deauth ALERT` |

#### BLE BTHome v2 Beacon (Home Assistant / Shelly Bluetooth Proxy)

The `waveshare-esp32-c6-lcd-147` environment also enables `-DCANARY_BLE_BEACON` (`canary_ble_beacon.h`), broadcasting non-connectable **BTHome v2** BLE advertisements (`WiFiCanary`, service UUID `0xFCD2`, +9 dBm) while keeping Wi-Fi strictly passive (promiscuous mode pauses briefly for each 3-packet burst):
- **Heartbeat:** 700 ms total every 30 s
- **Immediate alert:** 900 ms total on any state, score, reason or incident summary change (Text is sent first, but the receiver may miss individual packets)
- **BTHome v2 sensors (auto-discovered in Home Assistant via Shelly Gen2/3 Bluetooth Proxy or ESPHome BT Proxy):**
  - `0x00` Packet ID
  - `0x09` Count (`uint8`) — Threat Score
  - `0x26` Problem (`binary_sensor`) — `on` (`Problem`) when Caution or Alert
  - `0x28` Safety (`binary_sensor`) — `on` (`Unsafe`) when Alert
  - `0x3D` Count (`uint16`) — AP count, listening time and radio restarts
  - `0x59` Count (`int8`) — Incident, profile and failure counts plus radio status
  - `0x53` Text (UTF-8, up to 19 chars) — Current status / last detection summary (e.g. `Normal`, `Deauth ALERT`, `OpenClone:<SSID>`, `Pwnagotchi DEAUTH`)

##### Home Assistant + Shelly Gen2/3 Bluetooth Proxy Integration

1. **Enable BLE Proxy on your Shelly Gen2/Gen3 devices** (e.g. Shelly Pro / Plus):
   - In the Shelly Web UI: **Settings → Bluetooth → Enable Bluetooth**.
   - In Home Assistant: **Settings → Devices & services → Shelly → Configure** → set **Bluetooth scanner** to **Passive** (this installs and starts the `aioshelly_ble_integration` script on the Shelly — keep it **Running** with **Run on startup** enabled).
   - Enable it on every Shelly Gen2/3 near the Canary; Home Assistant automatically combines all proxies and uses the strongest RSSI.
2. **Add the BTHome device:** Home Assistant automatically discovers `WiFiCanary` under **Settings → Devices & services → BTHome**.
3. **Check the entity IDs** in Developer Tools → States. Search for WiFiCanary.
   Wait for a complete heartbeat before checking the Count entities.

##### C6 Home Assistant diagnostics

The C6 broadcasts the diagnostic values without requiring YAML. The optional
[WiFi Canary package](docs/home-assistant/wifi_canary.yaml) gives them readable
names and converts the listening percentage and radio flag. The first two
Count positions are repeated in the diagnostic packet to preserve their order.

| Count | Sensor | Interpretation |
| --- | --- | --- |
| 1 | Threat score | Existing score, 0–20 |
| 2 | AP count | Existing AP table size, including previously seen APs |
| 3 | Listen time | Divide by 10 for percent. The package converts 953 to 95.3% |
| 4 | Radio restarts | Wi-Fi driver restarts since boot, capped at 65535 |
| 5 | Active incidents | Number of baseline APs with correlated evidence |
| 6 | Profiled APs | Baseline APs with a learned beacon fingerprint |
| 7 | Changed profiles | Profiles whose last observation differed from baseline |
| 8 | Consecutive scan failures | Capped at three, cleared by a usable scan |
| 9 | WiFi unavailable | Binary problem sensor. 1 after three failures, 0 after recovery |

**Install the six sensors and one binary sensor**

1. Copy [wifi_canary.yaml](docs/home-assistant/wifi_canary.yaml) into your
   [Home Assistant packages directory](https://www.home-assistant.io/docs/configuration/packages/).
   If you already use packages, keep your current include configuration.
2. Replace `wificanary_abcd` throughout the file with your device prefix.
   For example, if Count 3 is `sensor.wificanary_1234_count_3`, use
   `wificanary_1234`. Verify each source entity against Developer Tools → States.
   For multiple boards, use a separate file and unique prefix for each.
3. Validate the configuration and restart Home Assistant. Search for
   **WiFi Canary** in Developer Tools → States. An unavailable template
   indicates a missing or nonnumeric source. A radio fault instead turns
   the **WiFi unavailable** binary sensor on.
4. To check reception, compare the raw counts with the serial line
   `[canary] ble health:` at 115200 baud. Fields from `rx10` to `unavailable`
   follow positions 3–9 in the table.

Listen time starts at zero until a sample spans at least 30 seconds. The
percentage covers the last completed interval, including scan and BLE pauses.
It measures time in receive mode across channels, not packet delivery.
Missed BLE advertisements can leave stale values. A powered-off C6 cannot
report its own radio fault.

**Verification on firmware `e67fd43`.** All 38 host tests passed. Atom Lite,
ESP32 DevKit and Waveshare C6 compiled successfully. A PC received C6
advertisements and decoded them with `bthome-ble` 3.9.2. The decoded values
matched serial telemetry, including 12 APs, 11 profiles and a 97.7% interval.
Across 180.037 seconds including a full scan, the receiver was active for
171.576 seconds (95.30%). Some advertisements were missed. The YAML and
templates were tested locally. Deployment on a live Home Assistant instance
remains unverified.

##### Notifications

**Example Home Assistant automation with Pushover** (normal priority for Caution, high priority + siren for Alert; replace `<mac4>` with your board's 4-char suffix):

```yaml
alias: "WiFi Canary - Pushover Alert"
description: "Pushover notification on Caution (priority 0) and Alert (priority 1)"
mode: queued
triggers:
  - trigger: state
    entity_id: binary_sensor.wificanary_<mac4>_problem
    to: "on"
    id: caution
  - trigger: state
    entity_id: binary_sensor.wificanary_<mac4>_safety
    to: "on"
    id: alert
conditions: []
actions:
  - action: notify.pushover
    data:
      title: >
        {{ '🚨 WiFi Canary ALERT' if trigger.id == 'alert' else '⚠️ WiFi Canary CAUTION' }}
      message: >
        {{ states('sensor.wificanary_<mac4>_text') }} |
        Score: {{ states('sensor.wificanary_<mac4>_count') }} |
        APs: {{ states('sensor.wificanary_<mac4>_count_2') }}
      data:
        priority: "{{ 1 if trigger.id == 'alert' else 0 }}"
        sound: "{{ 'siren' if trigger.id == 'alert' else 'pushover' }}"
```

*(Note: in Home Assistant's visual editor, `problem` displays as `Problem`/`OK` and `safety` displays as `Unsafe`/`Safe`, while their underlying YAML states are always `"on"`/`"off"`.)*

---

## Building and Flashing

```bash
cd wifi-canary

# Flash to Atom Lite
pio run -e atom-lite --target upload

# Flash to Waveshare ESP32-C6-LCD-1.47 (-H)
pio run -e waveshare-esp32-c6-lcd-147 --target upload

# Open serial monitor (115200 baud)
pio device monitor -b 115200
```

### Native tests

The parsing, scoring, baseline-comparison, and JSON event code runs on the host without an ESP32:

```bash
pio test -e native
python -m unittest discover -s tools -p 'test_*.py'
```

### Generic ESP32 DevKit (bench testing)

```bash
pio run -e esp32dev --target upload
```

DevKit build uses GPIO 2 (onboard LED, binary on/off). All detection logic is identical.

### Browser installer and dashboard

Build and stage all eight targets with `tools/assemble_release.py`, then serve `release/web/` from HTTPS or localhost. The assembled page includes a pinned local ESP Web Tools installer, checks selected firmware files, flashes a CRC-protected configuration with the firmware, reads Web Serial events, and exports JSON or CSV. See `docs/quick-start.md`.

### Multi-unit monitoring

```bash
python tools/multi_monitor.py --json session.json --csv session.csv
```

The collector opens one reader per serial port, reconnects after disconnects, groups events by stable device ID, and keeps bounded session memory.

### Provisioning

```bash
python tools/provision.py --board atom-lite --repeat
```

The provisioning tool reads each hardware MAC, blocks duplicate units in one run, flashes through PlatformIO, and waits for the boot event.

---

## Serial Output

Firmware keeps the readable `[canary]` lines and also emits schema-versioned JSON Lines for dashboards and multi-device tools. Each structured event includes a stable device ID, firmware version, board, uptime, state, score, detector ID, radio context, and queue-drop health. See `docs/architecture/event-schema.md` for the contract.

```
================================
 Travel WiFi Canary v1.2.0-dev
 Passive 2.4 GHz awareness
================================
[canary] setup done — starting baseline learning
[canary] baseline scan (aps=0 score=0)
[canary] scan found 18 APs
[canary] baseline scan 1/3
[canary] baseline scan (aps=18 score=0)
[canary] scan found 18 APs
[canary] baseline scan 2/3
[canary] baseline scan (aps=18 score=0)
[canary] scan found 19 APs
[canary] baseline complete: 19 APs
  [00] CoffeeShop_WiFi             aa:bb:cc:dd:ee:ff ch06 WPA2     -52 dBm
  [01] XFINITY                     11:22:33:44:55:66 ch01 WPA2     -71 dBm
  ...
[canary] STARTUP → NORMAL  (score=0  "")

[canary] normal scan (aps=19 score=0)
[canary] OPEN CLONE: SSID='CoffeeShop_WiFi' baseline=WPA2 clone=OPEN bssid=de:ad:be:ef:00:01 rssi=-48/-52
[canary] score +4 → 4  "open clone of encrypted SSID 'CoffeeShop_WiFi'"
[canary] NORMAL → CAUTION  (score=4  "open clone of encrypted SSID 'CoffeeShop_WiFi'")
```

---

## Button

Press the button (GPIO 39) to:
1. **Dump the full AP table** to serial
2. **Reset the threat score to 0** — useful for observing a fresh scan cycle

---

## Threshold Tuning for Dense Environments

In quiet locations, the original upstream `probe_flood` defaults (`40` caution / `80` alert per 10 s) work well. However, in dense residential buildings, apartments, or offices with ~25–30 nearby 2.4 GHz APs and many idle phones/IoT devices, legitimate background probe traffic regularly sits around **40–75 probes / 10 s** with brief bursts up to **80–120**. Because score decay is `-1` every 60 s, recurring `+1` triggers every 30–60 s can accumulate into false `CAUTION` or even `ALERT` states without any real attack occurring.

Based on a 14.5-hour live hardware capture on the Waveshare ESP32-C6-LCD-1.47 (28 nearby APs, 120 `probe_flood` events, median `47`, p90 `72`, max `120`, zero queue drops), this fork raises `kProbeCautionThreshold` to **`100`** and `kProbeAlertThreshold` to **`200`** in `canary_core.h`. The trade-off is ignoring mild probe spikes between 40 and 99 probes/10 s while eliminating chronic false positives and keeping full sensitivity on all higher-confidence detectors (deauth/disassoc bursts, evil twins, open clones, security downgrades, WiFi Pineapple OUI, Pwnagotchi, and beacon floods).

To tune thresholds for your own environment:
1. Run the device for several hours in its target location.
2. Connect over serial at `115200` baud and run `dumplog` to inspect real `health.probes` values and confirm no other detectors fired.
3. Adjust `kProbeCautionThreshold` / `kProbeAlertThreshold` in `canary_core.h` (and matching assertions in `test/test_canary_core/test_canary_core.cpp`), re-flash, and run `clearlog` to start a fresh log history.

---

## Limitations

- **False positives possible.** Enterprise networks, mesh systems, and busy venues can
  partially match threat patterns. Confidence scoring reduces but does not eliminate this.
- **False negatives possible.** An attacker spoofing the exact known BSSID and matching
  signal strength may not score above threshold.
- **Deauth detection requires passive range.** Frames from a distant attacker may not reach
  the device.
- **2.4 GHz only.** 5 GHz and 6 GHz are not covered.
- **Scan gap.** The ESP32 radio switches between promiscuous and scan mode; deauth events
  during the passive scan window will not be captured.
- **Passive discovery takes longer.** AP discovery explicitly requests passive scan mode, so
  the firmware does not send probe requests while building or refreshing its baseline.

---

## Project Structure

```
wifi-canary/
├── canary_core.h         # Host-tested detection logic
├── canary_fingerprint.h  # Beacon profiles and passive coverage
├── canary_incident.h     # Per-AP event correlation
├── canary_recovery.h     # Wi-Fi recovery and retry timing
├── canary_board.h        # Capability-based board outputs
├── canary_config.h       # Fixed configuration contract
├── canary_event*.h       # Serial events and flash history
├── main.cpp              # Radio and firmware orchestration
├── platformio.ini        # Native and board environments
├── test/                 # Native Unity tests and fixtures
├── tools/                # Parsers, monitoring, replay, provisioning
├── web/                  # Static installer and local dashboard
└── docs/                 # User, protocol, security, and release guides
```
