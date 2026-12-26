# WifiAnalyzerPro

**Real-time Wi-Fi analysis and security monitoring for Windows**

[Suomeksi](README_FI.md)

[![Build and test](https://github.com/ManalasDungeon/WiFi_AnaLyz/actions/workflows/build.yml/badge.svg)](https://github.com/ManalasDungeon/WiFi_AnaLyz/actions/workflows/build.yml)
![.NET](https://img.shields.io/badge/.NET-10-512BD4?logo=dotnet)
![Windows](https://img.shields.io/badge/Windows-10%2F11-0078D4?logo=windows)
![Npcap](https://img.shields.io/badge/Npcap-1.70%2B-00B4D8)
![License](https://img.shields.io/badge/license-MIT-green)

---

WifiAnalyzerPro is a Windows console application with a live web dashboard. It scans nearby Wi-Fi networks, analyzes this computer's own traffic (DNS, TLS, ARP, DHCP, IPv6) and raises alerts on suspicious behaviour. With a monitor-mode adapter it also watches 802.11 management frames.

---

## Features

### 📡 Network Analysis
- **Real-time scanning** — Windows WLAN API with adaptive scan intervals
- **Passive capture** — SharpPcap/Npcap captures Beacon, Probe, Deauth, RTS/CTS and Data frames
- **Interference scoring** — co-channel + adjacent penalty weighted by BSS Load IE 11
- **PHY capabilities** — Wi-Fi 4/5/6/6E/7, MIMO streams, channel width, SNR
- **Roaming standards** — 802.11k/v/r parsed from beacon frames
- **ARP scan** — discovers device IP, MAC, hostname and vendor

### 🔒 Security Detection
- **Evil Twin detection** — OUI comparison + security downgrade + PMF cross-check (3 confidence levels)
- **Deauth storm detection** (monitor mode) — sliding 10 s window, broadcast alert, reason code fingerprinting (aireplay-ng, mdk3/4)
- **PMF cross-check** — MFPR=1 + unprotected frame = confirmed attack
- **PMKID harvesting detection** (monitor mode) — behavioral: >3 APs / 60 s matches hcxdumptool pattern (no cryptographic parsing)
- **DPI** — DNS queries and TLS SNI names from this computer's traffic (IPv4 and IPv6) and from open networks

### 🧠 Behavioral IDS
- **24-hour baseline** per device, 7-day ring buffer
- **5 anomaly rules**: `TRAFFIC_SPIKE`, `NIGHT_ACTIVITY`, `ARP_SWEEP`, `DNS_EXPLOSION`, `DATA_EXFIL`
- **Automatic alerting** via Discord/Slack webhooks

### 🍯 Honeypot
- **Probe Request trap** (monitor mode) — passive decoy SSID monitoring
- **Optional SoftAP** — Windows Hosted Network (netsh)
- **Low severity by default** — a probe for a common name such as "Guest" is not an attack by itself

### 🔍 Threat Intelligence
- **AlienVault OTX** — automatic lookup for unknown domains
- **VirusTotal** — domain reputation
- **IP reputation (off by default)** — scores the public addresses this computer connects to; other devices' traffic is never looked up. Alerts name the program and server; borderline hits at large cloud providers are marked low risk
- **Alert history** — 90 days, filtered by severity, with acknowledgement
- **Device names** — your own names replace MAC addresses in alerts and history
- **Capture recovery** — reopens capture after sleep or an outage and reports when monitoring was down
- **L1 memory cache** with 24 h TTL + rate limiter + in-flight deduplication
- **Automatic containment** — optional router MAC block (`EnforcementMode`); own devices and the gateway are never blocked

### 📋 Compliance Reporting
- **PCI-DSS 4.0** — 6 rules (WEP ban, PMF enforcement, rogue AP, WPA3 adoption rate...)
- **ISO 27001:2022** — 4 rules (channel load, signal quality, EAPOL detection...)
- **HTML report** — dark theme, Pass/Fail/Warning badges, overall grade A–F
- **Press `C`** — generates report instantly

### 🌐 Integrations
| Integration | Function |
|---|---|
| Discord / Slack | Webhook alerts with rich embeds |
| Unifi Network | `block-sta` REST API |
| pfSense | Firewall alias REST API |
| OPNsense | Alias + reconfigure |
| Prometheus | `/metrics` endpoint |

### 🔬 Forensics
- **Automatic PCAP recording** — triggered by Evil Twin / Deauth attack / Honeypot events
- **libpcap format** — opens directly in Wireshark (Ethernet, or 802.11 + radiotap in monitor mode)
- **MAC filtering** — captures only the triggering device's traffic

---

## Screenshot

![Web dashboard](docs/dashboard.png)

*Web dashboard with example data. The user interface is available in English and Finnish.*

---

## Installation

### Requirements

| Component | Version |
|---|---|
| Windows | 10 build 1903+ or Windows 11 |
| .NET SDK | 10.0+ |
| [Npcap](https://npcap.com) | 1.70+ |

> **Windows 11 24H2+**: Settings → Privacy → Location → On

### 1. Clone

```bash
git clone https://github.com/ManalasDungeon/WiFi_AnaLyz.git
cd WiFi_AnaLyz
```

### 2. Build

```bash
dotnet build WiFi_AnaLyz.slnx -c Release
```

Tests: `dotnet test Tests/WifiAnalyzerPro.Tests.csproj`

### 3. Run (as Administrator)

```bash
# Packet capture requires elevated privileges
dotnet run --project WiFi_AnaLyz.csproj -c Release
```

Or right-click the compiled `.exe` → **Run as administrator**.

---

## Configuration

The app creates `wifi_config.json` automatically on first run. Changes take effect **immediately** — no restart needed.

```jsonc
{
  // Dashboard and alert language: "fi" or "en"
  "Language": "fi",

  // Scanning
  "MinScanIntervalSeconds": 12,
  "StaleApMinutes": 5,

  // Alerts
  "RssiAlertThreshold": -80,
  "RssiAlertClearThreshold": -75,
  "AlertCooldownSeconds": 60,

  // Discord / Slack (optional)
  "DiscordWebhookUrl": "https://discord.com/api/webhooks/...",
  "SlackWebhookUrl": "https://hooks.slack.com/services/...",

  // Threat Intelligence (optional)
  "EnableThreatIntel": false,
  "OtxApiKey": "",
  "AbuseIpDbApiKey": "",

  // Forensic PCAP recording (optional)
  "EnableAutoCapture": false,
  "CaptureDirectory": "captures",
  "CaptureDurationSeconds": 60,

  // Honeypot (optional)
  "HoneypotSsids": [],
  "EnableHoneypotSoftAp": false,

  // Router containment (optional)
  "UnifiControllerUrl": "",
  "UnifiUsername": "",
  "UnifiPassword": "",
  "PfSenseUrl": "",
  "OPNsenseUrl": ""
}
```

### Language

Use the **English / Suomi** button in the dashboard header, or set `"Language"` to `"en"` or `"fi"`. Alerts already in the history keep the language they were created in. The console view, logs and the compliance report are in Finnish only.

The texts are in `Resources/Strings.resx` (Finnish) and `Resources/Strings.en.resx` (English). To add a language, add `Strings.<code>.resx` and the code to `L.Supported` in `L.cs`. The tests check that every language has the same keys.

### Keys and passwords

Enter an API key or password as plain text. The app encrypts it with Windows DPAPI when it reads the file, and the value becomes `"dpapi:..."`. Only the same Windows user on the same machine can decrypt it.

```bash
# Encrypt a file without starting the app
WiFi_AnaLyz.exe --protect-config path\to\wifi_config.json
```

The app limits the file's permissions. `wifi_config.json` is excluded from version control.

### Running as a Windows service

The service starts with Windows and works when nobody is signed in. Run this in an administrator PowerShell in the source folder:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install-service.ps1
```

The script installs the app in `C:\Program Files\WifiAnalyzerPro`, where only administrators can write, and copies your current settings there. Alert history and device names are not copied. Open the dashboard with `WiFi_AnaLyz.exe --open-dashboard` in that folder.

- **Update:** run the same script again. The service keeps its settings.
- **Remove:** `scripts\uninstall-service.ps1`. Add `-RemoveFiles` to delete the settings and history too.
- **Errors:** Windows restarts the service if it crashes. Logs are in the `logs` folder.

### Automatic blocking

The default mode only recommends blocks (`"EnforcementMode": 1`). With `"EnforcementMode": 2` and a router configured, the app blocks devices automatically. MAC addresses can be forged, so an attacker could try to make the app block an innocent device. For that reason:

- Findings that one forged packet can cause (ARP, DHCP, Evil Twin) are only recommendations.
- At most `MaxBlocksPerHour` (5) blocks are made per hour.
- A block ends after `BlockDurationMinutes` (60; 0 = never). The app must be running to lift it.
- You can undo a block on the dashboard. The app does not repeat it for 24 hours.

List devices that must never be blocked in `"ProtectedMacs"`. Use an `https://` router address and set `RouterCertSha256` if the certificate is self-signed. For OPNsense, create the alias `wifi_blacklist` first.

Try blocking before you turn it on. `--diagnose` checks the connection and credentials, and `--test-block` cuts one device off for 30 seconds and then restores it:

```bash
WiFi_AnaLyz.exe --test-block AA:BB:CC:DD:EE:FF
```

Unifi (UniFi OS devices and the standalone controller), pfSense and OPNsense are supported. Routers from internet providers lack the required API.

### Monitor mode

By default Windows only gives the app this computer's own traffic. The deauth, EAPOL and honeypot cards need monitor mode. Check first whether your computer supports it:

```bash
WiFi_AnaLyz.exe --diagnose
```

1. Install Npcap with *Support raw 802.11 traffic (and monitor mode)*.
2. Set `"EnableMonitorMode": true` and restart the app.

An adapter in monitor mode cannot be connected to a network. A second USB adapter that supports monitor mode is best: the app prefers an adapter that is not online. You can also name it (`"MonitorAdapter": "Wi-Fi 2"`). This computer's own traffic (DNS, ARP, threat intelligence) is then not analysed unless `EnableHostSensor` or `EnableNetworkSensor` is on.

An adapter hears one channel at a time. The default is your own network's channel; change it with `MonitorChannel`. If monitor mode does not start, the cards show why.

### OUI Database (optional)

Download vendor data for accurate device identification:

```bash
curl -o oui.csv "https://maclookup.app/downloads/csv-database/get-db"
```

### Custom Blacklist

Create `blacklist.txt` in the same directory:

```
# One domain per line: domain [TAB severity 1-3 [TAB reason]]
evil-domain.com    3    Known C2 infrastructure
tracker.internal   1    Internal tracking
```

---

## Keyboard Shortcuts

| Key | Action |
|---|---|
| `S` | Force immediate scan |
| `R` | Reset traffic counters |
| `E` | Export reports (JSON / CSV / HTML) |
| `C` | Generate compliance report (PCI-DSS / ISO 27001) |
| `D` | ARP scan — shows IP, MAC, hostname, vendor |
| `A` | Alert history view |
| `X` | 2.4 GHz spectrum view |
| `F` | SSID filter |
| `Tab` | Cycle sort mode |
| `↑` / `↓` | Select AP |
| `Enter` | AP detail view (PHY, roaming, PMF, ping, deauth history...) |
| `Q` | WiFi QR code for selected AP |
| `Esc` | Close / cancel |
| `Ctrl+C` | Quit |

---

## Web Dashboard

The app opens the dashboard in your browser at startup and signs the browser in. After that **http://localhost:8765** also works as a bookmark. To sign in another browser, run `WiFi_AnaLyz.exe --open-dashboard` in the program folder with that browser as the default.

The dashboard answers only on this computer. All addresses, `/metrics` included, need the sign-in token. For Prometheus, set your own `DashboardToken` and send it as a Bearer token (`authorization: credentials:`).

- Real-time SSE updates (~4 s)
- Top Services pie chart (DPI)
- Network activity timeline (60 s)
- Deauth attack timeline
- Evil Twin, Honeypot, EAPOL, PCAP and RouterBlock panels

---

## Enabling Security Features

### Threat Intelligence (OTX + AbuseIPDB)

1. Register at [AlienVault OTX](https://otx.alienvault.com) (free)
2. Register at [AbuseIPDB](https://www.abuseipdb.com) (free, 1,000 queries/day)
3. Add keys to `wifi_config.json`:

```jsonc
"EnableThreatIntel": true,
"OtxApiKey": "your-otx-key",
"AbuseIpDbApiKey": "your-abuseipdb-key"
```

#### IP address reputation (off by default)

```jsonc
"EnableThreatIntel": true,
"EnableIpReputation": true,
"AbuseIpDbApiKey": "your-abuseipdb-key"
```

When enabled, the public IP addresses this computer connects to are sent to AbuseIPDB and OTX, or to
VirusTotal if neither key is set. Suspicious addresses are also sent to RIPEstat and IPinfo for the network
owner and country. Private addresses and other devices' traffic are never sent. AbuseIPDB is recommended:
with VirusTotal alone only two addresses per minute can be checked. The VirusTotal public API is not
licensed for commercial use.

### Router Containment (Unifi)

```jsonc
"UnifiControllerUrl": "https://192.168.1.1:8443",
"UnifiUsername": "admin",
"UnifiPassword": "password",
"UnifiSite": "default"
```

### Automatic PCAP Forensics

```jsonc
"EnableAutoCapture": true,
"CaptureDirectory": "captures",
"CaptureDurationSeconds": 60
```

Files open directly in Wireshark.

---

## Architecture

```
WifiAnalyzerEngine          PassiveChannelScanner (Npcap)
  ├── AlertManager            ├── DeauthTracker
  ├── ChannelAnalyzer         ├── FrameCapabilityParser
  ├── ChannelLoadTracker      ├── HiddenNodeTracker → DpiAnalyzer
  ├── BehaviorProfiler        ├── EapolTracker
  ├── ThreatIntelClient       └── WifiHoneypot
  ├── SecurityAlertDispatcher
  ├── RouterContainment
  ├── PcapRecorder
  └── ReportExporter → ComplianceChecker

WebDashboard (HttpListener + SSE)
Program.cs (console UI, keyboard input, main loop)
```

---

## NuGet Dependencies

| Package | Purpose |
|---|---|
| `ManagedNativeWifi` 2.x | Windows WLAN API wrapper |
| `SharpPcap` 6.x | Npcap packet capture |

Everything else uses the .NET standard library — no unnecessary dependencies.

---

## File Structure

```
WifiAnalyzerPro/
├── AccessPointTracker.cs    Access points, roaming, Evil Twin check, scoring
├── AlertSeverity.cs         Severity levels and which alerts go to history
├── AlertManager.cs          Alerts, cooldown, webhook dispatch
├── BehaviorProfiler.cs      Behavioral IDS, 24h baseline, ring buffer
├── BlockEnforcer.cs         Observe / Recommend / Enforce, protected devices
├── CaptureService.cs        Npcap device selection and frame distribution
├── ChannelAnalyzer.cs       Interference scoring, band detection
├── ChannelLoadTracker.cs    BSS Load IE 11 tracking
├── ComplianceChecker.cs     PCI-DSS 4.0 + ISO 27001 rules
├── ConnectionOwner.cs       Program behind a connection (Windows tables)
├── ConnectionWatcher.cs     Which own connections may be looked up
├── CsvHelper.cs             RFC-4180 CSV escaping
├── DeauthTracker.cs         Deauth storm + PMF cross-check
├── DeviceScanner.cs         ARP scan + mDNS listener
├── DpiAnalyzer.cs           35 services + blacklist 35+ entries
├── EapolTracker.cs          PMKID harvesting pattern (behavioral)
├── EngineServices.cs        Shared services for the engine parts
├── FrameCapabilityParser.cs HT/VHT/HE/EHT IE parsing
├── HiddenNodeTracker.cs     RTS/CTS + DNS/TLS SNI capture
├── ILogger.cs               Logging abstraction (File/Debug)
├── LongTermExporter.cs      Append-only CSV for long-term tracking
├── LoopGuard.cs             Keeps the main loop running after errors
├── Models.cs                All data types
├── OuiDatabase.cs           MAC vendor lookup
├── PassiveChannelScanner.cs Npcap 802.11 frame parsing
├── PcapRecorder.cs          libpcap forensic recording
├── PeriodicTasks.cs         Recommendations, scheduled reports, clean-up
├── Program.cs               Main loop, console UI, key handling
├── ReportExporter.cs        HTML/CSS/JS/CSV/Prometheus/Compliance
├── RouterContainment.cs     Unifi/pfSense/OPNsense REST API
├── SecurityAlertDispatcher.cs Discord/Slack/Generic webhooks
├── ServerNames.cs           IP → server name from DNS replies and TLS
├── ServiceBudget.cs         Per-service API limits
├── SignalChartRenderer.cs   ASCII charts (spectrum, ping, rhythm)
├── SignalStats.cs           Ring buffer + Welford online + EMA
├── SpeedMonitor.cs          Ping to the router, latest speed test
├── SpeedTester.cs           Multi-stream download test, run on request
├── ThreatDetectionHub.cs    Sensor events → detectors → alerts
├── ThreatIntelClient.cs     OTX, AbuseIPDB, VirusTotal, IPinfo, RIPEstat + cache
├── ThreatSummary.cs         Attack level and Evil Twin panel data
├── WebDashboard.cs          HTTP/SSE server, DashboardData
├── WifiAnalyzerEngine.cs    Facade that wires the parts together
├── WifiConfig.cs            Configuration + validation + hot-reload
├── WifiConfigWatcher.cs     FileSystemWatcher with debounce
├── WifiHoneypot.cs          Probe Request trap + SoftAP
├── WifiQrCode.cs            QR code generator (Reed-Solomon, no deps)
└── WlanScanController.cs    Wi-Fi scan scheduling and status
```

---

## Security & Legal

- **Passive capture** is legal on networks you own or have explicit permission to monitor.
- **Honeypot SoftAP** — use only in controlled environments you administer.
- **RouterContainment** — works only against infrastructure you own.
- **Detecting** deauth attacks is legal. **Sending** them is illegal in almost every jurisdiction.
- This tool is intended for network administrators, security researchers and home users on their own networks.

---

## License

MIT — see [LICENSE](LICENSE)

---

*C# · .NET 10 · SharpPcap · ManagedNativeWifi · SQLite*
