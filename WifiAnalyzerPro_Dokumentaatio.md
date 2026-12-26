# WifiAnalyzerPro — Tekninen dokumentaatio

**Versio:** 4.7.0  
**Päivitetty:** 2026-07-23  
**Tekijä:** Mana (ManalasDungeon)  
**Ympäristö:** Windows 10/11 · .NET 10 LTS · Npcap 1.70+ · C# 13  

---

## Yleiskuvaus

WifiAnalyzerPro on Windows-pohjainen WIDS/NDR (Wireless Intrusion Detection System / Network Detection & Response) -sovellus, joka yhdistää passiivisen 802.11-radiokaappauksen, Ethernet-tason liikenneanalyysin ja TLS-sormenjälkitunnistuksen yhteen konsolisovellukseen ja selaindashboardiin.

**Ominaisuudet lyhyesti:**
- Reaaliaikainen Wi-Fi-kanavien analyysi (2.4 / 5 / 6 GHz)
- Tietoturvahälytykset: Evil Twin, Deauth-hyökkäys, ARP-myrkytys, Rogue DHCP, JA3/JA4
- Passiivinen TLS-sormenjälkitunnistus (JA3 + JA4 FoxIO)
- IPv6 / NDP / RA Guard / DHCPv6 -valvonta
- VLAN-tagien purku (802.1Q + QinQ 802.1ad)
- Porttiskannaus (async TCP connect)
- SQLite-baseline-laiterekisteri
- Live-webdashboard (SSE, HTTP/8765)
- Plugin-detektorirajapinta (IDetector)
- Windows-palvelutila (--service)

---

## Arkkitehtuuri

```
Program.cs
│
├── SensorManager
│     ├── RadioSensor ──── PassiveChannelScanner (Npcap 802.11)
│     ├── HostSensor  ──── Pktmon + ipconfig/dns polling
│     └── NetworkSensor ── Ethernet SPAN/TAP (Npcap)
│
├── WifiAnalyzerEngine  ← vastaanottaa kaikki sensor-tapahtumat
│     ├── DetectorManager ── IDetector plugins (RuleDetector)
│     ├── ThreatCorrelator ─ indikaattorit → CorrelatedThreatAlert
│     ├── AlertManager ───── hälytykset → SecurityAlertDispatcher
│     ├── BehaviorProfiler ── 24h laiteprofiilit
│     ├── ArpPoisoningDetector
│     ├── DeauthTracker
│     ├── EapolTracker
│     ├── HiddenNodeTracker ─ CaptivePortal, DnsTunnel
│     ├── WifiHoneypot ────── decoy SSID -ansa
│     ├── IPv6Monitor ─────── NDP / RA Guard / DHCPv6
│     ├── JA3Fingerprinter + JA4Fingerprinter
│     ├── WifiDatabase ─────── SQLite (incidents + devices)
│     ├── PortScanner ─────── async TCP connect
│     ├── RouterContainment ── Unifi/pfSense/OPNsense esto
│     ├── BlockAuditLog ────── rollback-audit JSONL
│     ├── ThreatIntelClient ── OTX / AbuseIPDB
│     ├── MeshTopologyTracker
│     ├── SsidChangeTracker
│     ├── ChannelAnalyzer
│     ├── SpeedMonitor
│     └── ReportExporter ──── JSON + CSV + HTML + wifi_report.js
│
└── WebDashboard ── HTTP/SSE localhost:8765
      ├── /               wifi_report.html tai status-sivu
      ├── /api/data        JSON snapshot
      ├── /api/events      SSE live-päivitykset
      ├── /api/config      GET/POST asetukset
      ├── /api/scan        porttiskannaus
      ├── /api/devices     laiterekisteri
      ├── /api/trust       luottamusmerkintä
      ├── /api/pcap        manuaalinen PCAP
      ├── /wifi_report.js  JavaScript muistista (ei levyltä)
      └── /metrics         Prometheus-metriikat
```

---

## Tiedostot yksityiskohtaisesti

### Pääohjelma ja konfiguraatio

---

#### Program.cs — 781 riviä
Konsolisovelluksen pääohjelma. Käynnistää kaikki komponentit järjestyksessä ja hoitaa ASCII-pohjaisen konsolikäyttöliittymän.

**Toiminnot:**
- Ladataan WifiConfig tiedostosta wifi_config.json
- Käynnistetään WifiAnalyzerEngine, PassiveChannelScanner, SensorManager, SpeedMonitor, WebDashboard
- Pääsilmukka: skannaus → analyysi → konsolipiirto → raportointi (4 s välein)
- Näppäinkomennot: S=skannaa, E=vie raportti, R=nollaa, A=hälytykset, D=ARP-skannaus, Q=QR-koodi, X=spektri, Esc=takaisin
- Avaa selaimen automaattisesti käynnistyksen yhteydessä (Process.Start)

---

#### WifiConfig.cs — 274 riviä
Kaikkien asetusten dataluokka. Ladataan wifi_config.json:sta WifiConfigLoader.Load()-metodilla.

**Tärkeimmät kentät:**

| Kenttä | Oletusarvo | Kuvaus |
|---|---|---|
| RssiAlertThreshold | -80 | RSSI-hälytyskynnys (dBm) |
| SaveDirectory | "." | Tallennushakemisto |
| WebDashboardPort | 8765 | Dashboard-portti |
| EnableAutoCapture | false | Automaattinen PCAP hälytyksistä |
| CaptureDirectory | "." | PCAP-hakemisto |
| EnableRadioSensor | true | 802.11 radio -kaappaus |
| EnableHostSensor | false | Windows-verkkopino |
| EnableNetworkSensor | false | Ethernet SPAN/TAP |
| NetworkSensorInterface | "" | Ethernet-adapterin nimi |
| DashboardToken | luodaan automaattisesti | Dashboardin kirjautumistunnus |
| Enable6GhzSupport | true | 6 GHz -tuki |
| DetectCaptivePortal | true | Captive portal -tunnistus |
| SpeedTestIntervalMinutes | 5 | Nopeustestiväli |
| CaptureDurationSeconds | 60 | PCAP-nauhoituksen kesto |
| CaptureMaxFileSizeBytes | 52428800 | PCAP-koko (50 Mt) |

---

#### WifiConfigWatcher.cs — 93 riviä
FileSystemWatcher-pohjainen hot-reload: muutos wifi_config.json:ssa lataa asetukset uudelleen ilman uudelleenkäynnistystä.

---

#### WifiAnalyzerService.cs — 189 riviä
Windows-palvelutila (WiFi_AnaLyz.exe --service). Käynnistää saman ketjun kuin Program.cs mutta ilman konsolikäyttöliittymää.

**Käynnistysjärjestys:**
1. WifiAnalyzerEngine + SensorManager (Radio/Host/Network sensorit)
2. AttachSensorEvents + SetGatewayIp
3. SpeedMonitor.Start()
4. WebDashboard.Start() + callbackit (OnScanDevice, OnTrustDevice, OnStartPcap)
5. WifiConfigWatcher hot-reload
6. Pääsilmukka: engine.Update() + SaveJsonReportThrottled() 4 s välein
7. finally: dashboard, engine ja sensorit disposetaan

---

### Engine (ydin)

---

#### WifiAnalyzerEngine.cs — 2029 riviä
Projektin ydin. Koordinoi kaikkia analyysejä ja integraatioita.

**Päämetodit:**
- Update() — ajaa BSS-skannauksen ja päivittää AP-listat
- GetAnalysisSnapshot() — palauttaa AnalyzedAccessPoint-listan (suodattaa 6 GHz jos Enable6GhzSupport=false)
- RunPeriodicSideEffects() — mesh-topologia, kanavasuositus, compliance, JA3/JA4 cache prune
- AttachSensorEvents() — kytkee SensorManager-tapahtumat kaikkiin moduuleihin
- SetGatewayIp() — asettaa IPv4-gatewayn; etsii erikseen IPv6-gatewayn GetDefaultGatewayIpv6():lla
- ScanDeviceAsync() — käynnistää porttiskannauksen
- StartManualPcap() — manuaalinen PCAP dashboardin napista
- TrustDevice() — merkitsee laitteen luotetuksi SQLite:en
- ForceWriteJs() — kirjoittaa wifi_report.js:n käynnistyksen yhteydessä
- Dispose() — disposoi: _sensorMgr, _db, _behavior, _honeypot, _routerContainment, _threatIntel, _cts

**Kriittiset korjaukset (2026-07):**
- BlockAuditLog saa oikean RouterContainment-viitteen (init-järjestys korjattu)
- BehaviorProfiler saa delta-tavut kumulatiivisten sijaan (_behaviorTrafficBaseline)
- JA3 tarkistaa tunnetut haitalliset hashit samoin kuin JA4
- SSID-muutosseuranta rekisteröidään aina (ei DetectCaptivePortal-ehdon alla)
- IPv4-osoite ei enää mene IPv6-monitorille (InterNetworkV6-tarkistus)
- DnsWithProcessContext-handler (HostSensor → SQLite + loki)

---

### Sensorit

---

#### ISensorSource.cs — 113 riviä
Rajapinta kaikille sensoreille. Tapahtumat:

| Tapahtuma | Parametrit | Tuottaja |
|---|---|---|
| BeaconReceived | PassiveBeaconInfo | Radio |
| DeauthReceived | DeauthEvent | Radio |
| RtsReceived / CtsReceived | int channel | Radio |
| DnsQueryDetected | hostname, mac, bssid | Radio, Host, Network |
| DnsWithProcessContext | domain, pid, processName | Host |
| TlsSniDetected | sni, mac, bssid | Radio, Host, Network |
| JA3Detected / JA4Detected | hash, mac, sni | Radio, Network |
| ArpPacketDetected | senderMac, senderIp, targetIp, gratuitous | Host, Network |
| Ipv6PacketDetected | data, offset, srcMac | Radio, Network |
| RogueDhcpDetected | RogueDhcpAlert | Radio, Network |
| ProbeRequestDetected | mac, ssid, data, offset | Radio |
| EapolFrameDetected | clientMac, bssid | Radio |

---

#### SensorManager.cs — 174 riviä
Hallinnoi useita sensoreita. Add() rekisteröi sensorin ja kytkee tapahtumat. DnsWithProcessContext kytketään erikseen HostSensor-tyyppitarkistuksella (if (s is HostSensor hs)).

---

#### RadioSensor.cs — 119 riviä
Ohut wrapper PassiveChannelScanner:n ympärillä. Välittää kaikki 13 tapahtumaa SensorManager:lle WireEvents()-metodissa. Kattaa 802.11 management-kehykset ja avoimien verkkojen datan.

---

#### HostSensor.cs — 1079 riviä
Windows-verkkopinon tason kaappaus pktmon:lla.

**Toiminnot:**
- ETL → pcapng muunto, parsinta 10 s välein
- DNS-kyselyt välimuistista (ipconfig /displaydns)
- ARP-kehykset (0x0806 tarkistetaan ennen IPv4-suodatinta)
- TLS SNI (pktmon kaappaa ennen enkryptointia)
- DnsWithProcessContext: domain + PID + prosessinimi

**Kattavuus:** DNS ✓, TLS ✓, ARP ✓, DHCP ✗, EAPOL ✗, ProcessContext ✗

---

#### NetworkSensor.cs — 356 riviä
Ethernet SPAN/TAP-kaappaus Npcap:lla. Näkee WPA2/3-liikenteen purettuna.

**Toiminnot:**
- VLAN-tagien purku while-silmukalla (802.1Q 0x8100 + QinQ 0x88A8, max 2 tasoa)
- ARP, IPv6, DNS, TLS SNI, JA3, JA4, DHCP
- DNS-osuma ei estä TLS/DHCP-tarkistusta (ei return DNS:n jälkeen)
- Rogue DHCP (BOOTREPLY tuntemattomalta lähteeltä)

**Kattavuus:** DNS ✓, TLS ✓, ARP ✓, DHCP ✓, EAPOL ✗, Encrypted ✓

---

#### PassiveChannelScanner.cs — 580 riviä
Npcap-pohjainen passiivinen 802.11-radioskanneri. Parsii kaikki 802.11-kehykset.

**Parsii:** Beacon, Probe Request/Response, Deauth/Disassoc (PMF-tarkistus), RTS/CTS, EAPOL, DNS, TLS SNI, JA3, JA4, ARP (0x0806), DHCP, IPv6 (0x86DD).

---

### Tietoturva-analyysi

---

#### ArpPoisoningDetector.cs — 199 riviä
Havaitsee ARP-myrkytysyritykset seuraamalla IP→MAC -mappausten muutoksia. Hälyttää kun gatewayn MAC vaihtuu tai sama IP:llä on useita MAC:eja.

---

#### DeauthTracker.cs — 240 riviä
Seuraa Deauth/Disassoc-kehyksiä. Hälyttää broadcast-deauthista, liian tiheästä deauth-tulvasta tai PMF-suojatun verkon deauth-kehyksestä.

---

#### EapolTracker.cs — 160 riviä
Seuraa EAPOL-kättelyjä. Tunnistaa PMKID-keräilyn (yksi paketti riittää WPA2-PSK-murtamiseen). Seuraa epätäydellisiä kättelyjä.

---

#### BeaconingDetector.cs — 183 riviä
Havaitsee epänormaalia Beacon-käyttäytymistä (C2-haittaohjelmien malli). Welford-algoritmi jitterin laskemiseen, outlier-suodatus.

---

#### DnsTunnelDetector.cs — 220 riviä
Havaitsee DNS-tunnelointia. Seuraa entropian kasvua, subdomainien pituutta ja kysymystiheyttä.

---

#### HiddenNodeTracker.cs — 394 riviä
Analysoi RTS/CTS-kehyksiä piiltettyjen solmujen havaitsemiseksi. Sisältää TryParseDnsQuery() ja TryParseTlsSni() -apumetodit. Havaitsee captive portalit.

---

#### WifiHoneypot.cs — 305 riviä
Passiivinen Wi-Fi-ansa. Seuraa laitteita jotka probeaavat decoy SSID:hin.

**Luottamustasot:**
- Probe Request = 30 (matala — laite voi etsiä aiemmin tunnettua verkkoa)
- Deauth decoy AP:lle = 70 (keski)
- Korkea luottamus vaatii useamman indikaattorin korrelaation

---

#### ThreatCorrelator.cs — 207 riviä
Yhdistää indikaattorit uhkaprofiileiksi per MAC-osoite. Korrelaatioikkuna: 10 min.

**Pisteytys (uniikki per tyyppi):**

| Indikaattori | Pisteet |
|---|---|
| EvilTwin | 35 |
| ThreatIntelHit | 50 |
| DeauthFlood | 30 |
| PmkidCapture | 30 |
| ArpPoisoning | 25 |
| RogueDhcp | 20 |

Kerroin: 1 tyyppi = ×1.0, 2 = ×1.5, 3 = ×2.5, 4+ = ×4.0. Duplikaatti-indikaattorit eivät kasvata scoren keinotekoisesti.

---

#### BehaviorProfiler.cs — 373 riviä
24h laiteprofiili per BSSID. Säännöt: TRAFFIC_SPIKE, NIGHT_ACTIVITY (ensimmäinen yöhavainto), DNS_EXPLOSION, ARP_SWEEP, DATA_EXFIL. Engine syöttää nyt delta-tavut kumulatiivisten sijaan.

---

#### IPv6Monitor.cs — 285 riviä
NDP/DHCPv6-valvonta. Tunnistaa: Rogue RA (IPv6:n ARP-myrkytys), NA Spoofing, Rogue DHCPv6. IPv6 gateway voi olla link-local (fe80::) — käytetään AddressFamily-tarkistusta.

---

#### RuleDetector.cs — 326 riviä
Plugin-pohjainen sääntömoottori (detector_rules.json).

**Korjaukset:**
- Domain-osuma: host.EndsWith("." + domain) — notgoogle.com ei osu google.com:iin
- Cooldown per sääntö+MAC (oletus 10 min, säädettävä CooldownMinutes-kentällä)
- continue eikä return null — myöhemmät säännöt tarkistetaan aina

---

#### DpiAnalyzer.cs — 206 riviä
Deep Packet Inspection -analyysi. Tunnistaa palvelut domainien perusteella. Korjaus: EndsWith("." + pattern) eikä Contains() — false positives poistettu.

---

### TLS-sormenjäljet

---

#### JA3Fingerprinter.cs — 294 riviä
JA3 TLS-asiakassormenjälki (Salesforce, 2017). MD5-hash ClientHello:n cipher suitesta, extensioneista, elliptic curveista ja point formateista. 13 tunnettua haitallista hashia sisäänrakennettuna. Staattinen IsKnownMalicious(hash, out label).

---

#### JA4Fingerprinter.cs — 323 riviä
JA4 TLS-asiakassormenjälki (FoxIO, 2023). Muoto: ja4_a_ja4_b_ja4_c. Lajitellut cipherit ja extensionit — GREASE-satunnaistaminen ei vaikuta hashiin. 8 tunnettua haitallista hashia. Staattinen IsKnownMalicious().

---

### Verkkoanalytiikka

---

#### ChannelAnalyzer.cs — 189 riviä
Analysoi kanavien ruuhkautumista ja häiriöitä. Co-channel ja adjacent-channel interferenssin laskenta. Suosittelee parasta kanavaa.

---

#### ChannelLoadTracker.cs — 104 riviä
Tuntikohtainen kanavaruuhkan seuranta. Hälyttää kun ruuhka ylittää kynnyksen.

---

#### MeshTopologyTracker.cs — 310 riviä
Seuraa mesh-topologiaa ja roaming-tapahtumia. Korjattu luokittelu: verkko on mesh vain jos havaittua roamingia TAI AC/AX/BE PHY-tuki. Tavallinen dual-band ESS ei luokitu automaattisesti meshiksi.

---

#### SsidChangeTracker.cs — 164 riviä
Seuraa BSSID:iden SSID-muutoksia. Nopea vaihtelu → Evil Twin -hälytys.

---

#### SignalStats.cs — 128 riviä
Ring buffer -pohjainen RSSI-tilasto. Welford online-algoritmi jitterille. Korjaus: RecalcWelford() laskee Welford-tilan uudelleen kun buffer täyttyy → kaavio ja jitter kuvaavat samaa aikaväliä.

---

#### SignalChartRenderer.cs — 228 riviä
ASCII-pohjainen kanavakuormakaavio konsoliin.

---

#### FrameCapabilityParser.cs — 363 riviä
Parsii 802.11 IE-osat: PHY-tyyppi (HT/VHT/HE/EHT), kanavaléveys, PMF, 802.11r/k/v/be, BSS Load.

---

### Tietokanta ja tallennus

---

#### WifiDatabase.cs — 357 riviä
SQLite WAL-moodissa (Microsoft.Data.Sqlite 10.0.10).

**Taulut:**
- incidents — hälytykset (aika, kategoria, MAC, kuvaus, vakavuus 1–3, ratkaistu)
- devices — laiterekisteri (MAC, valmistaja, IP, first/last seen, seen_count, trusted, open_ports)

UpsertDevice() palauttaa true jos MAC on uusi → automaattinen "Uusi laite" -hälytys.

---

#### PortScanner.cs — 223 riviä
Async TCP connect -porttiskanneri. Ei vaadi Admin-oikeuksia.

- 25 tunnettua porttia (SSH, RDP, HTTP, HTTPS, SMB, MySQL, VNC...)
- MaxConcurrent = 20 semaforirajalla
- 200 ms tauko laitteiden välillä
- Uudet portit baseline:en verrattuna → hälytys
- ProcessDnsObservation-malli DNS+prosessikonteksti-havainnoille

---

#### LongTermExporter.cs — 135 riviä
Pitkäaikainen CSV-aikasarjadata. InvariantCulture kaikkiin numeerisiin arvoihin (suomalainen lokaatiobugi korjattu).

---

#### BoundedQueue.cs ja BlockAuditLog.cs
- BoundedQueue<T> — kokorajoitettu FIFO-jono (thread-safe, TailOf()-metodi)
- BlockAuditLog — automaattiset estot: tuntiraja, vanheneminen, peruminen ja JSONL-loki reitittimen vastauksen mukaan. Lataus lukee rivi kerrallaan (JSONL ei JSON-lista).

---

### Raportointi ja dashboard

---

#### ReportExporter.cs — 1964 riviä
Kirjoittaa kaikki raportit.

**Metodit:**
- ExportAll() — JSON + CSV + HTML + wifi_report.js
- GetDashboardJsPublic() — palauttaa JS merkkijonona (WebDashboard käyttää)
- WriteJs() — kirjoittaa tiedostoon
- SaveHtml() — generoi wifi_report.html

Dashboard-JS sisältää: SSE-yhteys, AP-taulukko, kaaviot (Chart.js), laiterekisteri (Skannaa/Luota -napit), asetuspaneeli, PCAP-nappi, Coverage/Visibility-paneeli.

---

#### WebDashboard.cs — 916 riviä
HTTP/SSE-palvelin dashboardille (HttpListener).

**API:**

| Päätepiste | Metodi | Kuvaus |
|---|---|---|
| / | GET | wifi_report.html tai status-sivu |
| /api/data | GET | JSON-snapshot |
| /api/events | GET | SSE live-päivitykset |
| /api/config | GET/POST | Asetukset |
| /api/scan | POST | Porttiskannaus {ip, mac} |
| /api/devices | GET | Laiterekisteri |
| /api/trust | POST | Luottamusmerkintä {mac, trusted} |
| /api/pcap | POST | Manuaalinen PCAP {reason} |
| /wifi_report.js | GET | JS muistista (HandleJsInMemory) |
| /metrics | GET | Prometheus-metriikat |

wifi_report.js palvellaan aina muistista — ei riippuvuutta levytiedostosta, openSettings ja muut funktiot ovat aina saatavilla.

---

#### AlertManager.cs — 223 riviä
Hälytysrekisteri. Max 200 hälytystä per kategoria. Cooldown estää toistot.

---

#### SecurityAlertDispatcher.cs — 284 riviä
Ulkoiset hälytyskanavat: Discord webhook, Slack webhook, SMTP-sähköposti.

---

### Tietoturvan hallinta

---

#### RouterContainment.cs — 373 riviä
Estää laitteita verkosta: Unifi (REST), pfSense (XMLRPC), OPNsense (REST). EnforcementMode: Observe/Recommend/Enforce.

---

#### ThreatIntelClient.cs — 336 riviä
Uhkatieto-integraatio: OTX (AlienVault), AbuseIPDB. Rate-limiting sisäänrakennettu.

---

### Verkkoaputyökalut

---

#### DeviceScanner.cs — 164 riviä
ARP-pohjainen laitteiden etsintä. NativeArpTable ARP-välimuistin lukemiseen. mDNS-hostnamet.

---

#### NativeArpTable.cs — 182 riviä
Lukee Windowsin ARP-taulun GetIpNetTable2 P/Invoke -kutsulla. Fallback: arp -a.

---

#### OuiDatabase.cs — 168 riviä
IEEE OUI -valmistajatietokanta (oui.csv). Tukee IEEE:n 4-sarake- ja yksinkertaistettua 2-sarakeformaattia.

---

#### PcapRecorder.cs — 282 riviä
PCAP-tiedostojen tallennus binääri-pcap-muodossa.

Korjaukset: _activeCount kasvatetaan ennen Task.Run:ia (kilpailutilanne poistettu), detach(handler) on finally-lohkossa (muistivuoto poistettu).

---

#### SpeedMonitor.cs — 145 riviä
Latenssi (ping) ja latausnopeus.

Korjaus: _intervalSec = 30 (vakio), _dlEveryTick = minutes × 2. Aiempi kvadraattinen bugi: (minutes×6) × (minutes×2) = 12×minutes² sekuntia.

---

#### WifiQrCode.cs — 461 riviä
Wi-Fi QR-koodi ASCII-muodossa konsoliin. Tukee WPA/WPA2/WPA3, WEP ja avoimet verkot.

---

#### CsvHelper.cs — 21 riviä
RFC-4180-yhteensopiva CSV-pakotusfunktio. Käsittelee lainausmerkit, pilkut ja rivinvaihdot.

---

### Loggaus

---

#### ILogger.cs — 169 riviä
Loggausinfrastruktuuri.

- DebugLogger — System.Diagnostics.Debug
- RollingFileLogger — pyörivä lokitiedosto (päivittäinen kierrätys)
- FileLogger — yksinkertainen tiedosto

AppLogger.Log() kirjoittaa sekä tiedostoon että konsoliin.

---

### Mallit

---

#### Models.cs — 319 riviä
Datatyypit: AccessPointSnapshot, AnalyzedAccessPoint, AlertEntry, PassiveBeaconInfo, DeauthEvent, SignalPoint, WifiFullReport, RogueDhcpAlert, SensorCoverage ja muut.

---

## Testitiedostot

| Tiedosto | Testejä | Kattaa |
|---|---|---|
| AlertManagerTests.cs | 17 | Hälytykset, cooldown |
| BehaviorProfilerTests.cs | 25 | Laiteprofiilit, säännöt |
| ChannelAnalyzerTests.cs | 16 | Kanava-analyysi |
| ComplianceCheckerTests.cs | 16 | ISO 27001 -vaatimukset |
| CsvHelperTests.cs | 16 | CSV-paketointi |
| DetectorPluginTests.cs | 17 | IDetector-plugin-rajapinta |
| DpiSsidTests.cs | 20 | DPI + SSID-analyysi |
| JA4FingerprintingTests.cs | 16 | JA4-sormenjälki |
| OuiDatabaseTests.cs | 13 | OUI-tietokanta |
| PcapReplayTests.cs | 12 | PCAP-nauhoitus |
| SecurityModuleTests.cs | 37 | ARP, Deauth, EAPOL |
| SignalStatsTests.cs | 14 | RSSI-tilastot |
| **Yhteensä** | **219** | |

---

## Projektirakenne

```
C:\dev\Wifi\
├── WiFi_AnaLyz\
│   ├── WiFi_AnaLyz.csproj
│   ├── app.manifest          requireAdministrator
│   ├── wifi_config.json      konfiguraatio
│   ├── oui.csv               IEEE OUI -tietokanta
│   ├── detector_rules.json   plugin-säännöt
│   ├── *.cs                  lähdekoodi
│   ├── captures\             PCAP-tallennukset
│   ├── logs\                 lokitiedostot
│   └── wifi_data.db          SQLite-tietokanta
│
└── WiFi_AnaLyz.Tests\
    ├── WifiAnalyzerPro.Tests.csproj
    └── *Tests.cs
```

---

## NuGet-paketit

| Paketti | Versio | Käyttö |
|---|---|---|
| SharpPcap | 6.* | Npcap-pakettien kaappaus |
| ManagedNativeWifi | 2.* | Windows WLAN API |
| Microsoft.Data.Sqlite | 10.0.10 | SQLite |
| System.ServiceProcess.ServiceController | 10.0.10 | Windows-palvelu |
| xunit | 2.9.* | Yksikkötestit |
| Microsoft.NET.Test.Sdk | 17.12.* | Testiajo |

---

## Vaatimukset

- OS: Windows 10/11 (64-bit)
- Runtime: .NET 10 LTS
- Npcap: 1.70+ (npcap.com)
- Oikeudet: Administrator (Npcap + HttpListener)

---

## Käynnistys

```cmd
cd C:\dev\Wifi\WiFi_AnaLyz
dotnet run
```

Dashboard: http://localhost:8765

Palvelutilana:
```cmd
WiFi_AnaLyz.exe --service
```

---

## Yhteenveto: koodikatselmoinnin korjaukset (2026-07)

### Kriittiset
1. WifiAnalyzerService käynnistää nyt Npcap-kaappauksen ja SensorManager:in
2. BlockAuditLog saa oikean RouterContainment-viitteen (init-järjestys)
3. BlockAuditLog JSONL-lataus korjattu (ReadAllLines eikä ReadAllText + Deserialize<List>)
4. HostSensor ARP-haara saavutettavissa (0x0806 ennen IPv4-suodatinta)
5. IPv4-gateway ei mene IPv6-monitorille (InterNetworkV6-tarkistus)
6. SpeedMonitor kvadraattinen intervallibugi korjattu (_intervalSec = 30 vakio)
7. CSV InvariantCulture (suomalainen desimaalierotin)

### Korkea prioriteetti
8. PCAP kilpailutilanne poistettu (_activeCount ennen Task.Run)
9. PCAP handler finally-lohkossa (muistivuoto poistettu)
10. NIGHT_ACTIVITY laukeaa nyt (== 0 → <= 1)
11. Engine.Dispose() disposoi kaikki 7 komponenttia
12. RuleDetector: cooldown, domain-osuma (EndsWith), continue eikä return null
13. ThreatCorrelator: uniikki-indikaattorit scoreen (ei duplikaatteja)
14. JA3/JA4 cache eviction (Prune-metodi)
15. NetworkSensor: VLAN while-loop, IPv6 (0x86DD)

### Parannukset
16. DpiAnalyzer: EndsWith eikä Contains
17. Honeypot: luottamustasot 30/70 (ei 100 %)
18. SignalStats: Welford ja kaavio samalla aikavälillä
19. MeshTopologyTracker: ei yli-luokittele ESS-verkkoja
20. Enable6GhzSupport ja DetectCaptivePortal kytketty toimintaan
21. BehaviorProfiler: delta-tavut kumulatiivisten sijaan
22. JA3 malicious hash check (kuten JA4)
23. JA3/JA4 bounds tarkistukset
24. QinQ while-loop (oikea järjestys)
25. IPv6 link-local gateway hyväksytty
26. DnsWithProcessContext koko ketju (ISensorSource → SensorManager → Engine)
27. wifi_report.js muistista (ei levyriippuvuus)

*54 tiedostoa · 21 591 riviä · 219 testiä*
