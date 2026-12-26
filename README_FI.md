# WifiAnalyzerPro

**Reaaliaikainen Wi-Fi-analysointi- ja tietoturvajärjestelmä Windowsille**

[In English](README.md)

[![Build and test](https://github.com/ManalasDungeon/WiFi_AnaLyz/actions/workflows/build.yml/badge.svg)](https://github.com/ManalasDungeon/WiFi_AnaLyz/actions/workflows/build.yml)
![.NET](https://img.shields.io/badge/.NET-10-512BD4?logo=dotnet)
![Windows](https://img.shields.io/badge/Windows-10%2F11-0078D4?logo=windows)
![Npcap](https://img.shields.io/badge/Npcap-1.70%2B-00B4D8)
![License](https://img.shields.io/badge/license-MIT-green)

---

WifiAnalyzerPro on Windows-komentorivisovellus joka yhdistää aktiivisen WLAN-skannauksen, passiivisen 802.11-kaappauksen ja täysimittaisen tietoturva-analyysin yhteen pakettiin. Se toimii sekä kotikäytössä verkkojen optimointiin että yrityskäytössä WIPS-tasoiseen uhkientunnistukseen.

---

## Ominaisuudet

### 📡 Verkon analysointi
- **Reaaliaikainen skannaus** — Windows WLAN API + adaptiivinen skannausväli
- **Passiivinen kaappaus** — SharpPcap/Npcap kaappaa Beacon, Probe, Deauth, RTS/CTS ja Data-kehykset
- **Häiriöpisteytys** — co-channel + adjacent penalty + BSS Load IE 11 -kerroin
- **PHY-kyvykkyydet** — Wi-Fi 4/5/6/6E/7, MIMO-virrat, kaistanleveys, SNR
- **Roaming-standardit** — 802.11k/v/r beacon-kentistä
- **ARP-skannaus** — laitteiden IP, MAC, hostname ja valmistaja

### 🔒 Tietoturva
- **Evil Twin -tunnistus** — OUI-vertailu + tietoturvatason lasku + PMF-ristikäyttö (3 luottamustasoa)
- **Deauth-myrskytunnistus** — liukuva 10 s ikkuna, broadcast-hälytys, reason code -sormenjälki (aireplay-ng, mdk3/4)
- **PMF-ristikäyttö** — MFPR=1 + salaamaton kehys = varmennettu hyökkäys
- **PMKID-keräilytunnistus** — behavioral: >3 AP / 60 s = hcxdumptool-malli (ei kryptografista parsintaa)
- **DPI** — DNS-kyselyt ja TLS SNI -nimet tämän koneen liikenteestä (IPv4 ja IPv6) sekä avoimista verkoista

### 🧠 Behavioral IDS
- **24 h baseline** per laite, 7 vrk ring buffer
- **5 anomaliasääntöä**: `TRAFFIC_SPIKE`, `NIGHT_ACTIVITY`, `ARP_SWEEP`, `DNS_EXPLOSION`, `DATA_EXFIL`
- **Automaattinen hälytys** Discord/Slack-webhookilla

### 🍯 Honeypot
- **Probe Request -ansa** (monitor-tila) — passiivinen decoy-SSID-kuuntelu
- **Valinnainen SoftAP** — Windows Hosted Network (netsh)
- **Matala vakavuus oletuksena** — kysely yleisellä nimellä, kuten "Guest", ei yksin ole hyökkäys

### 🔍 Uhkatiedustelu (Threat Intelligence)
- **AlienVault OTX** — tuntemattomien domainien automaattinen tarkistus
- **VirusTotal** — verkkotunnusten maine
- **IP-osoitteiden maine (oletuksena pois)** — arvioi julkiset osoitteet, joihin tämä kone ottaa yhteyden; muiden laitteiden liikennettä ei tarkisteta. Hälytys kertoo ohjelman ja palvelimen; suurten pilvipalvelujen rajatapaukset merkitään matalaksi riskiksi
- **Hälytyshistoria** — 90 päivää, suodatus vakavuuden mukaan ja kuittaus
- **Laitteiden nimet** — omat nimet MAC-osoitteiden tilalle hälytyksiin ja historiaan
- **Kaappauksen palautuminen** — avaa kaappauksen uudelleen lepotilan tai katkoksen jälkeen ja kertoo, milloin valvonta oli poikki
- **L1-muisticache** 24 h TTL + rate limiter + in-flight deduplication
- **Automaattinen eristys** — Malicious-löydös → RouterContainment → MAC-esto sekunnissa

### 📋 Compliance
- **PCI-DSS 4.0** — 6 sääntöä (WEP-kielto, PMF, rogue AP, WPA3-käyttöaste...)
- **ISO 27001:2022** — 4 sääntöä (kanavakuorma, signaali, EAPOL-tunnistus...)
- **HTML-raportti** — tumma teema, Pass/Fail/Warning-badget, kokonaisarvosana A–F
- **Näppäin `C`** — generoi raportin välittömästi

### 🌐 Integraatiot
| Integraatio | Toiminto |
|---|---|
| Discord / Slack | Webhook-hälytykset rich embed -muodossa |
| Unifi Network | `block-sta` REST API |
| pfSense | Alias-esto REST API |
| OPNsense | Alias-esto + reconfigure |
| Prometheus | `/metrics` endpoint |

### 🔬 Forensiikka
- **Automaattinen PCAP** — käynnistyy Evil Twin / Deauth-hyökkäys / Honeypot -tilanteissa
- **libpcap-muoto** — Wireshark avaa suoraan (Ethernet, monitor-tilassa 802.11 + radiotap)
- **MAC-suodatus** — kaappaa vain laukaisijan liikenne

---

## Näyttökuva

![Web-dashboard](docs/dashboard.png)

*Web-dashboard esimerkkitiedoilla.*

---

## Asennus

### Vaatimukset

| Komponentti | Versio |
|---|---|
| Windows | 10 build 1903+ tai Windows 11 |
| .NET SDK | 10.0+ |
| [Npcap](https://npcap.com) | 1.70+ |

> **Windows 11 24H2+**: Asetukset → Yksityisyys → Sijainti → Päälle

### 1. Kloonaa

```bash
git clone https://github.com/ManalasDungeon/WiFi_AnaLyz.git
cd WiFi_AnaLyz
```

### 2. Rakenna

```bash
dotnet build WiFi_AnaLyz.slnx -c Release
```

Testit: `dotnet test Tests/WifiAnalyzerPro.Tests.csproj`

### 3. Käynnistä (Admin-oikeudet)

```bash
# Suorita järjestelmänvalvojana (pakettien kaappaus vaatii Admin)
dotnet run --project WiFi_AnaLyz.csproj -c Release
```

tai suorita käännetty `.exe` hiiren oikealla → "Suorita järjestelmänvalvojana".

---

## Konfiguraatio

Ohjelma luo `wifi_config.json`:n automaattisesti ensimmäisellä käynnistyskerralla. Muutokset vaikuttavat **välittömästi** — ohjelmaa ei tarvitse käynnistää uudelleen.

```jsonc
{
  // Skannaus
  "MinScanIntervalSeconds": 12,
  "StaleApMinutes": 5,

  // Hälytykset
  "RssiAlertThreshold": -80,
  "RssiAlertClearThreshold": -75,
  "AlertCooldownSeconds": 60,

  // Discord / Slack
  "DiscordWebhookUrl": "https://discord.com/api/webhooks/...",
  "SlackWebhookUrl": "https://hooks.slack.com/services/...",

  // Uhkatiedustelu (valinnainen)
  "EnableThreatIntel": false,
  "OtxApiKey": "",
  "AbuseIpDbApiKey": "",

  // PCAP-forensiikka (valinnainen)
  "EnableAutoCapture": false,
  "CaptureDirectory": "captures",
  "CaptureDurationSeconds": 60,

  // Honeypot (valinnainen)
  "HoneypotSsids": [],
  "EnableHoneypotSoftAp": false,

  // Reititin-esto (valinnainen)
  "UnifiControllerUrl": "",
  "UnifiUsername": "",
  "UnifiPassword": "",
  "PfSenseUrl": "",
  "OPNsenseUrl": ""
}
```

### Kieli

Vaihda kieli dashboardin yläpalkin **English / Suomi** -painikkeesta tai aseta `"Language"`-arvoksi `"fi"` tai `"en"`. Historiassa jo olevat hälytykset säilyvät sillä kielellä, jolla ne syntyivät. Konsolinäkymä, lokit ja compliance-raportti ovat vain suomeksi.

Tekstit ovat tiedostoissa `Resources/Strings.resx` (suomi) ja `Resources/Strings.en.resx` (englanti). Uusi kieli lisätään tekemällä `Strings.<koodi>.resx` ja lisäämällä koodi `L.cs`-tiedoston `Supported`-listaan. Testit tarkistavat, että kaikissa kielissä on samat tekstit.

### Avaimet ja salasanat

Kirjoita API-avain tai salasana tiedostoon tavallisena tekstinä. Ohjelma salaa sen Windowsin DPAPI:lla, kun se lukee tiedoston, ja arvo muuttuu muotoon `"dpapi:..."`. Salauksen voi purkaa vain sama Windows-käyttäjä samalla koneella.

```bash
# Salaa tiedosto käynnistämättä ohjelmaa
WiFi_AnaLyz.exe --protect-config polku\wifi_config.json
```

Ohjelma rajaa tiedoston käyttöoikeudet. `wifi_config.json` ei kuulu versionhallintaan.

### Ajo Windows-palveluna

Palvelu käynnistyy Windowsin mukana ja toimii, vaikka kukaan ei ole kirjautunut. Aja järjestelmänvalvojan PowerShellissä ohjelman lähdekansiossa:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install-service.ps1
```

Skripti asentaa ohjelman kansioon `C:\Program Files\WifiAnalyzerPro`, johon vain järjestelmänvalvojat voivat kirjoittaa, ja kopioi nykyiset asetuksesi sinne. Hälytyshistoria ja laitteiden nimet eivät siirry. Avaa dashboard samassa kansiossa komennolla `WiFi_AnaLyz.exe --open-dashboard`.

- **Päivitys:** aja sama skripti uudelleen. Palvelun asetukset säilyvät.
- **Poisto:** `scripts\uninstall-service.ps1`. Lisää `-RemoveFiles`, jos haluat poistaa myös asetukset ja historian.
- **Virheet:** Windows käynnistää palvelun uudelleen, jos se kaatuu. Lokit ovat kansiossa `logs`.

### Automaattinen esto

Oletuksena ohjelma vain suosittelee estoja (`"EnforcementMode": 1`). Kun arvo on `2` ja reititin on määritetty, ohjelma estää laitteita itse. MAC-osoitteen voi väärentää, joten hyökkääjä voisi yrittää saada ohjelman estämään viattoman laitteen. Siksi:

- Havainnoista, jotka yksi väärennetty paketti voi aiheuttaa (ARP, DHCP, Evil Twin), tehdään vain suositus.
- Estoja tehdään enintään `MaxBlocksPerHour` (5) tunnissa.
- Esto päättyy `BlockDurationMinutes` (60) minuutin kuluttua; 0 = ei koskaan. Ohjelman on oltava käynnissä, jotta esto purkautuu.
- Eston voi perua dashboardissa. Ohjelma ei tee samaa estoa uudelleen 24 tuntiin.

Lisää laitteet, joita ei saa koskaan estää, `"ProtectedMacs"`-listaan. Käytä reitittimelle `https://`-osoitetta ja aseta `RouterCertSha256`, jos varmenne on itse allekirjoitettu. OPNsenseen on luotava alias `wifi_blacklist` etukäteen.

Kokeile estoa ennen kuin otat sen käyttöön. `--diagnose` tarkistaa yhteyden ja tunnukset, ja `--test-block` katkaisee yhden laitteen yhteyden 30 sekunniksi ja palauttaa sen:

```bash
WiFi_AnaLyz.exe --test-block AA:BB:CC:DD:EE:FF
```

Tuettuja ovat Unifi (UniFi OS -laitteet ja erillinen ohjain), pfSense ja OPNsense. Operaattorien reitittimissä ei ole tarvittavaa rajapintaa.

### Monitor-tila

Windows antaa ohjelmalle oletuksena vain tämän koneen oman liikenteen. Deauth-, EAPOL- ja honeypot-kortit tarvitsevat monitor-tilan. Tarkista ensin, onnistuuko se koneellasi:

```bash
WiFi_AnaLyz.exe --diagnose
```

1. Asenna Npcap valinnalla *Support raw 802.11 traffic (and monitor mode)*.
2. Aseta `"EnableMonitorMode": true` ja käynnistä ohjelma uudelleen.

Monitor-tilassa oleva sovitin ei voi olla samalla verkossa. Käytä mieluiten toista, monitor-tilaa tukevaa USB-sovitinta: ohjelma valitsee ensisijaisesti sovittimen, jolla ei olla verkossa. Voit myös nimetä sen (`"MonitorAdapter": "Wi-Fi 2"`). Tämän koneen omaa liikennettä (DNS, ARP, uhkatiedustelu) ei silloin analysoida, ellei `EnableHostSensor` tai `EnableNetworkSensor` ole päällä.

Sovitin kuulee yhtä kanavaa kerrallaan. Oletuksena se on oman verkkosi kanava, ja sen voi vaihtaa asetuksella `MonitorChannel`. Jos monitor-tila ei käynnisty, kortit kertovat syyn.

### OUI-tietokanta (valinnainen)

Lataa valmistajatietokanta tarkempaa laitetunnistusta varten:

```bash
# Lataa IEEE:n OUI-tietokanta
curl -o oui.csv "https://maclookup.app/downloads/csv-database/get-db"
```

### Oma blacklist

Luo `blacklist.txt` samaan hakemistoon:

```
# Yksi domain per rivi: domain [TAB vakavuus 1-3 [TAB syy]]
evil-domain.com    3    Yrityksen C2-infrastruktuuri
tracker.internal   1    Sisäinen seuranta
```

---

## Näppäinkomennot

| Näppäin | Toiminto |
|---|---|
| `S` | Pakota välitön skannaus |
| `R` | Nollaa liikennelaskurit |
| `E` | Vie raportit (JSON/CSV/HTML) |
| `C` | Generoi compliance-raportti (PCI-DSS / ISO 27001) |
| `D` | ARP-skannaus — näyttää IP, MAC, hostname, valmistaja |
| `A` | Hälytyshistorianäkymä |
| `X` | 2.4 GHz spektrinäkymä |
| `F` | SSID-suodatin |
| `Tab` | Vaihda lajittelutila |
| `↑` / `↓` | AP-valinta |
| `Enter` | AP-detaljinäkymä (PHY, roaming, PMF, ping, deauth...) |
| `Q` | WiFi-QR-koodi valitulle AP:lle |
| `Esc` | Sulje / peruuta |
| `Ctrl+C` | Lopeta |

---

## Web-dashboard

Ohjelma avaa dashboardin selaimeen käynnistyessään ja kirjaa selaimen sisään. Sen jälkeen myös kirjanmerkki **http://localhost:8765** toimii. Kirjaa toinen selain sisään ajamalla ohjelman kansiossa `WiFi_AnaLyz.exe --open-dashboard`, kun kyseinen selain on oletusselain.

Dashboard vastaa vain tältä koneelta. Kaikki osoitteet, myös `/metrics`, vaativat tunnuksen. Aseta Prometheusta varten oma `DashboardToken` ja lähetä se Bearer-tunnuksena (`authorization: credentials:`).

- Reaaliaikainen SSE-päivitys (~4 s)
- Top Palvelut -piirakkakaavio (DPI)
- Verkkoaktiivisuus-aikajana (60 s)
- Deauth-aikajana
- Evil Twin, Honeypot, EAPOL, PCAP ja RouterBlock -paneelit

---

## Tietoturvaominaisuuksien aktivointi

### Uhkatiedustelu (OTX + AbuseIPDB)

1. Rekisteröidy [AlienVault OTX](https://otx.alienvault.com) (ilmainen)
2. Rekisteröidy [AbuseIPDB](https://www.abuseipdb.com) (ilmainen, 1 000 kyselyä/vrk)
3. Lisää avaimet `wifi_config.json`:iin:

```jsonc
"EnableThreatIntel": true,
"OtxApiKey": "oma-otx-avain",
"AbuseIpDbApiKey": "oma-abuseipdb-avain"
```

#### IP-osoitteiden maine (oletuksena pois)

```jsonc
"EnableThreatIntel": true,
"EnableIpReputation": true,
"AbuseIpDbApiKey": "oma-abuseipdb-avain"
```

Kun asetus on päällä, julkiset IP-osoitteet, joihin tämä kone ottaa yhteyden, lähetetään AbuseIPDB:lle ja
OTX:lle, tai VirusTotalille jos kumpaakaan avainta ei ole. Epäilyttävät osoitteet lähetetään lisäksi
RIPEstatille ja IPinfolle verkon omistajan ja maan selvittämiseksi. Yksityisiä osoitteita tai muiden
laitteiden liikennettä ei lähetetä. AbuseIPDB on suositeltava: pelkällä VirusTotalilla ehditään tarkistaa
vain kaksi osoitetta minuutissa. VirusTotalin ilmaista rajapintaa ei saa käyttää kaupallisesti.

### Reititin-esto (Unifi)

```jsonc
"UnifiControllerUrl": "https://192.168.1.1:8443",
"UnifiUsername": "admin",
"UnifiPassword": "salasana",
"UnifiSite": "default"
```

### Automaattinen PCAP-forensiikka

```jsonc
"EnableAutoCapture": true,
"CaptureDirectory": "captures",
"CaptureDurationSeconds": 60
```

Tiedostot avautuvat suoraan Wiresharkissa.

---

## Arkkitehtuuri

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
Program.cs (konsoli, näppäimet, pääsilmukka)
```

---

## NuGet-riippuvuudet

| Paketti | Käyttötarkoitus |
|---|---|
| `ManagedNativeWifi` 2.x | Windows WLAN API |
| `SharpPcap` 6.x | Npcap-pakettikaappaus |

Kaikki muu on .NET:n vakiokirjastoa — ei ylimääräisiä riippuvuuksia.

---

## Tiedostorakenne

```
WifiAnalyzerPro/
├── AccessPointTracker.cs    Tukiasemat, roaming, Evil Twin -vertailu, pisteytys
├── AlertSeverity.cs         Vakavuudet ja historiaan tallennettavat tyypit
├── AlertManager.cs          Hälytykset, cooldown, webhook
├── BehaviorProfiler.cs      Behavioral IDS, 24h baseline
├── BlockEnforcer.cs         Observe / Recommend / Enforce, suojatut laitteet
├── CaptureService.cs        Npcap-sovittimen valinta ja kehysten jakelu
├── ChannelAnalyzer.cs       Häiriöpisteytys, kaistatunnistus
├── ChannelLoadTracker.cs    BSS Load IE 11 -seuranta
├── ComplianceChecker.cs     PCI-DSS 4.0 + ISO 27001 -tarkistukset
├── ConnectionOwner.cs       Yhteyden avannut ohjelma (Windowsin taulut)
├── ConnectionWatcher.cs     Mitkä omat yhteydet saa tarkistaa
├── CsvHelper.cs             RFC-4180 CSV-paketointi
├── DeauthTracker.cs         Deauth-myrsky + PMF-ristikäyttö
├── DeviceScanner.cs         ARP-skannaus + mDNS
├── DpiAnalyzer.cs           35 palvelua + blacklist 35+ merkintää
├── EapolTracker.cs          PMKID-keräilymalli (behavioral)
├── EngineServices.cs        Moottorin osien yhteiset palvelut
├── FrameCapabilityParser.cs HT/VHT/HE/EHT IE-parsinta
├── HiddenNodeTracker.cs     RTS/CTS + DNS/TLS SNI kaappaus
├── ILogger.cs               Lokiabstraktio (FileLogger/DebugLogger)
├── LongTermExporter.cs      Append-only CSV pitkäaikaiseen seurantaan
├── LoopGuard.cs             Pitää pääsilmukan käynnissä virheistä huolimatta
├── Models.cs                Kaikki datatyypit
├── OuiDatabase.cs           MAC-valmistajatietokanta
├── PassiveChannelScanner.cs Npcap 802.11-kehysparsinta
├── PcapRecorder.cs          libpcap-forensiikkanauhoitus
├── PeriodicTasks.cs         Suositukset, ajastetut raportit, siivous
├── Program.cs               Pääsilmukka, konsoli, näppäimet
├── ReportExporter.cs        HTML/CSS/JS/CSV/Prometheus/Compliance
├── RouterContainment.cs     Unifi/pfSense/OPNsense REST API
├── SecurityAlertDispatcher.cs Discord/Slack/Generic webhook
├── ServerNames.cs           IP → palvelimen nimi DNS-vastauksista ja TLS:stä
├── ServiceBudget.cs         Palvelukohtaiset API-rajat
├── SignalChartRenderer.cs   ASCII-kaaviot (spektri, ping, rytmi)
├── SignalStats.cs           Ring buffer + Welford + EMA
├── SpeedMonitor.cs          Ping reitittimeen, viimeisin nopeusmittaus
├── SpeedTester.cs           Usean latauksen nopeusmittaus pyynnöstä
├── ThreatDetectionHub.cs    Sensorit → tunnistimet → hälytykset
├── ThreatIntelClient.cs     OTX, AbuseIPDB, VirusTotal, IPinfo, RIPEstat + välimuisti
├── ThreatSummary.cs         Hyökkäystaso ja Evil Twin -paneelin tiedot
├── WebDashboard.cs          HTTP/SSE-palvelin, DashboardData
├── WifiAnalyzerEngine.cs    Kokoaa osat yhteen käyttöliittymille
├── WifiConfig.cs            Konfiguraatio + validointi + hot-reload
├── WifiConfigWatcher.cs     FileSystemWatcher, debounce
├── WifiHoneypot.cs          Probe Request -ansa + SoftAP
├── WifiQrCode.cs            QR-koodi (Reed-Solomon, ei riippuvuuksia)
└── WlanScanController.cs    WLAN-skannausten ajoitus ja tila
```

---

## Lailliset huomiot

- **Passiivinen kaappaus** on laillista omissa verkoissa ja verkoissa joihin sinulla on lupa.
- **Honeypot SoftAP** — käytä vain hallituissa ympäristöissä.
- **RouterContainment** — toimii vain omistamassasi infrastruktuurissa.
- Deauth-hyökkäysten *tunnistaminen* on laillista. Niiden *lähettäminen* on laitonta lähes kaikissa maissa.

---

## Lisenssi

MIT — katso [LICENSE](LICENSE)

---

*C# · .NET 10 · SharpPcap · ManagedNativeWifi · SQLite*
