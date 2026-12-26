using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;

namespace WifiAnalyzerPro
{
    // ── Torjuntatila-enum ─────────────────────────────────────────────
    public enum EnforcementMode
    {
        /// <summary>Vain lokitus. Ei automaattisia toimenpiteitä.</summary>
        Observe   = 0,
        /// <summary>Lokitus + webhook-ilmoitukset. Ei automaattista estoa.</summary>
        Recommend = 1,
        /// <summary>Lokitus + ilmoitukset + automaattinen MAC-esto.</summary>
        Enforce   = 2,
    }

    public class WifiConfig
    {
        // ── Skannaus ──────────────────────────────────────────────
        public int  MinScanIntervalSeconds       { get; set; } = 12;
        public int  BssStaleThresholdSeconds     { get; set; } = 25;
        public int  ScanTimeoutSeconds           { get; set; } = 6;
        public int  StaleApMinutes               { get; set; } = 5;
        public int  MinApCountBeforeForceScan    { get; set; } = 2;
        public int  ScanRetryAfterFailureSeconds { get; set; } = 5;

        // ── Konsoli ───────────────────────────────────────────────
        public int  MaxConsoleRows               { get; set; } = 15;
        public int  FullRefreshMs                { get; set; } = 4000;
        /// <summary>"green" | "cyan" | "white" — konsolinäkymän teemaväri</summary>
        public string ThemeColor                 { get; set; } = "green";

        // ── Tallennus ─────────────────────────────────────────────
        public string SaveDirectory              { get; set; } = ".";
        public int    SaveIntervalSeconds        { get; set; } = 10;
        public int    JsonRetentionHours         { get; set; } = 24;
        public int    MaxHistoryPoints           { get; set; } = 120;

        // ── Hälytykset ────────────────────────────────────────────
        public int    RssiAlertThreshold         { get; set; } = -80;
        public bool   AlertOnNewAp               { get; set; } = true;
        public string AlertLogPath               { get; set; } = "alerts.log";
        public List<string> SuppressedAlertTypes { get; set; } = new List<string>();
        public int    AlertCooldownSeconds       { get; set; } = 60;
        /// <summary>Hystereesin nollauspiste — oltava suurempi kuin RssiAlertThreshold.</summary>
        public int    RssiAlertClearThreshold    { get; set; } = -75;
        /// <summary>Webhook-URL johon lähetetään POST JSON-hälytyksiä. Tyhjä = pois käytöstä.</summary>
        public string AlertWebhookUrl            { get; set; } = "";

        // ── Pisteytys ─────────────────────────────────────────────
        public double CoChannelPenaltyWeight     { get; set; } = 6.0;
        public double AdjacentPenaltyWeight      { get; set; } = 3.0;

        // ── Pitkäaikaisdata ───────────────────────────────────────
        public bool   EnableLongTermExport       { get; set; } = true;

        // ── Nopeusmittaus ─────────────────────────────────────────
        /// <summary>Dashboardin ja hälytysten kieli: "fi" tai "en".</summary>
        public string Language                   { get; set; } = L.Default;
        public string SpeedTestUrl               { get; set; } = "http://speedtest.tele2.net/100MB.zip";

        // ── Web-dashboard ─────────────────────────────────────────
        /// <summary>HTTP-portti paikalliselle dashboardille. 0 = pois käytöstä.</summary>
        public int    WebDashboardPort           { get; set; } = 8765;

        // ── Prometheus ────────────────────────────────────────────
        public bool   EnablePrometheusExport     { get; set; } = false;

        // ── Wi-Fi 6E / 7 ─────────────────────────────────────────
        public bool   Enable6GhzSupport          { get; set; } = true;
        /// <summary>Älä hälyytä Evil Twiniä MAC-randomisaatiota käyttävistä laitteista.</summary>
        public bool   MacRandomizationFilter     { get; set; } = true;

        // ── Ulkoiset hälytykset (Discord / Slack / Generic) ─────────
        /// <summary>Discord webhook URL. Tyhjä = pois käytöstä.</summary>
        public string DiscordWebhookUrl               { get; set; } = "";
        /// <summary>Slack Incoming Webhook URL. Tyhjä = pois käytöstä.</summary>
        public string SlackWebhookUrl                 { get; set; } = "";
        /// <summary>Blacklist-vakavuustaso josta ulkoinen hälytys lähetetään (1–3).</summary>
        public int    BlacklistAlertSeverityThreshold { get; set; } = 3;
        /// <summary>Cooldown-aika ennen saman domainin uutta ulkoista hälytystä (minuuttia).</summary>
        public int    SecurityAlertCooldownMinutes    { get; set; } = 5;

        // ── Automaattinen PCAP-nauhoitus (Forensiikka) ──────────────
        /// <summary>Käynnistääkö vakava turvapoikkeama (Evil Twin/Blacklist 3) automaattisen PCAP-nauhoituksen.</summary>
        public bool   EnableAutoCapture               { get; set; } = false;
        /// <summary>Hakemisto johon PCAP-tiedostot tallennetaan.</summary>
        public string CaptureDirectory                { get; set; } = ".";
        /// <summary>Nauhoituksen kesto sekunteina.</summary>
        public int    CaptureDurationSeconds          { get; set; } = 60;
        /// <summary>PCAP-tiedoston maksimikoko tavuina (oletus 50 Mt).</summary>
        public long   CaptureMaxFileSizeBytes         { get; set; } = 52_428_800;
        /// <summary>Samanaikaisten PCAP-nauhoitusten enimmäismäärä.</summary>
        public int    MaxConcurrentCaptures           { get; set; } = 3;

        // ── Honeypot ──────────────────────────────────────────────
        /// <summary>Decoy-SSID:t joihin yhdistämistä seurataan. Tyhjä = käytetään oletuksia.</summary>
        public List<string> HoneypotSsids             { get; set; } = new List<string>();
        /// <summary>Käynnistääkö ohjelman käynnistys aktiivisen SoftAP-haamutukiaseman.</summary>
        public bool   EnableHoneypotSoftAp            { get; set; } = false;
        /// <summary>Aktiivisen SoftAP:n SSID. Tyhjä = käytetään ensimmäistä HoneypotSsids-listalta.</summary>
        public string HoneypotSoftApSsid              { get; set; } = "";

        // ── Reitittimen automaattinen MAC-esto ───────────────────
        // Unifi Network Application
        public string UnifiControllerUrl  { get; set; } = "";
        public string UnifiUsername       { get; set; } = "";
        public string UnifiPassword       { get; set; } = "";
        public string UnifiSite           { get; set; } = "default";
        // pfSense REST API
        public string PfSenseUrl          { get; set; } = "";
        public string PfSenseApiKey       { get; set; } = "";
        public string PfSenseUsername     { get; set; } = "admin";
        public string PfSensePassword     { get; set; } = "";
        public string PfSenseMacAlias     { get; set; } = "wifi_blacklist";
        // OPNsense REST API
        public string OPNsenseUrl         { get; set; } = "";
        public string OPNsenseKey         { get; set; } = "";
        public string OPNsenseSecret      { get; set; } = "";
        public string OPNsenseMacAlias    { get; set; } = "wifi_blacklist";
        /// <summary>
        /// Reitittimen varmenteen SHA-256-sormenjälki (heksana). Itse allekirjoitettu varmenne
        /// hyväksytään vain, jos sormenjälki täsmää. Oikea arvo kirjataan lokiin, kun yhteys hylätään.
        /// </summary>
        public string RouterCertSha256    { get; set; } = "";
        /// <summary>MAC-osoitteet, joita ei koskaan estetä automaattisesti.</summary>
        public List<string> ProtectedMacs { get; set; } = new List<string>();

        // ── Ulkoinen uhkatiedustelu (Threat Intelligence) ────────
        /// <summary>AlienVault OTX API-avain. Tyhjä = pois käytöstä.</summary>
        public string OtxApiKey                    { get; set; } = "";
        /// <summary>AbuseIPDB API-avain. Tyhjä = pois käytöstä.</summary>
        public string AbuseIpDbApiKey              { get; set; } = "";
        /// <summary>IPinfo.io API-avain. Vapaa taso: 50 000 kyselyä/kk. https://ipinfo.io/signup</summary>
        public string IpInfoApiKey                 { get; set; } = "";
        /// <summary>VirusTotal API-avain. Vapaa taso: 500/vrk. https://www.virustotal.com/gui/join-us</summary>
        public string VirusTotalApiKey             { get; set; } = "";
        /// <summary>Kuinka monta VirusTotal-positiivista ennen Malicious-tason merkitsemistä.</summary>
        public int    VirusTotalThreshold          { get; set; } = 3;
        /// <summary>Traceroute epäilyttäville IP-osoitteille. Vaatii Admin-oikeudet (ICMP).</summary>
        public bool   EnableTraceroute             { get; set; } = false;
        /// <summary>Tracerouten maksimihyppymäärä.</summary>
        public int    TracerouteMaxHops            { get; set; } = 15;
        /// <summary>Uhkatiedustelun muisticachen TTL tunteina.</summary>
        public int    ThreatIntelCacheTtlHours     { get; set; } = 24;
        /// <summary>Maksimi API-kutsua tunnissa (free tier -rajoitukset).</summary>
        public int    ThreatIntelMaxRequestsPerHour { get; set; } = 100;
        /// <summary>Käynnistää uhkatiedustelun. Vaatii vähintään yhden API-avaimen.</summary>
        public bool   EnableThreatIntel            { get; set; } = false;
        /// <summary>
        /// Tarkistaa myös julkiset IP-osoitteet, joihin tämä kone ottaa yhteyden. Osoitteet
        /// lähetetään AbuseIPDB:lle ja OTX:lle, tai VirusTotalille jos kumpaakaan avainta ei ole.
        /// Epäilyttävät lähetetään lisäksi RIPEstatille ja IPinfolle. Vaatii EnableThreatIntel = true.
        /// </summary>
        public bool   EnableIpReputation           { get; set; } = false;

        // ── Sähköpostihälytykset (SMTP) ──────────────────────────
        /// <summary>SMTP-palvelimen osoite. Tyhjä = pois käytöstä.</summary>
        public string SmtpHost                     { get; set; } = "";
        /// <summary>SMTP-portti (587 = STARTTLS, 465 = SSL, 25 = plain).</summary>
        public int    SmtpPort                     { get; set; } = 587;
        /// <summary>SMTP-käyttäjätunnus (tyypillisesti sähköpostiosoite).</summary>
        public string SmtpUser                     { get; set; } = "";
        /// <summary>SMTP-salasana tai sovellussalasana.</summary>
        public string SmtpPassword                 { get; set; } = "";
        /// <summary>Lähettäjän sähköpostiosoite.</summary>
        public string SmtpFrom                     { get; set; } = "wifianalyzer@localhost";
        /// <summary>Vastaanottajan sähköpostiosoite. Pilkulla erotettu lista.</summary>
        public string SmtpTo                       { get; set; } = "";
        /// <summary>Minimivakavuus sähköpostihälytykseen (1–3).</summary>
        public int    SmtpAlertSeverityThreshold   { get; set; } = 3;
        /// <summary>Käytä SSL/TLS-yhteyttä.</summary>
        public bool   SmtpUseSsl                   { get; set; } = true;

        // ── PCAP-hakemiston hallinta ──────────────────────────────
        /// <summary>Hakemiston maksimikoko megatavuina ennen vanhojen tiedostojen poistoa. 0 = ei rajaa.</summary>
        public int    CaptureMaxDirectorySizeMb     { get; set; } = 500;
        /// <summary>Vanhentuneiden PCAP-tiedostojen säilytysaika päivinä. 0 = ei ikärajaa.</summary>
        public int    CaptureRetentionDays          { get; set; } = 30;

        // ── Automaattinen compliance-raportti ────────────────────
        /// <summary>Viikonpäivä automaattiselle compliance-raportille (0=Sun, 1=Mon...). -1 = pois käytöstä.</summary>
        public int    ComplianceScheduleDay         { get; set; } = -1;
        /// <summary>Tunti (0–23) jolloin automaattinen compliance-raportti generoidaan.</summary>
        public int    ComplianceScheduleHour        { get; set; } = 8;


        // ── Sensoritilat ──────────────────────────────────────────────
        /// <summary>Aktivoi Radio/WIDS-sensori (PassiveChannelScanner, Npcap WLAN).</summary>
        public bool   EnableRadioSensor          { get; set; } = true;
        /// <summary>
        /// Avaa WLAN-sovittimen monitor-tilassa. Vain silloin 802.11-hallintakehykset
        /// (beacon, probe, deauth, EAPOL) näkyvät. Vaatii tukevan sovittimen ja Npcapin
        /// "raw 802.11" -asetuksen. Sovittimen oma Wi-Fi-yhteys katkeaa.
        /// </summary>
        public bool   EnableMonitorMode          { get; set; } = false;
        /// <summary>Monitor-tilan sovitin, esim. "Wi-Fi 2". Tyhjä = ensisijaisesti sovitin, jolla ei olla verkossa.</summary>
        public string MonitorAdapter             { get; set; } = "";
        /// <summary>Monitor-tilassa kuunneltava kanava. 0 = oman verkon kanava.</summary>
        public int    MonitorChannel             { get; set; } = 0;
        /// <summary>Aktivoi Host-sensori (Pktmon + ETW DNS, tämän koneen liikenne).</summary>
        public bool   EnableHostSensor           { get; set; } = false;
        /// <summary>Aktivoi Verkkosensori (Npcap Ethernet/SPAN).</summary>
        public bool   EnableNetworkSensor        { get; set; } = false;
        /// <summary>
        /// Ethernet-adapterin nimi Verkkosensorille.
        /// Tyhjä = ensimmäinen Ethernet-adapteri automaattisesti.
        /// Esimerkki: "Intel(R) Ethernet" tai "Realtek PCIe GbE"
        /// </summary>
        public string NetworkSensorInterface     { get; set; } = "";
        /// <summary>Gateway-IP (käytetään Rogue DHCP + ARP-myrkytystunnistukseen).</summary>
        public string KnownGatewayIp             { get; set; } = "";


        // ── Torjuntatilat ─────────────────────────────────────────────
        /// <summary>
        /// Observe  = Vain lokitus, ei automaattista toimintaa.
        /// Recommend = Lokitus + webhook-ilmoitukset, ei estoja.
        /// Enforce  = Lokitus + ilmoitukset + automaattinen MAC-esto RouterContainment:n kautta.
        /// </summary>
        public EnforcementMode EnforcementMode      { get; set; } = EnforcementMode.Recommend;
        /// <summary>Automaattisia estoja enintään tunnissa. Raja suojaa siltä, että hyökkääjä teettää estoja.</summary>
        public int  MaxBlocksPerHour                { get; set; } = 5;
        /// <summary>Automaattisen eston kesto minuutteina. 0 = esto ei vanhene.</summary>
        public int  BlockDurationMinutes            { get; set; } = 60;

        // ── Dashboard-autentikointi ───────────────────────────────────
        /// <summary>
        /// Dashboardin kirjautumistunnus. Tyhjän tilalle ohjelma luo satunnaisen, koska ilman sitä mikä
        /// tahansa koneen ohjelma voisi muuttaa asetuksia. Selain saa tunnuksen, kun ohjelma avaa sivun.
        /// </summary>
        public string DashboardToken               { get; set; } = "";

        // ── Salaisuuksien tallennus ───────────────────────────────────
        /// <summary>
        /// Kuka voi purkaa tiedostoon salatut avaimet ja salasanat.
        /// 0 = vain nykyinen Windows-käyttäjä, 1 = kaikki tämän koneen käyttäjät (palvelukäyttö).
        /// </summary>
        public SecretScope SecretScope             { get; set; } = SecretScope.CurrentUser;

        /// <summary>Salatut arvot, joita tämä käyttäjä ei voinut purkaa.</summary>
        [System.Text.Json.Serialization.JsonIgnore]
        public Dictionary<string, string> UnreadableSecrets { get; } = new();

        // ── Kanavasuositus ────────────────────────────────────────
        /// <summary>Häiriöpisteraja jonka ylittyessä kanavasuositus lähetetään.</summary>
        public double ChannelRecommendationThreshold { get; set; } = 15.0;
        /// <summary>Lähetä kanavasuositus myös webhookilla.</summary>
        public bool   ChannelRecommendationWebhook  { get; set; } = true;

        // ── Captive portal -tunnistus ─────────────────────────────
        /// <summary>Tunnista captive portal -verkot (DNS-kaappaus). true = aktiivinen.</summary>
        public bool   DetectCaptivePortal           { get; set; } = true;
        /// <summary>Kuinka monta % DNS-kyselyistä samaan IP:hen ennen tunnistusta.</summary>
        public int    CaptivePortalDnsThresholdPct  { get; set; } = 80;
    }

    public enum ScanOutcome { None, Running, Ok, Cancelled, Error }

    public static class WifiConfigLoader
    {
        private const string DefaultPath = "wifi_config.json";

        private static readonly JsonSerializerOptions JsonRead  =
            new()
            {
                PropertyNameCaseInsensitive = true,
                AllowTrailingCommas         = true,
                ReadCommentHandling         = JsonCommentHandling.Skip
            };
        private static readonly JsonSerializerOptions JsonWrite =
            new()
            {
                WriteIndented = true,
                // Paikallinen tiedosto: "+" ja ä kirjoitetaan sellaisenaan eikä \u-koodeina
                Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
            };

        /// <summary>
        /// Salaa tiedostosta löytyvät selväkieliset salaisuudet. Virhe ei estä käynnistystä,
        /// mutta se kirjataan, jotta selväkieliseksi jäänyt avain ei jää huomaamatta.
        /// </summary>
        public static void ProtectSecrets(string path, SecretScope scope)
        {
            try
            {
                var names = SecretProtector.ProtectFile(path, scope);
                if (names.Count > 0)
                    AppLogger.Log($"[Config] Salattiin tiedostoon {path}: {string.Join(", ", names)}");
            }
            catch (Exception ex)
            {
                AppLogger.Log($"[Config] VAROITUS: salaisuudet jäivät selväkielisiksi ({path}): {ex.Message}");
            }
        }

        /// <summary>
        /// Viimeisimmän Load-kutsun virhe, tai null jos lataus onnistui.
        /// Käynnistys näyttää tämän käyttäjälle: aiemmin rikkinäinen tiedosto
        /// korvautui oletusasetuksilla huomaamatta.
        /// </summary>
        public static string LastError { get; private set; }

        public static WifiConfig Load(string path = DefaultPath)
        {
            LastError = null;
            if (!File.Exists(path)) { var d = new WifiConfig(); Save(d, path); return d; }
            if (TryLoad(path, out var cfg, out var error)) return cfg;
            LastError = error;
            AppLogger.Log($"[Config] Lataus epäonnistui, käytetään oletuksia: {error}");
            return new WifiConfig();
        }

        /// <summary>Lataa asetukset. Palauttaa false eikä koskaan oletuksia, jos tiedosto on viallinen.</summary>
        public static bool TryLoad(string path, out WifiConfig cfg, out string error, bool protect = true)
        {
            cfg = null; error = null;
            try
            {
                cfg = JsonSerializer.Deserialize<WifiConfig>(
                    File.ReadAllText(path, System.Text.Encoding.UTF8), JsonRead);
                if (cfg == null) { error = $"{path}: {L.T("config_empty")}"; return false; }

                SecretProtector.UnprotectAll(cfg);
                if (cfg.UnreadableSecrets.Count > 0)
                    AppLogger.Log($"[Config] Ei voitu purkaa (toinen Windows-tili tai kone?): " +
                                  string.Join(", ", cfg.UnreadableSecrets.Keys));
                if (protect)
                {
                    ProtectSecrets(path, cfg.SecretScope);
                    PrivateFile.Restrict(path);
                }
                return true;
            }
            catch (JsonException ex)
            {
                error = $"{path}: {L.F("config_json_error", (ex.LineNumber ?? 0) + 1)}";
            }
            catch (Exception ex) { error = $"{path}: {ex.Message}"; }
            return false;
        }

        /// <summary>Asetukset JSON-muodossa niin, että salaisuudet ovat salattuina.</summary>
        private static string SerializeProtected(WifiConfig cfg)
        {
            var node = JsonSerializer.SerializeToNode(cfg, JsonWrite).AsObject();
            foreach (string name in SecretProtector.SecretNames)
            {
                string value = (string)SecretProtector.Property(name).GetValue(cfg);
                // Tyhjä arvo, jota ei aiemmin voitu purkaa, säilyy tiedostossa ennallaan
                if (string.IsNullOrEmpty(value) && cfg.UnreadableSecrets.TryGetValue(name, out var original))
                    node[name] = original;
                else
                    node[name] = SecretProtector.Protect(value, cfg.SecretScope);
            }
            return node.ToJsonString(JsonWrite);
        }

        public static void Save(WifiConfig cfg, string path = DefaultPath)
        {
            // Kirjoitus väliaikaistiedoston kautta: katkennut kirjoitus ei riko asetuksia.
            string tmp = path + ".tmp";
            try
            {
                File.WriteAllText(tmp, SerializeProtected(cfg), System.Text.Encoding.UTF8);
                PrivateFile.Restrict(tmp, path);
                File.Move(tmp, path, overwrite: true);
            }
            catch (Exception ex) { AppLogger.Log($"[Config] Tallennus: {ex.Message}"); }
        }

        /// <summary>
        /// Luo dashboardille satunnaisen tunnuksen, jos sitä ei ole tai sitä ei voi purkaa.
        /// Jos tallennus ei onnistu, tunnus on voimassa tämän ajon.
        /// </summary>
        public static void EnsureDashboardToken(WifiConfig cfg, bool save = true, string path = DefaultPath)
        {
            if (!string.IsNullOrEmpty(cfg.DashboardToken)) return;
            cfg.DashboardToken = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
            cfg.UnreadableSecrets.Remove(nameof(WifiConfig.DashboardToken));
            if (!save) return;
            try
            {
                SecretProtector.SetInFile(path, nameof(WifiConfig.DashboardToken), cfg.DashboardToken, cfg.SecretScope);
                AppLogger.Log("[Config] Dashboardille luotiin kirjautumistunnus");
            }
            catch (Exception ex) { AppLogger.Log($"[Config] Dashboardin tunnusta ei voitu tallentaa: {ex.Message}"); }
        }

        public static List<string> Validate(WifiConfig cfg)
        {
            var w = new List<string>();
            if (!L.IsSupported(cfg.Language))
                w.Add(L.F("warn_language", cfg.Language));
            if (new[] { cfg.UnifiControllerUrl, cfg.PfSenseUrl, cfg.OPNsenseUrl }
                .Any(u => u != null && u.TrimStart().StartsWith("http://", StringComparison.OrdinalIgnoreCase)))
                w.Add(L.T("warn_router_http"));
            if (cfg.MinScanIntervalSeconds < 5)
                w.Add(L.F("warn_scan_interval", cfg.MinScanIntervalSeconds));
            if (cfg.EnableIpReputation && !cfg.EnableThreatIntel)
                w.Add(L.T("warn_iprep_needs_ti"));
            else if (cfg.EnableIpReputation && string.IsNullOrEmpty(cfg.AbuseIpDbApiKey) &&
                     string.IsNullOrEmpty(cfg.OtxApiKey) && string.IsNullOrEmpty(cfg.VirusTotalApiKey))
                w.Add(L.T("warn_iprep_needs_key"));
            if (cfg.SaveIntervalSeconds < 5)
                w.Add(L.F("warn_save_interval", cfg.SaveIntervalSeconds));
            if (cfg.JsonRetentionHours < 1)
                w.Add(L.F("warn_json_retention", cfg.JsonRetentionHours));
            if (cfg.RssiAlertThreshold > -50)
                w.Add(L.F("warn_rssi_high", cfg.RssiAlertThreshold));
            if (cfg.RssiAlertClearThreshold <= cfg.RssiAlertThreshold)
                w.Add(L.F("warn_rssi_clear", cfg.RssiAlertClearThreshold, cfg.RssiAlertThreshold));
            if (cfg.AlertCooldownSeconds < 0)
                w.Add(L.F("warn_cooldown", cfg.AlertCooldownSeconds));
            if (!string.IsNullOrWhiteSpace(cfg.SaveDirectory) && cfg.SaveDirectory != "." &&
                !Directory.Exists(cfg.SaveDirectory))
                w.Add(L.F("warn_save_dir", cfg.SaveDirectory));
            if (cfg.MaxConsoleRows < 5 || cfg.MaxConsoleRows > 50)
                w.Add(L.F("warn_console_rows", cfg.MaxConsoleRows));
            if (cfg.ScanTimeoutSeconds < 3)
                w.Add(L.F("warn_scan_timeout", cfg.ScanTimeoutSeconds));
            if (!Uri.TryCreate(cfg.SpeedTestUrl, UriKind.Absolute, out _))
                w.Add(L.F("warn_speed_url", cfg.SpeedTestUrl));
            if (cfg.MaxHistoryPoints < 20 || cfg.MaxHistoryPoints > 1000)
                w.Add(L.F("warn_history_points", cfg.MaxHistoryPoints));
            if (!string.IsNullOrWhiteSpace(cfg.AlertWebhookUrl) &&
                !Uri.TryCreate(cfg.AlertWebhookUrl, UriKind.Absolute, out _))
                w.Add(L.T("warn_webhook_url"));
            return w;
        }
    }
}
