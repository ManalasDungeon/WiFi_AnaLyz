using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using ManagedNativeWifi;
using SharpPcap;

namespace WifiAnalyzerPro
{
    public class WifiAnalyzerEngine : IDisposable
    {
        private static readonly JsonSerializerOptions JsonRead =
            new() { PropertyNameCaseInsensitive = true };

        private WifiConfig              _cfg;
        private readonly AlertManager   _alerts;
        private readonly ChannelAnalyzer _channels;
        private readonly OuiDatabase    _oui;
        private readonly ReportExporter _exporter;
        private LongTermExporter        _lteExporter;

        // ── AP-tila ───────────────────────────────────────────────
        private readonly Dictionary<string, AccessPointSnapshot>    _aps    = new();
        private readonly object                                      _lock   = new();
        private readonly ConcurrentDictionary<string, long>         _trafficByBssid = new();
        // Baseline edellisestä analyysikierroksesta — jotta BehaviorProfilerille
        // syötetään delta eikä kumulatiivinen kokonaismäärä (#4-bugi)
        private readonly ConcurrentDictionary<string, long>         _behaviorTrafficBaseline = new(StringComparer.OrdinalIgnoreCase);

        // Threat Intel -osumajono dashboardille — koko ThreatIntelResult tallessa
        private readonly BoundedQueue<ThreatIntelResult> _tiHits = new(50);
        // ProcessDns-tapahtumat dashboardille (HostSensor + ETW)
        private readonly BoundedQueue<ProcessDnsObservation> _processDnsEvents = new(100);
        private readonly ConcurrentDictionary<string, SignalStats>  _signalStats    = new(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, BeaconInfo>   _beaconIntervals= new(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, string>       _securityByBssid= new(StringComparer.OrdinalIgnoreCase);
        // Passiivisen skannauksen kyvykkyystiedot (HT/VHT/HE, SNR, roaming) per BSSID
        private readonly ConcurrentDictionary<string, PassiveBeaconInfo> _passiveInfoByBssid =
            new(StringComparer.OrdinalIgnoreCase);
        // BSS Load Element (IE 11) -data kanavakohtaiseen häiriölaskentaan
        private readonly ChannelLoadTracker _channelLoad = new();

        // ── Uudet tietoturva- ja kapasiteettitrackerit ────────────
        private readonly DeauthTracker          _deauthTracker     = new();
        private readonly HiddenNodeTracker      _hiddenNodeTracker;
        private readonly DpiAnalyzer            _dpiAnalyzer;
        private readonly SecurityAlertDispatcher _alertDispatcher;
        private readonly PcapRecorder           _pcapRecorder;
        private readonly RouterContainment      _routerContainment;
        private readonly BehaviorProfiler       _behavior;
        private readonly ThreatIntelClient      _threatIntel;
        private readonly ConnectionWatcher      _connections = new();
        private readonly WifiHoneypot           _honeypot;
        private readonly EapolTracker           _eapolTracker = new EapolTracker();
        // ── v4.5 SensorManager ────────────────────────────────────
        private SensorManager _sensorMgr;

        // ── v4.6 Plugin-detektorit ────────────────────────────────
        private readonly DetectorManager _detectorManager = new DetectorManager();

        // ── v4.7 SQLite + PortScanner + IPv6 ─────────────────────
        private WifiDatabase  _db;
        private PortScanner   _portScanner;
        private IPv6Monitor   _ipv6Monitor;

        private readonly MeshTopologyTracker    _mesh         = new MeshTopologyTracker();
        private readonly SsidChangeTracker      _ssidTracker  = new SsidChangeTracker();

        // ── v4.4 Tietoturvamoduulit ───────────────────────────────
        private readonly BeaconingDetector    _beaconing    = new BeaconingDetector();
        private readonly ThreatCorrelator     _correlator   = new ThreatCorrelator();
        private readonly ArpPoisoningDetector _arpPoison    = new ArpPoisoningDetector();
        private readonly DnsTunnelDetector    _dnsTunnel    = new DnsTunnelDetector();

        // Rajatut hälytysjonot — BoundedQueue ylikirjoittaa vanhimman kun kapasiteetti täynnä
        private readonly BoundedQueue<ArpPoisoningAlert>   _arpAlerts        = new BoundedQueue<ArpPoisoningAlert>(50);
        private readonly BoundedQueue<JA3Result>           _ja3Results       = new BoundedQueue<JA3Result>(100);
        private readonly BoundedQueue<JA4Result>           _ja4Results       = new BoundedQueue<JA4Result>(100);
        private readonly BoundedQueue<DnsTunnelAlert>      _dnsTunnelAlerts  = new BoundedQueue<DnsTunnelAlert>(50);
        private readonly BoundedQueue<RogueDhcpAlert>      _rogueDhcpAlerts  = new BoundedQueue<RogueDhcpAlert>(30);
        private readonly BoundedQueue<CorrelatedThreatAlert> _correlatedAlerts = new BoundedQueue<CorrelatedThreatAlert>(50);
        // Audit trail ja rollback
        private BlockAuditLog _blockAudit;

        // Kanavasuositus — lähetetään enintään kerran 30 min
        private DateTime _lastChannelRecommendationAt = DateTime.MinValue;
        // Scheduled compliance — seurataan milloin viimeksi generoidaan
        private DateTime _lastComplianceReportAt = DateTime.MinValue;
        // PCAP-siivous — kerran tunnissa
        private DateTime _lastPcapCleanupAt = DateTime.MinValue;

        /// <summary>
        /// Laukaistaan kun uusi DPI-havainto (DNS/SNI) on tallennettu.
        /// Program.cs kytkee tähän webDashboard.PushDpiEvent() jotta
        /// inkrementaalinen SSE-push lähtee ilman täyttä snapshot-kierrosta.
        /// </summary>
        public event Action<TrafficObservation> DpiEventOccurred;
        /// <summary>Honeypot-havainto (Probe Request tai yhteys decoy-AP:hen).</summary>
        public event Action<HoneypotEvent>      HoneypotEventOccurred;
        /// <summary>Behavioral IDS -anomaliahälytys.</summary>
        public event Action<AnomalyAlert>       AnomalyDetected;

        // ── Evil Twin -seuranta ───────────────────────────────────
        private readonly Dictionary<string, string>                     _knownSsidByBssid = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, HashSet<string>>            _ssidToBssids     = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, (string Oui, string Security, int Channel)> _knownApDetails = new(StringComparer.OrdinalIgnoreCase);

        // ── Yhteys ────────────────────────────────────────────────
        private string ConnectedBssidSafe
        {
            get { lock (_connectedLock) return _connectedBssid; }
            set { lock (_connectedLock) _connectedBssid = value; }
        }
        private string _connectedBssid;
        private readonly object _connectedLock = new();
        private int    _prevConnectedRssi = 0;   // Roaming-seuranta: lähtöhetken RSSI

        // ── Pakettiprosessoijat (volatile array — lukitusvapaa luku, lukittu kirjoitus) ──
        private readonly object _processorLock = new();
        private volatile Action<byte[], DateTime>[] _processors =
            Array.Empty<Action<byte[], DateTime>>();

        // ── SharpPcap ─────────────────────────────────────────────
        private ICaptureDevice            _device;
        private PacketArrivalEventHandler _packetHandler;

        // ── Skannauslogiikka ──────────────────────────────────────
        private DateTime _lastActiveScanAttempt = DateTime.MinValue;
        private DateTime _lastBssRefresh        = DateTime.MinValue;
        private long     _lastScanFailureTicks  = 0;
        private DateTime LastScanFailure
        {
            get => new DateTime(Interlocked.Read(ref _lastScanFailureTicks));
            set => Interlocked.Exchange(ref _lastScanFailureTicks, value.Ticks);
        }
        private int _scanInProgress = 0;

        private readonly CancellationTokenSource _cts       = new();
        private int _stopOnce    = 0;
        private int _disposeOnce = 0;

        private volatile string _scanStatus        = "Skannaus: ei aloitettu";
        private volatile string _scanLastErrorHint = "";
        private volatile int    _scanLastOkInterfaces    = -1;
        private volatile int    _scanLastTotalInterfaces = -1;
        private long            _scanStartedTicks  = 0;
        private long            _scanFinishedTicks = 0;
        private volatile int    _scanTimeoutSec    = 6;

        private volatile int _scanOutcomeRaw = (int)ScanOutcome.None;
        private ScanOutcome ScanLastOutcome
        {
            get => (ScanOutcome)_scanOutcomeRaw;
            set => Interlocked.Exchange(ref _scanOutcomeRaw, (int)value);
        }

        private int      _dirty        = 1;
        private DateTime _lastJsonSave = DateTime.MinValue;
        private int      _trafficTick  = 0;
        private DateTime _lastLtePurge = DateTime.MinValue;

        private TimeSpan _minScanInterval;
        private TimeSpan _bssStaleThreshold;
        private TimeSpan _staleApTtl;

        private volatile string _bestChannel2G = "?";
        private volatile int   _rssiAlertThreshold;
        private volatile int   _rssiAlertClearThreshold;
        private static readonly char[] _spinnerSeq = { '|', '/', '-', '\\' };

        // Throttle: WLAN API -tietoturvakysely enintään kerran per 30 s
        private DateTime _lastSecurityRefresh  = DateTime.MinValue;
        private DateTime _lastBehaviorCheck  = DateTime.MinValue;
        private const int SecurityRefreshIntervalSec = 30;

        public bool   IsScanRunning => Interlocked.CompareExchange(ref _scanInProgress, 0, 0) == 1;
        public string BestChannel2G => _bestChannel2G;
        /// <summary>OUI-tietokanta — jaetaan DeviceScanner:ille vendor-hakua varten.</summary>
        public OuiDatabase OuiDb   => _oui;

        // ── Konstruktori ──────────────────────────────────────────

        public WifiAnalyzerEngine(WifiConfig cfg)
        {
            _cfg             = cfg;
            _alerts          = new AlertManager(cfg);
            _channels        = new ChannelAnalyzer(cfg);
            _oui             = new OuiDatabase();
            _exporter        = new ReportExporter(cfg);
            _minScanInterval   = TimeSpan.FromSeconds(cfg.MinScanIntervalSeconds);
            _bssStaleThreshold = TimeSpan.FromSeconds(cfg.BssStaleThresholdSeconds);
            _scanTimeoutSec    = cfg.ScanTimeoutSeconds;
            _staleApTtl        = TimeSpan.FromMinutes(cfg.StaleApMinutes);
            _rssiAlertThreshold      = cfg.RssiAlertThreshold;
            _rssiAlertClearThreshold = cfg.RssiAlertClearThreshold;

            // DpiAnalyzer ladataan kerran — blacklist.txt luetaan jos löytyy
            _dpiAnalyzer       = new DpiAnalyzer();
            _hiddenNodeTracker = new HiddenNodeTracker(_dpiAnalyzer);
            // Inkrementaaliset DPI-tapahtumat → DpiEventOccurred → Program.cs → WebDashboard
            _hiddenNodeTracker.ObservationRecorded += obs =>
            {
                DpiEventOccurred?.Invoke(obs);
                // Kriittinen blacklist-osuma → ulkoinen hälytys
                if (obs.IsBlacklisted && _alertDispatcher != null)
                    _alertDispatcher.SendAsync("Blacklist", obs.Name,
                        obs.BlacklistReason ?? "Blacklist-osuma", obs.BlacklistSeverity);

                // Uhkatiedustelu: tunnistamattomat, ei-blacklistatut domainit → TI API taustalla
                if (!obs.IsBlacklisted && obs.ServiceName == null && _threatIntel != null)
                    _threatIntel.EnqueueLookup(obs.Name,
                        ti => ReportThreat(ti, obs.Name, obs.SourceMac, obs.Bssid));
            };
            _alertDispatcher = new SecurityAlertDispatcher(cfg);

            // RouterContainment ensin — BlockAuditLog tarvitsee sen rollbackia varten
            _routerContainment  = new RouterContainment(cfg);

            _blockAudit      = new BlockAuditLog(_routerContainment,
                System.IO.Path.Combine(
                    string.IsNullOrWhiteSpace(cfg.SaveDirectory) ? "." : cfg.SaveDirectory,
                    "block_audit.json"));

            // SQLite-tietokanta
            string dbPath = System.IO.Path.Combine(
                string.IsNullOrWhiteSpace(cfg.SaveDirectory) ? "." : cfg.SaveDirectory,
                "wifi_data.db");
            try
            {
                _db = new WifiDatabase(dbPath);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[DB] VIRHE: {ex.GetType().Name}: {ex.Message}");
                AppLogger.Log($"[DB] Avaus epäonnistui: {ex}");
            }

            // Porttiskanneri
            _portScanner = new PortScanner();
            _portScanner.ScanCompleted += OnPortScanCompleted;

            // IPv6/NDP-valvonta
            _ipv6Monitor = new IPv6Monitor();
            _ipv6Monitor.RogueRaDetected    += OnRogueRa;
            _ipv6Monitor.RogueDhcp6Detected += OnRogueDhcp6;

            // Plugin-detektorit: rekisteröi sisäänrakennettu sääntödetektori
            _detectorManager.Initialize(cfg);
            _detectorManager.Register(new RuleDetector(
                System.IO.Path.Combine(
                    string.IsNullOrWhiteSpace(cfg.SaveDirectory) ? "." : cfg.SaveDirectory,
                    "detector_rules.json")));
            _detectorManager.DetectionOccurred += OnPluginDetection;
            _pcapRecorder       = cfg.EnableAutoCapture ? new PcapRecorder(cfg) : null;
            _behavior        = new BehaviorProfiler();
            _threatIntel     = new ThreatIntelClient(cfg);
            _honeypot        = new WifiHoneypot(cfg.HoneypotSsids);
            _honeypot.EventDetected += evt =>
            {
                HoneypotEventOccurred?.Invoke(evt);
                _alertDispatcher?.SendAsync("Honeypot", evt.SourceMac,
                    evt.Detail, evt.Confidence >= 70 ? 3 : 1); // tavallinen Probe Request ei ole hyökkäys
            };

            if (cfg.EnableLongTermExport)
                try { _lteExporter = new LongTermExporter(cfg.SaveDirectory); }
                catch (Exception ex) { AppLogger.Log($"[Engine] LTE init: {ex.Message}"); }
        }

        // ── Julkinen API ──────────────────────────────────────────

        public string GetScanStatusLine(bool withSpinner)
        {
            long started  = Interlocked.Read(ref _scanStartedTicks);
            long finished = Interlocked.Read(ref _scanFinishedTicks);
            string when   = finished > 0 ? new DateTime(finished).ToString("HH:mm:ss")
                          : started  > 0 ? new DateTime(started).ToString("HH:mm:ss") : "--:--:--";
            string okInfo = (_scanLastOkInterfaces >= 0 && _scanLastTotalInterfaces >= 0)
                ? $"{_scanLastOkInterfaces}/{_scanLastTotalInterfaces} rajapintaa" : "—";
            char spin = withSpinner && IsScanRunning
                ? _spinnerSeq[(Environment.TickCount / 200) % _spinnerSeq.Length] : ' ';
            string hint = string.IsNullOrWhiteSpace(_scanLastErrorHint) ? "" : $" | {_scanLastErrorHint}";
            string outcome = ScanLastOutcome switch
            {
                ScanOutcome.None      => "N/A",
                ScanOutcome.Running   => "käynnissä",
                ScanOutcome.Ok        => "onnistui",
                ScanOutcome.Cancelled => "peruttu",
                ScanOutcome.Error     => "virhe",
                _                     => "?"
            };
            return $"{spin} {_scanStatus} | tulos: {outcome} ({okInfo}) | klo {when}{hint}";
        }

        public string GetOuiStatusLine()   => _oui.Status;
        public string GetBestChannelLine() => $"Suositeltu 2.4 GHz kanava: {_bestChannel2G}";

        /// <summary>Vie uhkatiedustelun osuman hälytyksiin, tietokantaan ja estoon.</summary>
        private void ReportThreat(ThreatIntelResult ti, string target, string sourceMac, string bssid)
        {
            int sev = ti.Level == ThreatLevel.Malicious ? 3 : 2;

            // Kootaan yksityiskohtainen hälytyskuvaus kaikista lähteistä
            var sb = new System.Text.StringBuilder();
            sb.Append($"TI ({ti.Source}): {target} {ti.Level} — ");
            if (ti.PulseCount > 0)  sb.Append($"OTX={ti.PulseCount} ");
            if (ti.AbuseScore  > 0) sb.Append($"Abuse={ti.AbuseScore}% ");
            if (ti.VtMalicious > 0) sb.Append($"VT={ti.VtMalicious}/{ti.VtTotal} ");
            if (!string.IsNullOrEmpty(ti.Country))
                sb.Append($"[{ti.Country}] ");
            if (!string.IsNullOrEmpty(ti.Org))
                sb.Append($"{ti.Org} ");
            if (!string.IsNullOrEmpty(ti.BgpPrefix))
                sb.Append($"BGP={ti.BgpPrefix}/{ti.BgpOriginAsn} ");
            if (ti.IsTor)     sb.Append("TOR ");
            if (ti.Hops?.Count > 0)
                sb.Append($"({ti.Hops.Count} hyppyä)");

            string detail = sb.ToString().Trim();
            _alerts.Add("ThreatIntel", bssid ?? sourceMac ?? "-", detail);
            _alertDispatcher?.SendAsync("ThreatIntel", target, detail, sev);

            if (sev == 3 && !string.IsNullOrEmpty(sourceMac))
                TryBlock(sourceMac, $"ThreatIntel: {target}");

            _tiHits.Enqueue(ti);
            _correlator.AddIndicator(
                sourceMac ?? "", ThreatIndicator.ThreatIntelHit,
                _oui.Lookup(sourceMac ?? ""));
            _db?.AddIncident("ThreatIntel", sourceMac ?? "-", detail, sev);
            AppLogger.Log($"[TI] {target} [{ti.Level}] via {sourceMac} — {detail}");
        }

        // ── Käynnistys ────────────────────────────────────────────

        public void Start()
        {
            _oui.LoadIfNeeded();
            _learningUntil = DateTime.Now.AddMinutes(2);
            try { OpenCaptureDevice(); }
            catch (Exception ex)
            {
                // Tukiasemien skannaus toimii ilman Npcapiakin, joten ohjelma jatkaa.
                _device = null;
                CaptureStatus = $"ei käytössä (onko Npcap asennettu?): {ex.Message.Split('\n')[0].Trim()}";
                AppLogger.Log($"[Engine] Pakettikaappaus {CaptureStatus}");
                return;
            }

            _packetHandler = (_, e) =>
            {
                if (_cts.IsCancellationRequested) return;
                var raw = e.GetPacket();
                if (raw?.Data == null) return;
                byte[] frameData = raw.Data;

                // Lähde-MAC attribuointi
                string targetBssid = null;
                if (frameData.Length >= 12)
                {
                    string srcMac = string.Format("{0:X2}:{1:X2}:{2:X2}:{3:X2}:{4:X2}:{5:X2}",
                        frameData[6], frameData[7], frameData[8],
                        frameData[9], frameData[10], frameData[11]);
                    lock (_lock) { if (_aps.ContainsKey(srcMac)) targetBssid = srcMac; }
                }
                if (targetBssid == null) targetBssid = ConnectedBssidSafe;

                if (!string.IsNullOrEmpty(targetBssid))
                {
                    _trafficByBssid.AddOrUpdate(targetBssid, frameData.Length, (_, old) => old + frameData.Length);
                    if ((Interlocked.Increment(ref _trafficTick) % 50) == 0)
                        Interlocked.Exchange(ref _dirty, 1);
                }

                // Volatile array — lukitusvapaa luku, ei kopiota per paketti
                var procs = _processors;
                var ts    = raw.Timeval.Date;
                foreach (var proc in procs)
                    try { proc(frameData, ts); }
                    catch (Exception ex) { AppLogger.Log($"[Engine] Processor: {ex.Message}"); }
            };

            _device.OnPacketArrival += _packetHandler;
            _device.StartCapture();
        }

        /// <summary>1 = Ethernet, 127 = 802.11 + radiotap. Voimassa Start-kutsun jälkeen.</summary>
        public int CaptureLinkType { get; private set; } = 1;
        public bool   IsCapturing   => _device != null;
        public string CaptureStatus { get; private set; } = "ei käynnistetty";

        private void OpenCaptureDevice()
        {
            var devices = CaptureDeviceList.Instance;
            if (devices == null || devices.Count < 1)
                throw new InvalidOperationException("Npcap-laitteita ei löytynyt");
            _device = SelectWifiDevice(devices)
                ?? throw new InvalidOperationException("sopivaa verkkokorttia ei löytynyt");

            bool monitor = false;
            if (_cfg.EnableMonitorMode)
            {
                try
                {
                    _device.Open(new DeviceConfiguration
                    {
                        Mode = DeviceModes.Promiscuous, ReadTimeout = 1000, Monitor = MonitorMode.Active
                    });
                    monitor = true;
                }
                catch (Exception ex)
                {
                    AppLogger.Log($"[Engine] Monitor-tila ei onnistunut, jatketaan ilman: {ex.Message}");
                    try { _device.Close(); } catch { }
                }
            }
            if (!monitor) _device.Open(DeviceModes.Promiscuous, 1000);

            CaptureLinkType = (int)_device.LinkType;
            if (_pcapRecorder != null) _pcapRecorder.LinkType = CaptureLinkType;
            CaptureStatus = $"{_device.Description} (linkkityyppi {CaptureLinkType}" +
                            $"{(monitor ? ", monitor-tila" : "")})";
            AppLogger.Log($"[Engine] Kaappaus: {CaptureStatus}");
        }

        /// <summary>
        /// Valitsee aktiivisen WLAN-sovittimen. Pelkkä nimihaku osui helposti
        /// "Microsoft Wi-Fi Direct Virtual Adapter" -sovittimeen, jossa ei kulje liikennettä.
        /// </summary>
        private static ICaptureDevice SelectWifiDevice(CaptureDeviceList devices)
        {
            try
            {
                var wlanIds = System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
                    .Where(n => n.NetworkInterfaceType ==
                                System.Net.NetworkInformation.NetworkInterfaceType.Wireless80211)
                    .OrderByDescending(n => n.OperationalStatus ==
                                System.Net.NetworkInformation.OperationalStatus.Up)
                    .ThenByDescending(n => n.GetIPProperties().GatewayAddresses.Count)
                    .Select(n => n.Id);
                foreach (string id in wlanIds)
                {
                    var match = devices.FirstOrDefault(d =>
                        (d.Name ?? "").Contains(id, StringComparison.OrdinalIgnoreCase));
                    if (match != null) return match;
                }
            }
            catch (Exception ex) { AppLogger.Log($"[Engine] Sovittimen valinta: {ex.Message}"); }

            bool Has(ICaptureDevice d, string w)
                => (d.Description ?? "").Contains(w, StringComparison.OrdinalIgnoreCase);
            return devices.FirstOrDefault(d =>
                       (Has(d, "wi-fi") || Has(d, "wlan") || Has(d, "wireless")) &&
                       !Has(d, "virtual") && !Has(d, "direct"))
                   ?? devices.FirstOrDefault(d => !Has(d, "loopback"));
        }

        public void AttachPacketProcessor(Action<byte[], DateTime> processor)
        {
            if (processor == null) return;
            lock (_processorLock)
            {
                var list = new List<Action<byte[], DateTime>>(_processors) { processor };
                _processors = list.ToArray();
            }
        }

        public void DetachPacketProcessor(Action<byte[], DateTime> processor)
        {
            if (processor == null) return;
            lock (_processorLock)
            {
                var list = new List<Action<byte[], DateTime>>(_processors);
                list.Remove(processor);
                _processors = list.ToArray();
            }
        }

        public void LoadHistoryFromReport(string path = "wifi_data.json")
        {
            try
            {
                if (!File.Exists(path)) return;
                var report = JsonSerializer.Deserialize<WifiFullReport>(
                    File.ReadAllText(path, System.Text.Encoding.UTF8), JsonRead);
                if (report?.History == null) return;
                int cap = Math.Max(20, _cfg.MaxHistoryPoints);
                foreach (var kv in report.History)
                {
                    var stats = _signalStats.GetOrAdd(kv.Key, _ => new SignalStats(cap));
                    int skip  = Math.Max(0, kv.Value.Count - cap);
                    stats.SeedFromHistory(kv.Value.Skip(skip));
                }
                AppLogger.Log($"[Engine] Historia ladattu: {report.History.Count} BSSID");
            }
            catch (Exception ex) { AppLogger.Log($"[Engine] Historia: {ex.Message}"); }
        }

        public void UpdateBeaconInterval(string bssid, int intervalTu)
        {
            if (string.IsNullOrWhiteSpace(bssid) || intervalTu <= 0) return;
            double ms = intervalTu * 1.024;
            _beaconIntervals[bssid] = new BeaconInfo
            {
                Bssid = bssid, IntervalTu = intervalTu, IntervalMs = Math.Round(ms, 1),
                // Beacon-intervalli kuvaa AP:n konfiguraatiota, ei kanavan käyttöastetta.
                // Oletus on 100 TU ≈ 102 ms. Poikkeamat voivat viitata virransäästöasetuksiin.
                LoadTag     = ms < 50  ? "Lyhyt intervalli (<50 ms)" :
                              ms > 200 ? "Pitkä intervalli (>200 ms)" : "Normaali (~100 ms)",
                LastUpdated = DateTime.Now
            };
        }

        public void UpdateSecurity(string bssid, string security)
        {
            if (string.IsNullOrWhiteSpace(bssid) || string.IsNullOrWhiteSpace(security)) return;
            _securityByBssid[bssid] = security;

            // KORJAUS: Päivitä myös _knownApDetails jos tietoturva oli aiemmin tuntematon.
            // Ilman tätä Evil Twin -vertailu käyttäisi "" vs "WPA2" -vertailua joka
            // IsSecurityDowngrade:ssa palauttaa aina false (tyhjä = tuntematon = ohitetaan).
            // Nyt kun passiivinen skannaus toimittaa tietoturvan myöhemmin, _knownApDetails
            // päivittyy välittömästi — seuraava sibling-tarkistus käyttää oikeaa tasoa.
            lock (_lock)
            {
                if (_knownApDetails.TryGetValue(bssid, out var det) &&
                    string.IsNullOrEmpty(det.Security))
                    _knownApDetails[bssid] = (det.Oui, security, det.Channel);
            }
        }

        /// <summary>
        /// Kirjaa BSS Load Element (IE 11) -datan ChannelLoadTracker:iin.
        /// Kutsutaan PassiveChannelScanner.BeaconReceived-tapahtumasta.
        /// </summary>
        public void UpdateChannelUtilization(string bssid, int channel,
            int? channelUtilization, int? stationCount = null)
        {
            _channelLoad.Update(bssid, channel, channelUtilization, stationCount);
        }

        /// <summary>
        /// Tallentaa koko PassiveBeaconInfo-tilannevedos BSSID:lle.
        /// Kutsutaan Program.cs:n BeaconReceived-handlerista jotta kyvykkyystiedot
        /// (HT/VHT/HE, SNR, roaming-standardit) ovat saatavilla GetAnalysisSnapshot():ssa.
        /// </summary>
        public void UpdatePassiveInfo(PassiveBeaconInfo info)
        {
            if (info == null || string.IsNullOrEmpty(info.Bssid)) return;
            _passiveInfoByBssid[info.Bssid] = info;
        }

        /// <summary>
        /// Rekisteröi PassiveChannelScanner:n laajennustapahtumien käsittelijät.
        /// Kutsutaan Program.cs:stä heti BeaconReceived-handlerin jälkeen.
        /// </summary>
        public void AttachPassiveScannerEvents(PassiveChannelScanner scanner)
        {
            if (scanner == null) return;
            // Luo thin wrapper RadioSensor ja delegoi SensorManager:lle
            var mgr = new SensorManager();
            mgr.Add(new RadioSensor(scanner));
            AttachSensorEvents(mgr);
        }

        /// <summary>
        /// Kytkee SensorManager:n tapahtumat engineen.
        /// Tukee kaikkia kolmea sensoritilaa (Radio, Host, Network).
        /// Toimii myös RadioSensor-only -tilassa taaksepäin yhteensopivasti.
        /// </summary>
        public void AttachSensorEvents(SensorManager mgr)
        {
            if (mgr == null) return;
            _sensorMgr = mgr;

            // Captive portal: välitä kynnysarvo konfiguraatiosta
            _hiddenNodeTracker.CaptivePortalThresholdPct = _cfg.CaptivePortalDnsThresholdPct;

            // SSID-muutosseuranta: nopea vaihtelu → taso-2 hälytys + dispatcher
            // HUOMIO: SSID-muutos on AP-tason ilmiö (BSSID muuttaa nimeään).
            // ThreatCorrelator seuraa CLIENT-laitteiden MAC:eja → ei syötetä korrelaattorille.
            // Evil Twin on jo täysin erillisessä 3-tason tunnistimessaan.
            _ssidTracker.RapidChangeSuspected += evt =>
            {
                string detail = $"BSSID {evt.Bssid}: SSID vaihtuu {evt.ChangesPerMinute} krt/min " +
                                $"('{evt.OldSsid}' → '{evt.NewSsid}') — todennäköinen Evil Twin / Probe-harvesting";
                _alerts.Add("EvilTwin", evt.Bssid, detail);
                _alertDispatcher?.SendAsync("SSID-muutos", evt.Bssid, detail, 2);
            };

            // Captive portal -hälytys (vain jos DetectCaptivePortal=true)
            if (_cfg.DetectCaptivePortal)
            {
                _hiddenNodeTracker.CaptivePortalDetected += (bssid, dominantTarget) =>
                {
                    string msg = $"Captive portal havaittu: BSSID {bssid}, " +
                                 $"kaikki DNS → {dominantTarget}";
                    _alerts.Add("CaptivePortal", bssid, msg);
                    _alertDispatcher?.SendAsync("CaptivePortal", bssid, msg, 2);
                    AppLogger.Log($"[CaptivePortal] {msg}");
                };
            }

            mgr.DeauthReceived += evt =>
            {
                _deauthTracker.Record(evt);
            };

            mgr.RtsReceived += ch => _hiddenNodeTracker.RecordRts(ch);
            mgr.CtsReceived += ch => _hiddenNodeTracker.RecordCts(ch);

            mgr.DnsQueryDetected += (hostname, srcMac, bssid) =>
            {
                _hiddenNodeTracker.RecordDnsHostname(hostname, srcMac, bssid);
                if (!string.IsNullOrEmpty(srcMac))
                {
                    _behavior?.RecordDns(srcMac, hostname);
                    _beaconing.RecordQuery(srcMac, hostname);
                    _dnsTunnel.RecordQuery(srcMac, hostname);
                    // Rekisteröi laite baselineen DNS-kyselyistä
                    TouchClient(srcMac);
                }
                // Plugin-detektorit
                _detectorManager.DispatchDns(hostname, srcMac, bssid);
            };

            // DnsWithProcessContext — HostSensor tuottaa prosessikontekstin
            mgr.DnsWithProcessContext += (domain, pid, processName) =>
            {
                _processDnsEvents.Enqueue(new ProcessDnsObservation
                {
                    Domain      = domain,
                    ProcessId   = pid,
                    ProcessName = processName,
                });
                AppLogger.Log($"[ProcessDNS] {processName} PID={pid} → {domain}");
            };

            mgr.TlsSniDetected += (sni, srcMac, bssid) =>
            {
                _hiddenNodeTracker.RecordTlsSni(sni, srcMac, bssid);
                if (!string.IsNullOrEmpty(srcMac))
                {
                    _behavior?.RecordDns(srcMac, sni);
                    _beaconing.RecordQuery(srcMac, sni);
                }
                // Plugin-detektorit (ja3/ja4 lisätään JA3Detected-handlerissa erikseen)
                _detectorManager.DispatchTls(sni, srcMac, null, null);
            };

            // JA3 TLS-sormenjälki
            mgr.JA3Detected += (ja3Hash, srcMac, sni) =>
            {
                var result = new JA3Result
                {
                    JA3Hash    = ja3Hash,
                    SourceMac  = srcMac,
                    ServerName = sni,
                };
                // Tarkista tunnetut haitalliset JA3-hashit (kuten JA4-handleri tekee)
                if (JA3Fingerprinter.IsKnownMalicious(ja3Hash, out string label))
                {
                    result.ThreatLabel    = label;
                    result.IsKnownMalware = true;
                    string msg = $"JA3-sormenjälki täsmää: {label} " +
                                 $"(hash={ja3Hash}) laite={srcMac}";
                    _alerts.Add("ThreatIntel", srcMac, msg);
                    _alertDispatcher?.SendAsync("JA3-osuma", srcMac, msg, 2);
                    _correlator.AddIndicator(srcMac, ThreatIndicator.ThreatIntelHit,
                        _oui.Lookup(srcMac));
                    _db?.AddIncident("JA3Malware", srcMac, msg, 2);
                }
                _ja3Results.Enqueue(result);
                _detectorManager.DispatchTls(sni, srcMac, ja3Hash, null);
            };

            // JA4 TLS-sormenjälki (JA3:n seuraaja)
            mgr.JA4Detected += (ja4, srcMac, sni) =>
            {
                var result = new JA4Result
                {
                    JA4        = ja4,
                    SourceMac  = srcMac,
                    ServerName = sni,
                };
                // Tarkista tunnetut haitalliset JA4-sormenjäljet
                if (JA4Fingerprinter.IsKnownMalicious(ja4, out string label))
                {
                    result.ThreatLabel    = label;
                    result.IsKnownMalware = true;
                    string msg = $"JA4-sormenjälki täsmää: {label} (JA4={ja4}) laite={srcMac}";
                    _alerts.Add("ThreatIntel", srcMac, msg);
                    _alertDispatcher?.SendAsync("JA4-osuma", srcMac, msg, 2);
                    _correlator.AddIndicator(srcMac, ThreatIndicator.ThreatIntelHit,
                        _oui.Lookup(srcMac));
                }
                _ja4Results.Enqueue(result);
                // Plugin-detektorit saavat JA4-hashin TLS-kontekstissa
                _detectorManager.DispatchTls(sni, srcMac, null, ja4);
            };

            // ARP-paketti → ArpPoisoningDetector
            mgr.ArpPacketDetected += (senderMac, senderIp, targetIp, isGratuitous) =>
            {
                _arpPoison.RecordArpPacket(senderMac, senderIp, targetIp, isGratuitous);
                if (!string.IsNullOrEmpty(senderMac))
                    _behavior?.RecordArp(senderMac, targetIp);
                // Plugin-detektorit
                _detectorManager.DispatchArp(senderMac, senderIp, targetIp, isGratuitous);
                // Baseline: uusi laite?
                if (_db != null && !string.IsNullOrEmpty(senderMac))
                {
                    bool isNew = _db.UpsertDevice(senderMac,
                        _oui.Lookup(senderMac), senderIp);
                    if (isNew)
                    {
                        string msg = $"Uusi laite: {senderMac} " +
                                     $"({_oui.Lookup(senderMac)}) IP={senderIp}";
                        _alerts.Add("NewDevice", senderMac, msg);
                        _alertDispatcher?.SendAsync("Uusi laite", senderMac, msg, 1);
                        _db.AddIncident("NewDevice", senderMac, msg, 1);
                        AppLogger.Log($"[Baseline] {msg}");
                    }
                }
            };

            // IPv6 / NDP / RA Guard
            mgr.Ipv6PacketDetected += (data, offset, srcMac) =>
                _ipv6Monitor?.ProcessIpv6Packet(data, offset, srcMac);

            // Rogue DHCP
            mgr.RogueDhcpDetected += alert =>
            {
                _rogueDhcpAlerts.Enqueue(alert);
                _alerts.Add("RogueDhcp", alert.ServerMac, alert.Detail);
                _alertDispatcher?.SendAsync("Rogue DHCP", alert.ServerMac, alert.Detail, 3);
                _correlator.AddIndicator(alert.ServerMac, ThreatIndicator.RogueDhcp,
                    _oui.Lookup(alert.ServerMac));
            };

            // PMF-tiedot välitetään DeauthTracker:ille heti kun Beacon on parsittu.
            // Näin DeauthStorm-hälytyksen yhteydessä tiedetään onko BSSID PMF-kykyinen.
            mgr.BeaconReceived += info =>
            {
                if (info != null && !string.IsNullOrEmpty(info.Bssid) &&
                    (info.PmfCapable || info.PmfRequired))
                    _deauthTracker.UpdatePmf(info.Bssid, info.PmfCapable, info.PmfRequired);
            };

            // Honeypot: Probe Request → WifiHoneypot
            mgr.ProbeRequestDetected += (srcMac, ssid, data, macOff) =>
            {
                _honeypot?.ProcessProbeRequest(data, macOff, srcMac);
            };

            // EAPOL EtherType (0x888E) — behavioral PMKID-keräilymalli
            mgr.EapolFrameDetected += (clientMac, bssidMac) =>
                _eapolTracker.RecordEapolFrame(clientMac, bssidMac);

            // Tämän koneen omat uudet yhteydet → osoitteen maine (oletuksena pois päältä)
            mgr.RemoteConnection += (remoteIp, sourceMac) =>
            {
                if (_threatIntel?.ChecksIpAddresses == true && _connections.ShouldCheck(remoteIp, sourceMac))
                    _threatIntel.EnqueueIpLookup(remoteIp,
                        ti => ReportThreat(ti, remoteIp, sourceMac, null));
            };

            // ── v4.4 Uudet moduulit: tapahtumakytkennät ──────────────

            _beaconing.BeaconingDetected += alert =>
            {
                string msg = alert.Detail;
                _alerts.Add("Beaconing", alert.SourceMac, msg);
                _alertDispatcher?.SendAsync("C2 Beaconing", alert.SourceMac, msg,
                    alert.MatchesKnownInterval ? 3 : 2);
                _correlator.AddIndicator(alert.SourceMac, ThreatIndicator.Beaconing,
                    _oui.Lookup(alert.SourceMac));
            };

            _dnsTunnel.TunnelDetected += alert =>
            {
                _dnsTunnelAlerts.Enqueue(alert);
                _alerts.Add("DnsTunnel", alert.SourceMac, alert.Detail);
                _alertDispatcher?.SendAsync("DNS-tunneli", alert.SourceMac, alert.Detail, 3);
                _correlator.AddIndicator(alert.SourceMac, ThreatIndicator.DnsTunneling,
                    _oui.Lookup(alert.SourceMac));
            };

            _arpPoison.ArpPoisoningDetected += alert =>
            {
                _arpAlerts.Enqueue(alert);
                int sev = alert.IsGatewaySpoofing ? 3 : 2;
                _alerts.Add("ArpPoisoning", alert.AttackerMac, alert.Detail);
                _alertDispatcher?.SendAsync("ARP-myrkytys", alert.AttackerMac, alert.Detail, sev);
                _correlator.AddIndicator(alert.AttackerMac, ThreatIndicator.ArpPoisoning,
                    _oui.Lookup(alert.AttackerMac));
                if (sev == 3)
                    TryBlock(alert.AttackerMac, "ARP-myrkytys: gateway spoofing");
            };


            _correlator.ThreatEscalated += alert =>
            {
                _correlatedAlerts.Enqueue(alert);
                _alerts.Add("CorrelatedThreat", alert.MacAddress, alert.Detail);
                _alertDispatcher?.SendAsync("Korreloitu uhka", alert.MacAddress,
                    alert.Detail, alert.Severity);
                if (alert.Severity >= 3)
                    TryBlock(alert.MacAddress, $"Korreloitu uhka: {string.Join("+", alert.Indicators)}");
            };
        }

        /// <summary>Deauth-myrskyt prosessoidaan Update()-kutsun yhteydessä.</summary>
        /// <summary>Kysytty domain ei ole laitteen nimi, joten sitä ei tallenneta hostnameksi.</summary>
        private void TouchClient(string mac)
        {
            var now = DateTime.Now;
            if (_lastClientTouch.TryGetValue(mac, out var last) && (now - last).TotalSeconds < 60) return;
            _lastClientTouch[mac] = now;
            try { _db?.UpsertDevice(mac, _oui.Lookup(mac)); }
            catch (Exception ex) { AppLogger.Log($"[DB] {ex.Message}"); }
        }
        private readonly ConcurrentDictionary<string, DateTime> _lastClientTouch = new(StringComparer.OrdinalIgnoreCase);

        private void ProcessDeauthAlerts()
        {
            var storms = _deauthTracker.DrainAlerts();
            foreach (var (bssid, msg, isBroadcast) in storms)
            {
                string type = isBroadcast ? "DeauthBroadcast" : "DeauthStorm";
                _alerts.Add(type, bssid, msg);

                // Ulkoinen hälytys — broadcast ja PMF-varmennettu = kriittisin
                int sev = isBroadcast || msg.Contains("VARMENNETTU") ? 3 :
                          msg.Contains("TODENN") ? 2 : 1;
                _alertDispatcher?.SendAsync(type, bssid, msg, sev);
                // Ei estoa: deauth-kehyksen lähettäjä on väärennetty, joten osoite kuuluu
                // hyökkäyksen kohteelle eli yleensä omalle tukiasemalle.

                // PCAP-nauhoitus kriittisestä deauth-hyökkäyksestä
                if (sev >= 3 && _pcapRecorder != null)
                    TriggerPcap(bssid, type);
            }
        }

        private void TriggerPcap(string bssid, string reason)
        {
            _pcapRecorder?.Start(bssid, reason, AttachPacketProcessor, DetachPacketProcessor);
        }

        public List<EapolTracker.EapolSummaryEntry> GetEapolSummary()
            => _eapolTracker.GetSummary();
        public string EapolStatus => _eapolTracker.Status;
        public ThreatIntelClient    GetThreatIntelClient() => _threatIntel;
        public string               ThreatIntelStatus     => _threatIntel?.Status ?? "";
        public MeshTopologyTracker  GetMeshTracker()      => _mesh;
        public SsidChangeTracker    GetSsidTracker()      => _ssidTracker;


        /// <summary>
        /// Estää MAC:n vain jos EnforcementMode == Enforce.
        /// Recommend-tilassa lähettää vain hälytyksen ilman estoa.
        /// Observe-tilassa ei tee mitään.
        /// </summary>
        private void TryBlock(string mac, string reason, int severity = 2)
        {
            if (string.IsNullOrEmpty(mac)) return;
            if (BlockGuard.IsProtected(mac, GetProtectedMacs(mac)))
            {
                AppLogger.Log($"[Enforce] {mac} on suojattu laite — ei estetä ({reason})");
                return;
            }
            AppLogger.Log($"[Enforce:{_cfg.EnforcementMode}] {mac} — {reason}");
            switch (_cfg.EnforcementMode)
            {
                case EnforcementMode.Enforce when !_routerContainment.HasTargets:
                    // Ilman reititintä estoa ei tapahdu, joten sitä ei kirjata toteutuneeksi
                    _blockAudit?.Record(mac, reason, severity, confirmed: false);
                    break;
                case EnforcementMode.Enforce:
                    _routerContainment?.BlockMac(mac, reason);
                    _blockAudit?.Record(mac, reason, severity, confirmed: true);
                    break;
                case EnforcementMode.Recommend:
                    // Hälytys on jo lähetetty kutsuvassa koodissa
                    _blockAudit?.Record(mac, reason, severity, confirmed: false);
                    break;
                case EnforcementMode.Observe:
                    // Vain lokitus — tehty AppLogger.Log:ssa yllä
                    break;
            }
        }

        /// <summary>Välittää gateway-IP:n ARP-myrkytys- ja Rogue DHCP -tunnistimille.</summary>
        private IEnumerable<string> GetProtectedMacs(string candidate)
        {
            var list = new List<string>(_cfg.ProtectedMacs ?? new List<string>());
            list.AddRange(NetworkInfo.GetOwnMacs());
            if (ConnectedBssidSafe != null) list.Add(ConnectedBssidSafe);
            list.Add(_arpPoison.GatewayMac);
            try { if (_db?.GetDevice(candidate)?.Trusted == true) list.Add(candidate); } catch { }
            return list.Where(m => !string.IsNullOrEmpty(m));
        }

        public void SetGatewayIp(string gwIp)
        {
            if (string.IsNullOrEmpty(gwIp)) return;
            _arpPoison.SetGateway(gwIp, "");

            // IPv6Monitor tarvitsee IPv6-gatewayn — IPv4-osoitetta ei voi antaa sille.
            // Etsitään IPv6 default gateway erikseen; jos ei löydy, jätetään tyhjäksi.
            string gwIp6 = NetworkInfo.GetDefaultGatewayIpv6();
            if (!string.IsNullOrEmpty(gwIp6))
                _ipv6Monitor?.SetKnownGatewayIpv6(gwIp6);
        }


        // ── Porttiskannaus ────────────────────────────────────────

        /// <summary>
        /// Käynnistää porttiskannauksen yhdelle laitteelle.
        /// Tulokset tallennetaan tietokantaan ja lähetetään dashboardille.
        /// </summary>
        public async System.Threading.Tasks.Task ScanDeviceAsync(
            string ipAddress, string macAddress = null)
        {
            if (_portScanner == null) return;
            if (!NetworkInfo.IsPrivateIpv4(ipAddress))
            {
                AppLogger.Log($"[PortScan] Ohitettu, ei lähiverkon osoite: {ipAddress}");
                return;
            }
            var device = _db?.GetDevice(macAddress ?? "");
            System.Collections.Generic.List<int> prevPorts = null;
            if (device?.OpenPorts != null)
            {
                try { prevPorts = System.Text.Json.JsonSerializer
                        .Deserialize<System.Collections.Generic.List<int>>(device.OpenPorts); }
                catch { }
            }
            await _portScanner.ScanAsync(ipAddress, macAddress, prevPorts)
                              .ConfigureAwait(false);
        }

        private void OnPortScanCompleted(PortScanResult result)
        {
            // Tallenna tietokantaan
            if (_db != null && !string.IsNullOrEmpty(result.MacAddress))
            {
                string json = System.Text.Json.JsonSerializer.Serialize(result.OpenPorts);
                _db.UpdatePorts(result.MacAddress, json);
                _db.AddIncident("PortScan", result.MacAddress,
                    $"Skannaus: {result.OpenPorts.Count} avointa porttia — " +
                    PortScanner.FormatPorts(result.OpenPorts), 1);
            }
            // Uudet portit → hälytys
            if (result.NewPorts.Any())
            {
                string msg = $"Uudet portit: {result.MacAddress} " +
                             $"({PortScanner.FormatPorts(result.NewPorts)})";
                _alerts.Add("NewPort", result.MacAddress, msg);
                _alertDispatcher?.SendAsync("Uusi portti", result.MacAddress, msg, 2);
                _db?.AddIncident("NewPort", result.MacAddress, msg, 2);
                AppLogger.Log($"[PortScan] {msg}");
            }
        }

        // ── IPv6 handler-metodit ──────────────────────────────────

        private void OnRogueRa(RaGuardAlert alert)
        {
            _alerts.Add("RogueRA", alert.SrcMac, alert.Detail);
            _alertDispatcher?.SendAsync("Rogue RA", alert.SrcMac, alert.Detail, 3);
            _correlator.AddIndicator(alert.SrcMac, ThreatIndicator.ArpPoisoning,
                _oui.Lookup(alert.SrcMac));
            _db?.AddIncident("RogueRA", alert.SrcMac, alert.Detail, 3);
        }

        private void OnRogueDhcp6(Dhcp6Alert alert)
        {
            _alerts.Add("RogueDHCPv6", alert.ServerMac, alert.Detail);
            _alertDispatcher?.SendAsync("Rogue DHCPv6", alert.ServerMac, alert.Detail, 3);
            _correlator.AddIndicator(alert.ServerMac, ThreatIndicator.RogueDhcp,
                _oui.Lookup(alert.ServerMac));
            _db?.AddIncident("RogueDHCPv6", alert.ServerMac, alert.Detail, 3);
        }

        // ── Tietokanta-API (dashboardille) ────────────────────────

        public List<IncidentRecord> GetRecentIncidents(int limit = 50)
            => _db?.GetRecentIncidents(limit) ?? new List<IncidentRecord>();

        public List<BaselineDevice> GetBaselineDevices()
            => _db?.GetAllDevices() ?? new List<BaselineDevice>();

        public PortScanner GetPortScanner() => _portScanner;

        /// <summary>Kirjoittaa tuoreen wifi_report.js:n käynnistyksen yhteydessä.</summary>
        public void ForceWriteJs(string jsPath)
            => _exporter.WriteJs(jsPath);

        public void TrustDevice(string mac, bool trusted = true)
        {
            _db?.TrustDevice(mac, trusted);
            AppLogger.Log($"[DB] {(trusted ? "Luotettu" : "Ei-luotettu")}: {mac}");
        }

        /// <summary>Käynnistää manuaalisen PCAP-nauhoituksen dashboardin napista.</summary>
        public void StartManualPcap(string reason = "Manual")
        {
            if (_pcapRecorder == null)
            {
                AppLogger.Log("[PCAP] EnableAutoCapture ei ole päällä — nauhoitus ei onnistu");
                return;
            }
            // Ethernet-kehyksissä ei ole BSSID:tä, joten nauhoitetaan kaikki oma liikenne
            string bssid = CaptureLinkType == 1 ? null : ConnectedBssidSafe;
            AppLogger.Log($"[PCAP] Manuaalinen nauhoitus käynnistetty: {reason}");
            _pcapRecorder.Start(bssid, reason, AttachPacketProcessor, DetachPacketProcessor);
        }



        // ── Plugin-detektorien käsittely ──────────────────────────

        /// <summary>
        /// Rekisteröi custom-detektorin. Kutsutaan Program.cs:sta tai plugin-latauksessa.
        /// </summary>
        public void RegisterDetector(IDetector detector)
            => _detectorManager.Register(detector);

        /// <summary>Palauttaa rekisteröityjen detektorien tilan dashboardille.</summary>
        public List<DetectorStatus> GetDetectorStatus()
            => _detectorManager.GetStatus();

        /// <summary>
        /// Kutsutaan kun mikä tahansa plugin-detektori tuottaa havainnon.
        /// Hoitaa hälytyksen, dispatcherin ja korrelaattorin syötön yhtenäisesti.
        /// </summary>
        private void OnPluginDetection(DetectionResult r)
        {
            if (r == null || string.IsNullOrEmpty(r.MacAddress)) return;

            _alerts.Add(r.AlertCategory ?? "Custom", r.MacAddress, r.Detail);
            _alertDispatcher?.SendAsync(r.DetectorName ?? "Detektori",
                r.MacAddress, r.Detail, r.Severity);

            // Syötä korrelaattorille jos indikaattori annettu
            if (r.Indicator.HasValue)
                _correlator.AddIndicator(r.MacAddress, r.Indicator.Value,
                    _oui.Lookup(r.MacAddress));

            AppLogger.Log($"[Plugin] {r.DetectorName}: {r.MacAddress} — {r.Detail}");
        }


        public string ExportComplianceReport(ComplianceReport r)
            => _exporter.ExportComplianceReport(r, _cfg.SaveDirectory ?? ".");
        public List<string>         GetRouterBlockLog()  => _routerContainment?.GetBlockLog() ?? new System.Collections.Generic.List<string>();
        public List<DeviceProfile>  GetDeviceProfiles()  => _behavior?.GetProfiles() ?? new System.Collections.Generic.List<DeviceProfile>();
        public List<HoneypotEvent>  GetHoneypotEvents()  => _honeypot?.GetRecentEvents() ?? new System.Collections.Generic.List<HoneypotEvent>();
        public bool  StartHoneypotSoftAp(string ssid = null) => _honeypot?.StartSoftAp(ssid) ?? false;
        public void  StopHoneypotSoftAp()                    => _honeypot?.StopSoftAp();
        public List<HiddenNodeStat> GetHiddenNodeStats() => _hiddenNodeTracker.GetStats();
        public List<DeauthEvent>    GetRecentDeauths()   => _deauthTracker.GetRecentEvents();
        public List<(string Host, DateTime LastSeen)> GetDnsHostnames()  => _hiddenNodeTracker.GetDnsHostnames();
        public List<(string Sni, DateTime LastSeen)>  GetTlsSnis()       => _hiddenNodeTracker.GetTlsSnis();

        // ── Update ────────────────────────────────────────────────

        // ── Tietoturvatyypin haku WLAN API:sta ───────────────────
        // EnumerateAvailableNetworks() palauttaa AuthenticationAlgorithm per SSID
        // välittömästi — ei tarvita beacon-kehyksiä pakettikaappauksesta.
        // Tätä käytetään fallbackina kun passiivinen skannaus ei ole vielä
        // toimittanut BSSID-kohtaista tietoa.
        private void RefreshSecurityFromWlanApi()
        {
            try
            {
                // SSID → tietoturvatyyppi -kartta WLAN API:sta
                var ssidSecurity = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (var net in NativeWifi.EnumerateAvailableNetworks())
                {
                    string ssid = net.Ssid?.ToString();
                    if (string.IsNullOrEmpty(ssid)) continue;
                    string sec = MapAuthAlgorithm(net.AuthenticationAlgorithm);
                    if (sec == null) continue;
                    if (!ssidSecurity.TryGetValue(ssid, out string other)) { ssidSecurity[ssid] = sec; continue; }
                    if (other == sec || other == "") continue;

                    // Sama nimi kahdella eri salauksella. Avoin kopio suojatusta verkosta on Evil Twinin tunnusmerkki.
                    ssidSecurity[ssid] = ""; // ei voi päätellä, kumpi kuuluu millekin BSSID:lle
                    if (sec is "Open" or "WEP" || other is "Open" or "WEP")
                    {
                        string msg = $"Epäilyttävä '{ssid}': verkko näkyy sekä suojattuna että suojaamattomana ({other} / {sec})";
                        _alerts.Add("EvilTwin", ssid, msg);
                        _alertDispatcher?.SendAsync("EvilTwin", ssid, msg, 2);
                    }
                }

                if (ssidSecurity.Count == 0) return;

                // Sovita SSID → BSSID ja päivitä _securityByBssid
                // Passiivisen kaappauksen antama BSSID-kohtainen tieto on
                // tarkempaa (esim. WPA2/3 mixed) joten se ei ylikirjoita.
                lock (_lock)
                {
                    foreach (var kv in _aps)
                    {
                        string bssid = kv.Key;
                        string ssid  = kv.Value.Ssid ?? "";
                        if (_securityByBssid.ContainsKey(bssid)) continue; // passiivinen tieto etusijalla
                        if (ssidSecurity.TryGetValue(ssid, out string sec) && sec != "")
                            _securityByBssid[bssid] = sec;
                    }
                }
            }
            catch (Exception ex) { AppLogger.Log($"[Security] WLAN API: {ex.Message}"); }
        }

        /// <summary>
        /// Muuntaa ManagedNativeWifi-kirjaston arvon ohjelman tunnisteeksi. Vertailu tehdään
        /// nimillä: kirjaston numerot poikkeavat Windowsin DOT11_AUTH_ALGORITHM-vakioista,
        /// minkä takia WPA3-verkot näkyivät aiemmin tuntemattomina ("?").
        /// </summary>
        internal static string MapAuthAlgorithm(AuthenticationAlgorithm auth) => auth switch
        {
            AuthenticationAlgorithm.Open         => "Open",
            AuthenticationAlgorithm.Shared       => "WEP",
            AuthenticationAlgorithm.WPA          => "WPA",
            AuthenticationAlgorithm.WPA_PSK      => "WPA",
            AuthenticationAlgorithm.WPA_NONE     => "WPA",
            AuthenticationAlgorithm.RSNA         => "WPA2-Ent",
            AuthenticationAlgorithm.RSNA_PSK     => "WPA2",
            AuthenticationAlgorithm.WPA3_ENT     => "WPA3-Ent",
            AuthenticationAlgorithm.WPA3_ENT_192 => "WPA3-Ent",
            AuthenticationAlgorithm.WPA3_SAE     => "WPA3",
            AuthenticationAlgorithm.OWE          => "OWE",
            _ => null
        };

        // Uudet tukiasemat odottavat salaustiedon saapumista ennen vertailua
        private readonly Dictionary<string, DateTime> _evilTwinPending = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, DateTime> _lastDbTouch     = new(StringComparer.OrdinalIgnoreCase);
        private DateTime _learningUntil = DateTime.MinValue;

        /// <summary>Päivittää laitekannan enintään kerran minuutissa. Palauttaa true täysin uudelle laitteelle.</summary>
        private bool TouchDeviceBaseline(string bssid, string ssid, int channel, DateTime now)
        {
            bool firstThisSession = !_lastDbTouch.TryGetValue(bssid, out var last);
            if (!firstThisSession && (now - last).TotalSeconds < 60) return false;
            _lastDbTouch[bssid] = now;
            if (_db == null) return firstThisSession;
            try
            {
                string vendor = _oui.LookupAccessPoint(bssid);
                bool isNew = _db.UpsertDevice(bssid, vendor, "", ssid);
                if (isNew)
                    _db.AddIncident("NewDevice", bssid, $"Uusi AP: '{ssid}' {bssid} ({vendor}) CH{channel}", 1);
                return isNew;
            }
            catch (Exception ex) { AppLogger.Log($"[DB] {ex.Message}"); return firstThisSession; }
        }

        /// <summary>
        /// Vertaa uutta tukiasemaa saman nimen tunnettuihin. Aiempi vertailu ei koskaan
        /// käynnistynyt, koska uusi BSSID lisättiin tunnettujen joukkoon ennen sitä.
        /// </summary>
        private void CheckEvilTwin(string bssid, string ssid, DateTime now,
            List<(string type, string bssid, string msg)> pending)
        {
            if (!_evilTwinPending.TryGetValue(bssid, out var since)) return;
            if (string.IsNullOrEmpty(ssid)) return;
            _securityByBssid.TryGetValue(bssid, out string sec);
            // Salaustieto päivittyy 30 s välein; odotetaan sitä enintään minuutti
            if (string.IsNullOrEmpty(sec) && (now - since).TotalSeconds < 60) return;
            _evilTwinPending.Remove(bssid);

            if (!_ssidToBssids.TryGetValue(ssid, out var group)) return;
            var siblings = group
                .Where(b => !_evilTwinPending.ContainsKey(b))
                .Select(b => new EvilTwinEvaluator.KnownAp(b,
                    _securityByBssid.TryGetValue(b, out var x) ? x : ""));
            string why = EvilTwinEvaluator.Evaluate(bssid, sec, siblings, _cfg.MacRandomizationFilter, out _);
            if (why != null) pending.Add(("EvilTwin", bssid, $"Epäilyttävä '{ssid}': {why}"));
        }

        /// <summary>
        /// Lukee yhdistetyn tukiaseman. Tämä puuttui, joten yhdistetty verkko, roaming,
        /// mesh-seuranta ja kanavasuositus eivät toimineet.
        /// </summary>
        private string ReadConnectedBssid()
        {
            try
            {
                foreach (var itf in NativeWifi.EnumerateInterfaces())
                {
                    var (result, conn) = NativeWifi.GetCurrentConnection(itf.Id);
                    if (result != ActionResult.Success || conn?.Bssid == null) continue;
                    string bssid = conn.Bssid.ToString();
                    // Oman verkon salaus saadaan suoraan yhteydestä
                    string sec = MapAuthAlgorithm(conn.AuthenticationAlgorithm);
                    if (sec != null) _securityByBssid[bssid] = sec;
                    return bssid;
                }
            }
            catch (UnauthorizedAccessException) { _scanLastErrorHint = "Vihje: Location-permission voi puuttua (Win11 24H2+)."; }
            catch (Exception ex) { AppLogger.Log($"[Update] Yhteys: {ex.Message}"); }
            return null;
        }

        public void Update()
        {
            if (_cts.IsCancellationRequested) return;
            var now = DateTime.Now;

            string connBeforeUpdate = ConnectedBssidSafe;
            ConnectedBssidSafe = ReadConnectedBssid();
            // ConnectedBssidSafe päivitetään BSS-skannauksen yhteydessä
            // suoraan PassiveChannelScanner:n beacon-datan perusteella.

            // ── Roaming-jäljitys ─────────────────────────────────────
            string connNow = ConnectedBssidSafe;
            if (!string.IsNullOrEmpty(connBeforeUpdate) && !string.IsNullOrEmpty(connNow)
                && !string.Equals(connBeforeUpdate, connNow, StringComparison.OrdinalIgnoreCase))
            {
                int newRssi = 0;
                lock (_lock) { if (_aps.TryGetValue(connNow, out var ap)) newRssi = ap.Rssi; }
                _alerts.Add("Roaming", connNow,
                    $"Roaming: {connBeforeUpdate} ({_prevConnectedRssi} dBm) " +
                    $"→ {connNow} ({newRssi} dBm)");
                AppLogger.Log($"[Roaming] {connBeforeUpdate} → {connNow}");
            }
            if (!string.IsNullOrEmpty(connNow))
            {
                lock (_lock) { if (_aps.TryGetValue(connNow, out var ap)) _prevConnectedRssi = ap.Rssi; }
            }

            if (ShouldTriggerScan(now)) TryStartActiveScan(now, forced: false);

            IEnumerable<BssNetworkPack> all;
            try   { all = NativeWifi.EnumerateBssNetworks().ToList(); } // haku on laiska: ilman ToListiä virhe ohittaisi catchin
            catch (UnauthorizedAccessException) { _scanLastErrorHint = "Vihje: Location-permission voi puuttua."; all = Enumerable.Empty<BssNetworkPack>(); }
            catch (Exception ex) { AppLogger.Log($"[Update] BSS: {ex.Message}"); all = Enumerable.Empty<BssNetworkPack>(); }

            var dedup = new Dictionary<string, BssNetworkPack>(StringComparer.OrdinalIgnoreCase);
            foreach (var ap in all)
            {
                var key = ap.Bssid.ToString();
                if (!dedup.TryGetValue(key, out var existing) || ap.Rssi > existing.Rssi) dedup[key] = ap;
            }

            bool anyChange = false;
            var  pending   = new List<(string type, string bssid, string msg)>();

            lock (_lock)
            {
                foreach (var ap in dedup.Values)
                {
                    string bssid   = ap.Bssid.ToString();
                    string newSsid = ap.Ssid.ToString();
                    int    newRssi = ap.Rssi;
                    int    newCh   = ap.Channel;
                    string newPhy  = ap.PhyType.ToString();

                    if (!_aps.TryGetValue(bssid, out var entry))
                    {
                        entry = new AccessPointSnapshot();
                        _aps[bssid] = entry;
                        anyChange = true;
                    }
                    bool isNewAp = TouchDeviceBaseline(bssid, newSsid, newCh, now);

                    if (entry.Ssid != newSsid || entry.Rssi != newRssi ||
                        entry.Channel != newCh || entry.Phy != newPhy) anyChange = true;

                    entry.Bssid = bssid; entry.Ssid = newSsid; entry.Rssi = newRssi;
                    entry.Channel = newCh; entry.Phy = newPhy; entry.LastSeen = now;
                    entry.FrequencyMhz = ap.Frequency / 1000; // kirjasto antaa kilohertsit

                    int cap    = Math.Max(20, _cfg.MaxHistoryPoints);
                    var stats  = _signalStats.GetOrAdd(bssid, _ => new SignalStats(cap));
                    stats.AddPoint(newRssi, now);

                    // ── SSID-seuranta ja Evil Twin ─────────────────
                    bool ssidKnown = _knownSsidByBssid.TryGetValue(bssid, out string knownSsid);
                    if (!ssidKnown)
                    {
                        _knownSsidByBssid[bssid] = newSsid;
                        _securityByBssid.TryGetValue(bssid, out string initSec);
                        _knownApDetails[bssid] = (OuiDatabase.Normalize(bssid), initSec ?? "", newCh);
                        if (!_ssidToBssids.ContainsKey(newSsid))
                            _ssidToBssids[newSsid] = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        _ssidToBssids[newSsid].Add(bssid);
                        if (isNewAp && now > _learningUntil) _evilTwinPending[bssid] = now;
                        if (_cfg.AlertOnNewAp && isNewAp)
                            pending.Add(("NewAP", bssid, $"Uusi AP: '{newSsid}' RSSI {newRssi} dBm CH{newCh}"));
                    }
                    else if (!string.Equals(knownSsid, newSsid, StringComparison.Ordinal))
                    {
                        // Piilotettu verkko näkyy vuoroin tyhjänä ja nimellä — se ei ole nimenvaihto.
                        if (knownSsid.Length > 0 && newSsid.Length > 0)
                            pending.Add(("EvilTwin", bssid, $"SSID muuttui! '{knownSsid}' → '{newSsid}'"));
                        if (newSsid.Length > 0)
                        {
                            if (_ssidToBssids.TryGetValue(knownSsid, out var oldGroup)) oldGroup.Remove(bssid);
                            if (!_ssidToBssids.TryGetValue(newSsid, out var newGroup))
                                _ssidToBssids[newSsid] = newGroup = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                            newGroup.Add(bssid);
                            _knownSsidByBssid[bssid] = newSsid;
                        }
                        anyChange = true;
                    }

                    CheckEvilTwin(bssid, newSsid, now, pending);

                    bool wasWeak = _alerts.IsWeakSignal(bssid);
                    // Naapurien heikot verkot ovat normaaleja: vain oman yhteyden heikkeneminen on hälytys
                    bool isOwnAp = string.Equals(bssid, ConnectedBssidSafe, StringComparison.OrdinalIgnoreCase);
                    if (isOwnAp && !wasWeak && newRssi <= _cfg.RssiAlertThreshold)
                    {
                        _alerts.SetWeakSignal(bssid, true);
                        pending.Add(("WeakSignal", bssid,
                            $"Signaali heikko: '{newSsid}' {newRssi} dBm (raja {_cfg.RssiAlertThreshold} dBm)"));
                    }
                    else if (wasWeak && newRssi >= _cfg.RssiAlertClearThreshold)
                        _alerts.SetWeakSignal(bssid, false);
                }

                var stale = _aps.Where(kv => (now - kv.Value.LastSeen) > _staleApTtl)
                                .Select(kv => kv.Key).ToList();
                if (stale.Count > 0) anyChange = true;
                foreach (var key in stale)
                {
                    _aps.Remove(key);
                    _trafficByBssid.TryRemove(key, out _);
                    _signalStats.TryRemove(key, out _);
                    _oui.InvalidateCache(key);
                    _knownSsidByBssid.TryGetValue(key, out var oldSsid);
                    _knownSsidByBssid.Remove(key);
                    _knownApDetails.Remove(key);
                    _evilTwinPending.Remove(key);
                    _behaviorTrafficBaseline.TryRemove(key, out _);
                    _alerts.SetWeakSignal(key, false);
                    if (oldSsid != null && _ssidToBssids.TryGetValue(oldSsid, out var siblings))
                        siblings.Remove(key);
                }
            }

            foreach (var (t, b, m) in pending)
            {
                _alerts.Add(t, b, m);
                if (t == "EvilTwin")
                {
                    int conf = m.Contains("VARMENNETTU") ? 3 : m.Contains("heikompi") ? 2 : 1;
                    _alertDispatcher?.SendAsync("EvilTwin", b, m, conf);
                    if (conf >= 2 && _pcapRecorder != null) TriggerPcap(b, "EvilTwin");
                    if (conf >= 2) TryBlock(b, $"Evil Twin: {m.Substring(0, Math.Min(60, m.Length))}");

                }
            }

            // Käsittele deauth-myrskyhälytykset
            ProcessDeauthAlerts();

            // SSID-muutosseuranta delegoidaan SsidChangeTracker:lle
            // (kutsutaan GetAnalysisSnapshot:ssa kunkin AP:n kohdalla)

            // Täydennä tietoturvatiedot WLAN API:sta niille AP:ille joille passiivinen
            // skannaus ei ole vielä toimittanut tietoa.
            // KORJAUS: Throttlattu — enintään kerran per SecurityRefreshIntervalSec.
            // Aiempi versio kutsui NativeWifi.EnumerateAvailableNetworks() joka kierroksella.
            if ((now - _lastSecurityRefresh).TotalSeconds >= SecurityRefreshIntervalSec)
            {
                RefreshSecurityFromWlanApi();
                _lastSecurityRefresh = now;
            }

            // Poista ChannelLoadTracker:sta pitkään näkymättömät AP:t (2× staleApTtl)
            _channelLoad.Prune(_staleApTtl + _staleApTtl);

            if (dedup.Count > 0) _lastBssRefresh = now;
            if (anyChange) Interlocked.Exchange(ref _dirty, 1);
        }

        // ── Analyysi ──────────────────────────────────────────────

        public List<AnalyzedAccessPoint> GetAnalysisSnapshot()
        {
            Dictionary<string, AccessPointSnapshot> apsCopy;
            lock (_lock)
            {
                apsCopy = new Dictionary<string, AccessPointSnapshot>(_aps.Count, StringComparer.OrdinalIgnoreCase);
                foreach (var kv in _aps)
                    apsCopy[kv.Key] = new AccessPointSnapshot
                    {
                        Bssid    = kv.Value.Bssid,    Ssid    = kv.Value.Ssid,
                        Rssi     = kv.Value.Rssi,     Channel = kv.Value.Channel,
                        Phy      = kv.Value.Phy,      LastSeen = kv.Value.LastSeen,
                        FrequencyMhz = kv.Value.FrequencyMhz
                    };
            }

            var chCounts     = new Dictionary<int, int>();
            var wideChannels = new HashSet<int>();
            foreach (var ap in apsCopy.Values)
            {
                if (ap.Channel <= 0) continue;
                chCounts.TryGetValue(ap.Channel, out int cnt);
                chCounts[ap.Channel] = cnt + 1;
                if (ap.Channel <= 14 && !string.IsNullOrEmpty(ap.Phy))
                {
                    string p = ap.Phy.ToUpperInvariant();
                    if (p.Contains("N") || p.Contains("AC") || p.Contains("AX")) wideChannels.Add(ap.Channel);
                }
            }

            _bestChannel2G = ChannelAnalyzer.CalcBestChannel2G(chCounts, wideChannels);
            string connected = ConnectedBssidSafe;
            var    list      = new List<AnalyzedAccessPoint>(apsCopy.Count);

            // BSS Load -kanavakohtainen käyttöastekartta ChannelAnalyzer:lle
            var channelUtilMap = _channelLoad.GetPerChannelAverage();

            foreach (var kv in apsCopy)
            {
                string bssid = kv.Key;
                var    snap  = kv.Value;
                long   bytes = _trafficByBssid.TryGetValue(bssid, out var b) ? b : 0;

                // KORJAUS 1+4: Syötä DELTA-liikennebytejä BehaviorProfilerille.
                // Aiempi bugi (#4): kumulatiivinen _trafficByBssid-arvo syötettiin
                // joka kierroksella → profilerille kertyi moninkertainen summa.
                // Nyt lasketaan delta edellisestä kierroksesta.
                double base_ = (100 + snap.Rssi) + (Math.Log10(bytes + 1) * 5.0);
                int    ch    = snap.Channel;

                // KORJAUS: Käytetään uutta ylikuormitusta joka ottaa BSS Load -datan huomioon.
                // Aiempi versio kutsui [Obsolete]-versiota beacon-intervalleilla.
                var (co, adj, penalty) = _channels.CalcInterference(ch, chCounts, channelUtilMap);

                var sigStats = _signalStats.TryGetValue(bssid, out var ss) ? ss : null;
                bool isConn  = !string.IsNullOrEmpty(connected) &&
                               string.Equals(bssid, connected, StringComparison.OrdinalIgnoreCase);
                _securityByBssid.TryGetValue(bssid, out string sec);

                // Kyvykkyydet passiivisesta skannauksesta (HT/VHT/HE, SNR, roaming)
                _passiveInfoByBssid.TryGetValue(bssid, out PassiveBeaconInfo passiveInfo);

                // Pieni bonus 5/6 GHz -kanaville: luonnostaan vähemmän ruuhkautuneita
                string band = ChannelAnalyzer.PhyToBand(snap.Phy, ch, snap.FrequencyMhz);
                double bandBonus = band switch { "5 GHz" => 3.0, "6 GHz" => 5.0, _ => 0.0 };

                // KORJAUS: Yhteyden bonus 0.01 → 5.0, jotta yhdistetty AP pysyy listan kärjessä
                // vaikka lähellä olisi marginaalisesti paremman signaalin AP.
                double score = Math.Max(0, base_ - penalty + bandBonus + (isConn ? 5.0 : 0.0));

                list.Add(new AnalyzedAccessPoint
                {
                    Bssid = bssid,
                    Ssid  = string.IsNullOrWhiteSpace(snap.Ssid) ? "<piilotettu>" : snap.Ssid,
                    Rssi  = snap.Rssi, Channel = ch,
                    Band  = band,
                    Phy   = snap.Phy, TrafficBytes = bytes,
                    Vendor = _oui.LookupAccessPoint(bssid), IsConnected = isConn,
                    Security = sec ?? "?",
                    CoChannelCount = co, AdjacentOverlapCount = adj, InterferencePenalty = penalty,
                    SignalTrend  = sigStats?.Trend  ?? 0.0,
                    SignalJitter = sigStats?.Jitter ?? 0.0,
                    StabilityTag = ChannelAnalyzer.JitterToTag(sigStats?.Jitter ?? 0.0),
                    LastSeen = snap.LastSeen,
                    Score = score,
                    Grade = ChannelAnalyzer.RssiToGrade(snap.Rssi),
                    ChannelUtilization = _channelLoad.GetUtilization(bssid),
                    StationCount       = _channelLoad.GetStationCount(bssid),
                    // ── Kyvykkyystiedot passiivisesta skannauksesta ──
                    PhyGeneration   = passiveInfo?.PhyGeneration,
                    MaxDataRateMbps = passiveInfo?.MaxDataRateMbps,
                    SpatialStreams  = passiveInfo?.SpatialStreams,
                    ChannelWidthMhz = passiveInfo?.ChannelWidthMhz,
                    SnrDb           = passiveInfo?.SnrDb,
                    Supports80211k  = passiveInfo?.Supports80211k ?? false,
                    Supports80211v  = passiveInfo?.Supports80211v ?? false,
                    Supports80211r  = passiveInfo?.Supports80211r ?? false,
                    PmfCapable      = passiveInfo?.PmfCapable  ?? false,
                    PmfRequired     = passiveInfo?.PmfRequired ?? false,
                });
            }

            var result = list.OrderByDescending(x => x.Score).ToList();

            // Mesh-suositus
            var ssidGrp = new Dictionary<string, List<AnalyzedAccessPoint>>(StringComparer.OrdinalIgnoreCase);
            foreach (var ap in result)
            {
                string k = ap.Ssid ?? "";
                if (!ssidGrp.ContainsKey(k)) ssidGrp[k] = new List<AnalyzedAccessPoint>();
                ssidGrp[k].Add(ap);
            }
            foreach (var grp in ssidGrp.Values)
            {
                if (grp.Count < 2) continue;
                int best = grp.Max(a => a.Rssi);
                foreach (var ap in grp)
                {
                    if (ap.IsConnected && ap.Rssi < best - 5) ap.MeshNote = $"⬆ Parempi AP ({best} dBm)";
                    else if (!ap.IsConnected && ap.Rssi == best) ap.MeshNote = "★ Paras AP tässä verkossa";
                }

                // Band steering -tunnistus: sama SSID sekä 2.4 GHz:llä että 5/6 GHz:llä
                var bands = grp.Select(a => a.Band ?? "").Distinct().ToList();
                bool has24 = bands.Any(b => b.Contains("2.4"));
                bool has5or6 = bands.Any(b => b.Contains("5") || b.Contains("6"));
                if (has24 && has5or6)
                {
                    // Tarkista onko sama valmistaja (OUI) → sama reititin
                    var vendors = grp.Select(a => a.Vendor ?? "")
                                     .Where(v => v != "Unknown").Distinct().ToList();
                    bool sameVendor = vendors.Count <= 1;
                    string tag = sameVendor ? " 📡 Band steering" : " 📡 Dual-band";
                    foreach (var ap in grp)
                        ap.MeshNote = string.IsNullOrEmpty(ap.MeshNote)
                            ? tag.Trim() : ap.MeshNote + tag;
                }
            }
            // Enable6GhzSupport=false → suodata 6 GHz AP:t pois tuloksista
            if (!_cfg.Enable6GhzSupport)
                result.RemoveAll(ap => ap.Band == "6 GHz");

            return result;
        }

        /// <summary>
        /// Kutsutaan kerran kierroksessa. Tämä oli aiemmin GetAnalysisSnapshotissa, jota myös
        /// dashboardin HTTP-pyynnöt kutsuvat, joten samat tapahtumat kirjautuivat useasti.
        /// </summary>
        private void TrackTrafficAndSsid(AnalyzedAccessPoint ap)
        {
            long delta = TrafficDelta(_behaviorTrafficBaseline, ap.Bssid, ap.TrafficBytes);
            if (delta > 0) _behavior?.RecordTraffic(ap.Bssid, ap.Vendor ?? "", delta);
            if (ap.Ssid != "<piilotettu>") _ssidTracker.Track(ap.Bssid, ap.Ssid);
        }

        /// <summary>Liikenne edellisen kutsun jälkeen. Laskurin nollaus käsitellään uutena alkuna.</summary>
        internal static long TrafficDelta(ConcurrentDictionary<string, long> baseline, string key, long total)
        {
            baseline.TryGetValue(key, out long prev);
            baseline[key] = total;
            return total >= prev ? total - prev : total;
        }

        public void RunPeriodicSideEffects(List<AnalyzedAccessPoint> snap)
        {
            foreach (var ap in snap) TrackTrafficAndSsid(ap);

            _channels.UpdateHourlyInterference(snap);
            CheckRoamSuggestion(snap);

            // Mesh-topologia päivitetään joka kierroksella
            _mesh.Update(snap, ConnectedBssidSafe, _oui);

            // Kanavasuositus kun häiriö ylittää kynnyksen (max 1 krt / 30 min)
            if ((DateTime.Now - _lastChannelRecommendationAt).TotalMinutes >= 30)
                CheckChannelRecommendation(snap);

            // Aikataulutettu compliance-raportti (viikonpäivä + tunti)
            if (_cfg.ComplianceScheduleDay >= 0)
                CheckScheduledCompliance(snap);

            // PCAP-hakemiston siivous (kerran tunnissa)
            if ((DateTime.Now - _lastPcapCleanupAt).TotalHours >= 1)
            {
                _lastPcapCleanupAt = DateTime.Now;
                try { _db?.PruneIncidents(90); } catch (Exception ex) { AppLogger.Log($"[DB] {ex.Message}"); }
                if (_cfg.EnableAutoCapture)
                    PcapRecorder.CleanupDirectory(
                        _cfg.CaptureDirectory,
                        _cfg.CaptureRetentionDays,
                        _cfg.CaptureMaxDirectorySizeMb);
            }

            // Behavioral IDS: tarkista anomaliat kerran minuutissa
            if ((DateTime.Now - _lastBehaviorCheck).TotalMinutes >= 1)
            {
                _lastBehaviorCheck = DateTime.Now;
                // EAPOL-anomaliat (PMKID-keräily)
                var eapolAlerts = _eapolTracker.DrainAlerts();
                foreach (var ea in eapolAlerts)
                {
                    _alerts.Add("EapolAttack", ea.ClientMac, ea.Detail);
                    _alertDispatcher?.SendAsync("PMKID-keräily",
                        ea.ClientMac, ea.Detail, 2);
                    AppLogger.Log($"[EAPOL] {ea.Detail}");
                    _correlator.AddIndicator(ea.ClientMac, ThreatIndicator.EapolAttack, _oui.Lookup(ea.ClientMac));
                }
                var anomalies = _behavior?.RunChecks() ?? new System.Collections.Generic.List<AnomalyAlert>();
                foreach (var a in anomalies)
                {
                    _alerts.Add($"Anomaly_{a.Rule}", a.MacAddress, a.Detail);
                    _alertDispatcher?.SendAsync($"Anomaly: {a.Rule}", a.MacAddress,
                        $"{a.Detail} (Score: {a.Score}/100)",
                        a.Score >= 90 ? 3 : a.Score >= 60 ? 2 : 1);
                    AnomalyDetected?.Invoke(a);

                    // Syötä BehaviorProfiler-anomaliat ThreatCorrelator:lle
                    ThreatIndicator? ind = a.Rule switch {
                        "ARP_SWEEP"     => ThreatIndicator.ArpSweep,
                        "DNS_EXPLOSION" => ThreatIndicator.DnsExplosion,
                        "NIGHT_ACTIVITY"=> ThreatIndicator.NightActivity,
                        "TRAFFIC_SPIKE" => ThreatIndicator.TrafficSpike,
                        "DATA_EXFIL"    => ThreatIndicator.DataExfil,
                        _               => (ThreatIndicator?)null
                    };
                    if (ind.HasValue)
                        _correlator.AddIndicator(a.MacAddress, ind.Value,
                            _oui.Lookup(a.MacAddress));
                }

                // ARP-välimuistin pollaus + siivous
                _arpPoison.PollArpCache();
                _beaconing.Prune();
                _dnsTunnel.Prune();
                _correlator.Prune();
                _detectorManager.PruneAll();
            }
        }

        private void CheckChannelRecommendation(List<AnalyzedAccessPoint> snap)
        {
            var connAp = snap.FirstOrDefault(a => a.IsConnected);
            if (connAp == null) return;

            // Laske häiriö nykyisellä kanavalla
            if (connAp.InterferencePenalty < _cfg.ChannelRecommendationThreshold) return;

            // Etsi paras vaihtoehtokanava (2.4 GHz: 1, 6, 11)
            int[] candidates2G = { 1, 6, 11 };
            int[] candidates5G = { 36, 40, 44, 48, 149, 153, 157, 161 };
            var candidates = connAp.Band == "2.4 GHz" ? candidates2G : candidates5G;

            var countByChannel = snap.GroupBy(a => a.Channel)
                                     .ToDictionary(g => g.Key, g => g.Count());
            int bestCh    = connAp.Channel;
            int bestCount = int.MaxValue;

            foreach (int ch in candidates)
            {
                if (ch == connAp.Channel) continue;
                countByChannel.TryGetValue(ch, out int cnt);
                if (cnt < bestCount) { bestCount = cnt; bestCh = ch; }
            }

            if (bestCh == connAp.Channel) return;

            _lastChannelRecommendationAt = DateTime.Now;
            string msg = $"Kanavasuositus: vaihda kanavalta {connAp.Channel} kanavalle {bestCh} " +
                         $"— häiriö {connAp.InterferencePenalty:F1} → arv. {bestCount * _cfg.CoChannelPenaltyWeight:F1} " +
                         $"('{connAp.Ssid}', {connAp.Band})";

            AppLogger.Log($"[Channel] {msg}");
            _alerts.Add("ChannelRecommendation", connAp.Bssid, msg);

            if (_cfg.ChannelRecommendationWebhook)
                _alertDispatcher?.SendAsync("Kanavasuositus", connAp.Ssid, msg, 1);
        }

        private void CheckScheduledCompliance(List<AnalyzedAccessPoint> snap)
        {
            var now = DateTime.Now;
            // Laukaise vain oikeana viikonpäivänä + tunnin ikkunassa
            if ((int)now.DayOfWeek != _cfg.ComplianceScheduleDay) return;
            if (now.Hour != _cfg.ComplianceScheduleHour) return;
            // Vain kerran päivässä
            if ((now - _lastComplianceReportAt).TotalHours < 23) return;

            _lastComplianceReportAt = now;
            System.Threading.Tasks.Task.Run(() =>
            {
                try
                {
                    var report = ComplianceChecker.Check(snap, _alerts.GetAll(), _eapolTracker.GetSummary());
                    string path = _exporter.ExportComplianceReport(report, _cfg.SaveDirectory ?? ".");
                    string summary = $"Automaattinen compliance-raportti: {report.OverallGrade} ({report.Score}/100) — {path}";
                    AppLogger.Log($"[Compliance] {summary}");
                    _alertDispatcher?.SendAsync("Compliance-raportti",
                        $"Arvosana {report.OverallGrade}", summary, 1);
                }
                catch (Exception ex) { AppLogger.Log($"[Compliance] Automaattinen: {ex.Message}"); }
            });
        }

        // ── SSID-muutoshistoria — delegoitu SsidChangeTracker:lle ─

        /// <summary>
        /// Palauttaa viimeisimmät SSID-muutoshälytykset SsidChangeTracker:sta.
        /// Yhteensopivuusmetodi — kutsutaan dashboard-dataa rakennettaessa.
        /// </summary>
        public List<SsidChangeAlert> GetSsidChangeAlerts()
        {
            return _ssidTracker.GetSuspicious()
                .Select(s => new SsidChangeAlert
                {
                    Bssid         = s.Bssid,
                    ChangesPerMin = s.ChangesPerMin,
                    SeenSsids     = _ssidTracker.GetHistory(s.Bssid)
                                       .Select(e => e.NewSsid).Distinct().ToList(),
                    Detail        = $"BSSID {s.Bssid}: {s.ChangesPerMin} vaihtoa/min " +
                                    $"(nykyinen SSID: '{s.CurrentSsid}')"
                }).ToList();
        }

        public List<SsidChangeEvent> GetSsidHistory(string bssid)
            => _ssidTracker.GetHistory(bssid);

        private void CheckRoamSuggestion(List<AnalyzedAccessPoint> snap)
        {
            var ap = snap.FirstOrDefault(a => a.IsConnected);
            if (ap != null && ap.Rssi < -72 && !string.IsNullOrEmpty(ap.MeshNote))
                _alerts.Add("RoamSuggestion", ap.Bssid, $"Harkitse liittymistä: {ap.MeshNote}");
        }

        public List<AlertEntry> GetAlerts()          => _alerts.GetAll();
        public IReadOnlyList<AlertEntry> AlertSnapshot() => _alerts.Snapshot();
        public List<HourlyInterference> GetHourlyStats() => _channels.GetHourlyStats();
        public BeaconInfo GetBeaconInfo(string bssid) =>
            _beaconIntervals.TryGetValue(bssid, out var bi) ? bi : null;

        // ── Kaaviopiirto (delegoi SignalChartRenderer:ille) ────────

        public string[] GetSignalChart(string bssid, int width = 50)
        {
            _signalStats.TryGetValue(bssid, out var stats);
            return SignalChartRenderer.GetSignalChart(stats, bssid, GetBeaconInfo(bssid), width);
        }

        public string[] GetDailyRhythmChart(int barWidth = 20)
            => SignalChartRenderer.GetDailyRhythmChart(GetHourlyStats(), barWidth);

        public string[] GetChannelChart(List<AnalyzedAccessPoint> aps, int barWidth = 20)
            => SignalChartRenderer.GetChannelChart(aps, barWidth);

        public string[] GetSpectrumChart(List<AnalyzedAccessPoint> aps, int width = 60)
            => SignalChartRenderer.GetSpectrumChart(aps, width);

        // ── Tallennus ─────────────────────────────────────────────

        public void SaveJsonReportThrottled(
            List<AnalyzedAccessPoint> snap, List<AlertEntry> alertsSnap = null)
        {
            if (Interlocked.CompareExchange(ref _dirty, 0, 1) == 0) return;
            var now = DateTime.Now;
            if ((now - _lastJsonSave) < TimeSpan.FromSeconds(_cfg.SaveIntervalSeconds))
            { Interlocked.Exchange(ref _dirty, 1); return; }

            alertsSnap ??= GetAlerts();
            _exporter.ExportAll(snap, alertsSnap, BuildHistorySnapshot(), _bestChannel2G);

            if (_lteExporter != null)
            {
                _lteExporter.SaveSnapshot(snap, alertsSnap);
                if ((now - _lastLtePurge) > TimeSpan.FromHours(1))
                {
                    _lteExporter.PurgeOldRows(TimeSpan.FromHours(_cfg.JsonRetentionHours));
                    _lastLtePurge = now;
                }
            }
            _lastJsonSave = now;
        }

        public string ForceExport(
            List<AnalyzedAccessPoint> snap = null, List<AlertEntry> alertsSnap = null)
        {
            try
            {
                Interlocked.Exchange(ref _dirty, 1);
                _lastJsonSave  = DateTime.MinValue;
                snap       ??= GetAnalysisSnapshot();
                alertsSnap ??= GetAlerts();
                string msg = _exporter.ExportAll(snap, alertsSnap, BuildHistorySnapshot(), _bestChannel2G, "manual");
                _lteExporter?.SaveSnapshot(snap, alertsSnap);
                _lastJsonSave = DateTime.Now;
                Interlocked.Exchange(ref _dirty, 0);
                return msg;
            }
            catch (Exception ex) { return $"✗ Vienti epäonnistui: {ex.Message}"; }
        }

        public DashboardData BuildDashboardData(
            List<AnalyzedAccessPoint> snap, SpeedSample speed)
        {
            var allAlerts = _alerts.GetAll();
            var now       = DateTime.Now;

            // ── Hyökkäystason laskenta ──────────────────────────────
            int    attackLevel   = 0;
            string attackSummary = "";
            var recentDeauthAlerts = allAlerts
                .Where(a => (a.Type == "DeauthBroadcast" || a.Type == "DeauthStorm") &&
                            (now - a.Time).TotalMinutes < 5)
                .OrderByDescending(a => a.Time).ToList();

            if (recentDeauthAlerts.Any(a => a.Message.Contains("VARMENNETTU")))
            {
                attackLevel   = 3;
                attackSummary = recentDeauthAlerts
                    .First(a => a.Message.Contains("VARMENNETTU")).Message;
            }
            else if (recentDeauthAlerts.Any(a => a.Message.Contains("TODENN")))
            {
                attackLevel   = 2;
                attackSummary = recentDeauthAlerts.First(a => a.Message.Contains("TODENN")).Message;
            }
            else if (recentDeauthAlerts.Any())
            {
                attackLevel   = 1;
                attackSummary = recentDeauthAlerts.First().Message;
            }

            // ── Evil Twin -strukturointi ────────────────────────────
            var etAlerts = allAlerts
                .Where(a => a.Type == "EvilTwin" && (now - a.Time).TotalMinutes < 10)
                .OrderByDescending(a => a.Time)
                .Take(20).ToList();

            var evilTwinAlerts = etAlerts.Select(a =>
            {
                // Viesti: "Epäilyttävä 'SSID': eri valmistaja (OUI1 vs OUI2)"
                // tai "heikompi salaus (WPA2 → WPA)"
                // tai "*** VARMENNETTU HYÖKKÄYS: MFPR=1 ..."
                int conf = a.Message.Contains("VARMENNETTU") ? 3 :
                           a.Message.Contains("TODENN")      ? 2 : 1;
                string reason = a.Message.Contains("valmistaja") ? "Eri OUI-valmistaja" :
                                a.Message.Contains("salaus")     ? "Heikompi salaus" :
                                a.Message.Contains("PMF")        ? "PMF-protokollarikkomus" :
                                "Epäilyttävä SSID";
                // SSID otetaan heittomerkkien välistä viestistä
                string ssid = "";
                int q1 = a.Message.IndexOf('\'');
                int q2 = q1 >= 0 ? a.Message.IndexOf('\'', q1 + 1) : -1;
                if (q1 >= 0 && q2 > q1) ssid = a.Message.Substring(q1 + 1, q2 - q1 - 1);

                return new EvilTwinAlert
                {
                    Ssid            = ssid,
                    SuspectBssid    = a.Bssid,
                    LegitBssid      = "", // täytetään jos _ssidToBssids:stä saa haettua
                    ConfidenceLevel = conf,
                    Reason          = reason,
                    DetectedAt      = a.Time
                };
            }).ToList();

            var evilTwinBssids = etAlerts
                .Where(a => a.Bssid != null)
                .Select(a => a.Bssid)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            // ── DPI-liikennehavainnot ───────────────────────────────
            // Yhdistetty lista — DNS + TLS-SNI, blacklistatut ensin
            var trafficLog = _hiddenNodeTracker.GetObservations(10);

            // ── Viimeisin hälytykset ────────────────────────────────
            var recentAlerts = allAlerts.Count > 0
                ? allAlerts.GetRange(Math.Max(0, allAlerts.Count - 15), Math.Min(15, allAlerts.Count))
                : new List<AlertEntry>();

            return new DashboardData
            {
                Timestamp         = now,
                Networks          = snap,
                AlertCount        = allAlerts.Count,
                Speed             = speed,
                BestChannel       = _bestChannel2G,
                ScanStatus        = GetScanStatusLine(false),
                IsScanRunning     = IsScanRunning,
                RecentAlerts      = recentAlerts,
                RecentDeauths     = _deauthTracker.GetRecentEvents(60).Take(30).ToList(),
                ActiveAttackLevel = attackLevel,
                AttackSummary     = attackSummary,
                EvilTwinAlerts    = evilTwinAlerts,
                EvilTwinBssids    = evilTwinBssids,
                HiddenNodeStats   = _hiddenNodeTracker.GetStats(),
                TrafficLog        = trafficLog,
                // ── Uudet forensiikka- ja estopaneelit ────────────
                PcapActiveCount   = _pcapRecorder?.ActiveCount ?? 0,
                PcapRecentFiles   = GetRecentPcapFiles(10),
                RouterBlockLog    = (_routerContainment?.GetBlockLog() ?? new System.Collections.Generic.List<string>())
                                     .AsEnumerable().Reverse().Take(20).ToList(),
                EapolSummary      = _eapolTracker.GetSummary(),
                HoneypotEvents    = _honeypot?.GetRecentEvents(20) ?? new System.Collections.Generic.List<HoneypotEvent>(),
                ThreatIntelStatus = _threatIntel?.Status ?? "TI: pois käytöstä",
                ThreatIntelHits   = GetRecentThreatIntelHits(),
                MeshGroups        = _mesh.GetMeshGroups(),
                RecentRoaming     = _mesh.GetRecentRoaming(15),
                CaptivePortals      = _hiddenNodeTracker.GetCaptivePortals()
                    .Select(p => new CaptivePortalInfo { Bssid = p.Bssid, DominantTarget = p.DominantTarget, Pct = p.Pct }).ToList(),
                SsidChangeAlerts    = GetSsidChangeAlerts(),
                CorrelatedThreats   = new System.Collections.Generic.List<CorrelatedThreatAlert>(_correlatedAlerts.TailOf(20)),
                ArpPoisoningAlerts  = new System.Collections.Generic.List<ArpPoisoningAlert>(_arpAlerts.TailOf(20)),
                JA3Results          = new System.Collections.Generic.List<JA3Result>(_ja3Results.TailOf(20)),
                JA4Results          = new System.Collections.Generic.List<JA4Result>(_ja4Results.TailOf(20)),
                DnsTunnelAlerts     = new System.Collections.Generic.List<DnsTunnelAlert>(_dnsTunnelAlerts.TailOf(20)),
                RogueDhcpAlerts     = new System.Collections.Generic.List<RogueDhcpAlert>(_rogueDhcpAlerts.TailOf(10)),
                SensorCoverages     = _sensorMgr?.GetCoverage(),
                Coverage            = _sensorMgr?.GetAggregatedCoverage(),
                Detectors           = _detectorManager.GetStatus(),
                RecentIncidents    = GetRecentIncidents(20),
                BaselineDevices    = GetBaselineDevices(),
                PortScanResults    = _portScanner?.GetAllCached(),
                TotalDevices       = _db?.DeviceCount() ?? 0,
                OpenIncidents      = _db?.OpenIncidentCount() ?? 0,
            };
        }

        // Yhteensopiva korvike TakeLast:lle (.NET Framework + .NET 6+)
        private static System.Collections.Generic.List<T> TailOf<T>(T[] arr, int n)
        {
            int skip = Math.Max(0, arr.Length - n);
            var result = new System.Collections.Generic.List<T>(Math.Min(n, arr.Length));
            for (int i = skip; i < arr.Length; i++) result.Add(arr[i]);
            return result;
        }

     
        private List<ThreatIntelResult> GetRecentThreatIntelHits()
        {
            return new List<ThreatIntelResult>(_tiHits.TailOf(20));
        }

        private List<string> GetRecentPcapFiles(int max)
        {
            try
            {
                string dir = _cfg.CaptureDirectory ?? ".";
                if (!System.IO.Directory.Exists(dir)) return new System.Collections.Generic.List<string>();
                return new System.IO.DirectoryInfo(dir)
                    .GetFiles("*.pcap")
                    .OrderByDescending(f => f.LastWriteTime)
                    .Take(max)
                    .Select(f => $"[{f.LastWriteTime:HH:mm:ss}] {f.Name} ({f.Length / 1024} Kt)")
                    .ToList();
            }
            catch { return new System.Collections.Generic.List<string>(); }
        }

        // Välimuisti: säilytä edellinen snapshot per BSSID, korvaa vain muuttuneet
        private readonly Dictionary<string, List<SignalPoint>> _historyCache =
            new Dictionary<string, List<SignalPoint>>(StringComparer.OrdinalIgnoreCase);
        // KORJAUS: Erillinen lukko _historyCache:lle — BuildHistorySnapshot() kutsutaan
        // pääsilmukasta ilman _lock:ia, mutta _signalStats päivittyy taustasäikeestä.
        private readonly object _historyCacheLock = new();

        private Dictionary<string, List<SignalPoint>> BuildHistorySnapshot()
        {
            int cap = Math.Max(20, _cfg.MaxHistoryPoints);
            lock (_historyCacheLock)
            {
                foreach (var kv in _signalStats)
                {
                    try
                    {
                        if (kv.Value == null) continue;
                        // Ohita muuttumattomat BSSID:t — dirty-lippu kertoo onko uusia pisteitä
                        if (!kv.Value.IsDirty && _historyCache.ContainsKey(kv.Key)) continue;
                        var pts = kv.Value.GetHistory();
                        if (pts != null && pts.Length > 0)
                            _historyCache[kv.Key] = new List<SignalPoint>(
                                pts.Skip(Math.Max(0, pts.Length - cap)));
                        kv.Value.MarkClean();
                    }
                    catch (Exception ex) { AppLogger.Log($"[History] {kv.Key}: {ex.Message}"); }
                }
                // Poista poistettujen AP:iden välimuistimerkinnät
                var active = new HashSet<string>(
                    _signalStats.Keys, StringComparer.OrdinalIgnoreCase);
                foreach (var key in new List<string>(_historyCache.Keys))
                    if (!active.Contains(key)) _historyCache.Remove(key);
                return new Dictionary<string, List<SignalPoint>>(_historyCache, StringComparer.OrdinalIgnoreCase);
            }
        }

        // ── Skannaus ──────────────────────────────────────────────

        private bool ShouldTriggerScan(DateTime now)
        {
            if (IsScanRunning) return false;
            var lastFail = LastScanFailure;
            if (ScanLastOutcome == ScanOutcome.Error && lastFail != DateTime.MinValue &&
                (now - lastFail) > TimeSpan.FromSeconds(_cfg.ScanRetryAfterFailureSeconds)) return true;
            if ((now - _lastActiveScanAttempt) < _minScanInterval) return false;
            bool bssStale = _lastBssRefresh == DateTime.MinValue || (now - _lastBssRefresh) > _bssStaleThreshold;
            int apCount; lock (_lock) apCount = _aps.Count;
            return bssStale || apCount <= _cfg.MinApCountBeforeForceScan;
        }

        private void TryStartActiveScan(DateTime now, bool forced)
        {
            if (Interlocked.CompareExchange(ref _scanInProgress, 1, 0) != 0) return;
            _lastActiveScanAttempt   = now;
            _scanStatus              = forced ? "Skannaus: käynnissä (force)..." : "Skannaus: käynnissä...";
            ScanLastOutcome          = ScanOutcome.Running;
            _scanLastErrorHint       = forced ? "Force scan (S)" : "";
            _scanLastOkInterfaces    = -1;
            _scanLastTotalInterfaces = -1;
            Interlocked.Exchange(ref _scanStartedTicks,  now.Ticks);
            Interlocked.Exchange(ref _scanFinishedTicks, 0);
            int total = 0;
            try { total = NativeWifi.EnumerateInterfaces().Count(); } catch { }
            _scanLastTotalInterfaces = total;
            int timeoutSec = _scanTimeoutSec;

            Task.Run(async () =>
            {
                try
                {
                    var scanned     = await NativeWifi.ScanNetworksAsync(
                        TimeSpan.FromSeconds(timeoutSec), _cts.Token);
                    int ok          = scanned?.Count() ?? 0;
                    _scanLastOkInterfaces = ok;
                    ScanLastOutcome = ScanOutcome.Ok;
                    _scanStatus     = "Skannaus: valmis";
                    Interlocked.Exchange(ref _scanFinishedTicks, DateTime.Now.Ticks);
                    int newSec = total > 0 && ok < total
                        ? Math.Min(10, timeoutSec + 2)
                        : Math.Max(6,  timeoutSec - 1);
                    Volatile.Write(ref _scanTimeoutSec, newSec);
                }
                catch (UnauthorizedAccessException)
                {
                    ScanLastOutcome    = ScanOutcome.Error;
                    _scanStatus        = "Skannaus: virhe";
                    _scanLastErrorHint = "Location-permission voi puuttua (Win11 24H2+).";
                    LastScanFailure    = DateTime.Now;
                    Interlocked.Exchange(ref _scanFinishedTicks, DateTime.Now.Ticks);
                }
                catch (OperationCanceledException)
                {
                    ScanLastOutcome = ScanOutcome.Cancelled;
                    _scanStatus     = "Skannaus: peruttu";
                    Interlocked.Exchange(ref _scanFinishedTicks, DateTime.Now.Ticks);
                }
                catch (Exception ex)
                {
                    ScanLastOutcome = ScanOutcome.Error;
                    _scanStatus     = "Skannaus: virhe";
                    LastScanFailure = DateTime.Now;
                    AppLogger.Log($"[Scan] {ex.Message}");
                    Interlocked.Exchange(ref _scanFinishedTicks, DateTime.Now.Ticks);
                }
                finally { Interlocked.Exchange(ref _scanInProgress, 0); }
            });
        }

        public void ForceScan()
        {
            if (_cts.IsCancellationRequested || IsScanRunning) return;
            TryStartActiveScan(DateTime.Now, forced: true);
        }

        /// <summary>Ulkoinen hälytyksen lisäys (PassiveChannelScanner.ThreatDetected jne.)</summary>
        public void AddAlert(string type, string bssid, string message)
            => _alerts.Add(type, bssid, message);

        public void ResetTraffic() { _trafficByBssid.Clear(); Interlocked.Exchange(ref _dirty, 1); }

        /// <summary>Soveltaa hot-reload-konfiguraation lennossa.</summary>
        public void ApplyConfig(WifiConfig newCfg)
        {
            if (newCfg == null) return;

            // KORJAUS 1: päivitä _cfg itse (ei enää readonly) jotta kaikki uudet kentät
            // (ComplianceScheduleDay, CaptureRetentionDays, ChannelRecommendationThreshold jne.)
            // saadaan hot-reloadin kautta ilman erillistä volatile-kenttää per arvo.
            // Kirjoitetaan vain ApplyConfig:ssa (HotReload-säikeestä), luetaan päälangasta
            // → WifiConfig on ei-mutatoitava arvo-olio → ei tarvita lukkoa.
            _cfg = newCfg;

            _minScanInterval   = TimeSpan.FromSeconds(newCfg.MinScanIntervalSeconds);
            _bssStaleThreshold = TimeSpan.FromSeconds(newCfg.BssStaleThresholdSeconds);
            _staleApTtl        = TimeSpan.FromMinutes(newCfg.StaleApMinutes);
            Volatile.Write(ref _scanTimeoutSec, newCfg.ScanTimeoutSeconds);
            Volatile.Write(ref _rssiAlertThreshold,      newCfg.RssiAlertThreshold);
            Volatile.Write(ref _rssiAlertClearThreshold, newCfg.RssiAlertClearThreshold);
            _alerts.ApplyConfig(newCfg);
            _alertDispatcher?.Apply(newCfg);
            _routerContainment?.Apply(newCfg);
            _threatIntel?.Apply(newCfg);

            // KORJAUS 2: CaptivePortalThresholdPct päivitetään hot-reloadin yhteydessä
            _hiddenNodeTracker.CaptivePortalThresholdPct = newCfg.CaptivePortalDnsThresholdPct;

            AppLogger.Log($"[HotReload] RssiAlert={newCfg.RssiAlertThreshold} dBm, " +
                          $"ScanInterval={newCfg.MinScanIntervalSeconds} s, " +
                          $"Compliance={newCfg.ComplianceScheduleDay}, " +
                          $"ChannelRec={newCfg.ChannelRecommendationThreshold:F0}, " +
                          $"TI={(newCfg.EnableThreatIntel ? "on" : "off")}, " +
                          $"SMTP={(string.IsNullOrEmpty(newCfg.SmtpHost) ? "off" : "on")}");
        }
        public void RequestStop() { try { _cts.Cancel(); } catch (Exception ex) { AppLogger.Log($"[Engine] ReqStop: {ex.Message}"); } }

        public void Stop()
        {
            if (Interlocked.Exchange(ref _stopOnce, 1) != 0) return;
            try { _cts.Cancel(); } catch { }
            try { if (_device != null && _packetHandler != null) _device.OnPacketArrival -= _packetHandler; } catch { }
            try { _device?.StopCapture(); } catch { }
            try { _device?.Close(); } catch { }
            try { (_device as IDisposable)?.Dispose(); } catch { }
            try { _lteExporter?.Dispose(); } catch { }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposeOnce, 1) != 0) return;
            Stop();
            try { _cts.Dispose();             } catch { }
            try { _sensorMgr?.Dispose();      } catch { }
            try { _db?.Dispose();             } catch { }
            try { _behavior?.Dispose();       } catch { }
            try { _honeypot?.Dispose();       } catch { }
            try { _routerContainment?.Dispose(); } catch { }
            try { _threatIntel?.Dispose();    } catch { }
            try { _portScanner = null;        } catch { }
            AppLogger.Log("[Engine] Disposed");
        }
    }
}
