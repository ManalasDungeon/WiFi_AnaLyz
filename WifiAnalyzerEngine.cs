using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;

namespace WifiAnalyzerPro
{
    /// <summary>
    /// Ohjelman ydin käyttöliittymille. Kokoaa osat yhteen ja tarjoaa niiden tiedot:
    /// <see cref="CaptureService"/> kaappaa, <see cref="WlanScanController"/> skannaa,
    /// <see cref="AccessPointTracker"/> seuraa tukiasemia, <see cref="ThreatDetectionHub"/> tunnistaa uhkat,
    /// <see cref="BlockEnforcer"/> estää ja <see cref="PeriodicTasks"/> hoitaa ajastetut työt.
    /// </summary>
    public class WifiAnalyzerEngine : IDisposable
    {
        private readonly EngineServices      _services;
        private readonly CaptureService       _capture;
        private readonly WlanScanController  _scan;
        private readonly AccessPointTracker  _apTracker;
        private readonly ThreatDetectionHub  _detection;
        private readonly PeriodicTasks       _periodic;

        private readonly AlertManager        _alerts;
        private readonly OuiDatabase         _oui;
        private readonly WifiDatabase        _db;
        private readonly SecurityAlertDispatcher _alertDispatcher;
        private readonly ChannelAnalyzer     _channels;
        private readonly ReportExporter      _exporter;
        private readonly LongTermExporter    _lteExporter;
        private readonly PcapRecorder        _pcapRecorder;
        private readonly RouterContainment   _routerContainment;
        private readonly BlockAuditLog       _blockAudit;
        private readonly Timer               _blockExpiry;
        private readonly PortScanner         _portScanner = new();
        private readonly MeshTopologyTracker _mesh        = new();

        private readonly CancellationTokenSource _cts = new();
        private int _stopOnce    = 0;
        private int _disposeOnce = 0;
        private volatile HashSet<string> _ownMacs = new();
        private DateTime _ownMacsRead  = DateTime.MinValue;
        private DateTime _lastJsonSave = DateTime.MinValue;
        private DateTime _lastLtePurge = DateTime.MinValue;

        private WifiConfig _cfg => _services.Config;

        /// <summary>Uusi DNS- tai SNI-havainto. Program.cs välittää sen heti dashboardille.</summary>
        public event Action<TrafficObservation> DpiEventOccurred
        {
            add => _detection.DpiEventOccurred += value; remove => _detection.DpiEventOccurred -= value;
        }
        /// <summary>Honeypot-havainto (Probe Request tai yhteys decoy-AP:hen).</summary>
        public event Action<HoneypotEvent> HoneypotEventOccurred
        {
            add => _detection.HoneypotEventOccurred += value; remove => _detection.HoneypotEventOccurred -= value;
        }
        /// <summary>Poikkeama laitteen normaalista toiminnasta.</summary>
        public event Action<AnomalyAlert> AnomalyDetected
        {
            add => _detection.AnomalyDetected += value; remove => _detection.AnomalyDetected -= value;
        }

        /// <summary>Kaappaus käynnistyi, katkesi tai palautui.</summary>
        public event Action CaptureStateChanged;

        public WifiAnalyzerEngine(WifiConfig cfg)
        {
            L.SetLanguage(cfg.Language);
            string saveDir = string.IsNullOrWhiteSpace(cfg.SaveDirectory) ? "." : cfg.SaveDirectory;

            _alerts          = new AlertManager(cfg);
            _oui             = new OuiDatabase();
            _alertDispatcher = new SecurityAlertDispatcher(cfg);
            _db              = OpenDatabase(System.IO.Path.Combine(saveDir, "wifi_data.db"));
            _services        = new EngineServices
            {
                Config = cfg, Alerts = _alerts, Dispatcher = _alertDispatcher, Oui = _oui,
                Correlator = new ThreatCorrelator(), Db = _db
            };

            _channels          = new ChannelAnalyzer(cfg);
            _exporter          = new ReportExporter(cfg);
            _pcapRecorder      = cfg.EnableAutoCapture ? new PcapRecorder(cfg) : null;
            _routerContainment = new RouterContainment(cfg);
            _blockAudit        = new BlockAuditLog(_routerContainment,
                System.IO.Path.Combine(saveDir, "block_audit.json"));

            // Osat viittaavat toisiinsa funktioiden kautta, joten luontijärjestyksellä ei ole väliä
            _capture      = new CaptureService(_services, _pcapRecorder, f => _apTracker.AccountFrame(f), _cts.Token);
            _scan         = new WlanScanController(_services, _cts.Token);
            var enforcer  = new BlockEnforcer(_services, _routerContainment, _blockAudit,
                () => _apTracker.ConnectedBssidSafe, () => _detection.GatewayMac);
            _apTracker    = new AccessPointTracker(_services, _channels, _scan, enforcer, _capture.TriggerPcap);
            _detection    = new ThreatDetectionHub(_services, enforcer, _capture.TriggerPcap,
                () => _started && _network.Check(), () => _started && _network.IsChanging());
            _network.Changed += n =>
            {
                _detection.OnNetworkChanged(n);
                GatewayChanged?.Invoke(n.Gateway);
            };
            _periodic     = new PeriodicTasks(_services, _apTracker, _detection, _channels, _mesh, _exporter);

            _blockExpiry = new Timer(_ => ExpireBlocks(), null, TimeSpan.FromSeconds(20), TimeSpan.FromSeconds(30));
            _portScanner.ScanCompleted += OnPortScanCompleted;
            _alerts.Added          += SaveToHistory;
            _capture.StateChanged  += () => CaptureStateChanged?.Invoke();
            _capture.Lost          += (reason, last) => _alerts.Add("CaptureLost", "-",
                L.F("msg_capture_lost", reason, last));
            _capture.Restored      += last => _alerts.Add("CaptureRestored", "-",
                L.F("msg_capture_restored", last, DateTime.Now));

            if (cfg.EnableLongTermExport)
                try { _lteExporter = new LongTermExporter(cfg.SaveDirectory); }
                catch (Exception ex) { AppLogger.Log($"[Engine] LTE init: {ex.Message}"); }
        }

        private readonly NetworkTracker _network = new();
        private volatile bool _started;
        private long _nextNetworkCheckMs;
        /// <summary>Kone siirtyi toiseen verkkoon: uuden reitittimen osoite.</summary>
        public event Action<string> GatewayChanged;

        /// <summary>Kytkee radiokuuntelun tulokset verkkolistaan. Sama ohjelmassa ja palvelussa.</summary>
        public void AttachPassiveScanner(PassiveChannelScanner scanner)
        {
            scanner.BeaconReceived += info =>
            {
                if (info.BeaconIntervalTu > 0) UpdateBeaconInterval(info.Bssid, info.BeaconIntervalTu);
                if (!string.IsNullOrEmpty(info.Security)) UpdateSecurity(info.Bssid, info.Security);
                if (info.ChannelUtilization.HasValue)
                    UpdateChannelUtilization(info.Bssid, info.Channel, info.ChannelUtilization, info.StationCount);
                // Kyvykkyystiedot (HT/VHT/HE, SNR, roaming)
                UpdatePassiveInfo(info);
            };
            scanner.Follow(this);
            AttachPacketProcessor(scanner.ProcessPacket);
        }

        private async void ExpireBlocks()
        {
            try { await _blockAudit.ExpireAsync().ConfigureAwait(false); }
            catch (Exception ex) { AppLogger.Log($"[Esto] Vanheneminen: {ex.Message}"); }
        }

        private static WifiDatabase OpenDatabase(string path)
        {
            try { return new WifiDatabase(path); }
            catch (Exception ex)
            {
                Console.WriteLine($"[DB] VIRHE: {ex.GetType().Name}: {ex.Message}");
                AppLogger.Log($"[DB] Avaus epäonnistui: {ex}");
                return null;
            }
        }

        // ── Käynnistys ja pysäytys ────────────────────────────────

        public void Start()
        {
            _oui.LoadIfNeeded();
            _apTracker.BeginLearning(TimeSpan.FromMinutes(2));
            _capture.Start();
            _started = true;
        }

        /// <summary>Ottaa muuttuneet asetukset käyttöön ilman uudelleenkäynnistystä.</summary>
        public void ApplyConfig(WifiConfig newCfg)
        {
            if (newCfg == null) return;
            L.SetLanguage(newCfg.Language);
            _services.Config = newCfg;
            _scan.ApplyConfig(newCfg);
            _apTracker.ApplyConfig(newCfg);
            _alerts.ApplyConfig(newCfg);
            _alertDispatcher.Apply(newCfg);
            _routerContainment.Apply(newCfg);
            _detection.ApplyConfig(newCfg);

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
            _capture.Stop(); // vasta peruutuksen jälkeen, muuten valvonta avaisi kaappauksen uudelleen
            try { _lteExporter?.Dispose(); } catch { }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposeOnce, 1) != 0) return;
            Stop();
            try { _cts.Dispose(); } catch { }
            _detection.Dispose();
            try { _db?.Dispose(); } catch { }
            _blockExpiry.Dispose();
            try { _routerContainment.Dispose(); } catch { }
            AppLogger.Log("[Engine] Disposed");
        }

        // ── Pääsilmukka ───────────────────────────────────────────

        public void Update()
        {
            if (_cts.IsCancellationRequested) return;
            if (_started && Environment.TickCount64 >= _nextNetworkCheckMs)
            {
                _network.Check();
                _nextNetworkCheckMs = Environment.TickCount64 + 8000;
            }
            _apTracker.Update();
            _detection.ProcessDeauthAlerts();
        }

        public List<AnalyzedAccessPoint> GetAnalysisSnapshot() => _apTracker.GetAnalysisSnapshot();
        public void RunPeriodicSideEffects(List<AnalyzedAccessPoint> snap) => _periodic.Run(snap);

        // ── Kaappaus ja skannaus ──────────────────────────────────

        /// <summary>1 = Ethernet, 127 = 802.11 + radiotap. Voimassa Start-kutsun jälkeen.</summary>
        public int    CaptureLinkType => _capture.CaptureLinkType;
        public bool   IsCapturing     => _capture.IsCapturing;
        public string CaptureStatus   => _capture.CaptureStatus;
        public void AttachPacketProcessor(Action<byte[], DateTime> processor) => _capture.AttachPacketProcessor(processor);
        public void DetachPacketProcessor(Action<byte[], DateTime> processor) => _capture.DetachPacketProcessor(processor);

        public bool   IsScanRunning => _scan.IsScanRunning;
        public string GetScanStatusLine(bool withSpinner) => _scan.GetScanStatusLine(withSpinner);
        public void   ForceScan() => _scan.ForceScan();

        /// <summary>Käynnistää manuaalisen PCAP-nauhoituksen dashboardin napista. Palauttaa false, jos nauhoitus ei ole käytössä.</summary>
        public bool StartManualPcap(string reason = "Manual")
        {
            if (_pcapRecorder == null)
            {
                AppLogger.Log("[PCAP] EnableAutoCapture ei ole päällä — nauhoitus ei onnistu");
                return false;
            }
            // Ethernet-kehyksissä ei ole BSSID:tä, joten nauhoitetaan kaikki oma liikenne
            string bssid = CaptureLinkType == 1 ? null : _apTracker.ConnectedBssidSafe;
            AppLogger.Log($"[PCAP] Manuaalinen nauhoitus käynnistetty: {reason}");
            _capture.TriggerPcap(bssid, reason);
            return true;
        }

        // ── Tukiasemat ────────────────────────────────────────────

        public void LoadHistoryFromReport(string path = "wifi_data.json") => _apTracker.LoadHistoryFromReport(path);
        public void UpdateBeaconInterval(string bssid, int intervalTu)    => _apTracker.UpdateBeaconInterval(bssid, intervalTu);
        public void UpdateSecurity(string bssid, string security)         => _apTracker.UpdateSecurity(bssid, security);
        public void UpdatePassiveInfo(PassiveBeaconInfo info)             => _apTracker.UpdatePassiveInfo(info);
        public void UpdateChannelUtilization(string bssid, int channel, int? channelUtilization, int? stationCount = null)
            => _apTracker.UpdateChannelUtilization(bssid, channel, channelUtilization, stationCount);
        public BeaconInfo GetBeaconInfo(string bssid) => _apTracker.GetBeaconInfo(bssid);
        public void   ResetTraffic()       => _apTracker.ResetTraffic();
        public string BestChannel2G        => _apTracker.BestChannel2G;
        public string GetBestChannelLine() => $"Suositeltu 2.4 GHz kanava: {BestChannel2G}";
        public OuiDatabase OuiDb           => _oui;
        public string GetOuiStatusLine()   => _oui.Status;
        public MeshTopologyTracker GetMeshTracker() => _mesh;

        // ── Uhkatunnistus ─────────────────────────────────────────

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

        public void AttachSensorEvents(SensorManager mgr) => _detection.AttachSensorEvents(mgr);
        public void SetGatewayIp(string gwIp)             => _detection.SetGatewayIp(gwIp);
        public void RegisterDetector(IDetector detector)  => _detection.Detectors.Register(detector);
        public List<DetectorStatus> GetDetectorStatus()   => _detection.Detectors.GetStatus();

        public ThreatIntelClient   GetThreatIntelClient() => _detection.ThreatIntel;
        public string              ThreatIntelStatus      => _detection.ThreatIntel.Status;
        public SsidChangeTracker   GetSsidTracker()       => _detection.SsidChanges;
        public List<SsidChangeAlert> GetSsidChangeAlerts()        => _detection.GetSsidChangeAlerts();
        public List<SsidChangeEvent> GetSsidHistory(string bssid) => _detection.SsidChanges.GetHistory(bssid);
        public List<EapolTracker.EapolSummaryEntry> GetEapolSummary() => _detection.Eapol.GetSummary();
        public string              EapolStatus          => _detection.Eapol.Status;
        public List<DeviceProfile> GetDeviceProfiles()  => _detection.Behavior.GetProfiles();
        public List<HoneypotEvent> GetHoneypotEvents()  => _detection.Honeypot.GetRecentEvents();
        public bool StartHoneypotSoftAp(string ssid = null) => _detection.Honeypot.StartSoftAp(ssid);
        public void StopHoneypotSoftAp()                    => _detection.Honeypot.StopSoftAp();
        public List<HiddenNodeStat> GetHiddenNodeStats() => _detection.HiddenNodes.GetStats();
        public List<DeauthEvent>    GetRecentDeauths()   => _detection.Deauths.GetRecentEvents();
        public List<(string Host, DateTime LastSeen)> GetDnsHostnames() => _detection.HiddenNodes.GetDnsHostnames();
        public List<(string Sni, DateTime LastSeen)>  GetTlsSnis()      => _detection.HiddenNodes.GetTlsSnis();
        public List<BlockAuditEntry> GetBlocks(int max = 20) => _blockAudit.GetRecent(max);
        /// <summary>Peruu eston reitittimessä. False, jos reititin ei vahvistanut sitä.</summary>
        public System.Threading.Tasks.Task<bool> UndoBlockAsync(string id) => _blockAudit.UndoAsync(id);

        // ── Hälytykset ────────────────────────────────────────────

        /// <summary>Ulkoinen hälytyksen lisäys (PassiveChannelScanner.ThreatDetected jne.)</summary>
        public void AddAlert(string type, string bssid, string message)
            => _alerts.Add(type, bssid, message);
        public List<AlertEntry> GetAlerts()          => _alerts.GetAll();
        public IReadOnlyList<AlertEntry> AlertSnapshot() => _alerts.Snapshot();

        // ── Laitteet ja porttiskannaus ────────────────────────────

        public List<IncidentRecord> GetRecentIncidents(int limit = 50)
            => _db?.GetRecentIncidents(limit) ?? new List<IncidentRecord>();

        public List<IncidentRecord> GetHistory(int days, int minSeverity, bool includeResolved)
            => _db?.GetRecentIncidents(200, days: days, minSeverity: minSeverity, includeResolved: includeResolved)
               ?? new List<IncidentRecord>();
        public void ResolveIncident(long id)          => _db?.ResolveIncident(id);
        public void ResolveIncidentsUpTo(long lastId) => _db?.ResolveIncidentsUpTo(lastId);
        public bool RenameDevice(string mac, string name) => _db?.RenameDevice(mac, name) ?? false;

        private void SaveToHistory(AlertEntry a)
        {
            if (!AlertSeverity.BelongsToHistory(a.Type)) return;
            try { _db?.AddIncident(a.Type, a.Bssid, a.Message, a.Severity); }
            catch (Exception ex) { AppLogger.Log($"[DB] Historia: {ex.Message}"); }
        }

        public List<BaselineDevice> GetBaselineDevices()
        {
            var devices = _db?.GetAllDevices() ?? new List<BaselineDevice>();
            if (DateTime.UtcNow - _ownMacsRead > TimeSpan.FromMinutes(1))
            {
                _ownMacs     = new HashSet<string>(NetworkInfo.GetOwnMacs(), StringComparer.OrdinalIgnoreCase);
                _ownMacsRead = DateTime.UtcNow;
            }
            foreach (var d in devices) d.IsThisComputer = _ownMacs.Contains(d.MacAddress);
            return devices;
        }

        public void TrustDevice(string mac, bool trusted = true)
        {
            _db?.TrustDevice(mac, trusted);
            AppLogger.Log($"[DB] {(trusted ? "Luotettu" : "Ei-luotettu")}: {mac}");
        }

        public PortScanner GetPortScanner() => _portScanner;

        /// <summary>
        /// Käynnistää porttiskannauksen yhdelle laitteelle.
        /// Tulokset tallennetaan tietokantaan ja lähetetään dashboardille.
        /// </summary>
        public async System.Threading.Tasks.Task ScanDeviceAsync(
            string ipAddress, string macAddress = null)
        {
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
            }
            // Uudet portit → hälytys
            if (result.NewPorts.Any())
            {
                string msg = L.F("msg_new_ports", result.MacAddress, PortScanner.FormatPorts(result.NewPorts));
                _alerts.Add("NewPort", result.MacAddress, msg);
                _alertDispatcher?.SendAsync(L.T("type_NewPort"), result.MacAddress, msg, 2);
                AppLogger.Log($"[PortScan] {msg}");
            }
        }

        // ── Kaaviot ───────────────────────────────────────────────

        public List<HourlyInterference> GetHourlyStats() => _channels.GetHourlyStats();

        public string[] GetSignalChart(string bssid, int width = 50)
            => SignalChartRenderer.GetSignalChart(_apTracker.GetSignalStats(bssid), bssid, GetBeaconInfo(bssid), width);

        public string[] GetDailyRhythmChart(int barWidth = 20)
            => SignalChartRenderer.GetDailyRhythmChart(GetHourlyStats(), barWidth);

        public string[] GetChannelChart(List<AnalyzedAccessPoint> aps, int barWidth = 20)
            => SignalChartRenderer.GetChannelChart(aps, barWidth);

        public string[] GetSpectrumChart(List<AnalyzedAccessPoint> aps, int width = 60)
            => SignalChartRenderer.GetSpectrumChart(aps, width);

        // ── Raportit ja dashboard ─────────────────────────────────

        public void SaveJsonReportThrottled(
            List<AnalyzedAccessPoint> snap, List<AlertEntry> alertsSnap = null)
        {
            if (!_apTracker.ClearDirty()) return;
            var now = DateTime.Now;
            if ((now - _lastJsonSave) < TimeSpan.FromSeconds(_cfg.SaveIntervalSeconds))
            { _apTracker.MarkDirty(); return; }

            alertsSnap ??= GetAlerts();
            _exporter.ExportAll(snap, alertsSnap, _apTracker.BuildHistorySnapshot(), BestChannel2G);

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
                _apTracker.MarkDirty();
                _lastJsonSave  = DateTime.MinValue;
                snap       ??= GetAnalysisSnapshot();
                alertsSnap ??= GetAlerts();
                string msg = _exporter.ExportAll(snap, alertsSnap, _apTracker.BuildHistorySnapshot(), BestChannel2G, "manual");
                _lteExporter?.SaveSnapshot(snap, alertsSnap);
                _lastJsonSave = DateTime.Now;
                _apTracker.ClearDirty();
                return msg;
            }
            catch (Exception ex) { return $"✗ Vienti epäonnistui: {ex.Message}"; }
        }

        public string ExportComplianceReport(ComplianceReport r)
            => _exporter.ExportComplianceReport(r, _cfg.SaveDirectory ?? ".");

        /// <summary>Kirjoittaa tuoreen wifi_report.js:n käynnistyksen yhteydessä.</summary>
        public void ForceWriteJs(string jsPath)
            => _exporter.WriteJs(jsPath);

        public DashboardData BuildDashboardData(List<AnalyzedAccessPoint> snap, SpeedSample speed)
        {
            var allAlerts = _alerts.GetAll();
            var now       = DateTime.Now;
            var (attackLevel, attackSummary) = ThreatSummary.AttackLevel(allAlerts, now);
            var evilTwins = ThreatSummary.EvilTwins(allAlerts, now);

            var data = new DashboardData
            {
                Timestamp         = now,
                Networks          = snap,
                AlertCount        = allAlerts.Count,
                Speed             = speed,
                BestChannel       = BestChannel2G,
                ScanStatus        = GetScanStatusLine(false),
                ScanOutcome       = _scan.Outcome,
                MonitorNote       = _capture.MonitorProblem,
                Language          = L.Language,
                IsScanRunning     = IsScanRunning,
                RecentAlerts      = allAlerts.TakeLast(15).ToList(),
                ActiveAttackLevel = attackLevel,
                AttackSummary     = attackSummary,
                EvilTwinAlerts    = evilTwins,
                EvilTwinBssids    = evilTwins.Where(e => e.SuspectBssid != null).Select(e => e.SuspectBssid)
                                             .Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
                PcapActiveCount   = _pcapRecorder?.ActiveCount ?? 0,
                PcapRecentFiles   = GetRecentPcapFiles(10),
                Blocks            = GetBlocks(15).ConvertAll(b => new BlockView(b)),
                MeshGroups        = _mesh.GetMeshGroups(),
                RecentRoaming     = _mesh.GetRecentRoaming(15),
                RecentIncidents   = GetRecentIncidents(1), // selain hakee historian, kun uusin vaihtuu
                BaselineDevices   = GetBaselineDevices(),
                PortScanResults   = _portScanner.GetAllCached(),
                TotalDevices      = _db?.DeviceCount() ?? 0,
                OpenIncidents     = _db?.OpenIncidentCount() ?? 0,
            };
            _detection.FillDashboard(data);
            return data;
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
    }
}
