using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;

namespace WifiAnalyzerPro
{
    /// <summary>
    /// Kytkee sensorien havainnot tunnistimiin ja vie löydökset hälytyksiin,
    /// tietokantaan, korrelaatioon ja tarvittaessa estoon.
    /// </summary>
    internal sealed class ThreatDetectionHub
    {
        private readonly EngineServices          _services;
        private readonly AlertManager            _alerts;
        private readonly SecurityAlertDispatcher _alertDispatcher;
        private readonly OuiDatabase             _oui;
        private readonly WifiDatabase            _db;
        private readonly ThreatCorrelator        _correlator;
        private readonly BlockEnforcer           _enforcer;
        private readonly Action<string, string>  _triggerPcap;
        private WifiConfig _cfg => _services.Config;

        private readonly DeauthTracker          _deauthTracker     = new();
        private readonly HiddenNodeTracker      _hiddenNodeTracker;
        private readonly BehaviorProfiler       _behavior;
        private readonly ThreatIntelClient      _threatIntel;
        private readonly ConnectionWatcher      _connections = new();
        private readonly ServerNames            _serverNames = new();
        private readonly WifiHoneypot           _honeypot;
        private readonly EapolTracker           _eapolTracker = new EapolTracker();
        private readonly DetectorManager        _detectorManager = new DetectorManager();
        private readonly SsidChangeTracker      _ssidTracker  = new SsidChangeTracker();
        private readonly BeaconingDetector    _beaconing    = new BeaconingDetector();
        private readonly ArpPoisoningDetector _arpPoison    = new ArpPoisoningDetector();
        private readonly DnsTunnelDetector    _dnsTunnel    = new DnsTunnelDetector();
        private readonly IPv6Monitor            _ipv6Monitor;
        private SensorManager _sensorMgr;

        private readonly BoundedQueue<ThreatIntelResult> _tiHits = new(50);
        private readonly BoundedQueue<ProcessDnsObservation> _processDnsEvents = new(100);
        private readonly BoundedQueue<ArpPoisoningAlert>   _arpAlerts        = new BoundedQueue<ArpPoisoningAlert>(50);
        private readonly BoundedQueue<JA3Result>           _ja3Results       = new BoundedQueue<JA3Result>(100);
        private readonly BoundedQueue<JA4Result>           _ja4Results       = new BoundedQueue<JA4Result>(100);
        private readonly BoundedQueue<DnsTunnelAlert>      _dnsTunnelAlerts  = new BoundedQueue<DnsTunnelAlert>(50);
        private readonly BoundedQueue<RogueDhcpAlert>      _rogueDhcpAlerts  = new BoundedQueue<RogueDhcpAlert>(30);
        private readonly BoundedQueue<CorrelatedThreatAlert> _correlatedAlerts = new BoundedQueue<CorrelatedThreatAlert>(50);
        private readonly ConcurrentDictionary<string, DateTime> _lastClientTouch = new(StringComparer.OrdinalIgnoreCase);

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

        public ThreatDetectionHub(EngineServices services, BlockEnforcer enforcer, Action<string, string> triggerPcap,
            Func<bool> networkChanged = null, Func<bool> networkChanging = null)
        {
            _networkChanging = networkChanging ?? (() => false);
            _arpPoison.NetworkChanged = networkChanged;
            _beaconing.IsKnownService = d => _dpi.Analyze(d).ServiceName != null;
            _services        = services;
            _alerts          = services.Alerts;
            _alertDispatcher = services.Dispatcher;
            _oui             = services.Oui;
            _db              = services.Db;
            _correlator      = services.Correlator;
            _enforcer        = enforcer;
            _triggerPcap     = triggerPcap;
            var cfg          = services.Config;

            _behavior    = new BehaviorProfiler();
            _threatIntel = new ThreatIntelClient(cfg);
            // blacklist.txt luetaan kerran, jos se löytyy
            _hiddenNodeTracker = new HiddenNodeTracker(_dpi);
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

            _honeypot = new WifiHoneypot(cfg.HoneypotSsids);
            _honeypot.EventDetected += evt =>
            {
                HoneypotEventOccurred?.Invoke(evt);
                _alertDispatcher?.SendAsync("Honeypot", evt.SourceMac,
                    evt.Detail, evt.Confidence >= 70 ? 3 : 1); // tavallinen Probe Request ei ole hyökkäys
            };
        }

        public DeauthTracker     Deauths     => _deauthTracker;
        public HiddenNodeTracker HiddenNodes => _hiddenNodeTracker;
        public EapolTracker      Eapol       => _eapolTracker;
        public BehaviorProfiler  Behavior    => _behavior;
        public ThreatIntelClient ThreatIntel => _threatIntel;
        public WifiHoneypot      Honeypot    => _honeypot;
        public DetectorManager   Detectors   => _detectorManager;
        public SsidChangeTracker SsidChanges => _ssidTracker;
        public string            GatewayMac  => _arpPoison.GatewayMac;

        public void ApplyConfig(WifiConfig newCfg)
        {
            _threatIntel.Apply(newCfg);
            _hiddenNodeTracker.CaptivePortalThresholdPct = newCfg.CaptivePortalDnsThresholdPct;
        }

        private readonly DpiAnalyzer _dpi = new();
        /// <summary>Kone on siirtymässä toiseen verkkoon, joten sen palvelimia ei vielä tunneta.</summary>
        private readonly Func<bool>  _networkChanging;

        /// <summary>Verkko vaihtui: edellisen verkon osoitteet eivät päde.</summary>
        public void OnNetworkChanged(NetworkId network)
        {
            _arpPoison.Reset(network.Gateway);
            _ipv6Monitor.Reset(NetworkInfo.GetDefaultGatewayIpv6());
        }

        /// <summary>Asettaa tunnetun reitittimen (testit ja käynnistys).</summary>
        public void SetGatewayIp(string gwIp)
        {
            if (string.IsNullOrEmpty(gwIp)) return;
            _arpPoison.SetGateway(gwIp, "");
            string gwIp6 = NetworkInfo.GetDefaultGatewayIpv6();
            if (!string.IsNullOrEmpty(gwIp6)) _ipv6Monitor.SetKnownGatewayIpv6(gwIp6);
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
                string detail = L.F("msg_ssid_rapid", evt.Bssid, evt.ChangesPerMinute, evt.OldSsid, evt.NewSsid);
                _alerts.Add("EvilTwin", evt.Bssid, detail,
                    details: new AlertDetails(2, evt.NewSsid, L.F("reason_rapid", evt.ChangesPerMinute)));
                _alertDispatcher?.SendAsync(L.T("title_ssid_change"), evt.Bssid, detail, 2);
            };

            // Captive portal -hälytys (vain jos DetectCaptivePortal=true)
            if (_cfg.DetectCaptivePortal)
            {
                _hiddenNodeTracker.CaptivePortalDetected += (bssid, dominantTarget) =>
                {
                    string msg = L.F("msg_captive", bssid, dominantTarget);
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
                    string msg = L.F("msg_ja3", label, ja3Hash, srcMac);
                    _alerts.Add("ThreatIntel", srcMac, msg);
                    _alertDispatcher?.SendAsync(L.T("title_ja3"), srcMac, msg, 2);
                    _correlator.AddIndicator(srcMac, ThreatIndicator.ThreatIntelHit,
                        _oui.Lookup(srcMac));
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
                    string msg = L.F("msg_ja4", label, ja4, srcMac);
                    _alerts.Add("ThreatIntel", srcMac, msg);
                    _alertDispatcher?.SendAsync(L.T("title_ja4"), srcMac, msg, 2);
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
                    if (isNew && MayReportNewDevice(senderMac))
                    {
                        string msg = L.F("msg_new_device", senderMac, _oui.Lookup(senderMac), senderIp);
                        _alerts.Add("NewDevice", senderMac, msg);
                        _alertDispatcher?.SendAsync(L.T("type_NewDevice"), senderMac, msg, 1);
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
                if (_networkChanging()) return;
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
            mgr.ServerNameSeen   += _serverNames.Remember;
            mgr.RemoteConnection += c =>
            {
                if (_threatIntel?.ChecksIpAddresses != true || !_connections.ShouldCheck(c.RemoteIp, c.SourceMac)) return;
                // Ohjelma haetaan heti: vastauksen tullessa yhteys voi olla jo suljettu
                string process = ConnectionOwner.FindProcessName(c);
                _threatIntel.EnqueueIpLookup(c.RemoteIp, ti =>
                {
                    ti.ProcessName = process;
                    ti.ServerName  = _serverNames.Get(c.RemoteIp);
                    ReportThreat(ti, c.RemoteIp, c.SourceMac, null);
                });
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
                _alertDispatcher?.SendAsync(L.T("type_DnsTunnel"), alert.SourceMac, alert.Detail, 3);
                _correlator.AddIndicator(alert.SourceMac, ThreatIndicator.DnsTunneling,
                    _oui.Lookup(alert.SourceMac));
            };

            _arpPoison.ArpPoisoningDetected += alert =>
            {
                _arpAlerts.Enqueue(alert);
                int sev = alert.IsGatewaySpoofing ? 3 : 2;
                string type = alert.IsAddressConflict ? "AddressConflict" : "ArpPoisoning";
                if (alert.IsAddressConflict)
                    alert.Detail = L.F("msg_address_conflict", WithVendor(alert.OriginalMac), WithVendor(alert.SpoofedMac), alert.VictimIp);
                _alerts.Add(type, alert.AttackerMac, alert.Detail, severity: sev);
                _alertDispatcher?.SendAsync(L.T("type_" + type), alert.AttackerMac, alert.Detail, sev);
                _correlator.AddIndicator(alert.AttackerMac, ThreatIndicator.ArpPoisoning,
                    _oui.Lookup(alert.AttackerMac));
                if (sev == 3)
                    _enforcer.TryBlock(alert.AttackerMac, L.T("block_arp"), spoofable: true);
            };


            _correlator.ThreatEscalated += alert =>
            {
                _correlatedAlerts.Enqueue(alert);
                _alerts.Add("CorrelatedThreat", alert.MacAddress, alert.Detail);
                _alertDispatcher?.SendAsync(L.T("type_CorrelatedThreat"), alert.MacAddress,
                    alert.Detail, alert.Severity);
                if (alert.Severity >= 3)
                    _enforcer.TryBlock(alert.MacAddress, L.F("block_correlated", string.Join("+", alert.Indicators)),
                        spoofable: !ThreatWeights.IsSeriousWithoutSpoofable(alert.Indicators));
            };
        }

        private string WithVendor(string mac)
        {
            string vendor = _oui.Lookup(mac);
            return vendor == "Unknown" ? mac : $"{mac} ({vendor})";
        }

        private const int MaxNewDeviceAlerts = 30;
        private readonly object _newDeviceLock = new();
        private DateTime _newDeviceWindow;
        private int      _newDevices;

        /// <summary>Rajoittaa uusien laitteiden hälytyksiä, jotta keksityt osoitteet eivät täytä historiaa.</summary>
        private bool MayReportNewDevice(string mac)
        {
            lock (_newDeviceLock)
            {
                if (DateTime.UtcNow - _newDeviceWindow > TimeSpan.FromMinutes(10)) { _newDeviceWindow = DateTime.UtcNow; _newDevices = 0; }
                if (++_newDevices <= MaxNewDeviceAlerts) return true;
                if (_newDevices > MaxNewDeviceAlerts + 1) return false;
            }
            string msg = L.F("msg_device_flood", MaxNewDeviceAlerts);
            _alerts.Add("DeviceFlood", "-", msg);
            _alertDispatcher?.SendAsync(L.T("type_DeviceFlood"), mac, msg, 2);
            return false;
        }

        /// <summary>Vie uhkatiedustelun osuman hälytyksiin, tietokantaan ja estoon.</summary>
        private void ReportThreat(ThreatIntelResult ti, string target, string sourceMac, string bssid)
        {
            int sev = ti.Level == ThreatLevel.Malicious ? 3 : ti.IsLowRisk ? 1 : 2;
            string type   = ti.IsLowRisk ? "ThreatIntelLow" : "ThreatIntel";
            string detail = DescribeThreat(ti);
            _alerts.Add(type, bssid ?? sourceMac ?? "-", detail, cooldownKey: target, severity: sev);
            _alertDispatcher?.SendAsync(type, target, detail, sev);

            if (sev == 3 && !string.IsNullOrEmpty(sourceMac))
                _enforcer.TryBlock(sourceMac, $"ThreatIntel: {target}", spoofable: false);

            _tiHits.Enqueue(ti);
            // Rajatapaus ei saa nostaa oman koneen uhkatasoa muiden havaintojen kanssa
            if (!ti.IsLowRisk)
                _correlator.AddIndicator(
                    sourceMac ?? "", ThreatIndicator.ThreatIntelHit,
                    _oui.Lookup(sourceMac ?? ""));
            AppLogger.Log($"[TI] {target} [{ti.Level}] via {sourceMac} — {detail}");
        }

        /// <summary>Esim. "SystemSettings → graph.microsoft.com (192.0.2.1) — matala riski: AbuseIPDB 50 % · AS8075 Microsoft [NL]"</summary>
        internal static string DescribeThreat(ThreatIntelResult ti)
        {
            string who    = string.IsNullOrEmpty(ti.ProcessName) ? "" : $"{ti.ProcessName} → ";
            string where  = string.IsNullOrEmpty(ti.ServerName)  ? ti.Domain : $"{ti.ServerName} ({ti.Domain})";
            string level  = ti.Level == ThreatLevel.Malicious ? L.T("ti_level_malicious")
                          : L.T(ti.IsLowRisk ? "ti_level_low" : "ti_level_suspicious");
            var    why    = new List<string>();
            if (ti.AbuseScore  > 0) why.Add($"AbuseIPDB {ti.AbuseScore} %");
            if (ti.VtMalicious > 0) why.Add($"VirusTotal {ti.VtMalicious}/{ti.VtTotal}");
            if (ti.PulseCount  > 0) why.Add($"OTX {ti.PulseCount}");
            if (ti.IsTor)           why.Add(L.T("ti_tor"));
            string owner = $"{ti.Org ?? ti.BgpAsnName}{(string.IsNullOrEmpty(ti.Country) ? "" : $" [{ti.Country}]")}".Trim();
            if (owner.Length > 0)   why.Add(owner);
            if (ti.IsLowRisk)       why.Add(L.T("ti_shared"));
            if (ti.Hops?.Count > 0) why.Add(L.F("ti_hops", ti.Hops.Count));
            return $"{who}{where} — {level}: {string.Join(" · ", why)}";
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

        public void ProcessDeauthAlerts()
        {
            var storms = _deauthTracker.DrainAlerts();
            foreach (var (bssid, msg, isBroadcast, confidence) in storms)
            {
                string type = isBroadcast ? "DeauthBroadcast" : "DeauthStorm";
                // Broadcast ja PMF-varmennettu = kriittisin
                int sev = isBroadcast ? 3 : confidence;
                _alerts.Add(type, bssid, msg, severity: sev, details: new AlertDetails(confidence));
                _alertDispatcher?.SendAsync(type, bssid, msg, sev);
                // Ei estoa: deauth-kehyksen lähettäjä on väärennetty, joten osoite kuuluu
                // hyökkäyksen kohteelle eli yleensä omalle tukiasemalle.

                // PCAP-nauhoitus kriittisestä deauth-hyökkäyksestä
                if (sev >= 3)
                    _triggerPcap(bssid, type);
            }
        }

        private void OnRogueRa(RaGuardAlert alert)
        {
            if (_networkChanging()) return;
            _alerts.Add("RogueRA", alert.SrcMac, alert.Detail);
            _alertDispatcher?.SendAsync("Rogue RA", alert.SrcMac, alert.Detail, 3);
            _correlator.AddIndicator(alert.SrcMac, ThreatIndicator.ArpPoisoning,
                _oui.Lookup(alert.SrcMac));
        }

        private void OnRogueDhcp6(Dhcp6Alert alert)
        {
            if (_networkChanging()) return;
            _alerts.Add("RogueDHCPv6", alert.ServerMac, alert.Detail);
            _alertDispatcher?.SendAsync("Rogue DHCPv6", alert.ServerMac, alert.Detail, 3);
            _correlator.AddIndicator(alert.ServerMac, ThreatIndicator.RogueDhcp,
                _oui.Lookup(alert.ServerMac));
        }

        /// <summary>
        /// Kutsutaan kun mikä tahansa plugin-detektori tuottaa havainnon.
        /// Hoitaa hälytyksen, dispatcherin ja korrelaattorin syötön yhtenäisesti.
        /// </summary>
        private void OnPluginDetection(DetectionResult r)
        {
            if (r == null || string.IsNullOrEmpty(r.MacAddress)) return;

            _alerts.Add(r.AlertCategory ?? "Custom", r.MacAddress, r.Detail, severity: Math.Clamp(r.Severity, 1, 3));
            _alertDispatcher?.SendAsync(r.DetectorName ?? L.T("title_detector"),
                r.MacAddress, r.Detail, r.Severity);

            // Syötä korrelaattorille jos indikaattori annettu
            if (r.Indicator.HasValue)
                _correlator.AddIndicator(r.MacAddress, r.Indicator.Value,
                    _oui.Lookup(r.MacAddress));

            AppLogger.Log($"[Plugin] {r.DetectorName}: {r.MacAddress} — {r.Detail}");
        }

        /// <summary>Tarkistaa kertyneet poikkeamat ja siivoaa vanhat tiedot. Kutsutaan kerran minuutissa.</summary>
        public void RunBehaviorChecks()
        {
            // EAPOL-anomaliat (PMKID-keräily)
            var eapolAlerts = _eapolTracker.DrainAlerts();
            foreach (var ea in eapolAlerts)
            {
                _alerts.Add("EapolAttack", ea.ClientMac, ea.Detail);
                _alertDispatcher?.SendAsync(L.T("title_pmkid"),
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
                    Detail        = L.F("ssid_change_detail", s.Bssid, s.ChangesPerMin, s.CurrentSsid)
                }).ToList();
        }

        /// <summary>Lisää dashboardille viimeisimmät havainnot.</summary>
        public void FillDashboard(DashboardData data)
        {
            data.RecentDeauths      = _deauthTracker.GetRecentEvents(60).Take(30).ToList();
            data.HiddenNodeStats    = _hiddenNodeTracker.GetStats();
            data.TrafficLog         = _hiddenNodeTracker.GetObservations(10); // DNS + TLS-SNI, estolistalla olevat ensin
            data.EapolSummary       = _eapolTracker.GetSummary();
            data.HoneypotEvents     = _honeypot.GetRecentEvents(20);
            data.ThreatIntelStatus  = _threatIntel.Status;
            data.ThreatIntelHits    = _tiHits.TailOf(20).ToList();
            data.CaptivePortals     = _hiddenNodeTracker.GetCaptivePortals()
                .Select(p => new CaptivePortalInfo { Bssid = p.Bssid, DominantTarget = p.DominantTarget, Pct = p.Pct }).ToList();
            data.SsidChangeAlerts   = GetSsidChangeAlerts();
            data.CorrelatedThreats  = _correlatedAlerts.TailOf(20).ToList();
            data.ArpPoisoningAlerts = _arpAlerts.TailOf(20).ToList();
            data.JA3Results         = _ja3Results.TailOf(20).ToList();
            data.JA4Results         = _ja4Results.TailOf(20).ToList();
            data.DnsTunnelAlerts    = _dnsTunnelAlerts.TailOf(20).ToList();
            data.RogueDhcpAlerts    = _rogueDhcpAlerts.TailOf(10).ToList();
            data.SensorCoverages    = _sensorMgr?.GetCoverage();
            data.Coverage           = _sensorMgr?.GetAggregatedCoverage();
            data.Detectors          = _detectorManager.GetStatus();
        }

        public void Dispose()
        {
            try { _sensorMgr?.Dispose(); } catch { }
            try { _behavior.Dispose();   } catch { }
            try { _honeypot.Dispose();   } catch { }
            try { _threatIntel.Dispose();} catch { }
        }
    }
}
