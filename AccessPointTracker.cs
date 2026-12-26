using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.IO;
using System.Text.Json;
using System.Threading;
using ManagedNativeWifi;

namespace WifiAnalyzerPro
{
    /// <summary>
    /// Ylläpitää näkyvien tukiasemien tilaa: signaali, salaus, liikenne, roaming ja
    /// Evil Twin -vertailu. Laskee myös pisteytetyn listan käyttöliittymille.
    /// </summary>
    internal sealed class AccessPointTracker
    {
        private readonly EngineServices          _services;
        private readonly AlertManager            _alerts;
        private readonly SecurityAlertDispatcher _alertDispatcher;
        private readonly OuiDatabase             _oui;
        private readonly WifiDatabase            _db;
        private readonly ChannelAnalyzer         _channels;
        private readonly WlanScanController      _scan;
        private readonly BlockEnforcer           _enforcer;
        private readonly Action<string, string>  _triggerPcap;
        private WifiConfig _cfg => _services.Config;

        private readonly Dictionary<string, AccessPointSnapshot>    _aps    = new();
        private readonly object                                      _lock   = new();
        private readonly ConcurrentDictionary<string, long>         _trafficByBssid = new();
        private readonly ConcurrentDictionary<string, long>         _behaviorTrafficBaseline = new(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, SignalStats>  _signalStats    = new(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, BeaconInfo>   _beaconIntervals= new(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, string>       _securityByBssid= new(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, PassiveBeaconInfo> _passiveInfoByBssid =
            new(StringComparer.OrdinalIgnoreCase);
        private readonly ChannelLoadTracker _channelLoad = new();
        private readonly Dictionary<string, string>                     _knownSsidByBssid = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, HashSet<string>>            _ssidToBssids     = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, DateTime> _evilTwinPending = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, DateTime> _lastDbTouch     = new(StringComparer.OrdinalIgnoreCase);
        private DateTime _learningUntil = DateTime.MinValue;

        private string _connectedBssid;
        private readonly object _connectedLock = new();
        private int    _prevConnectedRssi = 0;   // Roaming-seuranta: lähtöhetken RSSI

        private static readonly JsonSerializerOptions JsonRead =
            new() { PropertyNameCaseInsensitive = true };

        private int      _dirty        = 1;
        private int      _trafficTick  = 0;
        private TimeSpan _staleApTtl;
        private volatile string _bestChannel2G = "?";
        private DateTime _lastSecurityRefresh  = DateTime.MinValue;
        private const int SecurityRefreshIntervalSec = 30;

        public AccessPointTracker(EngineServices services, ChannelAnalyzer channels, WlanScanController scan,
            BlockEnforcer enforcer, Action<string, string> triggerPcap)
        {
            _services        = services;
            _alerts          = services.Alerts;
            _alertDispatcher = services.Dispatcher;
            _oui             = services.Oui;
            _db              = services.Db;
            _channels        = channels;
            _scan            = scan;
            _enforcer        = enforcer;
            _triggerPcap     = triggerPcap;
            ApplyConfig(services.Config);
        }

        public string ConnectedBssidSafe
        {
            get { lock (_connectedLock) return _connectedBssid; }
            private set { lock (_connectedLock) _connectedBssid = value; }
        }

        public string BestChannel2G => _bestChannel2G;
        /// <summary>Asetetaan, kun jotain raporttiin vaikuttavaa muuttuu.</summary>
        public void MarkDirty()   => Interlocked.Exchange(ref _dirty, 1);
        /// <summary>Nollaa muutosmerkinnän. Palauttaa, oliko se päällä.</summary>
        public bool ClearDirty()  => Interlocked.Exchange(ref _dirty, 0) == 1;

        public void ApplyConfig(WifiConfig cfg) => _staleApTtl = TimeSpan.FromMinutes(cfg.StaleApMinutes);

        /// <summary>Käynnistyksen aikana löytyvät tukiasemat eivät ole uusia hyökkääjiä.</summary>
        public void BeginLearning(TimeSpan duration) => _learningUntil = DateTime.Now + duration;

        public SignalStats GetSignalStats(string bssid)
            => _signalStats.TryGetValue(bssid, out var stats) ? stats : null;

        /// <summary>Tukiaseman liikenne edellisen kutsun jälkeen.</summary>
        public long TakeTrafficDelta(string bssid, long total) => TrafficDelta(_behaviorTrafficBaseline, bssid, total);

        /// <summary>Laskee kehyksen lähettäneen tukiaseman liikenteeseen, muuten yhdistetyn tukiaseman.</summary>
        public void AccountFrame(byte[] frameData)
        {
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
                    MarkDirty();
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

        public BeaconInfo GetBeaconInfo(string bssid) =>
            _beaconIntervals.TryGetValue(bssid, out var bi) ? bi : null;

        public void ResetTraffic() { _trafficByBssid.Clear(); MarkDirty(); }

        public void Update()
        {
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

            int apCount; lock (_lock) apCount = _aps.Count;
            _scan.TriggerIfNeeded(now, apCount);

            IEnumerable<BssNetworkPack> all;
            try   { all = NativeWifi.EnumerateBssNetworks().ToList(); } // haku on laiska: ilman ToListiä virhe ohittaisi catchin
            catch (UnauthorizedAccessException) { _scan.SetHint("hint_location"); all = Enumerable.Empty<BssNetworkPack>(); }
            catch (Exception ex) { AppLogger.Log($"[Update] BSS: {ex.Message}"); all = Enumerable.Empty<BssNetworkPack>(); }

            var dedup = new Dictionary<string, BssNetworkPack>(StringComparer.OrdinalIgnoreCase);
            foreach (var ap in all)
            {
                var key = ap.Bssid.ToString();
                if (!dedup.TryGetValue(key, out var existing) || ap.Rssi > existing.Rssi) dedup[key] = ap;
            }

            bool anyChange = false;
            var  pending   = new List<PendingAlert>();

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
                        if (!_ssidToBssids.ContainsKey(newSsid))
                            _ssidToBssids[newSsid] = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        _ssidToBssids[newSsid].Add(bssid);
                        if (isNewAp && now > _learningUntil) _evilTwinPending[bssid] = now;
                        if (_cfg.AlertOnNewAp && isNewAp)
                            pending.Add(new("NewAP", bssid, L.F("msg_new_ap", newSsid, newRssi, newCh)));
                    }
                    else if (!string.Equals(knownSsid, newSsid, StringComparison.Ordinal))
                    {
                        // Piilotettu verkko näkyy vuoroin tyhjänä ja nimellä — se ei ole nimenvaihto.
                        if (knownSsid.Length > 0 && newSsid.Length > 0)
                            pending.Add(new("EvilTwin", bssid, L.F("msg_ssid_changed", knownSsid, newSsid),
                                new AlertDetails(1, newSsid, L.T("reason_ssid_changed"))));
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
                        pending.Add(new("WeakSignal", bssid,
                            L.F("msg_weak_signal", newSsid, newRssi, _cfg.RssiAlertThreshold)));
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
                    _evilTwinPending.Remove(key);
                    _behaviorTrafficBaseline.TryRemove(key, out _);
                    _alerts.SetWeakSignal(key, false);
                    if (oldSsid != null && _ssidToBssids.TryGetValue(oldSsid, out var siblings))
                        siblings.Remove(key);
                }
            }

            foreach (var (t, b, m, details) in pending)
            {
                _alerts.Add(t, b, m, details: details);
                if (t == "EvilTwin")
                {
                    int conf = details?.Confidence ?? 1;
                    _alertDispatcher?.SendAsync("EvilTwin", b, m, conf);
                    if (conf >= 2) _triggerPcap(b, "EvilTwin");
                    if (conf >= 2) _enforcer.TryBlock(b, $"Evil Twin: {m.Substring(0, Math.Min(60, m.Length))}", spoofable: true);
                }
            }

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

            if (dedup.Count > 0) _scan.MarkRefreshed(now);
            if (anyChange) MarkDirty();
        }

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
                        string why = L.F("reason_mixed_security", other, sec);
                        string msg = L.F("msg_suspicious_ap", ssid, why);
                        _alerts.Add("EvilTwin", ssid, msg, details: new AlertDetails(1, ssid, why));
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
                    _db.AddIncident("NewAP", bssid, L.F("msg_new_ap_db", ssid, bssid, vendor, channel), 1);
                return isNew;
            }
            catch (Exception ex) { AppLogger.Log($"[DB] {ex.Message}"); return firstThisSession; }
        }

        /// <summary>
        /// Vertaa uutta tukiasemaa saman nimen tunnettuihin. Aiempi vertailu ei koskaan
        /// käynnistynyt, koska uusi BSSID lisättiin tunnettujen joukkoon ennen sitä.
        /// </summary>
        private sealed record PendingAlert(string Type, string Bssid, string Message, AlertDetails Details = null);

        private void CheckEvilTwin(string bssid, string ssid, DateTime now,
            List<PendingAlert> pending)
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
            string why = EvilTwinEvaluator.Evaluate(bssid, sec, siblings, _cfg.MacRandomizationFilter, out int confidence);
            if (why != null) pending.Add(new("EvilTwin", bssid, L.F("msg_suspicious_ap", ssid, why),
                new AlertDetails(confidence, ssid, why)));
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
            catch (UnauthorizedAccessException) { _scan.SetHint("hint_location"); }
            catch (Exception ex) { AppLogger.Log($"[Update] Yhteys: {ex.Message}"); }
            return null;
        }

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
            ssidGrp.Remove("<piilotettu>"); // piilotetut eivät ole yksi ja sama verkko
            foreach (var grp in ssidGrp.Values)
            {
                if (grp.Count < 2) continue;
                // Tasatilanteessa vain yksi on paras
                var bestAp = grp.OrderByDescending(a => a.Rssi).ThenBy(a => a.Bssid, StringComparer.Ordinal).First();
                int best = bestAp.Rssi;
                foreach (var ap in grp)
                {
                    if (ap.IsConnected && ap.Rssi < best - 5) ap.MeshNote = L.F("ap_better", best);
                    else if (!ap.IsConnected && ap == bestAp) ap.MeshNote = L.T("ap_best");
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

        /// <summary>Liikenne edellisen kutsun jälkeen. Laskurin nollaus käsitellään uutena alkuna.</summary>
        internal static long TrafficDelta(ConcurrentDictionary<string, long> baseline, string key, long total)
        {
            baseline.TryGetValue(key, out long prev);
            baseline[key] = total;
            return total >= prev ? total - prev : total;
        }

        // Välimuisti: säilytä edellinen snapshot per BSSID, korvaa vain muuttuneet
        private readonly Dictionary<string, List<SignalPoint>> _historyCache =
            new Dictionary<string, List<SignalPoint>>(StringComparer.OrdinalIgnoreCase);
        // KORJAUS: Erillinen lukko _historyCache:lle — BuildHistorySnapshot() kutsutaan
        // pääsilmukasta ilman _lock:ia, mutta _signalStats päivittyy taustasäikeestä.
        private readonly object _historyCacheLock = new();

        public Dictionary<string, List<SignalPoint>> BuildHistorySnapshot()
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
    }
}
