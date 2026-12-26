using System;
using System.Collections.Generic;

namespace WifiAnalyzerPro
{
    /// <summary>
    /// Radio/WIDS-sensori — käärii PassiveChannelScanner:n ISensorSource-rajapinnaksi.
    ///
    /// Tämä on thin wrapper: kaikki logiikka on PassiveChannelScanner:ssa.
    /// RadioSensor vain välittää tapahtumat eteenpäin SensorManager:lle.
    ///
    /// Kattavuus: 802.11 management-kehykset (Beacon, Probe, Deauth)
    /// sekä avoimien verkkojen data-kehykset.
    /// WPA2/3-suojattujen datakehysten sisältöä ei pureta.
    /// </summary>
    public sealed class RadioSensor : ISensorSource
    {
        private readonly PassiveChannelScanner _scanner;
        private bool _started;
        private bool _disposed;

        public SensorMode Mode   => SensorMode.Radio;
        public string     Name   => _scanner.Is80211 ? "Radio/WIDS" : L.T("sensor_own_wlan");
        public string     Status => _scanner.Status;
        public bool IsRunning    => _started && !_disposed && _scanner.CaptureActive;

        public RadioSensor(PassiveChannelScanner scanner)
        {
            _scanner = scanner ?? throw new ArgumentNullException(nameof(scanner));
            WireEvents();
        }

        // ── Tapahtumat ────────────────────────────────────────────

        public event Action<PassiveBeaconInfo>             BeaconReceived;
        public event Action<DeauthEvent>                   DeauthReceived;
        public event Action<int>                           RtsReceived;
        public event Action<int>                           CtsReceived;
        public event Action<string, string, string>        DnsQueryDetected;
        public event Action<string, int, string>           DnsWithProcessContext { add { } remove { } }
        public event Action<string, string, string>        TlsSniDetected;
        public event Action<string, string, string>        JA3Detected;
        public event Action<string, string, string>        JA4Detected;
        public event Action<string, string, string, bool>  ArpPacketDetected;
        public event Action<byte[], int, string>           Ipv6PacketDetected;
        public event Action<RogueDhcpAlert>                RogueDhcpDetected;
        public event Action<string, string, byte[], int>   ProbeRequestDetected;
        public event Action<string, string>                EapolFrameDetected;
        public event Action<NewConnection>                 RemoteConnection;
        public event Action<string, string>                ServerNameSeen;

        // ── Lifecycle ─────────────────────────────────────────────

        public void Start(WifiConfig cfg)
        {
            _started = true;
            AppLogger.Log($"[RadioSensor] Käynnistetty");
        }

        public void Stop()
        {
            _started = false;
            AppLogger.Log($"[RadioSensor] Pysäytetty");
        }

        // ── Kattavuus ─────────────────────────────────────────────

        public SensorCoverage GetCoverage() => new SensorCoverage
        {
            Mode                 = SensorMode.Radio,
            Name                 = Name,
            IsRunning            = IsRunning,
            Status               = Status,
            InterfaceName        = _scanner.Status ?? "WLAN (802.11 Radio)",
            Covers80211Management = IsRunning && _scanner.Is80211,
            CoversDns            = true,   // avoimet verkot
            CoversTls            = true,   // avoimet verkot
            CoversArp            = true,   // kaikki verkot
            CoversDhcp           = true,   // avoimet verkot
            CoversEapol          = IsRunning && _scanner.Is80211,   // 802.1X
            CoversProcessContext = false,  // radiohavaintoa ei voi liittää Windows-prosessiin

            // RadioSensor näkee suojatun 802.11-kehyksen metatiedot, mutta
            // ei pura WPA2/3-suojattua dataosaa.
            CoversEncrypted      = IsRunning && !_scanner.Is80211 && _scanner.AnalyzeEthernet,
            FedModules           = new List<string>
            {
                "DeauthTracker", "FrameCapabilityParser", "HiddenNodeTracker",
                "EapolTracker", "WifiHoneypot", "BeaconingDetector",
                "DnsTunnelDetector", "JA3Fingerprinter", "ArpPoisoningDetector",
                "ThreatCorrelator"
            }
        };

        // ── Sisäinen kytkentä ─────────────────────────────────────

        private void WireEvents()
        {
            _scanner.BeaconReceived       += i   => BeaconReceived?.Invoke(i);
            _scanner.DeauthReceived       += e   => DeauthReceived?.Invoke(e);
            _scanner.RtsReceived          += ch  => RtsReceived?.Invoke(ch);
            _scanner.CtsReceived          += ch  => CtsReceived?.Invoke(ch);
            _scanner.DnsQueryDetected     += (h, m, b) => DnsQueryDetected?.Invoke(h, m, b);
            _scanner.TlsSniDetected       += (s, m, b) => TlsSniDetected?.Invoke(s, m, b);
            _scanner.JA3Detected          += (h, m, s) => JA3Detected?.Invoke(h, m, s);
            _scanner.JA4Detected          += (h, m, s) => JA4Detected?.Invoke(h, m, s);
            _scanner.ArpPacketDetected    += (a, b, c, d) => ArpPacketDetected?.Invoke(a, b, c, d);
            _scanner.Ipv6PacketDetected   += (d, o, m) => Ipv6PacketDetected?.Invoke(d, o, m);
            _scanner.RogueDhcpDetected    += a   => RogueDhcpDetected?.Invoke(a);
            _scanner.ProbeRequestDetected += (m, s, d, o) => ProbeRequestDetected?.Invoke(m, s, d, o);
            _scanner.EapolFrameDetected   += (c, b) => EapolFrameDetected?.Invoke(c, b);
            _scanner.RemoteConnection     += c => RemoteConnection?.Invoke(c);
            _scanner.ServerNameSeen       += (i, n) => ServerNameSeen?.Invoke(i, n);
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            Stop();
        }
    }
}
