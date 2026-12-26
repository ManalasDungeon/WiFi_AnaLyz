using System;
using System.Collections.Generic;
using System.Linq;

namespace WifiAnalyzerPro
{
    /// <summary>
    /// Sensoriaggregaattori — yhdistää useita ISensorSource-lähteitä
    /// yhdeksi tapahtumapinnaksi.
    ///
    /// WifiAnalyzerEngine kutsuu:
    ///   engine.AttachSensorEvents(sensorManager);
    ///
    /// SensorManager välittää kaikkien aktiivisten sensorien tapahtumat
    /// eteenpäin. Engine ei tiedä (eikä tarvitse tietää) lähteen tyypistä.
    ///
    /// Coverage/Visibility:
    ///   GetCoverage() palauttaa listan SensorCoverage-olioita
    ///   joita Dashboard käyttää Coverage-paneelin piirtämiseen.
    /// </summary>
    public sealed class SensorManager : IDisposable
    {
        private readonly List<ISensorSource> _sources = new List<ISensorSource>();
        private bool _disposed;

        // ── Aggregoitu tapahtumasolmu ─────────────────────────────
        // Tapahtumat ovat identtiset PassiveChannelScanner:n kanssa
        // → engine.AttachSensorEvents() voi ottaa SensorManager:n
        //   SAMOILLA parametreilla kuin PassiveChannelScanner:n

        public event Action<PassiveBeaconInfo>             BeaconReceived;
        public event Action<DeauthEvent>                   DeauthReceived;
        public event Action<int>                           RtsReceived;
        public event Action<int>                           CtsReceived;
        public event Action<string, string, string>        DnsQueryDetected;
        public event Action<string, int, string>           DnsWithProcessContext;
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

        /// <summary>Laukaistaan kun jonkin sensorin tila muuttuu.</summary>
        public event Action<ISensorSource> SensorStatusChanged;

        // ── Sensorien hallinta ────────────────────────────────────

        /// <summary>Lisää sensori ja kytkee sen tapahtumat aggregaattoriin.</summary>
        public void Add(ISensorSource source)
        {
            if (source == null || _sources.Contains(source)) return;
            _sources.Add(source);
            Wire(source);
            AppLogger.Log($"[SensorManager] Lisätty: {source.Name} ({source.Mode})");
        }

        /// <summary>Käynnistää kaikki lisätyt sensorit.</summary>
        public void StartAll(WifiConfig cfg)
        {
            foreach (var s in _sources)
            {
                try
                {
                    s.Start(cfg);
                    AppLogger.Log($"[SensorManager] {s.Name}: {s.Status}");
                    SensorStatusChanged?.Invoke(s);
                }
                catch (Exception ex)
                {
                    AppLogger.Log($"[SensorManager] {s.Name} käynnistysvirhe: {ex.Message}");
                }
            }
        }

        /// <summary>Pysäyttää kaikki sensorit.</summary>
        public void StopAll()
        {
            foreach (var s in _sources)
            {
                try { s.Stop(); }
                catch { }
            }
        }

        // ── Tilan haku ────────────────────────────────────────────

        public IReadOnlyList<ISensorSource> Sources => _sources;

        public string Status
        {
            get
            {
                var running = _sources.Where(s => s.IsRunning).ToList();
                if (!running.Any()) return "Pysäytetty";
                return string.Join(" · ", running.Select(s => s.Name));
            }
        }

        /// <summary>Palauttaa kattavuustiedot kaikkien sensorien kokoamana.</summary>
        public List<SensorCoverage> GetCoverage()
            => _sources.Select(s => s.GetCoverage()).ToList();

        /// <summary>Palauttaa yhdistetyn kattavuusyhteenvedon (mitä analyysejä tehdään).</summary>
        public AggregatedCoverage GetAggregatedCoverage()
        {
            var coverages = GetCoverage();
            bool any = coverages.Any(c => c.IsRunning);
            return new AggregatedCoverage
            {
                Has80211Management = coverages.Any(c => c.IsRunning && c.Covers80211Management),
                HasDns             = coverages.Any(c => c.IsRunning && c.CoversDns),
                HasTls             = coverages.Any(c => c.IsRunning && c.CoversTls),
                HasArp             = coverages.Any(c => c.IsRunning && c.CoversArp),
                HasDhcp            = coverages.Any(c => c.IsRunning && c.CoversDhcp),
                HasEapol           = coverages.Any(c => c.IsRunning && c.CoversEapol),
                HasProcessContext  = coverages.Any(c => c.IsRunning && c.CoversProcessContext),
                HasEncrypted       = coverages.Any(c => c.IsRunning && c.CoversEncrypted),
                ActiveSensors      = coverages.Where(c => c.IsRunning).Select(c => c.Name).ToList(),
                BlindSpots         = GetBlindSpots(coverages.Where(c => c.IsRunning).ToList()),
            };
        }

        private static List<string> GetBlindSpots(List<SensorCoverage> active)
        {
            var spots = new List<string>();
            if (!active.Any(c => c.Covers80211Management))
                spots.Add("802.11 management: Beacon/Probe/Deauth ei havainnoida");
            if (!active.Any(c => c.CoversEncrypted))
                spots.Add("Salattu liikenne: WPA2/3-suojattu sisältö ei näy");
            if (!active.Any(c => c.CoversProcessContext))
                spots.Add("Prosessikonteksti: ohjelma näkyy vain uhkahälytyksissä, ei liikennehavainnoissa");
            if (!active.Any(c => c.CoversDhcp))
                spots.Add("DHCP: rogue DHCP -tunnistus ei toimi");
            return spots;
        }

        // ── Tapahtumien kytkentä ──────────────────────────────────

        private void Wire(ISensorSource s)
        {
            s.BeaconReceived       += i       => BeaconReceived?.Invoke(i);
            s.DeauthReceived       += e       => DeauthReceived?.Invoke(e);
            s.RtsReceived          += ch      => RtsReceived?.Invoke(ch);
            s.CtsReceived          += ch      => CtsReceived?.Invoke(ch);
            s.DnsQueryDetected     += (h,m,b) => DnsQueryDetected?.Invoke(h, m, b);
            // DnsWithProcessContext: vain HostSensor tuottaa tämän tapahtuman
            if (s is HostSensor hs)
                hs.DnsWithProcessContext += (domain, pid, proc) =>
                    DnsWithProcessContext?.Invoke(domain, pid, proc);
            s.TlsSniDetected       += (n,m,b) => TlsSniDetected?.Invoke(n, m, b);
            s.JA3Detected          += (h,m,n) => JA3Detected?.Invoke(h, m, n);
            s.JA4Detected          += (h,m,n) => JA4Detected?.Invoke(h, m, n);
            s.ArpPacketDetected    += (a,b,c,d) => ArpPacketDetected?.Invoke(a, b, c, d);
            s.Ipv6PacketDetected   += (d,o,m) => Ipv6PacketDetected?.Invoke(d, o, m);
            s.RogueDhcpDetected    += a       => RogueDhcpDetected?.Invoke(a);
            s.ProbeRequestDetected += (m,n,d,o) => ProbeRequestDetected?.Invoke(m, n, d, o);
            s.EapolFrameDetected   += (c,b)   => EapolFrameDetected?.Invoke(c, b);
            s.RemoteConnection     += c       => RemoteConnection?.Invoke(c);
            s.ServerNameSeen       += (i,n)   => ServerNameSeen?.Invoke(i, n);
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            StopAll();
            foreach (var s in _sources)
                try { s.Dispose(); } catch { }
            _sources.Clear();
        }
    }

}
