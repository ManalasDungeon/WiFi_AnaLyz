using System;
using System.Collections.Generic;
using System.Linq;

namespace WifiAnalyzerPro
{
    /// <summary>
    /// Hallinnoi rekisteröityjä IDetector-plugineja ja jakaa niille tapahtumia.
    ///
    /// Engine kutsuu:
    ///   _detectorManager.DispatchDns(hostname, srcMac, bssid)
    ///   _detectorManager.DispatchTls(sni, srcMac, ja3, ja4)
    ///   _detectorManager.DispatchArp(senderMac, senderIp, targetIp, gratuitous)
    ///
    /// Jokainen detektori saa tapahtuman vain jos sen Inputs-lippu sisältää
    /// kyseisen tyypin. DetectionResult välitetään DetectionOccurred-tapahtumalla
    /// engineen joka hoitaa hälytyksen + korrelaattorin.
    /// </summary>
    public sealed class DetectorManager
    {
        private readonly List<IDetector> _detectors = new List<IDetector>();
        private readonly object _lock = new object();
        private WifiConfig _cfg;

        /// <summary>Laukaistaan kun mikä tahansa detektori tuottaa havainnon.</summary>
        public event Action<DetectionResult> DetectionOccurred;

        public void Initialize(WifiConfig cfg) => _cfg = cfg;

        // ── Rekisteröinti ─────────────────────────────────────────

        public void Register(IDetector detector)
        {
            if (detector == null) return;
            lock (_lock)
            {
                if (_detectors.Any(d => d.Name == detector.Name))
                {
                    AppLogger.Log($"[DetectorManager] Detektori '{detector.Name}' jo rekisteröity");
                    return;
                }
                try
                {
                    detector.Initialize(_cfg);
                    _detectors.Add(detector);
                    AppLogger.Log($"[DetectorManager] Rekisteröity: {detector.Name} " +
                                  $"(inputs={detector.Inputs}) — {detector.Description}");
                }
                catch (Exception ex)
                {
                    AppLogger.Log($"[DetectorManager] '{detector.Name}' init-virhe: {ex.Message}");
                }
            }
        }

        public void Unregister(string name)
        {
            lock (_lock)
                _detectors.RemoveAll(d => d.Name == name);
        }

        public IReadOnlyList<IDetector> Detectors
        {
            get { lock (_lock) return _detectors.ToList(); }
        }

        // ── Tapahtumien jakelu ────────────────────────────────────

        public void DispatchDns(string hostname, string srcMac, string bssid)
        {
            if (string.IsNullOrEmpty(hostname)) return;
            var ctx = new DnsContext(hostname, srcMac, bssid);
            Dispatch(DetectorInputs.Dns, d => d.OnDns(in ctx));
        }

        public void DispatchTls(string sni, string srcMac, string ja3, string ja4)
        {
            var ctx = new TlsContext(sni, srcMac, ja3, ja4);
            Dispatch(DetectorInputs.Tls, d => d.OnTls(in ctx));
        }

        public void DispatchArp(string senderMac, string senderIp, string targetIp, bool gratuitous)
        {
            if (string.IsNullOrEmpty(senderMac)) return;
            var ctx = new ArpContext(senderMac, senderIp, targetIp, gratuitous);
            Dispatch(DetectorInputs.Arp, d => d.OnArp(in ctx));
        }

        // ── Yhteinen jakelulogiikka ───────────────────────────────

        private void Dispatch(DetectorInputs inputFlag, Func<IDetector, DetectionResult> handler)
        {
            List<IDetector> snapshot;
            lock (_lock) snapshot = _detectors.ToList();

            foreach (var d in snapshot)
            {
                if (!d.Enabled) continue;
                if ((d.Inputs & inputFlag) == 0) continue;

                try
                {
                    var result = handler(d);
                    if (result != null)
                    {
                        result.DetectorName ??= d.Name;
                        DetectionOccurred?.Invoke(result);
                    }
                }
                catch (Exception ex)
                {
                    // Yksittäisen detektorin virhe ei saa kaataa muita
                    AppLogger.Log($"[DetectorManager] '{d.Name}' virhe: {ex.Message}");
                }
            }
        }

        // ── Siivous ───────────────────────────────────────────────

        public void PruneAll()
        {
            List<IDetector> snapshot;
            lock (_lock) snapshot = _detectors.ToList();
            foreach (var d in snapshot)
            {
                try { d.Prune(); }
                catch (Exception ex) { AppLogger.Log($"[DetectorManager] '{d.Name}' prune: {ex.Message}"); }
            }
        }

        /// <summary>Palauttaa detektorien tilan dashboardille.</summary>
        public List<DetectorStatus> GetStatus()
        {
            lock (_lock)
                return _detectors.Select(d => new DetectorStatus
                {
                    Name        = d.Name,
                    Description = d.Description,
                    Enabled     = d.Enabled,
                    Inputs      = d.Inputs.ToString()
                }).ToList();
        }
    }

    public class DetectorStatus
    {
        public string Name        { get; set; }
        public string Description { get; set; }
        public bool   Enabled     { get; set; }
        public string Inputs      { get; set; }
    }
}
