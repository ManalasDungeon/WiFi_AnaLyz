using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;

namespace WifiAnalyzerPro
{
    // ── Datatyypit ────────────────────────────────────────────────

    public class BeaconingAlert
    {
        public DateTime Time         { get; set; } = DateTime.Now;
        public string   SourceMac    { get; set; }
        public string   Domain       { get; set; }
        public double   IntervalSec  { get; set; }  // havaittu C2-väli
        public double   CoV          { get; set; }  // coefficient of variation (alempi = säännöllisempi)
        public int      SampleCount  { get; set; }
        public string   Detail       { get; set; }
        public bool     MatchesKnownInterval { get; set; }
    }

    /// <summary>
    /// Tunnistaa Command-and-Control -beaconing-liikennettä aikasarjaanalyysin avulla.
    ///
    /// Toimintaperiaate:
    ///   Haittaohjelmat ottavat yhteyttä C2-palvelimeen tasaisin väliajoin
    ///   (esim. 30 s, 60 s, 300 s). Normaali selainliikenne on satunnaista
    ///   ja epäsäännöllistä. Tilastollinen mitta:
    ///
    ///   CoV (Coefficient of Variation) = σ / μ
    ///   → lähellä 0 = hyvin säännöllinen (C2-epäilys)
    ///   → korkea  = satunnainen (normaali liikenne)
    ///
    /// Lisätarkistus: tunnetut C2-intervallit (30, 60, 120, 300, 600 s ±15 %)
    ///
    /// Käyttö:
    ///   Kutsutaan HiddenNodeTracker.RecordDnsHostname():sta joka kerta
    ///   kun laite tekee DNS-kyselyn — ei vaadi erillistä verkkoyhteyden seurantaa.
    /// </summary>
    public sealed class BeaconingDetector
    {
        // Tunnetut C2-beaconing-intervallit sekunteina
        private static readonly double[] KnownC2Intervals = { 15, 30, 60, 120, 300, 600, 900, 1800 };
        private const double IntervalTolerance = 0.15; // ±15 %

        // Avain: "srcMac|domain" → aikaleimajono (ring buffer)
        private readonly ConcurrentDictionary<string,
            Queue<DateTime>> _timestamps = new(StringComparer.OrdinalIgnoreCase);

        private readonly ConcurrentDictionary<string, DateTime> _lastAlerted =
            new(StringComparer.OrdinalIgnoreCase);

        /// <summary>Kuinka monta näytettä tarvitaan ennen analyysiä.</summary>
        public int MinSamples { get; set; } = 8;

        /// <summary>CoV-kynnys: alle tämän → beaconing-epäilys.</summary>
        public double CovThreshold { get; set; } = 0.20;

        /// <summary>Maks. aikaikkuna jossa näytteet kerätään.</summary>
        public TimeSpan WindowDuration { get; set; } = TimeSpan.FromMinutes(30);

        /// <summary>Cooldown saman avain-parin hälytykselle.</summary>
        public TimeSpan AlertCooldown { get; set; } = TimeSpan.FromMinutes(15);

        /// <summary>Laukaistaan kun säännöllinen beaconing havaitaan.</summary>
        public event Action<BeaconingAlert> BeaconingDetected;

        // ── Julkinen API ──────────────────────────────────────────

        /// <summary>
        /// Kirjaa DNS-kysely. Kutsutaan joka kerta kun laite tekee DNS-hakua.
        /// Laukaisee BeaconingDetected-tapahtuman jos säännöllinen rytmi tunnistetaan.
        /// </summary>
        public void RecordQuery(string srcMac, string domain)
        {
            if (string.IsNullOrEmpty(srcMac) || string.IsNullOrEmpty(domain)) return;

            // Normalisoi: käytetään root-domaineja jotta subdomain-rotaatio ei hajauta
            string apex = GetApexDomain(domain);
            string key  = $"{srcMac}|{apex}";
            var now     = DateTime.Now;

            var q = _timestamps.GetOrAdd(key, _ => new Queue<DateTime>());
            lock (q)
            {
                q.Enqueue(now);

                // Siivoa ikkuna
                var cutoff = now - WindowDuration;
                while (q.Count > 0 && q.Peek() < cutoff) q.Dequeue();

                if (q.Count < MinSamples) return;

                Analyze(key, srcMac, apex, q, now);
            }
        }

        // ── Analyysi ──────────────────────────────────────────────

        private void Analyze(string key, string srcMac, string domain,
                             Queue<DateTime> q, DateTime now)
        {
            var times = q.ToArray();
            if (times.Length < MinSamples) return;

            // Laske peräkkäisten kyselyjen välit
            var intervals = new double[times.Length - 1];
            for (int i = 1; i < times.Length; i++)
                intervals[i - 1] = (times[i] - times[i - 1]).TotalSeconds;

            // Suodata outlierit (> 3× mediaani) pois laskennasta
            double median = Median(intervals);
            var filtered  = intervals.Where(x => x < median * 3 && x > 0).ToArray();
            if (filtered.Length < MinSamples - 2) return;

            double mean = filtered.Average();
            double std  = Math.Sqrt(filtered.Average(x => (x - mean) * (x - mean)));
            double cov  = mean > 0 ? std / mean : double.MaxValue;

            if (cov > CovThreshold) return; // satunnainen liikenne

            // Tarkista cooldown
            if (_lastAlerted.TryGetValue(key, out var last) &&
                (now - last) < AlertCooldown) return;
            _lastAlerted[key] = now;

            bool knownInterval = KnownC2Intervals.Any(ki =>
                Math.Abs(mean - ki) / ki <= IntervalTolerance);

            var alert = new BeaconingAlert
            {
                SourceMac    = srcMac,
                Domain       = domain,
                IntervalSec  = Math.Round(mean, 1),
                CoV          = Math.Round(cov, 3),
                SampleCount  = filtered.Length,
                MatchesKnownInterval = knownInterval,
                Detail       = $"Säännöllinen liikenne: {domain} väli {mean:F0} s " +
                               $"(CoV={cov:F3}, n={filtered.Length}" +
                               (knownInterval ? ", tunnettu C2-intervalli" : "") + ")"
            };

            AppLogger.Log($"[Beacon] {alert.Detail} — {srcMac}");
            BeaconingDetected?.Invoke(alert);
        }

        // ── Apufunktiot ───────────────────────────────────────────

        private static double Median(double[] arr)
        {
            if (arr.Length == 0) return 0;
            var sorted = (double[])arr.Clone();
            Array.Sort(sorted);
            int mid = sorted.Length / 2;
            return sorted.Length % 2 == 0
                ? (sorted[mid - 1] + sorted[mid]) / 2.0
                : sorted[mid];
        }

        private static string GetApexDomain(string domain)
            => NetworkInfo.GetRegistrableDomain(domain);

        public int TrackedPairs => _timestamps.Count;

        /// <summary>Siivoaa vanhentuneet parit (kutsutaan kerran tunnissa).</summary>
        public void Prune()
        {
            var cutoff = DateTime.Now - WindowDuration;
            foreach (var kv in _timestamps)
            {
                lock (kv.Value)
                    if (kv.Value.Count == 0 || kv.Value.Peek() < cutoff)
                        _timestamps.TryRemove(kv.Key, out _);
            }
        }
    }
}
