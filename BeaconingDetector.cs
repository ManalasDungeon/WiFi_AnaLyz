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

        /// <summary>
        /// Verkkosivu tekee samaan palveluun monta hakua peräkkäin. Näin lähekkäiset haut ovat yksi
        /// yhteydenotto, muuten yksi sivulataus näyttäisi säännölliseltä liikenteeltä.
        /// </summary>
        private static readonly TimeSpan BurstGap = TimeSpan.FromSeconds(10);

        private sealed class Contacts
        {
            public readonly Queue<DateTime> Starts = new();
            public DateTime LastSeen;
        }

        // Avain: "srcMac|domain" → yhteydenottojen alkuhetket
        private readonly ConcurrentDictionary<string, Contacts> _timestamps = new(StringComparer.OrdinalIgnoreCase);

        private readonly ConcurrentDictionary<string, DateTime> _lastAlerted =
            new(StringComparer.OrdinalIgnoreCase);

        /// <summary>Kuinka monta näytettä tarvitaan ennen analyysiä.</summary>
        public int MinSamples { get; set; } = 8;

        /// <summary>CoV-kynnys: alle tämän → beaconing-epäilys.</summary>
        public double CovThreshold { get; set; } = 0.20;

        /// <summary>Uusimmat yhteydenotot, joista rytmi lasketaan. Riittää, kun väli on 15 sekuntia tai puoli tuntia.</summary>
        private const int MaxSamples = 20;

        /// <summary>Näin pitkän tauon jälkeen laskenta alkaa alusta.</summary>
        private static readonly TimeSpan MaxGap = TimeSpan.FromMinutes(45);

        /// <summary>Seurattavien laite–palvelu-parien enimmäismäärä.</summary>
        private const int MaxPairs = 10_000;

        /// <summary>
        /// Tunnettu palvelu? Windows ja sovellukset hakevat päivityksiä muutaman minuutin välein,
        /// joten tunnetusta palvelusta ei hälytetä, kun väli on pitkä.
        /// </summary>
        public Func<string, bool> IsKnownService { get; set; }
        private const double QuietIntervalSec = 240;

        /// <summary>Cooldown saman avain-parin hälytykselle.</summary>
        public TimeSpan AlertCooldown { get; set; } = TimeSpan.FromMinutes(15);

        /// <summary>Laukaistaan kun säännöllinen beaconing havaitaan.</summary>
        public event Action<BeaconingAlert> BeaconingDetected;

        // ── Julkinen API ──────────────────────────────────────────

        /// <summary>
        /// Kirjaa DNS-kysely. Kutsutaan joka kerta kun laite tekee DNS-hakua.
        /// Laukaisee BeaconingDetected-tapahtuman jos säännöllinen rytmi tunnistetaan.
        /// </summary>
        public void RecordQuery(string srcMac, string domain) => RecordQuery(srcMac, domain, DateTime.Now);

        internal void RecordQuery(string srcMac, string domain, DateTime now)
        {
            if (string.IsNullOrEmpty(srcMac) || string.IsNullOrEmpty(domain)) return;

            // Normalisoi: käytetään root-domaineja jotta subdomain-rotaatio ei hajauta
            string apex = GetApexDomain(domain);
            string key  = $"{srcMac}|{apex}";

            if (!_timestamps.TryGetValue(key, out var contacts))
            {
                if (_timestamps.Count >= MaxPairs) return;
                contacts = _timestamps.GetOrAdd(key, _ => new Contacts());
            }
            lock (contacts)
            {
                var gap = now - contacts.LastSeen;
                bool sameBurst = gap < BurstGap;
                if (gap > MaxGap) contacts.Starts.Clear();
                contacts.LastSeen = now;
                if (sameBurst) return;

                var q = contacts.Starts;
                q.Enqueue(now);

                while (q.Count > MaxSamples) q.Dequeue();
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
            if (mean > QuietIntervalSec && IsKnownService?.Invoke(domain) == true) return;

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
                Detail       = L.F("msg_beaconing", domain, mean, cov, filtered.Length,
                                   knownInterval ? L.T("beaconing_known") : "")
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
            var cutoff = DateTime.Now - MaxGap;
            foreach (var kv in _timestamps)
            {
                lock (kv.Value)
                    if (kv.Value.LastSeen < cutoff)
                        _timestamps.TryRemove(kv.Key, out _);
            }
        }
    }
}
