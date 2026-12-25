using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace WifiAnalyzerPro
{
    // ── Datatyypit ────────────────────────────────────────────────

    public class DnsTunnelAlert
    {
        public DateTime Time          { get; set; } = DateTime.Now;
        public string   SourceMac     { get; set; }
        public string   ApexDomain    { get; set; }
        public double   AvgEntropy    { get; set; }  // Shannon-entropia (korkea = tunneli)
        public double   AvgLabelLen   { get; set; }  // Subdomainin pituus (pitkä = tunneli)
        public double   UniquenessRatio { get; set; } // Uniikkeja / kokonaismäärä
        public int      QueryCount    { get; set; }
        public string   TunnelTool    { get; set; }  // "iodine", "dnscat" tai null
        public string   Detail        { get; set; }
    }

    /// <summary>
    /// Tunnistaa DNS-tunneloinnin (data piilotettu DNS-kyselyihin).
    ///
    /// DNS-tunnelointityökalut (iodine, dnscat2, dns2tcp):
    ///   Lähettävät dataa base32/base64-enkoodattuna DNS-subdomainina.
    ///   Esimerkki: "AABBCCDDEEFF0011.evil.com" (iodine)
    ///
    /// Tunnistuspilarit (kaikki tarkistetaan yhdessä):
    ///
    ///   1) Shannon-entropia subdomainissa
    ///      Normaali hostname: "www", "mail", "api" → entropia ~2-3 bit/char
    ///      Base64-enkoodattu data: "AABBCCDD..." → entropia ~5.5-6 bit/char
    ///      Kynnys: > 3.8 bit/char on epäilyttävä
    ///
    ///   2) Subdomainin pituus
    ///      Normaali: < 15 merkkiä
    ///      DNS-tunneli: 30–63 merkkiä (DNS label max 63)
    ///      Kynnys: avg > 25 merkkiä on epäilyttävä
    ///
    ///   3) Uniikkisuuskerroin
    ///      Normaali selailu: sama apex domain useita kertoja (cache miss, CDN)
    ///      DNS-tunneli: lähes jokainen kysely eri subdomainilla (data change)
    ///      Kynnys: > 0.85 uniikkeja per kokonaismäärä
    ///
    ///   4) Tunnetut tunnelityökalut sormenjäljistä
    ///      iodine: subdomain alkaa "null." tai pitkä hex-jono
    ///      dnscat2: tyypillisesti 32-64 merkkeinen hex
    /// </summary>
    public sealed class DnsTunnelDetector
    {
        private sealed class DomainStats
        {
            public readonly List<(string Subdomain, DateTime Time)> Queries
                = new List<(string, DateTime)>();
            public DateTime LastAlert = DateTime.MinValue;
        }

        private readonly ConcurrentDictionary<string,
            ConcurrentDictionary<string, DomainStats>> _stats =
            new(StringComparer.OrdinalIgnoreCase);

        // Kynnysarvot
        public double EntropyThreshold    { get; set; } = 3.8;
        public double LabelLenThreshold   { get; set; } = 25.0;
        public double UniquenessThreshold { get; set; } = 0.85;
        public int    MinQueryCount       { get; set; } = 6;
        public TimeSpan AnalysisWindow    { get; set; } = TimeSpan.FromMinutes(5);
        public TimeSpan AlertCooldown     { get; set; } = TimeSpan.FromMinutes(10);

        /// <summary>Laukaistaan kun DNS-tunnelointimalli tunnistetaan.</summary>
        public event Action<DnsTunnelAlert> TunnelDetected;

        // ── Julkinen API ──────────────────────────────────────────

        /// <summary>
        /// Kirjaa DNS-kysely analyysia varten.
        /// Kutsutaan HiddenNodeTracker.RecordDnsHostname():sta.
        /// </summary>
        public void RecordQuery(string srcMac, string hostname)
        {
            if (string.IsNullOrEmpty(srcMac) || string.IsNullOrEmpty(hostname)) return;

            string apex  = GetApexDomain(hostname);
            string label = GetSubdomainLabel(hostname, apex);

            if (string.IsNullOrEmpty(label) || label.Length < 5) return;

            var macMap = _stats.GetOrAdd(srcMac,
                _ => new ConcurrentDictionary<string, DomainStats>(
                         StringComparer.OrdinalIgnoreCase));

            var ds = macMap.GetOrAdd(apex, _ => new DomainStats());
            var now = DateTime.Now;

            lock (ds.Queries)
            {
                ds.Queries.Add((label, now));

                // Siivoa ikkuna
                var cutoff = now - AnalysisWindow;
                ds.Queries.RemoveAll(q => q.Time < cutoff);

                if (ds.Queries.Count < MinQueryCount) return;
                Analyze(srcMac, apex, ds, now);
            }
        }

        // ── Analyysi ──────────────────────────────────────────────

        private void Analyze(string srcMac, string apex,
                             DomainStats ds, DateTime now)
        {
            if ((now - ds.LastAlert) < AlertCooldown) return;

            var labels  = ds.Queries.Select(q => q.Subdomain).ToList();
            int total   = labels.Count;
            int unique  = labels.Distinct(StringComparer.OrdinalIgnoreCase).Count();

            double avgEntropy   = labels.Average(ShannonEntropy);
            double avgLabelLen  = labels.Average(l => l.Length);
            double uniqueness   = total > 0 ? (double)unique / total : 0;

            // Tunnelointimalli vaatii KAIKKI kolme indikaattoria
            bool highEntropy  = avgEntropy   > EntropyThreshold;
            bool longLabels   = avgLabelLen  > LabelLenThreshold;
            bool highUnique   = uniqueness   > UniquenessThreshold;

            // Kaikki kolme vaaditaan: CDN-nimet ovat usein satunnaisia ja uniikkeja mutta lyhyitä.
            if (!(highEntropy && longLabels && highUnique)) return;

            ds.LastAlert = now;

            string tool = DetectTool(labels);

            var alert = new DnsTunnelAlert
            {
                SourceMac      = srcMac,
                ApexDomain     = apex,
                AvgEntropy     = Math.Round(avgEntropy,  2),
                AvgLabelLen    = Math.Round(avgLabelLen, 1),
                UniquenessRatio = Math.Round(uniqueness, 2),
                QueryCount     = total,
                TunnelTool     = tool,
                Detail         = $"DNS-tunneli: {apex} entropy={avgEntropy:F2} " +
                                 $"avglen={avgLabelLen:F0} unique={uniqueness:P0} " +
                                 $"({total} kyselyä{(tool != null ? $", työkalu: {tool}" : "")})"
            };

            AppLogger.Log($"[DnsTunnel] {alert.Detail} — {srcMac}");
            TunnelDetected?.Invoke(alert);
        }

        // ── Apufunktiot ───────────────────────────────────────────

        /// <summary>Shannon-entropia bittiä per merkki.</summary>
        private static double ShannonEntropy(string s)
        {
            if (string.IsNullOrEmpty(s)) return 0;
            var freq = new Dictionary<char, int>();
            foreach (char c in s)
                freq[c] = freq.TryGetValue(c, out int v) ? v + 1 : 1;

            double h = 0, len = s.Length;
            foreach (var kv in freq)
            {
                double p = kv.Value / len;
                h -= p * Math.Log(p, 2);
            }
            return h;
        }

        private static string DetectTool(List<string> labels)
        {
            // iodine: kaikki base32 (A-Z, 2-7), alkaa usein pitkällä hex/base32-jonolla
            bool likelyIodine = labels.Any(l =>
                l.Length > 30 && l.All(c => char.IsLetterOrDigit(c)) &&
                l.All(c => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567abcdefghijklmnopqrstuvwxyz234567".Contains(c)));

            if (likelyIodine) return "iodine";

            // dnscat2: hex-merkkejä, usein 32-64 merkkiä
            bool likelyDnscat = labels.Any(l =>
                l.Length >= 32 && l.All(c => "0123456789abcdefABCDEF".Contains(c)));

            if (likelyDnscat) return "dnscat2";

            return null;
        }

        private static string GetApexDomain(string domain)
            => NetworkInfo.GetRegistrableDomain(domain);

        private static string GetSubdomainLabel(string hostname, string apex)
        {
            if (string.IsNullOrEmpty(hostname) || string.IsNullOrEmpty(apex)) return "";
            if (!hostname.EndsWith(apex, StringComparison.OrdinalIgnoreCase)) return "";
            string sub = hostname.Substring(0, hostname.Length - apex.Length).TrimEnd('.');
            // Ota vain viimeisin label
            // Tunnelityökalut jakavat datan usealle labelille — tarkastellaan koko alidomainia.
            return sub.Replace(".", "");
        }

        public void Prune()
        {
            var cutoff = DateTime.Now - AnalysisWindow;
            foreach (var macMap in _stats.Values)
                foreach (var ds in macMap.Values)
                    lock (ds.Queries)
                        ds.Queries.RemoveAll(q => q.Time < cutoff);
        }
    }
}
