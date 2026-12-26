using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;

namespace WifiAnalyzerPro
{
    // ── Datatyypit ────────────────────────────────────────────────

    public enum ThreatIndicator
    {
        ArpSweep        ,
        DnsExplosion    ,
        NightActivity   ,
        TrafficSpike    ,
        DataExfil       ,
        ThreatIntelHit  ,
        Beaconing       ,
        DnsTunneling    ,
        EapolAttack     ,
        HoneypotHit     ,
        ArpPoisoning    ,
        RogueDhcp       ,
    }

    /// <summary>
    /// Indikaattorien painot. Painot olivat aiemmin enumin arvoja, jolloin samanpainoiset
    /// indikaattorit (esim. NightActivity ja TrafficSpike) olivat ohjelmalle sama arvo
    /// ja korrelaatio laski ne yhdeksi.
    /// </summary>
    public static class ThreatWeights
    {
        public static int Of(ThreatIndicator i) => i switch
        {
            ThreatIndicator.ArpPoisoning   => 60,
            ThreatIndicator.RogueDhcp      => 55,
            ThreatIndicator.ThreatIntelHit => 50,
            ThreatIndicator.DataExfil      => 45,
            ThreatIndicator.Beaconing      => 40,
            ThreatIndicator.HoneypotHit    => 40,
            ThreatIndicator.DnsTunneling   => 35,
            ThreatIndicator.ArpSweep       => 30,
            ThreatIndicator.DnsExplosion   => 25,
            ThreatIndicator.EapolAttack    => 25,
            ThreatIndicator.NightActivity  => 20,
            ThreatIndicator.TrafficSpike   => 20,
            _ => 0
        };

        /// <summary>Voiko havainnon tehdä toisen laitteen nimissä yhdellä väärennetyllä paketilla tai kehyksellä.</summary>
        public static bool IsSpoofable(ThreatIndicator i) => i is ThreatIndicator.ArpPoisoning or ThreatIndicator.RogueDhcp
            or ThreatIndicator.ArpSweep or ThreatIndicator.EapolAttack or ThreatIndicator.HoneypotHit
            or ThreatIndicator.NightActivity or ThreatIndicator.TrafficSpike;

        /// <summary>Riittäisivätkö pelkät vaikeammin väärennettävät havainnot kriittiseen pistemäärään.</summary>
        public static bool IsSeriousWithoutSpoofable(IEnumerable<ThreatIndicator> indicators)
            => ThreatCorrelator.CalcScore(indicators.Where(i => !IsSpoofable(i)).ToList()) >= ThreatCorrelator.SeriousScore;
    }

    public class CorrelatedThreatAlert
    {
        public DateTime             Time            { get; set; } = DateTime.Now;
        public string               MacAddress      { get; set; }
        public string               Vendor          { get; set; }
        public int                  CorrelatedScore { get; set; }
        public int                  Severity        { get; set; }  // 1–3
        public List<ThreatIndicator> Indicators     { get; set; } = new List<ThreatIndicator>();
        public string               Detail          { get; set; }
    }

    /// <summary>
    /// Yhdistää eri moduulien havainnot samasta laitteesta yhdeksi
    /// korreloituneeksi uhkapisteeksi.
    ///
    /// Periaate:
    ///   Yksi BehaviorProfiler-hälytys (ARP_SWEEP) on matala-prioriteetti.
    ///   Sama laite jolla on ARP_SWEEP + DNS_EXPLOSION + ThreatIntel-osuma
    ///   on korkea-prioriteetti välittömälle toimenpiteelle.
    ///
    /// Pisteytysjärjestelmä:
    ///   Jokainen indikaattori lisää ThreatIndicator-enumin pistemäärän.
    ///   Kerto-kerroin kasvaa indikaattorien lukumäärän mukaan:
    ///     1 indikaattori  = 1.0×  (matala)
    ///     2 indikaattoria = 1.5×  (kohonnut)
    ///     3 indikaattoria = 2.5×  (korkea)
    ///     4+ indikaattoria = 4.0× (kriittinen)
    ///
    ///   Vakavuustasot:
    ///     Score  < 60 → 1 (seuranta)
    ///     Score 60–89 → 2 (epäilyttävä)
    ///     Score ≥ 90  → 3 (kriittinen)
    /// </summary>
    public sealed class ThreatCorrelator
    {
        internal const int SeriousScore = 90;

        private sealed class DeviceProfile
        {
            public readonly List<(ThreatIndicator Ind, DateTime Time)> Evidence
                = new List<(ThreatIndicator, DateTime)>();
            public DateTime LastAlert = DateTime.MinValue;
        }

        private readonly ConcurrentDictionary<string, DeviceProfile> _profiles =
            new(StringComparer.OrdinalIgnoreCase);

        /// <summary>Aikaikkuna jonka sisällä indikaattorit korreloivat.</summary>
        public TimeSpan CorrelationWindow { get; set; } = TimeSpan.FromHours(1);

        /// <summary>Minimipisteet hälytyksen laukaisemiseksi.</summary>
        public int AlertThreshold { get; set; } = 60;

        /// <summary>Cooldown saman laitteen hälytykselle.</summary>
        public TimeSpan AlertCooldown { get; set; } = TimeSpan.FromMinutes(20);

        /// <summary>Laukaistaan kun korreloitu uhkapisteys ylittää kynnyksen.</summary>
        public event Action<CorrelatedThreatAlert> ThreatEscalated;

        // ── Julkinen API ──────────────────────────────────────────

        /// <summary>
        /// Lisää indikaattori laitteen profiiliin.
        /// Jos yhdistetty pisteys ylittää kynnyksen → ThreatEscalated.
        /// </summary>
        public void AddIndicator(string mac, ThreatIndicator indicator,
                                  string vendor = null)
        {
            if (string.IsNullOrEmpty(mac)) return;

            var profile = _profiles.GetOrAdd(mac, _ => new DeviceProfile());
            var now     = DateTime.Now;

            lock (profile.Evidence)
            {
                profile.Evidence.Add((indicator, now));
                Analyze(mac, vendor ?? "", profile, now);
            }
        }

        /// <summary>
        /// Palauttaa kaikki laitteet joilla on kohonnut uhkapisteys.
        /// </summary>
        public List<CorrelatedThreatAlert> GetHighRiskDevices(int minScore = 60)
        {
            var result = new List<CorrelatedThreatAlert>();
            var now    = DateTime.Now;

            foreach (var kv in _profiles)
            {
                List<(ThreatIndicator, DateTime)> recent;
                lock (kv.Value.Evidence)
                    recent = kv.Value.Evidence
                        .Where(e => now - e.Time < CorrelationWindow)
                        .ToList();

                if (!recent.Any()) continue;

                int score = CalcScore(recent.Select(e => e.Item1).Distinct().ToList());
                if (score >= minScore)
                    result.Add(BuildAlert(kv.Key, "", recent, score, now));
            }

            return result.OrderByDescending(a => a.CorrelatedScore).ToList();
        }

        public void Prune()
        {
            var cutoff = DateTime.Now - CorrelationWindow;
            foreach (var kv in _profiles)
            {
                lock (kv.Value.Evidence)
                {
                    kv.Value.Evidence.RemoveAll(e => e.Time < cutoff);
                    if (kv.Value.Evidence.Count == 0)
                        _profiles.TryRemove(kv.Key, out _);
                }
            }
        }

        // ── Analyysi ──────────────────────────────────────────────

        private void Analyze(string mac, string vendor, DeviceProfile profile, DateTime now)
        {
            // Cooldown-tarkistus
            if ((now - profile.LastAlert) < AlertCooldown) return;

            var recent = profile.Evidence
                .Where(e => now - e.Time < CorrelationWindow)
                .ToList();

            if (recent.Count < 2) return; // Vähintään 2 eri indikaattoria

            var indicators = recent.Select(e => e.Item1).Distinct().ToList();
            if (indicators.Count < 2) return;

            int score = CalcScore(indicators);
            if (score < AlertThreshold) return;

            profile.LastAlert = now;
            var alert = BuildAlert(mac, vendor, recent, score, now);

            AppLogger.Log($"[Correlate] {mac} score={score}: " +
                          string.Join("+", indicators.Select(i => i.ToString())));
            ThreatEscalated?.Invoke(alert);
        }

        internal static int CalcScore(List<ThreatIndicator> indicators)
        {
            if (!indicators.Any()) return 0;

            // Käytetään uniikkeja indikaattoreita sekä base scoreen että kertoimeen.
            // Aiempi bugi: baseScore summaisi kaikki duplikaatit → sama indikaattori
            // monta kertaa kasvatti scoren keinotekoisesti korkeaksi.
            var unique     = indicators.Distinct().ToList();
            int baseScore  = unique.Sum(i => ThreatWeights.Of(i));
            int count      = unique.Count;
            double mult    = count switch { 1 => 1.0, 2 => 1.5, 3 => 2.5, _ => 4.0 };
            return (int)(baseScore * mult);
        }

        private static CorrelatedThreatAlert BuildAlert(
            string mac, string vendor,
            List<(ThreatIndicator Ind, DateTime Time)> evidence,
            int score, DateTime now)
        {
            var indicators = evidence.Select(e => e.Ind).Distinct()
                                     .OrderByDescending(i => ThreatWeights.Of(i)).ToList();
            int sev = score >= SeriousScore ? 3 : score >= 60 ? 2 : 1;

            return new CorrelatedThreatAlert
            {
                MacAddress      = mac,
                Vendor          = vendor,
                CorrelatedScore = score,
                Severity        = sev,
                Indicators      = indicators,
                Detail          = L.F("msg_correlated", score, string.Join(", ", indicators), mac)
            };
        }
    }
}
