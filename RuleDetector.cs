using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace WifiAnalyzerPro
{
    // ═══════════════════════════════════════════════════════════
    // Sääntöpohjainen detektori — JSON-määritykset ilman koodia
    // ═══════════════════════════════════════════════════════════

    /// <summary>Yksi sääntö detector_rules.json:ssa.</summary>
    public class DetectorRule
    {
        public string  Name        { get; set; }
        public string  Description  { get; set; }
        public bool    Enabled      { get; set; } = true;

        /// <summary>Sääntökohtainen cooldown minuuteissa (0 = käytä oletusta 10 min).</summary>
        public int     CooldownMinutes { get; set; } = 0;

        /// <summary>Mihin syötteeseen sääntö kohdistuu: "dns", "tls", "arp".</summary>
        public string  Match        { get; set; } = "dns";

        /// <summary>Regex-kuvio jota verrataan hostname/sni:hin.</summary>
        public string  Pattern      { get; set; }

        /// <summary>Domain-lista jonka osumat laukaisevat (vaihtoehto Pattern:lle).</summary>
        public List<string> Domains { get; set; }

        /// <summary>Kuinka monta osumaa aikaikkunassa ennen hälytystä.</summary>
        public int     Threshold    { get; set; } = 1;

        /// <summary>Aikaikkuna sekunteina osumien laskentaan.</summary>
        public int     WindowSec    { get; set; } = 60;

        public int     Severity     { get; set; } = 2;

        /// <summary>Korrelaatioindikaattori: "ThreatIntelHit", "Beaconing" jne. (valinnainen).</summary>
        public string  Indicator    { get; set; }
    }

    /// <summary>
    /// Suorittaa JSON-määriteltyjä sääntöjä ilman koodimuutoksia.
    ///
    /// Esimerkki detector_rules.json:
    /// [
    ///   {
    ///     "Name": "TorExitNode",
    ///     "Description": "Tunnistaa Tor-liikenteen DNS-kyselyt",
    ///     "Match": "dns",
    ///     "Pattern": "\\.onion$|torproject\\.org",
    ///     "Threshold": 1,
    ///     "Severity": 2,
    ///     "Indicator": "ThreatIntelHit"
    ///   },
    ///   {
    ///     "Name": "CryptoMining",
    ///     "Match": "dns",
    ///     "Domains": ["pool.minexmr.com", "xmrpool.eu", "nanopool.org"],
    ///     "Threshold": 3,
    ///     "WindowSec": 300,
    ///     "Severity": 3,
    ///     "Indicator": "Beaconing"
    ///   }
    /// ]
    /// </summary>
    public sealed class RuleDetector : IDetector
    {
        public string         Name        => "RuleDetector";
        public string         Description => $"Sääntöpohjainen detektori ({_rules.Count} sääntöä)";
        public DetectorInputs Inputs      => _computedInputs;
        public bool           Enabled     { get; set; } = true;

        // Cooldown: sama sääntö + MAC ei hälytä uudelleen CooldownMinutes sisällä
        private static readonly TimeSpan DefaultCooldown = TimeSpan.FromMinutes(10);

        private readonly List<DetectorRule> _rules = new List<DetectorRule>();
        private readonly Dictionary<string, Regex> _compiledPatterns = new();
        private DetectorInputs _computedInputs = DetectorInputs.None;

        // Cooldown-sanakirja: "RuleName|MAC" → viimeinen hälytysaika
        private readonly ConcurrentDictionary<string, DateTime> _lastAlert =
            new(StringComparer.OrdinalIgnoreCase);

        // Osumien laskenta: "ruleName|mac" → aikaleimajono
        private readonly ConcurrentDictionary<string, Queue<DateTime>> _hits =
            new(StringComparer.OrdinalIgnoreCase);

        private readonly string _rulesPath;

        public RuleDetector(string rulesPath = "detector_rules.json")
        {
            _rulesPath = rulesPath;
        }

        // ── Alustus ───────────────────────────────────────────────

        public void Initialize(WifiConfig cfg)
        {
            LoadRules();
        }

        public void LoadRules()
        {
            _rules.Clear();
            _compiledPatterns.Clear();
            _computedInputs = DetectorInputs.None;

            if (!File.Exists(_rulesPath))
            {
                AppLogger.Log($"[RuleDetector] Sääntötiedostoa ei löydy: {_rulesPath} — luodaan malli");
                WriteSampleRules();
                return;
            }

            try
            {
                var rules = JsonSerializer.Deserialize<List<DetectorRule>>(
                    File.ReadAllText(_rulesPath),
                    new JsonSerializerOptions { PropertyNameCaseInsensitive = true });

                if (rules == null) return;

                foreach (var r in rules.Where(r => r.Enabled))
                {
                    _rules.Add(r);

                    // Esikäännä regex jos annettu
                    if (!string.IsNullOrEmpty(r.Pattern))
                    {
                        try
                        {
                            _compiledPatterns[r.Name] =
                                new Regex(r.Pattern, RegexOptions.IgnoreCase | RegexOptions.Compiled);
                        }
                        catch (Exception ex)
                        {
                            AppLogger.Log($"[RuleDetector] Sääntö '{r.Name}' regex-virhe: {ex.Message}");
                        }
                    }

                    // Kerää input-liput
                    _computedInputs |= r.Match?.ToLowerInvariant() switch
                    {
                        "dns" => DetectorInputs.Dns,
                        "tls" => DetectorInputs.Tls,
                        "arp" => DetectorInputs.Arp,
                        _     => DetectorInputs.None
                    };
                }

                AppLogger.Log($"[RuleDetector] Ladattu {_rules.Count} sääntöä {_rulesPath}");
            }
            catch (Exception ex)
            {
                AppLogger.Log($"[RuleDetector] Latausvirhe: {ex.Message}");
            }
        }

        // ── Tapahtumakäsittelijät ─────────────────────────────────

        public DetectionResult OnDns(in DnsContext ctx)
            => Evaluate("dns", ctx.Hostname, ctx.SrcMac);

        public DetectionResult OnTls(in TlsContext ctx)
            => Evaluate("tls", ctx.Sni, ctx.SrcMac);

        public DetectionResult OnArp(in ArpContext ctx)
            => Evaluate("arp", ctx.SenderIp, ctx.SenderMac);

        // ── Sääntöjen arviointi ───────────────────────────────────

        private DetectionResult Evaluate(string matchType, string value, string mac)
        {
            if (string.IsNullOrEmpty(value)) return null;

            foreach (var rule in _rules)
            {
                if (!string.Equals(rule.Match, matchType, StringComparison.OrdinalIgnoreCase))
                    continue;

                bool matched = false;

                // Regex-osuma
                if (_compiledPatterns.TryGetValue(rule.Name, out var rx) && rx.IsMatch(value))
                    matched = true;

                // Domain-lista-osuma — tarkka osuma tai alidomaini (ei substring)
                if (!matched && rule.Domains != null)
                    matched = rule.Domains.Any(dom =>
                    {
                        if (string.IsNullOrWhiteSpace(dom)) return false;
                        string host   = value.TrimEnd('.');
                        string domain = dom.Trim().TrimEnd('.');
                        // Tarkka osuma tai alidomaini: "sub.example.com" ~ "example.com"
                        // "notexample.com" ei osu "example.com":iin
                        return host.Equals(domain, StringComparison.OrdinalIgnoreCase) ||
                               host.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase);
                    });

                if (!matched) continue;

                // Threshold-tarkistus aikaikkunassa
                if (rule.Threshold > 1)
                {
                    string key = $"{rule.Name}|{mac}";
                    var q = _hits.GetOrAdd(key, _ => new Queue<DateTime>());
                    var now = DateTime.Now;
                    lock (q)
                    {
                        q.Enqueue(now);
                        var cutoff = now.AddSeconds(-rule.WindowSec);
                        while (q.Count > 0 && q.Peek() < cutoff) q.Dequeue();
                        if (q.Count < rule.Threshold) continue; // ei vielä kynnyksessä — tarkista seuraava sääntö
                    }
                }

                // Osuma → tarkista cooldown ennen hälytystä
                string coolKey = $"{rule.Name}|{mac ?? ""}";
                var now2 = DateTime.Now;
                TimeSpan cooldown = rule.CooldownMinutes > 0
                    ? TimeSpan.FromMinutes(rule.CooldownMinutes)
                    : DefaultCooldown;

                if (_lastAlert.TryGetValue(coolKey, out var lastTime) &&
                    (now2 - lastTime) < cooldown)
                    continue; // cooldown aktiivinen — tarkista seuraava sääntö

                _lastAlert[coolKey] = now2;

                ThreatIndicator? ind = null;
                if (!string.IsNullOrEmpty(rule.Indicator) &&
                    Enum.TryParse<ThreatIndicator>(rule.Indicator, out var parsed))
                    ind = parsed;

                return new DetectionResult
                {
                    DetectorName  = $"Rule:{rule.Name}",
                    MacAddress    = mac,
                    Detail        = $"{rule.Name}: {value}" +
                                    (rule.Description != null ? $" ({rule.Description})" : ""),
                    Severity      = rule.Severity,
                    Indicator     = ind,
                    AlertCategory = "RuleMatch",
                };
            }

            return null;
        }

        public void Prune()
        {
            var cutoff = DateTime.Now.AddMinutes(-30);
            // Siivoa threshold-jonot
            foreach (var kv in _hits)
            {
                lock (kv.Value)
                    if (kv.Value.Count == 0 || kv.Value.Peek() < cutoff)
                        _hits.TryRemove(kv.Key, out _);
            }
            // Siivoa cooldown-merkinnät (vanhemmat kuin 2h)
            var coolCutoff = DateTime.Now.AddHours(-2);
            foreach (var kv in _lastAlert)
                if (kv.Value < coolCutoff)
                    _lastAlert.TryRemove(kv.Key, out _);
        }

        // ── Mallisäännöt ──────────────────────────────────────────

        private void WriteSampleRules()
        {
            var sample = new List<DetectorRule>
            {
                new DetectorRule
                {
                    Name = "TorTraffic",
                    Description = "Tor-verkon DNS-kyselyt",
                    Match = "dns",
                    Pattern = @"\.onion$|torproject\.org",
                    Threshold = 1,
                    Severity = 2,
                    Indicator = "ThreatIntelHit",
                },
                new DetectorRule
                {
                    Name = "CryptoMiningPools",
                    Description = "Tunnetut kryptolouhinta-poolit",
                    Match = "dns",
                    Domains = new List<string> { "pool.minexmr.com", "xmrpool.eu", "nanopool.org", "supportxmr.com" },
                    Threshold = 3,
                    WindowSec = 300,
                    Severity = 3,
                    Indicator = "Beaconing",
                },
                new DetectorRule
                {
                    Name = "SuspiciousTld",
                    Description = "Riskialttiit ylätason verkkotunnukset",
                    Match = "dns",
                    Pattern = @"\.(tk|ml|ga|cf|gq)$",
                    Threshold = 5,
                    WindowSec = 120,
                    Severity = 1,
                },
            };

            try
            {
                File.WriteAllText(_rulesPath,
                    JsonSerializer.Serialize(sample,
                        new JsonSerializerOptions { WriteIndented = true }));
                AppLogger.Log($"[RuleDetector] Malli kirjoitettu: {_rulesPath}");
                // Lataa juuri kirjoitetut mallisäännöt
                LoadRules();
            }
            catch (Exception ex)
            {
                AppLogger.Log($"[RuleDetector] Mallin kirjoitus epäonnistui: {ex.Message}");
            }
        }
    }
}
