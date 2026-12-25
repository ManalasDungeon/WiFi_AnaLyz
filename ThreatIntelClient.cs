using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace WifiAnalyzerPro
{
    // ── Datatyypit ────────────────────────────────────────────────

    // Dashboard vertaa tasoa nimellä, joten se tallennetaan JSONiin tekstinä
    [System.Text.Json.Serialization.JsonConverter(typeof(System.Text.Json.Serialization.JsonStringEnumConverter))]
    public enum ThreatLevel { Clean = 0, Suspicious = 1, Malicious = 2 }

    /// <summary>
    /// Yhdistetty tulos kaikista uhkatietolähteistä:
    /// OTX, AbuseIPDB, IPinfo, RIPEstat, VirusTotal, Traceroute.
    /// </summary>
    public class ThreatIntelResult
    {
        public string      Domain       { get; set; }
        public ThreatLevel Level        { get; set; }
        public int         PulseCount   { get; set; }   // OTX
        public int         AbuseScore   { get; set; }   // AbuseIPDB
        public string      Source       { get; set; }

        // IPinfo
        public string      Country      { get; set; }   // "FI", "RU", "CN" ...
        public string      Org          { get; set; }   // "AS12345 Bad Actor LLC"
        public string      Asn          { get; set; }   // "AS12345"
        public bool        IsTor        { get; set; }

        // RIPEstat
        public string      BgpPrefix    { get; set; }   // "185.220.0.0/16"
        public string      BgpOriginAsn { get; set; }   // alkuperä-ASN
        public string      BgpAsnName   { get; set; }   // ASN:n nimi

        // VirusTotal
        public int         VtMalicious  { get; set; }   // positiivisia tunnistuksia
        public int         VtTotal      { get; set; }   // tarkistanut moottorit
        public string      VtLastAnalysis { get; set; } // "2026-07-01"

        // Traceroute
        public List<TracerouteHop> Hops { get; set; }

        public DateTime    Timestamp    { get; set; } = DateTime.Now;

        // Tämän koneen yhteydestä
        public string      ServerName   { get; set; }   // nimi, jolla yhteys otettiin
        public string      ProcessName  { get; set; }   // ohjelma, joka avasi yhteyden

        /// <summary>
        /// Rajatapaus suuren pilvipalvelun osoitteessa. Samaa osoitetta käyttävät vuorollaan monet,
        /// joten vanhat ilmoitukset kertovat vähän nykyisestä käyttäjästä.
        /// </summary>
        public bool        IsLowRisk    => Level == ThreatLevel.Suspicious && !IsTor && VtMalicious == 0 &&
                                           System.Net.IPAddress.TryParse(Domain, out _) &&
                                           (LargeClouds.Contains(BgpOriginAsn ?? "") || LargeClouds.Contains(Asn ?? ""));

        private static readonly HashSet<string> LargeClouds = new(StringComparer.OrdinalIgnoreCase)
        {
            "AS8075",                       // Microsoft
            "AS15169", "AS396982",          // Google
            "AS16509", "AS14618",           // Amazon
            "AS13335",                      // Cloudflare
            "AS20940", "AS16625",           // Akamai
            "AS54113",                      // Fastly
            "AS714",   "AS6185",            // Apple
        };

        /// <summary>Jokin lähde jäi vastaamatta, joten tulosta ei säilytetä pitkään.</summary>
        [System.Text.Json.Serialization.JsonIgnore]
        public bool        IsPartial    { get; set; }
    }

    /// <summary>Yksi hyppy traceroute-reitillä.</summary>
    public class TracerouteHop
    {
        public int    Ttl    { get; set; }
        public string Ip     { get; set; }
        public string Host   { get; set; }
        public double Ms     { get; set; }   // -1 = aikakatkaisu
    }

    /// <summary>
    /// Ulkoinen uhkatiedustelu: AlienVault OTX (domainit) + AbuseIPDB (IP-osoitteet).
    ///
    /// Arkkitehtuuri — kolme kerrosta:
    ///   L1 Muisticache  — ConcurrentDictionary, TTL 24 h (malware-domainit pysyvät)
    ///   In-flight dedup — sama domain ei aiheuta kahta samanaikaista API-kutsua
    ///   Rate limiter    — SemaphoreSlim, max MaxRequestsPerHour / tunti
    ///
    /// Whitelist         — Tunnistettuja palveluita (Google, Apple jne.) ei koskaan katsota.
    ///   DpiAnalyzer tunnistaa nämä jo palvelunimillä → TI jää vain tuntemattomille.
    ///
    /// Integrointi:
    ///   Kutsutaan HiddenNodeTracker.ObservationRecorded -tapahtumasta kun domain
    ///   on tuntematon (ServiceName == null) eikä se ole jo blacklistattu.
    ///   Callback laukaistaan taustasäikeessä — ei blokaa packet-käsittelijää.
    /// </summary>
    public sealed class ThreatIntelClient : IDisposable
    {
        private readonly HttpClient _http;

        // ── Konfiguraatio ─────────────────────────────────────────
        private volatile string _otxApiKey      = "";
        private volatile string _abuseApiKey    = "";
        private volatile string _ipInfoApiKey   = "";   // ipinfo.io (vapaa 50k/kk)
        private volatile string _vtApiKey       = "";   // VirusTotal (vapaa 500/vrk)
        // RIPEstat: ei API-avainta (avoin rajapinta)
        private volatile bool   _tracerouteEnabled = false;
        private volatile int    _tracerouteMaxHops = 15;
        private volatile int    _cacheTtlHours  = 24;
        private volatile int    _maxPerHour     = 100;
        private volatile bool   _enabled        = false;
        private volatile bool   _ipReputation   = false;
        private volatile int    _otxThreshold   = 2;
        private volatile int    _abuseThreshold = 50;
        private volatile int    _vtThreshold    = 3;    // positiivisia tunnistuksia

        // ── L1-cache ──────────────────────────────────────────────
        private sealed class CacheEntry
        {
            public ThreatLevel Level;
            public int         Score;
            public string      Source;
            public DateTime    Expires;
        }
        private readonly ConcurrentDictionary<string, CacheEntry> _cache =
            new(StringComparer.OrdinalIgnoreCase);

        // ── In-flight dedup ───────────────────────────────────────
        private readonly ConcurrentDictionary<string, byte> _inFlight =
            new(StringComparer.OrdinalIgnoreCase);

        // ── Rate limiter ──────────────────────────────────────────
        private readonly SemaphoreSlim _rateSlot     = new(1, 1);
        private bool   _limitLogged;
        private int    _ipRequestsThisHour;
        private int    _requestsThisHour  = 0;
        private long   _hourWindowStart   = Environment.TickCount64;

        // ── Tilasto ───────────────────────────────────────────────
        private long _totalQueries    = 0;
        private long _cacheHits       = 0;
        private long _apiCalls        = 0;
        private long _threatsFound    = 0;
        private volatile string _status = "TI: pois käytöstä";

        public string Status => _status;

        // ── Whitelist — ei koskaan katsota API:sta ────────────────
        // Nämä tunnistetaan jo DpiAnalyzer.ServiceRules:ssa,
        // mutta whitelist on defensiivinen kerros rate-limittien säästämiseksi.
        private static readonly HashSet<string> Whitelist = new(StringComparer.OrdinalIgnoreCase)
        {
            "google.com","googleapis.com","googleusercontent.com","gstatic.com","googlevideo.com",
            "apple.com","icloud.com","mzstatic.com","appleid.apple.com",
            "microsoft.com","office.com","office365.com","microsoftonline.com","live.com",
            "windows.com","windowsupdate.com","update.microsoft.com",
            "amazon.com","amazonaws.com","cloudfront.net","awsstatic.com",
            "azure.com","azureedge.net","azurewebsites.net",
            "cloudflare.com","cloudflare-dns.com","1.1.1.1",
            "akamai.com","akamaized.net","akamaitechnologies.com",
            "fastly.com","fastlylb.net",
            "netflix.com","nflxvideo.net","nflximg.net",
            "youtube.com","youtu.be","ytimg.com",
            "facebook.com","fbcdn.net","instagram.com","cdninstagram.com",
            "twitter.com","x.com","twimg.com",
            "discord.com","discordapp.com",
            "slack.com","slack-edge.com",
            "spotify.com","scdn.co","spotifycdn.com",
            "dropbox.com","onedrive.com","sharepoint.com",
            "zoom.us","zoom.com",
            "github.com","githubusercontent.com",
        };

        public ThreatIntelClient(WifiConfig cfg) : this(cfg, new HttpClientHandler()) { }

        internal ThreatIntelClient(WifiConfig cfg, HttpMessageHandler handler)
        {
            _http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(8) };
            Apply(cfg);
        }

        public void Apply(WifiConfig cfg)
        {
            _otxApiKey         = cfg.OtxApiKey        ?? "";
            _abuseApiKey       = cfg.AbuseIpDbApiKey  ?? "";
            _ipInfoApiKey      = cfg.IpInfoApiKey      ?? "";
            _vtApiKey          = cfg.VirusTotalApiKey  ?? "";
            _tracerouteEnabled = cfg.EnableTraceroute;
            _tracerouteMaxHops = Math.Max(5, Math.Min(30, cfg.TracerouteMaxHops));
            _cacheTtlHours     = Math.Max(1, cfg.ThreatIntelCacheTtlHours);
            _maxPerHour        = Math.Max(10, cfg.ThreatIntelMaxRequestsPerHour);
            _vtThreshold       = Math.Max(1, cfg.VirusTotalThreshold);

            _enabled = cfg.EnableThreatIntel &&
                       (!string.IsNullOrWhiteSpace(_otxApiKey)    ||
                        !string.IsNullOrWhiteSpace(_abuseApiKey)  ||
                        !string.IsNullOrWhiteSpace(_ipInfoApiKey) ||
                        !string.IsNullOrWhiteSpace(_vtApiKey));

            _ipReputation = _enabled && cfg.EnableIpReputation &&
                            (_abuseApiKey.Length > 0 || _otxApiKey.Length > 0 || _vtApiKey.Length > 0);

            var active = new List<string>();
            if (!string.IsNullOrEmpty(_otxApiKey))    active.Add("OTX");
            if (!string.IsNullOrEmpty(_abuseApiKey))  active.Add("AbuseIPDB");
            if (!string.IsNullOrEmpty(_ipInfoApiKey)) active.Add("IPinfo");
            if (!string.IsNullOrEmpty(_vtApiKey))     active.Add("VirusTotal");
            if (_ipReputation)                        active.Add("RIPEstat");
            if (_tracerouteEnabled)                   active.Add("Traceroute");

            _status = _enabled
                ? $"TI: aktiivinen — {string.Join(", ", active)} · IP-osoitteet: {(_ipReputation ? "kyllä" : "ei")}"
                : cfg.EnableThreatIntel
                    ? "TI: pois käytöstä (aseta vähintään yksi API-avain)"
                    : "TI: pois käytöstä (EnableThreatIntel=false)";
        }

        // ── Julkinen API ──────────────────────────────────────────

        /// <summary>
        /// Palauttaa välimuistin tuloksen välittömästi (null jos ei löydy).
        /// Kutsutaan synkronisesti pakettikäsittelijästä.
        /// </summary>
        public ThreatIntelResult CheckCached(string domain)
        {
            if (!_enabled || string.IsNullOrWhiteSpace(domain)) return null;
            string root = GetRootDomain(domain);
            if (Whitelist.Contains(root)) return null;

            if (_cache.TryGetValue(root, out var e) && e.Expires > DateTime.Now)
            {
                Interlocked.Increment(ref _cacheHits);
                return e.Level == ThreatLevel.Clean ? null : new ThreatIntelResult
                {
                    Domain = root, Level = e.Level,
                    AbuseScore = e.Score, Source = e.Source + " (cache)"
                };
            }
            return null;
        }

        public bool ChecksIpAddresses => _ipReputation;
        /// <summary>Kaikki aloitetut haut ovat valmiit.</summary>
        internal bool IsIdle => _inFlight.IsEmpty;

        /// <summary>
        /// Tarkistaa tämän koneen ottaman yhteyden kohdeosoitteen. Oletuksena pois päältä,
        /// koska osoite lähetetään ulkoisille palveluille. Yksityisiä osoitteita ei lähetetä.
        /// </summary>
        public void EnqueueIpLookup(string ip, Action<ThreatIntelResult> onThreat)
        {
            if (_ipReputation && NetworkInfo.IsPublicIp(ip)) EnqueueLookup(ip, onThreat);
        }

        /// <summary>
        /// Jonottaa tausta-API-kutsun. Jos cache-osuma tai jo käynnissä → ei kutsuta.
        /// Callback kutsutaan taustasäikeestä vain jos uhka löytyy (ei Clean-tuloksia).
        /// </summary>
        public void EnqueueLookup(string domain, Action<ThreatIntelResult> onThreat)
        {
            if (!_enabled || string.IsNullOrWhiteSpace(domain)) return;
            string root = GetRootDomain(domain);
            if (Whitelist.Contains(root)) return;

            // Ei kutsuta jos cache on tuore
            if (_cache.TryGetValue(root, out var ce) && ce.Expires > DateTime.Now) return;

            // In-flight dedup — ei kahta samanaikaista kutsua samalle domainille
            if (!_inFlight.TryAdd(root, 1)) return;

            Interlocked.Increment(ref _totalQueries);

            Task.Run(async () =>
            {
                try
                {
                    var result = await LookupAsync(root).ConfigureAwait(false);
                    if (result == null) return;

                    var entry = new CacheEntry
                    {
                        Level   = result.Level,
                        Score   = result.Level == ThreatLevel.Malicious
                                    ? result.PulseCount * 10 + result.AbuseScore
                                    : result.AbuseScore,
                        Source  = result.Source,
                        Expires = DateTime.Now.AddHours(result.IsPartial ? 1 : _cacheTtlHours)
                    };
                    if (_cache.Count > 5000)
                        foreach (var old in _cache.Where(c => c.Value.Expires <= DateTime.Now).ToList())
                            _cache.TryRemove(old.Key, out _);
                    _cache[root] = entry;

                    if (result.Level > ThreatLevel.Clean)
                    {
                        Interlocked.Increment(ref _threatsFound);
                        AppLogger.Log($"[TI] {result.Level}: {root} " +
                            $"(OTX pulses={result.PulseCount}, abuse={result.AbuseScore}) [{result.Source}]");
                        onThreat?.Invoke(result);
                    }
                    else
                    {
                        // Tallenna Clean-tulos cacheen (ei kutsuta uudelleen TTL:n aikana)
                        _cache[root] = new CacheEntry
                            { Level = ThreatLevel.Clean, Expires = DateTime.Now.AddHours(result.IsPartial ? 1 : _cacheTtlHours) };
                    }
                }
                catch (Exception ex) { AppLogger.Log($"[TI] Lookup {root}: {ex.Message}"); }
                finally { _inFlight.TryRemove(root, out _); }
            });
        }

        // ── API-kutsut ────────────────────────────────────────────

        // Ilmaisten avainten rajat (tarkistettu 12/2026)
        private readonly ServiceBudget _vtBudget    = new(perMinute: 4,  perDay: 500);
        private readonly ServiceBudget _vtIpBudget  = new(perMinute: 2,  perDay: 250);
        private readonly ServiceBudget _abuseBudget = new(perMinute: 0,  perDay: 1000);
        private readonly ServiceBudget _otxBudget   = new(perMinute: 60, perDay: 10_000);
        private readonly ServiceBudget _infoBudget  = new(perMinute: 60, perDay: 10_000);

        private async Task<ThreatIntelResult> LookupAsync(string indicator)
        {
            bool isIp = System.Net.IPAddress.TryParse(indicator, out var ip);
            // VirusTotalin kiintiö on pieni, joten IP-osoitteet kysytään siltä vain, jos
            // mikään muu palvelu ei osaa arvioida niitä, ja silloinkin enintään puolella kiintiöstä.
            bool useVt = _vtApiKey.Length > 0 && (!isIp || (_abuseApiKey.Length == 0 && _otxApiKey.Length == 0));
            if (isIp && useVt && !_vtIpBudget.TryTake()) return null;

            if (!await AcquireRateSlot(isIp).ConfigureAwait(false)) return null;
            Interlocked.Increment(ref _apiCalls);
            _status = $"TI: {_totalQueries} kyselyä, {_threatsFound} uhkaa, {_apiCalls} API-kutsua";

            var tasks = new List<Task<ThreatIntelResult>>();
            if (useVt)                          tasks.Add(LookupVirusTotalAsync(indicator, isIp));
            if (_otxApiKey.Length > 0)          tasks.Add(LookupOtxAsync(indicator, ip));
            if (isIp && _abuseApiKey.Length > 0) tasks.Add(LookupAbuseIpDbAsync(indicator));

            var results = await Task.WhenAll(tasks).ConfigureAwait(false);
            var merged  = MergeResults(indicator, results);

            // Taustatiedot haetaan vain epäilyttävästä osoitteesta: ne eivät vaikuta arvioon,
            // joten puhtaita osoitteita ei lähetetä turhaan useammalle palvelulle.
            if (isIp && merged?.Level > ThreatLevel.Clean)
            {
                var extra = new List<Task<ThreatIntelResult>> { Task.FromResult(merged), LookupRipeStatAsync(indicator) };
                if (_ipInfoApiKey.Length > 0) extra.Add(LookupIpInfoAsync(indicator));
                merged = MergeResults(indicator, await Task.WhenAll(extra).ConfigureAwait(false));
                if (_tracerouteEnabled)
                    merged.Hops = (await RunTracerouteAsync(indicator).ConfigureAwait(false))?.Hops;
            }

            // Tyhjäkin vastaus välimuistiin, muuten sama kohde kuluttaa kiintiötä joka kyselyllä.
            // Jos arvioiva palvelu jäi välistä (kiintiö tai virhe), tulos vanhenee tunnissa.
            if (merged == null || results.Any(r => r == null))
            {
                merged ??= new ThreatIntelResult { Domain = indicator, Level = ThreatLevel.Clean };
                merged.IsPartial = true;
            }
            return merged;
        }

        /// <summary>
        /// Hakee JSON-vastauksen. Palauttaa null, jos kiintiö on täynnä tai haku epäonnistuu.
        /// Avain kulkee aina otsikossa, jotta se ei päädy osoitteen mukana lokeihin.
        /// </summary>
        private async Task<JsonDocument> GetJsonAsync(string service, string url, ServiceBudget budget,
            string headerName = null, string headerValue = null)
        {
            if (!budget.TryTake()) return null;
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Get, url);
                req.Headers.Accept.ParseAdd("application/json");
                req.Headers.UserAgent.ParseAdd("WifiAnalyzerPro/5.0");
                if (headerName != null) req.Headers.TryAddWithoutValidation(headerName, headerValue);

                using var resp = await _http.SendAsync(req).ConfigureAwait(false);
                if ((int)resp.StatusCode == 429)
                {
                    budget.Block(resp.Headers.RetryAfter?.Delta);
                    AppLogger.Log($"[TI/{service}] Kiintiö täynnä, odotetaan");
                    return null;
                }
                if (!resp.IsSuccessStatusCode)
                {
                    // 404 = palvelu ei tunne kohdetta, muut ovat vikoja (esim. 401 väärä avain)
                    if (resp.StatusCode != System.Net.HttpStatusCode.NotFound)
                        AppLogger.Log($"[TI/{service}] HTTP {(int)resp.StatusCode}");
                    return null;
                }
                return JsonDocument.Parse(await resp.Content.ReadAsStringAsync().ConfigureAwait(false));
            }
            catch (Exception ex) { AppLogger.Log($"[TI/{service}] {ex.Message}"); return null; }
        }

        /// <summary>
        /// Yhdistää usean lähteen tulokset: pahin ThreatLevel voittaa, muut kentät täydennetään.
        /// </summary>
        private static ThreatIntelResult MergeResults(string indicator, ThreatIntelResult[] results)
        {
            var found = results.Where(r => r != null).ToList();
            if (found.Count == 0) return null;

            string First(Func<ThreatIntelResult, string> f)
                => found.Select(f).FirstOrDefault(v => !string.IsNullOrEmpty(v));

            var vt = found.OrderByDescending(r => r.VtMalicious).First();
            return new ThreatIntelResult
            {
                Domain       = indicator,
                Level        = found.Max(r => r.Level),
                PulseCount   = found.Max(r => r.PulseCount),
                AbuseScore   = found.Max(r => r.AbuseScore),
                VtMalicious  = vt.VtMalicious,
                VtTotal      = found.Max(r => r.VtTotal),
                VtLastAnalysis = First(r => r.VtLastAnalysis),
                Country      = First(r => r.Country),
                Org          = First(r => r.Org),
                Asn          = First(r => r.Asn),
                IsTor        = found.Any(r => r.IsTor),
                BgpPrefix    = First(r => r.BgpPrefix),
                BgpOriginAsn = First(r => r.BgpOriginAsn),
                BgpAsnName   = First(r => r.BgpAsnName),
                Source       = string.Join("+", found.Select(r => r.Source).Where(s => !string.IsNullOrEmpty(s)))
            };
        }

        private static string Text(JsonElement e, string name)
            => e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) &&
               v.ValueKind == JsonValueKind.String ? v.GetString() : null;

        private static int Number(JsonElement e, string name)
            => e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) &&
               v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out int n) ? n : 0;

        private static JsonElement Child(JsonElement e, string name)
            => e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) ? v : default;

        /// <summary>IPinfo Lite: maa ja verkon omistaja. Ei arvioi osoitteen haitallisuutta.</summary>
        private async Task<ThreatIntelResult> LookupIpInfoAsync(string ip)
        {
            using var doc = await GetJsonAsync("IPinfo",
                $"https://api.ipinfo.io/lite/{Uri.EscapeDataString(ip)}", _infoBudget,
                "Authorization", $"Bearer {_ipInfoApiKey}").ConfigureAwait(false);
            if (doc == null) return null;
            string asn = Text(doc.RootElement, "asn");
            return new ThreatIntelResult
            {
                Domain = ip, Source = "IPinfo", Asn = asn,
                Country = Text(doc.RootElement, "country_code"),
                Org     = $"{asn} {Text(doc.RootElement, "as_name")}".Trim()
            };
        }

        /// <summary>RIPEstat: osoitelohko ja sitä mainostava verkko. Avoin, ei avainta.</summary>
        private async Task<ThreatIntelResult> LookupRipeStatAsync(string ip)
        {
            using var doc = await GetJsonAsync("RIPEstat",
                "https://stat.ripe.net/data/prefix-overview/data.json" +
                $"?sourceapp=WifiAnalyzerPro&resource={Uri.EscapeDataString(ip)}", _infoBudget).ConfigureAwait(false);
            if (doc == null) return null;
            var data   = Child(doc.RootElement, "data");
            var result = new ThreatIntelResult { Domain = ip, Source = "RIPEstat", BgpPrefix = Text(data, "resource") };
            var asns   = Child(data, "asns");
            if (asns.ValueKind == JsonValueKind.Array && asns.GetArrayLength() > 0)
            {
                result.BgpOriginAsn = "AS" + Number(asns[0], "asn");
                result.BgpAsnName   = Text(asns[0], "holder");
            }
            return result;
        }

        private async Task<ThreatIntelResult> LookupVirusTotalAsync(string indicator, bool isIp)
        {
            using var doc = await GetJsonAsync("VirusTotal",
                $"https://www.virustotal.com/api/v3/{(isIp ? "ip_addresses" : "domains")}/{Uri.EscapeDataString(indicator)}",
                _vtBudget, "x-apikey", _vtApiKey).ConfigureAwait(false);
            if (doc == null) return null;

            var attrs     = Child(Child(doc.RootElement, "data"), "attributes");
            var stats     = Child(attrs, "last_analysis_stats");
            int malicious = Number(stats, "malicious");
            int analyzed  = Number(attrs, "last_analysis_date");
            return new ThreatIntelResult
            {
                Domain = indicator, Source = "VirusTotal",
                VtMalicious = malicious,
                VtTotal = malicious + Number(stats, "suspicious") + Number(stats, "undetected") + Number(stats, "harmless"),
                VtLastAnalysis = analyzed > 0
                    ? DateTimeOffset.FromUnixTimeSeconds(analyzed).ToString("yyyy-MM-dd") : null,
                Level = malicious >= _vtThreshold ? ThreatLevel.Malicious
                      : malicious > 0             ? ThreatLevel.Suspicious
                                                  : ThreatLevel.Clean
            };
        }

        private async Task<ThreatIntelResult> LookupOtxAsync(string indicator, System.Net.IPAddress ip)
        {
            string type = ip == null ? "domain"
                : ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? "IPv6" : "IPv4";
            using var doc = await GetJsonAsync("OTX",
                $"https://otx.alienvault.com/api/v1/indicators/{type}/{Uri.EscapeDataString(indicator)}/general",
                _otxBudget, "X-OTX-API-KEY", _otxApiKey).ConfigureAwait(false);
            if (doc == null) return null;
            int pulses = Number(Child(doc.RootElement, "pulse_info"), "count");
            return new ThreatIntelResult
            {
                Domain = indicator, Source = "OTX", PulseCount = pulses,
                // Samaa IP-osoitetta jakavat tuhannet sivustot, joten pelkkä OTX ei riitä tuomioon
                Level = pulses >= _otxThreshold ? (ip == null ? ThreatLevel.Malicious : ThreatLevel.Suspicious)
                      : pulses > 0 && ip == null ? ThreatLevel.Suspicious
                                                 : ThreatLevel.Clean
            };
        }

        private async Task<ThreatIntelResult> LookupAbuseIpDbAsync(string ip)
        {
            using var doc = await GetJsonAsync("AbuseIPDB",
                $"https://api.abuseipdb.com/api/v2/check?ipAddress={Uri.EscapeDataString(ip)}&maxAgeInDays=90",
                _abuseBudget, "Key", _abuseApiKey).ConfigureAwait(false);
            if (doc == null) return null;
            var data  = Child(doc.RootElement, "data");
            int score = Number(data, "abuseConfidenceScore");
            // Suurten palvelujen yhteisosoitteista tehdään ilmoituksia, vaikka ne ovat luotettavia
            bool trusted = Child(data, "isWhitelisted").ValueKind == JsonValueKind.True;
            return new ThreatIntelResult
            {
                Domain = ip, Source = "AbuseIPDB", AbuseScore = score,
                Country = Text(data, "countryCode"),
                IsTor   = Child(data, "isTor").ValueKind == JsonValueKind.True,
                Level = trusted                  ? ThreatLevel.Clean
                      : score >= 80              ? ThreatLevel.Malicious
                      : score >= _abuseThreshold ? ThreatLevel.Suspicious
                                                 : ThreatLevel.Clean
            };
        }

        /// <summary>
        /// Traceroute ICMP:llä — mappaa hyppyreitin kohde-IP:hen.
        /// Käynnistetään vain epäilyttäville IP-osoitteille (Suspicious/Malicious).
        /// Ei rate-limite-ongelmaa — ajetaan paikallisesti.
        /// </summary>
        private async Task<ThreatIntelResult> RunTracerouteAsync(string ip)
        {
            if (!_tracerouteEnabled) return null;
            try
            {
                var hops = new List<TracerouteHop>();
                using var ping = new System.Net.NetworkInformation.Ping();

                for (int ttl = 1; ttl <= _tracerouteMaxHops; ttl++)
                {
                    var opts = new System.Net.NetworkInformation.PingOptions(ttl, dontFragment: true);
                    var payload = new byte[32];

                    var sw = System.Diagnostics.Stopwatch.StartNew();
                    var reply = await Task.Run(
                        () => ping.Send(ip, 1000, payload, opts)).ConfigureAwait(false);
                    sw.Stop();

                    var hop = new TracerouteHop { Ttl = ttl };

                    if (reply.Status == System.Net.NetworkInformation.IPStatus.TtlExpired ||
                        reply.Status == System.Net.NetworkInformation.IPStatus.Success)
                    {
                        hop.Ip = reply.Address?.ToString() ?? "*";
                        hop.Ms = sw.Elapsed.TotalMilliseconds;
                        try { hop.Host = System.Net.Dns.GetHostEntry(hop.Ip).HostName; }
                        catch { hop.Host = hop.Ip; }
                    }
                    else
                    {
                        hop.Ip = "*";
                        hop.Ms = -1;
                        hop.Host = "aikakatkaisu";
                    }

                    hops.Add(hop);
                    AppLogger.Log($"[TI/Traceroute] TTL {ttl}: {hop.Ip} ({hop.Host}) " +
                                  $"{(hop.Ms < 0 ? "*" : $"{hop.Ms:F1} ms")}");

                    if (reply.Status == System.Net.NetworkInformation.IPStatus.Success) break;
                }

                return new ThreatIntelResult { Domain = ip, Source = "Traceroute", Hops = hops };
            }
            catch (Exception ex) { AppLogger.Log($"[TI/Traceroute] {ex.Message}"); return null; }
        }

        // ── Rate limiter ──────────────────────────────────────────

        private async Task<bool> AcquireRateSlot(bool isIp)
        {
            await _rateSlot.WaitAsync().ConfigureAwait(false);
            try
            {
                long now = Environment.TickCount64;
                if (now - _hourWindowStart > 3_600_000) // tunti kulunut
                {
                    _requestsThisHour = 0;
                    _ipRequestsThisHour = 0;
                    _limitLogged      = false;
                    _hourWindowStart  = now;
                }
                if (_requestsThisHour >= _maxPerHour)
                {
                    if (!_limitLogged) AppLogger.Log($"[TI] Tuntiraja täynnä: {_maxPerHour} kyselyä/h");
                    _limitLogged = true;
                    return false;
                }
                // IP-osoitteita on paljon; ne saavat enintään puolet, jotta verkkotunnuksille jää tilaa
                if (isIp && _ipRequestsThisHour >= _maxPerHour / 2) return false;
                if (isIp) _ipRequestsThisHour++;
                _requestsThisHour++;
                return true;
            }
            finally { _rateSlot.Release(); }
        }

        // ── Apufunktiot ───────────────────────────────────────────

        /// <summary>Palauttaa root-domainin: "sub.evil.com" → "evil.com".</summary>
        private static string GetRootDomain(string domain)
            => NetworkInfo.GetRegistrableDomain(domain);

        public (long Queries, long CacheHits, long ApiCalls, long Threats) GetStats()
            => (Interlocked.Read(ref _totalQueries),
                Interlocked.Read(ref _cacheHits),
                Interlocked.Read(ref _apiCalls),
                Interlocked.Read(ref _threatsFound));

        public void Dispose() { _http.Dispose(); _rateSlot.Dispose(); }
    }
}
