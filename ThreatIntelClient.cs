using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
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
        public string      City         { get; set; }
        public string      Org          { get; set; }   // "AS12345 Bad Actor LLC"
        public string      Asn          { get; set; }   // "AS12345"
        public bool        IsVpn        { get; set; }
        public bool        IsTor        { get; set; }
        public bool        IsHosting    { get; set; }   // datacenter/cloud
        public bool        IsProxy      { get; set; }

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
        private static readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(8) };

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

        public ThreatIntelClient(WifiConfig cfg) => Apply(cfg);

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

            var active = new List<string>();
            if (!string.IsNullOrEmpty(_otxApiKey))    active.Add("OTX");
            if (!string.IsNullOrEmpty(_abuseApiKey))  active.Add("AbuseIPDB");
            if (!string.IsNullOrEmpty(_ipInfoApiKey)) active.Add("IPinfo");
            if (!string.IsNullOrEmpty(_vtApiKey))     active.Add("VirusTotal");
            active.Add("RIPEstat"); // avoin, aina saatavilla
            if (_tracerouteEnabled)                   active.Add("Traceroute");

            _status = _enabled
                ? $"TI: aktiivinen — {string.Join(", ", active)}"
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
                        Expires = DateTime.Now.AddHours(_cacheTtlHours)
                    };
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
                            { Level = ThreatLevel.Clean, Expires = DateTime.Now.AddHours(result.Source == NoData ? 1 : _cacheTtlHours) };
                    }
                }
                catch (Exception ex) { AppLogger.Log($"[TI] Lookup {root}: {ex.Message}"); }
                finally { _inFlight.TryRemove(root, out _); }
            });
        }

        // ── API-kutsut ────────────────────────────────────────────

        private const string NoData = "ei tietoa";

        private async Task<ThreatIntelResult> LookupAsync(string domain)
        {
            if (!await AcquireRateSlot().ConfigureAwait(false)) return null;
            Interlocked.Increment(ref _apiCalls);
            _status = $"TI: {_totalQueries} kyselyä, {_threatsFound} uhkaa, {_apiCalls} API-kutsua";

            // Ajetaan lähteet rinnakkain jos useampi API-avain konfiguroitu
            var tasks = new List<Task<ThreatIntelResult>>();

            if (!string.IsNullOrWhiteSpace(_otxApiKey))
                tasks.Add(LookupOtxAsync(domain));
            if (!string.IsNullOrWhiteSpace(_abuseApiKey))
                tasks.Add(LookupAbuseIpDbAsync(domain));
            if (!string.IsNullOrWhiteSpace(_ipInfoApiKey))
                tasks.Add(LookupIpInfoAsync(domain));
            if (!string.IsNullOrWhiteSpace(_vtApiKey))
                tasks.Add(LookupVirusTotalAsync(domain));

            // RIPEstat on avoin — ei rate-limit-ongelmaa
            tasks.Add(LookupRipeStatAsync(domain));

            // Traceroute vain IP-osoitteille ja jos käytössä
            if (_tracerouteEnabled && System.Net.IPAddress.TryParse(domain, out _))
                tasks.Add(RunTracerouteAsync(domain));

            var results = await Task.WhenAll(tasks).ConfigureAwait(false);

            // Yhdistä tulokset yhteen: pahin taso voittaa, tiedot täydennetään
            // Tyhjäkin vastaus välimuistiin, muuten sama domain kuluttaa kiintiötä joka kyselyllä.
            return MergeResults(domain, results)
                ?? new ThreatIntelResult { Domain = domain, Level = ThreatLevel.Clean, Source = NoData };
        }

        /// <summary>Yhdistää useiden lähteiden tulokset: pahin ThreatLevel voittaa.</summary>
        private static ThreatIntelResult MergeResults(
            string domain, ThreatIntelResult[] results)
        {
            var merged = new ThreatIntelResult { Domain = domain };
            var sources = new List<string>();

            foreach (var r in results)
            {
                if (r == null) continue;
                if (r.Level > merged.Level) merged.Level = r.Level;
                if (r.PulseCount > 0)  merged.PulseCount   = r.PulseCount;
                if (r.AbuseScore  > 0) merged.AbuseScore   = r.AbuseScore;
                if (r.VtMalicious > 0) { merged.VtMalicious = r.VtMalicious; merged.VtTotal = r.VtTotal; }
                if (!string.IsNullOrEmpty(r.Country))  merged.Country  = r.Country;
                if (!string.IsNullOrEmpty(r.City))     merged.City     = r.City;
                if (!string.IsNullOrEmpty(r.Org))      merged.Org      = r.Org;
                if (!string.IsNullOrEmpty(r.Asn))      merged.Asn      = r.Asn;
                if (r.IsVpn)     merged.IsVpn     = true;
                if (r.IsTor)     merged.IsTor     = true;
                if (r.IsHosting) merged.IsHosting = true;
                if (r.IsProxy)   merged.IsProxy   = true;
                if (!string.IsNullOrEmpty(r.BgpPrefix))    merged.BgpPrefix    = r.BgpPrefix;
                if (!string.IsNullOrEmpty(r.BgpOriginAsn)) merged.BgpOriginAsn = r.BgpOriginAsn;
                if (!string.IsNullOrEmpty(r.BgpAsnName))   merged.BgpAsnName   = r.BgpAsnName;
                if (r.Hops?.Count > 0) merged.Hops = r.Hops;
                if (!string.IsNullOrEmpty(r.Source)) sources.Add(r.Source);
            }

            merged.Source = string.Join("+", sources);
            // Tor/VPN/Hosting kohottaa tasoa automaattisesti
            if ((merged.IsTor || merged.IsVpn) && merged.Level < ThreatLevel.Suspicious)
                merged.Level = ThreatLevel.Suspicious;

            return merged.Source.Length > 0 ? merged : null;
        }

        // ── IPinfo ────────────────────────────────────────────────

        /// <summary>
        /// IPinfo.io: geolokalisaatio, ASN, privacy flags (VPN/Tor/hosting/proxy).
        /// Vapaa taso: 50 000 kyselyä/kk.
        /// Dokumentaatio: https://ipinfo.io/developers
        /// </summary>
        private async Task<ThreatIntelResult> LookupIpInfoAsync(string indicator)
        {
            // IPinfo toimii IP-osoitteille; domainit ohitetaan
            if (!System.Net.IPAddress.TryParse(indicator, out _)) return null;
            try
            {
                string url = $"https://ipinfo.io/{Uri.EscapeDataString(indicator)}/json" +
                             $"?token={_ipInfoApiKey}";
                using var resp = await _http.GetAsync(url).ConfigureAwait(false);
                if (!resp.IsSuccessStatusCode) return null;

                string body = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
                using var doc = JsonDocument.Parse(body);
                var root = doc.RootElement;

                var result = new ThreatIntelResult
                {
                    Domain  = indicator,
                    Source  = "IPinfo",
                    Level   = ThreatLevel.Clean,
                };

                if (root.TryGetProperty("country", out var c)) result.Country = c.GetString();
                if (root.TryGetProperty("city",    out var ci)) result.City    = ci.GetString();
                if (root.TryGetProperty("org",     out var o))  result.Org     = o.GetString();

                // ASN erotetaan org-kentästä: "AS12345 Bad Actor LLC" → "AS12345"
                if (!string.IsNullOrEmpty(result.Org))
                {
                    var parts = result.Org.Split(' ');
                    if (parts.Length > 0 && parts[0].StartsWith("AS", StringComparison.OrdinalIgnoreCase))
                        result.Asn = parts[0];
                }

                // Privacy flags (vaatii IPinfo-tilaustason tai privacy add-on)
                if (root.TryGetProperty("privacy", out var priv))
                {
                    if (priv.TryGetProperty("vpn",     out var vpn))     result.IsVpn     = vpn.GetBoolean();
                    if (priv.TryGetProperty("tor",     out var tor))     result.IsTor     = tor.GetBoolean();
                    if (priv.TryGetProperty("hosting", out var host))    result.IsHosting = host.GetBoolean();
                    if (priv.TryGetProperty("proxy",   out var proxy))   result.IsProxy   = proxy.GetBoolean();
                }

                AppLogger.Log($"[TI/IPinfo] {indicator}: {result.Country}/{result.City} " +
                              $"{result.Org} VPN={result.IsVpn} Tor={result.IsTor}");
                return result;
            }
            catch (Exception ex) { AppLogger.Log($"[TI/IPinfo] {ex.Message}"); return null; }
        }

        // ── RIPEstat ──────────────────────────────────────────────

        /// <summary>
        /// RIPEstat (RIPE NCC): BGP-reititystieto, prefiksi ja alkuperä-ASN.
        /// Avoin rajapinta — ei API-avainta tarvita.
        /// Dokumentaatio: https://stat.ripe.net/docs/data_api
        /// </summary>
        private static async Task<ThreatIntelResult> LookupRipeStatAsync(string indicator)
        {
            // RIPEstat toimii IP-osoitteille
            if (!System.Net.IPAddress.TryParse(indicator, out _)) return null;
            try
            {
                string url = $"https://stat.ripe.net/data/prefix-overview/data.json" +
                             $"?resource={Uri.EscapeDataString(indicator)}";
                using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(8) };
                client.DefaultRequestHeaders.Add("User-Agent", "WifiAnalyzerPro/4.7");

                using var resp = await client.GetAsync(url).ConfigureAwait(false);
                if (!resp.IsSuccessStatusCode) return null;

                string body = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
                using var doc = JsonDocument.Parse(body);

                if (!doc.RootElement.TryGetProperty("data", out var data)) return null;

                var result = new ThreatIntelResult { Domain = indicator, Source = "RIPEstat" };

                // BGP-prefiksi
                if (data.TryGetProperty("resource", out var res))
                    result.BgpPrefix = res.GetString();

                // Alkuperä-ASN (ensimmäinen ASN asns-listasta)
                if (data.TryGetProperty("asns", out var asns) && asns.ValueKind == JsonValueKind.Array)
                {
                    foreach (var asn in asns.EnumerateArray())
                    {
                        if (asn.TryGetProperty("asn", out var asnVal))
                        {
                            result.BgpOriginAsn = "AS" + asnVal.GetInt64();
                            if (asn.TryGetProperty("holder", out var holder))
                                result.BgpAsnName = holder.GetString();
                            break;
                        }
                    }
                }

                AppLogger.Log($"[TI/RIPEstat] {indicator}: prefix={result.BgpPrefix} " +
                              $"ASN={result.BgpOriginAsn} ({result.BgpAsnName})");
                return result;
            }
            catch (Exception ex) { AppLogger.Log($"[TI/RIPEstat] {ex.Message}"); return null; }
        }

        // ── VirusTotal ────────────────────────────────────────────

        /// <summary>
        /// VirusTotal v3 API: tarkistaa IP-osoitteen tai domainin 90+ virustorjuntamoottorin kautta.
        /// Vapaa taso: 500 kyselyä/vrk, 4 kyselyä/min.
        /// Dokumentaatio: https://developers.virustotal.com/reference
        /// </summary>
        private async Task<ThreatIntelResult> LookupVirusTotalAsync(string indicator)
        {
            try
            {
                bool isIp = System.Net.IPAddress.TryParse(indicator, out _);
                string endpoint = isIp
                    ? $"https://www.virustotal.com/api/v3/ip_addresses/{Uri.EscapeDataString(indicator)}"
                    : $"https://www.virustotal.com/api/v3/domains/{Uri.EscapeDataString(indicator)}";

                using var req = new HttpRequestMessage(HttpMethod.Get, endpoint);
                req.Headers.Add("x-apikey", _vtApiKey);

                using var resp = await _http.SendAsync(req).ConfigureAwait(false);
                if (resp.StatusCode == System.Net.HttpStatusCode.NotFound) return null;
                if (!resp.IsSuccessStatusCode) return null;

                string body = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
                using var doc = JsonDocument.Parse(body);

                if (!doc.RootElement.TryGetProperty("data", out var data)) return null;
                if (!data.TryGetProperty("attributes", out var attrs)) return null;

                var result = new ThreatIntelResult { Domain = indicator, Source = "VirusTotal" };

                // last_analysis_stats: {"malicious":N, "suspicious":M, "undetected":K, "harmless":J}
                if (attrs.TryGetProperty("last_analysis_stats", out var stats))
                {
                    if (stats.TryGetProperty("malicious",  out var mal)) result.VtMalicious = mal.GetInt32();
                    int suspicious = 0;
                    if (stats.TryGetProperty("suspicious", out var sus)) suspicious = sus.GetInt32();
                    int undetected = 0, harmless = 0;
                    if (stats.TryGetProperty("undetected", out var und)) undetected = und.GetInt32();
                    if (stats.TryGetProperty("harmless",   out var har)) harmless   = har.GetInt32();
                    result.VtTotal = result.VtMalicious + suspicious + undetected + harmless;
                }

                if (attrs.TryGetProperty("last_analysis_date", out var date))
                    result.VtLastAnalysis = DateTimeOffset.FromUnixTimeSeconds(date.GetInt64())
                        .ToString("yyyy-MM-dd");

                result.Level = result.VtMalicious >= _vtThreshold ? ThreatLevel.Malicious
                             : result.VtMalicious > 0             ? ThreatLevel.Suspicious
                                                                   : ThreatLevel.Clean;

                AppLogger.Log($"[TI/VirusTotal] {indicator}: {result.VtMalicious}/{result.VtTotal} " +
                              $"positiivisia [{result.Level}]");
                return result;
            }
            catch (Exception ex) { AppLogger.Log($"[TI/VirusTotal] {ex.Message}"); return null; }
        }

        // ── Traceroute ────────────────────────────────────────────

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

        private async Task<ThreatIntelResult> LookupOtxAsync(string domain)
        {
            try
            {
                string url = $"https://otx.alienvault.com/api/v1/indicators/domain/{Uri.EscapeDataString(domain)}/general";
                using var req = new HttpRequestMessage(HttpMethod.Get, url);
                req.Headers.Add("X-OTX-API-KEY", _otxApiKey);

                using var resp = await _http.SendAsync(req).ConfigureAwait(false);
                if (!resp.IsSuccessStatusCode) return null;

                string body = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
                using var doc = JsonDocument.Parse(body);

                int pulseCount = 0;
                if (doc.RootElement.TryGetProperty("pulse_info", out var pi) &&
                    pi.TryGetProperty("count", out var cnt))
                    pulseCount = cnt.GetInt32();

                ThreatLevel level = pulseCount >= _otxThreshold ? ThreatLevel.Malicious
                                  : pulseCount > 0             ? ThreatLevel.Suspicious
                                                               : ThreatLevel.Clean;
                return new ThreatIntelResult
                {
                    Domain = domain, Level = level,
                    PulseCount = pulseCount, Source = "OTX"
                };
            }
            catch (Exception ex) { AppLogger.Log($"[TI/OTX] {ex.Message}"); return null; }
        }

        private async Task<ThreatIntelResult> LookupAbuseIpDbAsync(string indicator)
        {
            // AbuseIPDB käsittelee vain IP-osoitteita
            // Domainille ei tehdä erillistä DNS-resoluutiota (yksityisyysriski)
            if (!System.Net.IPAddress.TryParse(indicator, out _)) return null;
            try
            {
                string url = $"https://api.abuseipdb.com/api/v2/check?ipAddress={Uri.EscapeDataString(indicator)}&maxAgeInDays=90";
                using var req = new HttpRequestMessage(HttpMethod.Get, url);
                req.Headers.Add("Key", _abuseApiKey);
                req.Headers.Add("Accept", "application/json");

                using var resp = await _http.SendAsync(req).ConfigureAwait(false);
                if (!resp.IsSuccessStatusCode) return null;

                string body = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
                using var doc = JsonDocument.Parse(body);

                int score = 0;
                if (doc.RootElement.TryGetProperty("data", out var data) &&
                    data.TryGetProperty("abuseConfidenceScore", out var sc))
                    score = sc.GetInt32();

                ThreatLevel level = score >= 80 ? ThreatLevel.Malicious
                                  : score >= _abuseThreshold ? ThreatLevel.Suspicious
                                                             : ThreatLevel.Clean;
                return new ThreatIntelResult
                {
                    Domain = indicator, Level = level,
                    AbuseScore = score, Source = "AbuseIPDB"
                };
            }
            catch (Exception ex) { AppLogger.Log($"[TI/AbuseIPDB] {ex.Message}"); return null; }
        }

        // ── Rate limiter ──────────────────────────────────────────

        private async Task<bool> AcquireRateSlot()
        {
            await _rateSlot.WaitAsync().ConfigureAwait(false);
            try
            {
                long now = Environment.TickCount64;
                if (now - _hourWindowStart > 3_600_000) // tunti kulunut
                {
                    _requestsThisHour = 0;
                    _hourWindowStart  = now;
                }
                if (_requestsThisHour >= _maxPerHour)
                {
                    AppLogger.Log($"[TI] Rate limit: {_requestsThisHour}/{_maxPerHour} kyselyä/h");
                    return false;
                }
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

        public void Dispose() => _rateSlot.Dispose();
    }
}
