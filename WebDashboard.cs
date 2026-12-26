using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace WifiAnalyzerPro
{
    /// <summary>
    /// Paikallinen HTTP-palvelin (System.Net.HttpListener — ei NuGet-riippuvuuksia).
    /// Portit: WebDashboardPort (HTML+SSE) ja optionaalisesti Prometheus /metrics.
    ///
    /// Endpointit:
    ///   GET /             → wifi_report.html (viimeisin raportti)
    ///   GET /api/data     → JSON (viimeisin snapshot)
    ///   GET /api/events   → Server-Sent Events (reaaliaikainen päivitys)
    ///   GET /metrics      → Prometheus-teksti (jos EnablePrometheusExport)
    /// </summary>
    public class WebDashboard : IDisposable
    {
        private volatile WifiConfig _cfg;
        public Action<WifiConfig> OnConfigChanged { get; set; }

        // Callback porttiSkaannauksen käynnistämiseen
        public Func<string, string, System.Threading.Tasks.Task> OnScanDevice { get; set; }
        // Callback laitteen merkitsemiseen luotetuksi
        public Action<string, bool> OnTrustDevice { get; set; }
        /// <summary>(MAC, nimi). Palauttaa false, jos laitetta ei tunneta.</summary>
        public Func<string, string, bool> OnRenameDevice { get; set; }
        /// <summary>(päivät, vähimmäisvakavuus, myös kuitatut)</summary>
        public Func<int, int, bool, List<IncidentRecord>> GetHistory { get; set; }
        /// <summary>Käynnistää nopeusmittauksen. Palauttaa false, jos edellinen on kesken.</summary>
        public Func<bool> OnSpeedTest { get; set; }
        /// <summary>Peruu eston. Palauttaa false, jos reititin ei vahvistanut sitä.</summary>
        public Func<string, Task<bool>> OnUndoBlock { get; set; }
        public Action<long> OnResolveIncident { get; set; }
        public Action<long> OnResolveIncidentsUpTo { get; set; }

        /// <summary>Kytkee dashboardin toiminnot moottoriin.</summary>
        public void ConnectTo(WifiAnalyzerEngine engine, SpeedMonitor speed = null)
        {
            OnSpeedTest            = speed == null ? null : speed.StartTest;
            OnConfigChanged        = engine.ApplyConfig;
            OnScanDevice           = (ip, mac) => engine.ScanDeviceAsync(ip, mac);
            OnTrustDevice          = (mac, trusted) => engine.TrustDevice(mac, trusted);
            OnStartPcap            = reason => engine.StartManualPcap(reason);
            OnRenameDevice         = engine.RenameDevice;
            GetHistory             = engine.GetHistory;
            OnUndoBlock            = engine.UndoBlockAsync;
            OnResolveIncident      = engine.ResolveIncident;
            OnResolveIncidentsUpTo = engine.ResolveIncidentsUpTo;
        }
        // Callback manuaalisen PCAP-nauhoituksen käynnistämiseen
        public Func<string, bool> OnStartPcap { get; set; }

        private readonly Func<DashboardData> _dataProvider;
        private HttpListener _listener;
        private CancellationTokenSource _cts;
        private Task _serveTask;
        private Task _keepAliveTask;

        // SSE-asiakkaat. Lukko otetaan VAIN listan modifioinnissa ja snapshotin
        // ottamisessa — ei verkkokirjoituksen aikana (KORJAUS).
        private readonly List<HttpListenerResponse> _sseClients = new();
        private readonly object                     _sseLock    = new();

        private volatile DashboardData _lastData;

        public string Status    { get; private set; } = "Ei käynnissä";
        public bool   IsRunning => _listener?.IsListening == true;

        public WebDashboard(WifiConfig cfg, Func<DashboardData> dataProvider)
        {
            _cfg          = cfg;
            _dataProvider = dataProvider;
        }

        public void Start()
        {
            int port = _cfg.WebDashboardPort;
            if (port <= 0) { Status = "Web-dashboard pois käytöstä (port=0)"; return; }

            // Kokeile ensin localhost (ei vaadi netsh-rekisteröintiä)
            // Jos epäonnistuu, yritä + (vaatii Admin tai netsh urlacl)
            string[] prefixes = {
                $"http://localhost:{port}/",
                $"http://127.0.0.1:{port}/",
            };

            foreach (var prefix in prefixes)
            {
                try
                {
                    _listener = new HttpListener();
                    _listener.Prefixes.Add(prefix);
                    _listener.Start();
                    _cts           = new CancellationTokenSource();
                    _serveTask     = Task.Run(() => ServeLoopAsync(_cts.Token));
                    _keepAliveTask = Task.Run(() => KeepAliveLoopAsync(_cts.Token));
                    Status = prefix.TrimEnd('/');
                    AppLogger.Log($"[Web] Dashboard: {Status}");
                    return; // onnistui
                }
                catch (Exception ex)
                {
                    AppLogger.Log($"[Web] Prefix '{prefix}' epäonnistui: {ex.Message}");
                    try { _listener?.Stop(); _listener?.Close(); } catch { }
                    _listener = null;
                }
            }

            Status = $"Ei käynnistynyt — aja Admin-oikeuksilla tai vaihda portti";
            AppLogger.Log($"[Web] Dashboard ei käynnistynyt portilla {port}");
        }

        // SSE-asetukset
        private const int MaxSseClients   = 10;     // Enintään N samanaikaista SSE-yhteyttä
        private const int WriteTimeoutMs  = 3000;   // Per-kirjoitus max 3 s ennen kuin asiakas poistetaan
        private const int DpiRateLimitMs  = 400;    // Min väli DPI-pushien välillä (max ~2.5/s)
        private const int DpiQueueMax     = 50;     // Jonoon mahtuvan DPI-tapahtumia max

        // DPI: erillinen puskuri inkrementaalisia event-pusheja varten
        private readonly ConcurrentQueue<string> _dpiQueue  = new();
        private int _lastDpiFlushTick = 0;

        // Push-inflight guard
        private int _pushInFlight = 0;

        /// <summary>
        /// Kutsutaan kun uusi snapshot on valmis — lähettää täyden SSE-päivityksen.
        /// Taustasäikeessä (Task.Run), ei blokaa pääsilmukkaa.
        /// </summary>
        public void Push(DashboardData data)
        {
            _lastData = data;
            byte[] buf;
            try
            {
                string evt = $"data: {JsonSerializer.Serialize(data)}\n\n";
                buf = Encoding.UTF8.GetBytes(evt);
            }
            catch (Exception ex)
            {
                AppLogger.Log($"[Web] Push serialize: {ex.Message}");
                return;
            }

            lock (_sseLock) { if (_sseClients.Count == 0) return; }

            // Salli vain yksi täysi push kerrallaan
            if (Interlocked.CompareExchange(ref _pushInFlight, 1, 0) != 0) return;

            _ = Task.Run(() =>
            {
                try   { PushCore(buf); }
                catch (Exception ex) { AppLogger.Log($"[Web] PushCore: {ex.Message}"); }
                finally { Interlocked.Exchange(ref _pushInFlight, 0); }
            });
        }

        /// <summary>
        /// Lähettää inkrementaalisen DPI-tapahtuman (event:dpi) ilman täyttä snapshotia.
        /// Rate-limitoitu: nopea datavirta puskuroidaan ja puretaan yhdellä kirjoituksella.
        /// Ei jää kiinni _pushInFlight-lippuun — DPI ja täysi push ovat riippumattomia.
        /// </summary>
        public void PushDpiEvent(TrafficObservation obs)
        {
            if (obs == null) return;
            lock (_sseLock) { if (_sseClients.Count == 0) return; }

            try
            {
                string json = JsonSerializer.Serialize(obs);
                // SSE named event: selain käyttää evt.addEventListener('dpi', handler)
                string frame = $"event: dpi\ndata: {json}\n\n";

                // Puskuroidaan jonoon — poistetaan vanhimmat jos jono täynnä
                if (_dpiQueue.Count >= DpiQueueMax) _dpiQueue.TryDequeue(out _);
                _dpiQueue.Enqueue(frame);
            }
            catch (Exception ex) { AppLogger.Log($"[Web] PushDpiEvent serialize: {ex.Message}"); return; }

            // Tarkista rate limit
            int now  = Environment.TickCount;
            int last = Interlocked.CompareExchange(ref _lastDpiFlushTick, 0, 0);
            if (now - last < DpiRateLimitMs) return; // jonoon tallennettiin, ei vielä flushata

            Interlocked.Exchange(ref _lastDpiFlushTick, now);

            // Flushaa koko jono yhdellä kirjoituksella taustasäikeessä
            _ = Task.Run(() =>
            {
                try
                {
                    var frames = new List<string>();
                    while (_dpiQueue.TryDequeue(out var f)) frames.Add(f);
                    if (frames.Count == 0) return;
                    byte[] buf = Encoding.UTF8.GetBytes(string.Concat(frames));
                    PushCore(buf);
                }
                catch (Exception ex) { AppLogger.Log($"[Web] DpiFlush: {ex.Message}"); }
            });
        }

        /// <summary>
        /// Kirjoittaa buf kaikille SSE-asiakkaille. Jokainen kirjoitus saa WriteTimeoutMs
        /// aikarajan — hitaat tai katkenneet asiakkaat poistetaan välittömästi.
        /// </summary>
        // Snapshot, DPI ja keep-alive kirjoittavat samaan virtaan eri säikeistä
        private readonly object _sseWriteLock = new();

        private void PushCore(byte[] buf) { lock (_sseWriteLock) PushCoreLocked(buf); }

        private void PushCoreLocked(byte[] buf)
        {
            HttpListenerResponse[] snapshot;
            lock (_sseLock) snapshot = _sseClients.ToArray();
            if (snapshot.Length == 0) return;

            List<HttpListenerResponse> dead = null;
            foreach (var resp in snapshot)
            {
                try
                {
                    // WriteAsync + Wait(timeout) — ei jää kiinni hitaaseen asiakkaaseen
                    var task = resp.OutputStream.WriteAsync(buf, 0, buf.Length);
                    if (!task.Wait(WriteTimeoutMs))
                    {
                        AppLogger.Log("[Web] SSE write timeout — asiakas poistetaan");
                        (dead ??= new List<HttpListenerResponse>()).Add(resp);
                        continue;
                    }
                    resp.OutputStream.Flush();
                }
                catch { (dead ??= new List<HttpListenerResponse>()).Add(resp); }
            }

            if (dead != null)
                lock (_sseLock)
                    foreach (var d in dead)
                    {
                        _sseClients.Remove(d);
                        try { d.Close(); } catch { }
                    }
        }

        // ── HTTP-palvelusilmukka ──────────────────────────────────

        private async Task ServeLoopAsync(CancellationToken ct)
        {
            // KORJAUS: Käytetään GetContextAsync:ia — Stop() → listener.Stop() heittää
            // HttpListenerException:in, joka päättää silmukan puhtaasti.
            while (!ct.IsCancellationRequested && _listener.IsListening)
            {
                HttpListenerContext ctx;
                try
                {
                    ctx = await _listener.GetContextAsync().ConfigureAwait(false);
                }
                catch (HttpListenerException)      { break; }
                catch (ObjectDisposedException)    { break; }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { AppLogger.Log($"[Web] Accept: {ex.Message}"); break; }

                _ = Task.Run(() => HandleRequest(ctx), ct);
            }
        }

        /// <summary>
        /// KORJAUS: lähettää SSE-kommenttipulssin (": keep-alive") 15 s välein.
        /// Tämä paljastaa katkenneet asiakkaat ja pitää välityspalvelimet tyytyväisinä.
        /// </summary>
        private async Task KeepAliveLoopAsync(CancellationToken ct)
        {
            byte[] beat = Encoding.UTF8.GetBytes(": keep-alive\n\n");
            try
            {
                while (!ct.IsCancellationRequested)
                {
                    await Task.Delay(TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);

                    PushCore(beat);
                }
            }
            catch (OperationCanceledException) { }
        }

        private void HandleRequest(HttpListenerContext ctx)
        {
            try
            {
                string path = ctx.Request.Url?.AbsolutePath ?? "/";
                foreach (var (name, value) in SecurityHeaders) ctx.Response.Headers[name] = value;

                if (!IsLocal(ctx.Request.RemoteEndPoint?.Address, ctx.Request.UserHostName))
                {
                    AppLogger.Log($"[Web] Estetty pyyntö muualta: {ctx.Request.RemoteEndPoint}");
                    SendJson(ctx, ErrorJson("api_local_only"), 403);
                    return;
                }

                // Koskee kaikkia osoitteita. Prometheus lähettää tunnuksen Authorization-otsikossa.
                if (!IsAuthorized(ctx.Request))
                {
                    AppLogger.Log($"[Web] 401 {path} {ctx.Request.RemoteEndPoint}");
                    ctx.Response.Headers["WWW-Authenticate"] = "Bearer realm=\"WifiAnalyzerPro\"";
                    if (path == "/")
                    {
                        ctx.Response.StatusCode = 401;
                        WriteResponse(ctx, L.FillHtml("<!DOCTYPE html><html lang='{{lang}}'><meta charset='utf-8'><title>Wi-Fi Analyzer Pro</title>" +
                            "<body style='font:16px/1.5 system-ui;max-width:34em;margin:15vh auto;padding:0 1em'><h1>{{login_title}}</h1>" +
                            "<p>{{login_restart}}</p><p>{{login_command}}</p><pre>WiFi_AnaLyz.exe --open-dashboard</pre>"), "text/html; charset=utf-8");
                    }
                    else SendJson(ctx, ErrorJson("api_open_with_token"), 401);
                    return;
                }

                // Selain lähettää Origin-otsikon aina POST-pyynnössä. Näin muut verkkosivut
                // eivät voi muuttaa asetuksia tai käynnistää skannauksia käyttäjän selaimen kautta.
                if (ctx.Request.HttpMethod == "POST" && !IsSafePost(
                        ctx.Request.Headers["Origin"], ctx.Request.UserHostName, ctx.Request.ContentType))
                {
                    AppLogger.Log($"[Web] Estetty POST {path}, Origin={ctx.Request.Headers["Origin"]}");
                    SendJson(ctx, ErrorJson("api_foreign_origin"), 403);
                    return;
                }

                // Onnistunut ?token= vaihtuu evästeeksi, jotta tyylit, skripti ja API toimivat
                if (path == "/" && !string.IsNullOrEmpty(_cfg.DashboardToken) &&
                    !string.IsNullOrEmpty(ctx.Request.QueryString["token"]))
                {
                    ctx.Response.Headers["Set-Cookie"] =
                        $"{TokenCookie}={HashToken(_cfg.DashboardToken)}; HttpOnly; SameSite=Strict; Path=/; Max-Age={CookieSeconds}";
                    ctx.Response.Redirect("/");
                    ctx.Response.Close();
                    return;
                }

                switch (path)
                {
                    case "/api/events":      HandleSse(ctx);     break;
                    case "/api/data":        HandleJson(ctx);    break;
                    case "/api/config":
                        if (ctx.Request.HttpMethod == "GET")  HandleConfigGet(ctx);
                        else if (ctx.Request.HttpMethod == "POST") HandleConfigPost(ctx);
                        else { ctx.Response.StatusCode = 405; ctx.Response.Close(); }
                        break;
                    case "/api/scan":        HandleScan(ctx);    break;
                    case "/api/devices":     HandleDevices(ctx); break;
                    case "/api/trust":       HandleTrust(ctx);   break;
                    case "/api/pcap":        HandlePcap(ctx);    break;
                    case "/api/speedtest":   HandleSpeedTest(ctx); break;
                    case "/api/device-name": HandleRename(ctx);  break;
                    case "/api/blocks/undo": HandleUndoBlock(ctx); break;
                    case "/api/history":     HandleHistory(ctx); break;
                    case "/api/history/resolve": HandleResolve(ctx); break;
                    case "/metrics":         HandleMetrics(ctx); break;
                    case "/wifi_report.css": WriteResponse(ctx, ReportExporter.GetDashboardCssPublic(), "text/css; charset=utf-8"); break;
                    case "/" + ReportExporter.ChartFile: HandleChartJs(ctx); break;
                    case "/wifi_data.csv":   HandleStaticFile(ctx, "wifi_data.csv", "text/csv"); break;
                    case "/":
                    case "/wifi_report.html": HandleHtml(ctx); break;
                    case "/wifi_report.js":  HandleJsInMemory(ctx); break;
                    default:
                        ctx.Response.StatusCode = 404;
                        WriteResponse(ctx, "404", "text/plain");
                        break;
                }
            }
            catch (BodyTooLargeException)
            {
                try { SendJson(ctx, ErrorJson("api_too_large"), 413); } catch { }
            }
            catch (Exception ex) { AppLogger.Log($"[Web] Request: {ex.Message}"); }
        }

        // Sivua ei saa upottaa toiselle sivustolle, koska sen painikkeita voisi silloin painattaa huijaamalla.
        // Sisäiset skriptit sallitaan, koska painikkeet käyttävät onclick-määritteitä.
        private static readonly (string Name, string Value)[] SecurityHeaders =
        {
            ("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; " +
                "img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
            ("X-Frame-Options", "DENY"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer")
        };

        /// <summary>Pyyntö tulee tältä koneelta ja tämän koneen nimellä (esto DNS rebinding -hyökkäykselle).</summary>
        internal static bool IsLocal(System.Net.IPAddress from, string host)
        {
            if (from == null || !System.Net.IPAddress.IsLoopback(from) || host == null) return false;
            string name = host.StartsWith('[') ? host[..(host.IndexOf(']') + 1)] : host.Split(':')[0];
            return name.ToLowerInvariant() is "localhost" or "127.0.0.1" or "[::1]";
        }

        private const int MaxBodyBytes = 64 * 1024;
        private sealed class BodyTooLargeException : Exception { }

        private static string ReadBody(HttpListenerRequest req)
        {
            if (req.ContentLength64 > MaxBodyBytes) throw new BodyTooLargeException();
            var buffer = new byte[MaxBodyBytes + 1]; // pituutta ei aina kerrota etukäteen
            int read = req.InputStream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
            if (read > MaxBodyBytes) throw new BodyTooLargeException();
            return new System.IO.StreamReader(new System.IO.MemoryStream(buffer, 0, read), Encoding.UTF8).ReadToEnd();
        }

        private const int CookieSeconds = 90 * 24 * 3600;

        /// <summary>
        /// Tarkistaa Authorization: Bearer -tokenin tai ?token= query-parametrin.
        /// Käyttää constant-time-vertailua timing attack -suojaukseen.
        /// </summary>
        private const string TokenCookie = "wap_session";

        /// <summary>Selaimessa avattava osoite, tarvittaessa tokenin kanssa.</summary>
        public string LaunchUrl => UrlFor(Status);

        internal string UrlFor(string root) => string.IsNullOrEmpty(_cfg.DashboardToken)
            ? root : $"{root}/?token={Uri.EscapeDataString(_cfg.DashboardToken)}";

        public void ApplyConfig(WifiConfig cfg)
        {
            if (cfg == null) return;
            // Tiedostosta puuttuva tunnus ei poista kirjautumista kesken ajon
            if (string.IsNullOrEmpty(cfg.DashboardToken)) cfg.DashboardToken = _cfg.DashboardToken;
            _cfg = cfg;
        }

        internal static bool IsSafePost(string origin, string host, string contentType)
        {
            if (contentType == null ||
                !contentType.StartsWith("application/json", StringComparison.OrdinalIgnoreCase)) return false;
            return string.IsNullOrEmpty(origin) ||
                   string.Equals(origin, "http://" + host, StringComparison.OrdinalIgnoreCase);
        }

        internal static string HashToken(string token)
            => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
                Encoding.UTF8.GetBytes(token ?? "")));

        private bool IsAuthorized(HttpListenerRequest req)
        {
            string expected = _cfg.DashboardToken;
            if (string.IsNullOrEmpty(expected)) return true;

            string auth = req.Headers["Authorization"] ?? "";
            if (auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) &&
                ConstantTimeEquals(auth.Substring(7).Trim(), expected)) return true;

            string cookie = req.Cookies[TokenCookie]?.Value;
            if (cookie != null && ConstantTimeEquals(cookie, HashToken(expected))) return true;

            string query = req.QueryString["token"];
            return !string.IsNullOrEmpty(query) && ConstantTimeEquals(query, expected);
        }

        /// <summary>Constant-time merkkijono-vertailu — estää timing attack -tietovuodon.</summary>
        private static bool ConstantTimeEquals(string a, string b)
        {
            if (a == null || b == null) return false;
            int diff = a.Length ^ b.Length;
            int len  = Math.Min(a.Length, b.Length);
            for (int i = 0; i < len; i++)
                diff |= a[i] ^ b[i];
            return diff == 0;
        }

        // ── Konfiguraatio GET / POST ───────────────────────────

        private static string Mask(string secret) => string.IsNullOrEmpty(secret) ? "" : "***";

        private void HandleConfigGet(HttpListenerContext ctx)
        {
            try
            {
                // Palauttaa nykyisen konfiguraation JSON:na (ilman salasanoja)
                var safe = new
                {
                    _cfg.MinScanIntervalSeconds,
                    _cfg.RssiAlertThreshold,
                    _cfg.RssiAlertClearThreshold,
                    _cfg.AlertCooldownSeconds,
                    _cfg.WebDashboardPort,
                    _cfg.EnableAutoCapture,
                    _cfg.CaptureDirectory,
                    _cfg.CaptureDurationSeconds,
                    _cfg.CaptureRetentionDays,
                    _cfg.CaptureMaxDirectorySizeMb,
                    // Webhook-osoite on salaisuus: sen tunteva voi lähettää viestejä kanavalle
                    DiscordWebhookUrl = Mask(_cfg.DiscordWebhookUrl),
                    SlackWebhookUrl   = Mask(_cfg.SlackWebhookUrl),
                    SmtpHost      = _cfg.SmtpHost,
                    SmtpPort      = _cfg.SmtpPort,
                    SmtpTo        = _cfg.SmtpTo,
                    SmtpUseSsl    = _cfg.SmtpUseSsl,
                    _cfg.EnableThreatIntel,
                    _cfg.EnableIpReputation,
                    OtxApiKey     = string.IsNullOrEmpty(_cfg.OtxApiKey)     ? "" : "***",
                    AbuseIpDbApiKey = string.IsNullOrEmpty(_cfg.AbuseIpDbApiKey) ? "" : "***",
                    _cfg.ChannelRecommendationThreshold,
                    _cfg.ComplianceScheduleDay,
                    _cfg.ComplianceScheduleHour,
                    _cfg.EnableHoneypotSoftAp,
                    _cfg.MaxConsoleRows,
                    _cfg.ThemeColor,
                };
                WriteJson(ctx, System.Text.Json.JsonSerializer.Serialize(safe));
            }
            catch (Exception ex) { AppLogger.Log($"[Web] ConfigGet: {ex.Message}"); }
        }

        private void HandleConfigPost(HttpListenerContext ctx)
        {
            try
            {
                string body = ReadBody(ctx.Request);

                if (string.IsNullOrWhiteSpace(body))
                {
                    ctx.Response.StatusCode = 400;
                    WriteJson(ctx, ErrorJson("api_empty_request"));
                    return;
                }

                // Lataa nykyinen konfiguraatio, päivitä muuttuneet kentät
                string cfgPath = System.IO.Path.Combine(
                    string.IsNullOrWhiteSpace(_cfg.SaveDirectory) ? "." : _cfg.SaveDirectory,
                    "wifi_config.json");
                if (!System.IO.File.Exists(cfgPath))
                    cfgPath = "wifi_config.json";

                // Rikkinäistä tiedostoa ei korvata oletuksilla: silloin katoaisivat kaikki asetukset ja avaimet.

                if (!WifiConfigLoader.TryLoad(cfgPath, out var current, out var loadError))

                {

                    SendJson(ctx, ErrorJson("api_config_broken", loadError), 409);

                    return;

                }

                // Parsitaan PATCH-tyylisesti: otetaan vain tunnetut kentät
                var opts = new System.Text.Json.JsonSerializerOptions
                    { PropertyNameCaseInsensitive = true };
                var patch = System.Text.Json.JsonSerializer
                    .Deserialize<ConfigPatch>(body, opts);

                if (patch == null)
                {
                    ctx.Response.StatusCode = 400;
                    WriteJson(ctx, ErrorJson("api_json_failed"));
                    return;
                }

                // Päivitä vain ei-null arvot
                if (patch.MinScanIntervalSeconds.HasValue)
                    current.MinScanIntervalSeconds = patch.MinScanIntervalSeconds.Value;
                if (patch.RssiAlertThreshold.HasValue)
                    current.RssiAlertThreshold = patch.RssiAlertThreshold.Value;
                if (patch.RssiAlertClearThreshold.HasValue)
                    current.RssiAlertClearThreshold = patch.RssiAlertClearThreshold.Value;
                if (patch.AlertCooldownSeconds.HasValue)
                    current.AlertCooldownSeconds = patch.AlertCooldownSeconds.Value;
                if (patch.EnableAutoCapture.HasValue)
                    current.EnableAutoCapture = patch.EnableAutoCapture.Value;
                if (patch.CaptureRetentionDays.HasValue)
                    current.CaptureRetentionDays = patch.CaptureRetentionDays.Value;
                if (patch.CaptureMaxDirectorySizeMb.HasValue)
                    current.CaptureMaxDirectorySizeMb = patch.CaptureMaxDirectorySizeMb.Value;
                if (patch.DiscordWebhookUrl != null && patch.DiscordWebhookUrl != "***")
                    current.DiscordWebhookUrl = patch.DiscordWebhookUrl;
                if (patch.SlackWebhookUrl != null && patch.SlackWebhookUrl != "***")
                    current.SlackWebhookUrl = patch.SlackWebhookUrl;
                bool smtpPasswordCleared = false;
                if (patch.SmtpHost != null)
                {
                    // Tallennettua salasanaa ei lähetetä palvelimelle, jota varten sitä ei annettu
                    if (!string.Equals(patch.SmtpHost.Trim(), (current.SmtpHost ?? "").Trim(), StringComparison.OrdinalIgnoreCase))
                    {
                        smtpPasswordCleared  = !string.IsNullOrEmpty(current.SmtpPassword);
                        current.SmtpPassword = "";
                        current.UnreadableSecrets.Remove(nameof(WifiConfig.SmtpPassword));
                    }
                    current.SmtpHost = patch.SmtpHost;
                }
                if (patch.SmtpPort.HasValue)      current.SmtpPort = patch.SmtpPort.Value;
                if (patch.SmtpTo != null)         current.SmtpTo   = patch.SmtpTo;
                if (patch.EnableThreatIntel.HasValue)
                    current.EnableThreatIntel = patch.EnableThreatIntel.Value;
                if (L.IsSupported(patch.Language)) current.Language = patch.Language.ToLowerInvariant();
                if (patch.EnableIpReputation.HasValue)
                    current.EnableIpReputation = patch.EnableIpReputation.Value;
                if (!string.IsNullOrEmpty(patch.OtxApiKey) && patch.OtxApiKey != "***")
                    current.OtxApiKey = patch.OtxApiKey;
                if (!string.IsNullOrEmpty(patch.AbuseIpDbApiKey) && patch.AbuseIpDbApiKey != "***")
                    current.AbuseIpDbApiKey = patch.AbuseIpDbApiKey;
                if (patch.ChannelRecommendationThreshold.HasValue)
                    current.ChannelRecommendationThreshold = patch.ChannelRecommendationThreshold.Value;
                if (patch.ComplianceScheduleDay.HasValue)
                    current.ComplianceScheduleDay = patch.ComplianceScheduleDay.Value;
                if (patch.ComplianceScheduleHour.HasValue)
                    current.ComplianceScheduleHour = patch.ComplianceScheduleHour.Value;

                // Validoi
                var warnings = WifiConfigLoader.Validate(current);
                if (smtpPasswordCleared) warnings.Add(L.T("warn_smtp_password_cleared"));

                // Tallenna tiedostoon
                WifiConfigLoader.Save(current, cfgPath);

                // Ilmoita enginelle (hot-reload)
                ApplyConfig(current);
                OnConfigChanged?.Invoke(current);

                AppLogger.Log($"[Web] Konfiguraatio päivitetty selaimen kautta");

                string resp = warnings.Count > 0
                    ? $"{{\"ok\":true,\"warnings\":{System.Text.Json.JsonSerializer.Serialize(warnings)}}}"
                    : "{\"ok\":true}";
                WriteJson(ctx, resp);
            }
            catch (Exception ex) when (ex is not BodyTooLargeException)
            {
                AppLogger.Log($"[Web] ConfigPost: {ex.Message}");
                ctx.Response.StatusCode = 500;
                WriteJson(ctx, $"{{\"error\":{System.Text.Json.JsonSerializer.Serialize(ex.Message)}}}");
            }
        }

        // PATCH-malli: kaikki nullable jotta vain muuttuneet kentät lähetetään
        private class ConfigPatch
        {
            public int?    MinScanIntervalSeconds  { get; set; }
            public int?    RssiAlertThreshold      { get; set; }
            public int?    RssiAlertClearThreshold { get; set; }
            public int?    AlertCooldownSeconds    { get; set; }
            public bool?   EnableAutoCapture       { get; set; }
            public int?    CaptureRetentionDays    { get; set; }
            public int?    CaptureMaxDirectorySizeMb { get; set; }
            public string  DiscordWebhookUrl       { get; set; }
            public string  SlackWebhookUrl         { get; set; }
            public string  SmtpHost                { get; set; }
            public int?    SmtpPort                { get; set; }
            public string  SmtpTo                  { get; set; }
            public bool?   EnableThreatIntel       { get; set; }
            public bool?   EnableIpReputation       { get; set; }
            public string  Language                 { get; set; }
            public string  OtxApiKey               { get; set; }
            public string  AbuseIpDbApiKey         { get; set; }
            public double? ChannelRecommendationThreshold { get; set; }
            public int?    ComplianceScheduleDay   { get; set; }
            public int?    ComplianceScheduleHour  { get; set; }
        }

        private static void WriteJson(HttpListenerContext ctx, string json)
        {
            byte[] bytes = System.Text.Encoding.UTF8.GetBytes(json);
            ctx.Response.ContentType     = "application/json; charset=utf-8";
            ctx.Response.ContentLength64 = bytes.Length;
            ctx.Response.Headers["Cache-Control"] = "no-cache";
            ctx.Response.OutputStream.Write(bytes, 0, bytes.Length);
            ctx.Response.Close();
        }

        // ── wifi_report.js muistista — ei riippuvuutta levytiedostosta ──────

        private static void HandleChartJs(HttpListenerContext ctx)
        {
            byte[] js = ReportExporter.GetChartJs();
            ctx.Response.ContentType     = "application/javascript; charset=utf-8";
            ctx.Response.ContentLength64 = js.Length;
            ctx.Response.Headers["Cache-Control"] = "max-age=86400";
            ctx.Response.OutputStream.Write(js, 0, js.Length);
            ctx.Response.Close();
        }

        private void HandleJsInMemory(HttpListenerContext ctx)
        {
            try
            {
                // Generoi JS muistissa — aina ajantasainen, ei caching-ongelmia
                string js = ReportExporter.GetDashboardJsPublic();
                byte[] buf = System.Text.Encoding.UTF8.GetBytes(js);
                ctx.Response.ContentType                            = "application/javascript; charset=utf-8";
                ctx.Response.ContentLength64                        = buf.Length;
                ctx.Response.Headers["Cache-Control"]               = "no-cache";
                ctx.Response.OutputStream.Write(buf, 0, buf.Length);
                ctx.Response.Close();
            }
            catch (Exception ex)
            {
                AppLogger.Log($"[Web] JS muistista: {ex.Message}");
                ctx.Response.StatusCode = 500;
                ctx.Response.Close();
            }
        }

        private void HandleStaticFile(HttpListenerContext ctx, string filename, string contentType)
        {
            string dir  = string.IsNullOrWhiteSpace(_cfg.SaveDirectory) ? "." : _cfg.SaveDirectory;
            string file = System.IO.Path.Combine(dir, filename);
            if (System.IO.File.Exists(file))
            {
                try
                {
                    byte[] bytes = System.IO.File.ReadAllBytes(file);
                    ctx.Response.ContentType                            = contentType + "; charset=utf-8";
                    ctx.Response.ContentLength64                        = bytes.Length;
                    ctx.Response.Headers["Cache-Control"]               = "no-cache";
                    ctx.Response.OutputStream.Write(bytes, 0, bytes.Length);
                    ctx.Response.Close();
                    return;
                }
                catch (Exception ex) { AppLogger.Log($"[Web] Static {filename}: {ex.Message}"); }
            }
            // Tiedostoa ei löydy — 404
            ctx.Response.StatusCode = 404;
            WriteResponse(ctx, $"<!-- {filename} not found -->", "text/plain");
        }

        private void HandleSse(HttpListenerContext ctx)
        {
            // Raja tarkistetaan ennen otsikoiden lähetystä; sen jälkeen tilakoodia ei voi muuttaa
            bool full;
            lock (_sseLock) full = _sseClients.Count >= MaxSseClients;
            if (full)
            {
                AppLogger.Log($"[Web] SSE hylätty: max {MaxSseClients} asiakasta saavutettu");
                ctx.Response.StatusCode = 503;
                ctx.Response.Close();
                return;
            }

            ctx.Response.ContentType                            = "text/event-stream";
            ctx.Response.Headers["Cache-Control"]               = "no-cache";
            ctx.Response.Headers["X-Accel-Buffering"]           = "no";
            ctx.Response.SendChunked                            = true;

            // Lähetä alustava heartbeat-kommentti, jotta selain saa onopen-eventin.
            try
            {
                byte[] hello = Encoding.UTF8.GetBytes(": connected\n\n");
                ctx.Response.OutputStream.Write(hello, 0, hello.Length);
                ctx.Response.OutputStream.Flush();
            }
            catch { try { ctx.Response.Close(); } catch { } return; }

            // Lähetä viimeisin data heti yhdistyttäessä.
            var data = _lastData;
            if (data != null)
            {
                try
                {
                    byte[] buf = Encoding.UTF8.GetBytes($"data: {JsonSerializer.Serialize(data)}\n\n");
                    ctx.Response.OutputStream.Write(buf, 0, buf.Length);
                    ctx.Response.OutputStream.Flush();
                }
                catch { try { ctx.Response.Close(); } catch { } return; }
            }

            // Enimmäisasiakasrajoitus — suojelee palvelinta yhteysvuodolta
            lock (_sseLock)
            {
                _sseClients.Add(ctx.Response);
            }
            // Yhteys jää auki — Push() ja KeepAliveLoop kirjoittavat siihen.
            // Asiakkaan katkaisu havaitaan kirjoitusvirheenä → Remove + Close.
        }

        private void HandleJson(HttpListenerContext ctx)
        {
            var data = _dataProvider?.Invoke() ?? _lastData;
            string json = data != null
                ? JsonSerializer.Serialize(data)
                : "{\"error\":\"ei dataa\"}";
            WriteResponse(ctx, json, "application/json");
        }

        // ── Porttiskannaus ────────────────────────────────────────

        private void HandleScan(HttpListenerContext ctx)
        {
            if (ctx.Request.HttpMethod != "POST")
            { ctx.Response.StatusCode = 405; ctx.Response.Close(); return; }

            try
            {
                string body = ReadBody(ctx.Request);
                var req = System.Text.Json.JsonSerializer.Deserialize
                    <System.Collections.Generic.Dictionary<string, string>>(body);

                string ip  = req?.GetValueOrDefault("ip")  ?? "";
                string mac = req?.GetValueOrDefault("mac") ?? "";

                if (!NetworkInfo.IsPrivateIpv4(ip))
                {
                    SendJson(ctx, ErrorJson("api_lan_ip"), 400);
                    return;
                }

                // Käynnistä skannaus taustalla
                if (OnScanDevice != null)
                    _ = OnScanDevice(ip, mac);

                SendJson(ctx, JsonSerializer.Serialize(new { status = "ok", ip, message = L.T("api_port_scan_started") }));
            }
            catch (Exception ex) when (ex is not BodyTooLargeException)
            {
                SendJson(ctx, JsonSerializer.Serialize(new { error = ex.Message }), 500);
            }
        }

        // ── Laiterekisteri ────────────────────────────────────────

        private void HandleDevices(HttpListenerContext ctx)
        {
            var data   = _dataProvider?.Invoke();
            var devices = data?.BaselineDevices
                ?? new System.Collections.Generic.List<BaselineDevice>();
            string json = System.Text.Json.JsonSerializer.Serialize(devices);
            SendJson(ctx, json);
        }

        private void HandleTrust(HttpListenerContext ctx)
        {
            if (ctx.Request.HttpMethod != "POST")
            { ctx.Response.StatusCode = 405; ctx.Response.Close(); return; }

            try
            {
                string body = ReadBody(ctx.Request);
                var req = System.Text.Json.JsonSerializer.Deserialize
                    <System.Collections.Generic.Dictionary<string, string>>(body);

                string mac     = req?.GetValueOrDefault("mac")     ?? "";
                bool   trusted = req?.GetValueOrDefault("trusted") == "true";

                if (!string.IsNullOrEmpty(mac))
                    OnTrustDevice?.Invoke(mac, trusted);

                SendJson(ctx, JsonSerializer.Serialize(new { status = "ok", mac, trusted }));
            }
            catch (Exception ex) when (ex is not BodyTooLargeException)
            {
                SendJson(ctx, JsonSerializer.Serialize(new { error = ex.Message }), 500);
            }
        }

        /// <summary>Lukee POST-pyynnön kentät. Palauttaa null ja vastaa virheellä, jos pyyntö ei kelpaa.</summary>
        private Dictionary<string, string> ReadPost(HttpListenerContext ctx)
        {
            if (ctx.Request.HttpMethod != "POST")
            { ctx.Response.StatusCode = 405; ctx.Response.Close(); return null; }
            try
            {
                var req = JsonSerializer.Deserialize<Dictionary<string, string>>(ReadBody(ctx.Request));
                if (req != null) return req;
            }
            catch (JsonException) { }
            SendJson(ctx, ErrorJson("api_bad_request"), 400);
            return null;
        }

        private void HandleSpeedTest(HttpListenerContext ctx)
        {
            if (ctx.Request.HttpMethod != "POST")
            { ctx.Response.StatusCode = 405; ctx.Response.Close(); return; }
            bool started = OnSpeedTest?.Invoke() == true;
            SendJson(ctx, started ? "{\"status\":\"started\"}" : ErrorJson("api_speed_busy"), started ? 200 : 409);
        }

        private void HandleRename(HttpListenerContext ctx)
        {
            var req = ReadPost(ctx);
            if (req == null) return;
            bool ok = OnRenameDevice?.Invoke(req.GetValueOrDefault("mac"), req.GetValueOrDefault("name")) == true;
            SendJson(ctx, ok ? "{\"status\":\"ok\"}" : ErrorJson("api_device_missing"), ok ? 200 : 404);
        }

        private void HandleUndoBlock(HttpListenerContext ctx)
        {
            var req = ReadPost(ctx);
            if (req == null) return;
            bool ok = OnUndoBlock?.Invoke(req.GetValueOrDefault("id")).GetAwaiter().GetResult() == true;
            SendJson(ctx, ok ? "{\"status\":\"ok\"}" : ErrorJson("api_undo_failed"), ok ? 200 : 502);
        }

        private void HandleHistory(HttpListenerContext ctx)
        {
            var q = ctx.Request.QueryString;
            int days = int.TryParse(q["days"], out int d) ? Math.Clamp(d, 1, 90) : 7;
            int sev  = int.TryParse(q["severity"], out int v) ? Math.Clamp(v, 1, 3) : 1;
            var list = GetHistory?.Invoke(days, sev, q["resolved"] == "1") ?? new List<IncidentRecord>();
            SendJson(ctx, JsonSerializer.Serialize(list));
        }

        private void HandleResolve(HttpListenerContext ctx)
        {
            var req = ReadPost(ctx);
            if (req == null) return;
            if      (long.TryParse(req.GetValueOrDefault("id"),   out long id))   OnResolveIncident?.Invoke(id);
            else if (long.TryParse(req.GetValueOrDefault("upTo"), out long upTo)) OnResolveIncidentsUpTo?.Invoke(upTo);
            else { SendJson(ctx, ErrorJson("api_id_missing"), 400); return; }
            SendJson(ctx, "{\"status\":\"ok\"}");
        }

        private static string ErrorJson(string textKey, params object[] args)
            => JsonSerializer.Serialize(new { error = L.F(textKey, args) });

        private void SendJson(HttpListenerContext ctx, string json, int status = 200)
        {
            byte[] buf = System.Text.Encoding.UTF8.GetBytes(json);
            ctx.Response.StatusCode  = status;
            ctx.Response.ContentType = "application/json; charset=utf-8";
            ctx.Response.ContentLength64 = buf.Length;
            ctx.Response.OutputStream.Write(buf, 0, buf.Length);
            ctx.Response.Close();
        }

        // ── Manuaalinen PCAP-nauhoitus ────────────────────────────

        private void HandlePcap(HttpListenerContext ctx)
        {
            if (ctx.Request.HttpMethod != "POST")
            { ctx.Response.StatusCode = 405; ctx.Response.Close(); return; }

            try
            {
                string body = ReadBody(ctx.Request);
                var req = System.Text.Json.JsonSerializer.Deserialize
                    <System.Collections.Generic.Dictionary<string, string>>(body);
                string reason = req?.GetValueOrDefault("reason") ?? "Manual";

                if (OnStartPcap?.Invoke(reason) == true)
                {
                    SendJson(ctx, JsonSerializer.Serialize(new { status = "ok", message = L.F("api_pcap_started", reason) }));
                }
                else
                {
                    SendJson(ctx, ErrorJson("api_pcap_off"), 503);
                }
            }
            catch (Exception ex) when (ex is not BodyTooLargeException)
            {
                SendJson(ctx, JsonSerializer.Serialize(new { error = ex.Message }), 500);
            }
        }

        private void HandleMetrics(HttpListenerContext ctx)
        {
            if (!_cfg.EnablePrometheusExport)
            {
                ctx.Response.StatusCode = 404;
                WriteResponse(ctx, "Prometheus-vienti on pois päältä. Aseta EnablePrometheusExport = true.",
                    "text/plain; charset=utf-8");
                return;
            }
            var data = _lastData;
            string text = data != null
                ? ReportExporter.GetPrometheusMetrics(data.Networks, data.Speed)
                : "# no data\n";
            WriteResponse(ctx, text, "text/plain; version=0.0.4; charset=utf-8");
        }

        /// <summary>
        /// Sivu rakennetaan muistissa. Aiemmin se luettiin levyltä, jolloin käynnistyksessä
        /// avautuva selain sai edellisen ajon (tai vanhemman ohjelmaversion) sivun.
        /// </summary>
        private void HandleHtml(HttpListenerContext ctx)
        {
            ctx.Response.Headers["Cache-Control"] = "no-store";
            WriteResponse(ctx, ReportExporter.BuildLivePage(_lastData), "text/html; charset=utf-8");
        }

        private static void WriteResponse(HttpListenerContext ctx, string body, string ct)
        {
            byte[] buf = Encoding.UTF8.GetBytes(body);
            ctx.Response.ContentType                            = ct;
            ctx.Response.ContentLength64                        = buf.Length;
            ctx.Response.OutputStream.Write(buf, 0, buf.Length);
            ctx.Response.Close();
        }

        public void Stop()
        {
            try { _cts?.Cancel(); }      catch { }
            try { _listener?.Stop(); }   catch { }
            lock (_sseLock)
            {
                foreach (var r in _sseClients) try { r.Close(); } catch { }
                _sseClients.Clear();
            }
            try { _serveTask?.Wait(500); }     catch { }
            try { _keepAliveTask?.Wait(500); } catch { }
            Status = "Pysäytetty";
        }

        public void Dispose() { Stop(); _cts?.Dispose(); }
    }

    /// <summary>Esto tai suositus dashboardissa.</summary>
    public sealed class BlockView
    {
        public BlockView(BlockAuditEntry e)
        {
            Id = e.Id; Time = e.Time; Mac = e.MacAddress; Reason = e.Reason;
            State = e.State.ToString(); Note = e.Note; ExpiresAt = e.ExpiresAt; Partial = e.Confirmed && e.Failed;
        }
        public string    Id        { get; }
        public DateTime  Time      { get; }
        public string    Mac       { get; }
        public string    Reason    { get; }
        public string    State     { get; }
        public string    Note      { get; }
        public DateTime? ExpiresAt { get; }
        /// <summary>Kaikki reitittimet eivät vahvistaneet estoa.</summary>
        public bool      Partial   { get; }
    }

    /// <summary>Tietorakenne dashboard-snapshottia varten.</summary>
    public class DashboardData
    {
        public DateTime                  Timestamp     { get; set; } = DateTime.Now;
        public List<AnalyzedAccessPoint> Networks      { get; set; }
        public int                       AlertCount    { get; set; }
        public SpeedSample               Speed         { get; set; }
        public string                    BestChannel   { get; set; }
        public string                    ScanStatus    { get; set; }
        public string                    ScanOutcome   { get; set; }
        /// <summary>Miksi monitor-tila ei toimi, vaikka se on asetettu päälle. Tyhjä = ei ongelmaa tai pois päältä.</summary>
        public string                    MonitorNote   { get; set; }
        public string                    Language      { get; set; }
        public bool                      IsScanRunning { get; set; }
        public List<AlertEntry>          RecentAlerts  { get; set; }

        // ── Reaaliaikainen tietoturvadata ─────────────────────────
        /// <summary>Viimeisin 60 s deauth-tapahtumat aikajanaa varten (max 30).</summary>
        public List<DeauthEvent>         RecentDeauths     { get; set; }
        /// <summary>0=ei · 1=epäilty · 2=todennäköinen · 3=varmennettu (PMF).</summary>
        public int                       ActiveAttackLevel { get; set; }
        /// <summary>Lyhyt kuvaus aktiivisesta hyökkäyksestä bannerille.</summary>
        public string                    AttackSummary     { get; set; }
        /// <summary>Strukturoidut Evil Twin -havainnot (AP-taulukon korostus + paneeli).</summary>
        public List<EvilTwinAlert>       EvilTwinAlerts    { get; set; }
        /// <summary>Evil Twin -epäiltyjen BSSID:en lista AP-rivin värikorostusta varten.</summary>
        public List<string>              EvilTwinBssids    { get; set; }
        /// <summary>RTS/CTS per kanava — hidden node -indikaattori.</summary>
        public List<HiddenNodeStat>      HiddenNodeStats   { get; set; }

        // ── DPI: Liikennehavainnot avoimissa verkoissa ─────────────
        /// <summary>DNS-kyselyt ja TLS SNI -nimet (vain salaamattomat verkot).</summary>
        public List<TrafficObservation>  TrafficLog        { get; set; }

        // ── Uudet forensiikka- ja estopaneelit ─────────────────────
        /// <summary>Aktiivisten PCAP-nauhoitusten lukumäärä (0 = ei nauhoitusta).</summary>
        public int                       PcapActiveCount   { get; set; }
        /// <summary>Viimeisin PCAP-tiedostopolut (max 10).</summary>
        public List<string>              PcapRecentFiles   { get; set; }
        /// <summary>Reititimille lähetetyt MAC-esto-log-rivit (max 20).</summary>
        /// <summary>Automaattiset estot ja suositukset, voimassa olevat ensin.</summary>
        public List<BlockView>           Blocks            { get; set; }
        /// <summary>EAPOL-kättelyaktiivisuus (PMKID-hyökkäysmalli).</summary>
        public List<EapolTracker.EapolSummaryEntry> EapolSummary { get; set; }
        /// <summary>Honeypot-havainnot (Probe Request -ansa).</summary>
        public List<HoneypotEvent>       HoneypotEvents    { get; set; }
        /// <summary>ThreatIntel-moottorin tilarivi (OTX/AbuseIPDB, tilastot).</summary>
        public string                    ThreatIntelStatus { get; set; }
        /// <summary>TI-löydökset: (Domain, ThreatLevel, Source) -tuplet.</summary>
        public List<ThreatIntelResult> ThreatIntelHits { get; set; }
        /// <summary>Mesh-verkkojen topologiaryhmät (≥2 AP sama SSID).</summary>
        public List<MeshGroup>           MeshGroups      { get; set; }
        /// <summary>Viimeisimmät roaming-tapahtumat.</summary>
        public List<RoamingEvent>        RecentRoaming   { get; set; }
        /// <summary>Captive portal -tunnistukset (bssid, dominantTarget, pct).</summary>
        public List<CaptivePortalInfo> CaptivePortals { get; set; }
        /// <summary>SSID-vaihtohistoriahälytykset (Evil Twin -vahvistus).</summary>
        public List<SsidChangeAlert>       SsidChangeAlerts    { get; set; }
        // v4.4 — Uudet tietoturvamoduulit
        public List<CorrelatedThreatAlert> CorrelatedThreats   { get; set; }
        public List<ArpPoisoningAlert>     ArpPoisoningAlerts  { get; set; }
        public List<JA3Result>             JA3Results          { get; set; }
        public List<JA4Result>             JA4Results          { get; set; }
        public List<DnsTunnelAlert>        DnsTunnelAlerts     { get; set; }
        public List<RogueDhcpAlert>        RogueDhcpAlerts     { get; set; }
        // v4.5 — Sensorikattavuus
        public List<SensorCoverage>        SensorCoverages     { get; set; }
        public AggregatedCoverage          Coverage            { get; set; }
        // v4.6 — Plugin-detektorit
        public List<DetectorStatus>        Detectors           { get; set; }
        // v4.7 — SQLite + PortScan + IPv6
        public List<IncidentRecord>        RecentIncidents    { get; set; }
        public List<BaselineDevice>        BaselineDevices    { get; set; }
        public List<PortScanResult>        PortScanResults    { get; set; }
        public int                         TotalDevices       { get; set; }
        public int                         OpenIncidents      { get; set; }
    }
}
