using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace WifiAnalyzerPro
{
    /// <summary>
    /// Lähettää MAC-estokäskyn hallittuun verkkoinfraan REST-rajapinnan kautta.
    ///
    /// Tuetut laitteet (kaikki omaan infraan):
    ///   • Unifi: UniFi OS -laitteet (UDM, UCG, Cloud Key Gen2) ja erillinen Network Application
    ///   • pfSense REST API (pfSense+ 22.05+ tai CE + API-paketti)
    ///   • OPNsense REST API (API-avainpari)
    ///
    /// Toimintamalli:
    ///   BlockAuditLog kutsuu BlockAsync- ja UnblockAsync-metodeja. Pyyntö menee kaikkiin
    ///   määritettyihin reitittimiin, ja paluuarvo kertoo, moniko niistä vahvisti sen.
    ///
    /// Konfiguraatio wifi_config.json:ssa:
    ///   "UnifiControllerUrl": "https://192.168.1.1:8443"
    ///   "UnifiUsername": "admin"
    ///   "UnifiPassword": "secret"
    ///   "PfSenseUrl": "https://192.168.1.1"
    ///   "PfSenseApiKey": "..."
    ///   "OPNsenseUrl": "https://192.168.1.1"
    ///   "OPNsenseKey": "..." / "OPNsenseSecret": "..."
    /// </summary>
    public sealed class RouterContainment : IRouterBlocker, IDisposable
    {
        // Reitittimen tunnukset lähetetään vain palvelimelle, jonka varmenne on luotettu
        // tai jonka sormenjälki on asetuksissa (RouterCertSha256).
        private readonly HttpClient _http;

        private bool ValidateCertificate(HttpRequestMessage req,
            System.Security.Cryptography.X509Certificates.X509Certificate2 cert,
            System.Security.Cryptography.X509Certificates.X509Chain chain,
            System.Net.Security.SslPolicyErrors errors)
        {
            if (errors == System.Net.Security.SslPolicyErrors.None) return true;
            if (cert == null) return false;
            string actual = cert.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256);
            if (FingerprintMatches(_cfg.RouterCertSha256, actual)) return true;
            AppLogger.Log($"[Containment] {req.RequestUri?.Host}: varmennetta ei hyväksytty. " +
                          $"Jos laite on omasi, aseta RouterCertSha256 = \"{actual}\"");
            return false;
        }

        internal static bool FingerprintMatches(string configured, string actual)
        {
            string c = (configured ?? "").Replace(":", "").Replace(" ", "");
            return c.Length == 64 && string.Equals(c, actual, StringComparison.OrdinalIgnoreCase);
        }

        private WifiConfig _cfg;
        // Pyynnöt yksi kerrallaan: kirjautumisevästeet ovat yhteiset
        private readonly SemaphoreSlim _gate = new(1, 1);

        public RouterContainment(WifiConfig cfg)
        {
            _cfg  = cfg;
            _http = new HttpClient(new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback = ValidateCertificate,
                AllowAutoRedirect = false // tunnuksia ei lähetetä muualle, ja uudelleenohjaus erottaa vanhan Unifi-ohjaimen
            })
            { Timeout = TimeSpan.FromSeconds(10) };
        }

        /// <summary>Onko yhtään reititintä määritetty. Ilman sitä esto ei tee mitään.</summary>
        public bool HasTargets =>
            !string.IsNullOrWhiteSpace(_cfg.UnifiControllerUrl) ||
            !string.IsNullOrWhiteSpace(_cfg.PfSenseUrl) ||
            !string.IsNullOrWhiteSpace(_cfg.OPNsenseUrl);

        public void Apply(WifiConfig cfg) => _cfg = cfg;

        Task<RouterResult> IRouterBlocker.BlockAsync(string mac, string reason) => SendToAllAsync(mac, reason, block: true);
        Task<RouterResult> IRouterBlocker.UnblockAsync(string mac)              => SendToAllAsync(mac, "", block: false);

        private async Task<RouterResult> SendToAllAsync(string mac, string reason, bool block)
        {
            var cfg = _cfg;
            var total = new RouterResult();
            await _gate.WaitAsync().ConfigureAwait(false);
            try
            {
                if (!string.IsNullOrWhiteSpace(cfg.UnifiControllerUrl))
                    total += await TryAsync("Unifi", mac, sent => UnifiAsync(cfg, mac, block ? "block-sta" : "unblock-sta", sent));
                if (!string.IsNullOrWhiteSpace(cfg.PfSenseUrl))
                    total += await TryAsync("pfSense", mac, sent => PfSenseAsync(cfg, mac, reason, block, sent));
                if (!string.IsNullOrWhiteSpace(cfg.OPNsenseUrl))
                    total += await TryAsync("OPNsense", mac, sent => OPNsenseAsync(cfg, mac, block, sent));
            }
            finally { _gate.Release(); }
            return total;
        }

        /// <param name="send">Kutsuu parametriaan juuri ennen muutospyynnön lähetystä.</param>
        private static async Task<RouterResult> TryAsync(string router, string mac, Func<Action, Task<bool>> send)
        {
            bool sent = false;
            try
            {
                bool ok = await send(() => sent = true).ConfigureAwait(false);
                AppLogger.Log($"[{router}] {mac}: {(ok ? "ok" : "reititin hylkäsi pyynnön")}");
                return ok ? new RouterResult(1, 0, 0) : new RouterResult(0, 1, 0);
            }
            catch (Exception ex)
            {
                AppLogger.Log($"[{router}] {mac}: {ex.Message}");
                // Aikakatkaisun jälkeen ei tiedetä, ehtikö reititin toteuttaa muutoksen
                return sent && ex is TaskCanceledException ? new RouterResult(0, 0, 1) : new RouterResult(0, 1, 0);
            }
        }

        private static StringContent Json(object body)
            => new(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");

        private static string Basic(string user, string password)
            => "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes($"{user}:{password}"));

        // ── Unifi Network Application ─────────────────────────────

        /// <summary>Kirjautuu, lähettää käskyn (block-sta tai unblock-sta) ja kirjautuu ulos.</summary>
        private async Task<bool> UnifiAsync(WifiConfig cfg, string mac, string command, Action sent)
        {
            string site = string.IsNullOrWhiteSpace(cfg.UnifiSite) ? "default" : Uri.EscapeDataString(cfg.UnifiSite);
            var session = await UnifiLoginAsync(cfg).ConfigureAwait(false);
            if (session == null) return false;

            sent();
            bool ok = await session.PostAsync($"/api/s/{site}/cmd/stamgr", new { cmd = command, mac = mac.ToLowerInvariant() })
                                   .ConfigureAwait(false);
            await session.LogoutAsync().ConfigureAwait(false);
            return ok;
        }

        /// <summary>Kirjautunut Unifi-istunto. UniFi OS -laitteessa Network-sovellus on polun /proxy/network takana.</summary>
        private sealed record UnifiSession(HttpClient Http, string Root, bool IsUnifiOs, string CsrfToken)
        {
            public async Task<bool> PostAsync(string path, object body)
            {
                using var resp = await SendAsync(HttpMethod.Post, (IsUnifiOs ? "/proxy/network" : "") + path, body).ConfigureAwait(false);
                string text = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
                bool ok = resp.IsSuccessStatusCode && !text.Replace(" ", "").Contains("\"rc\":\"error\"");
                if (!ok) AppLogger.Log($"[Unifi] {path}: HTTP {(int)resp.StatusCode}");
                return ok;
            }

            public async Task LogoutAsync()
            {
                try
                {
                    using var _ = IsUnifiOs ? await SendAsync(HttpMethod.Post, "/api/auth/logout", new { }).ConfigureAwait(false)
                                            : await SendAsync(HttpMethod.Get, "/api/logout", null).ConfigureAwait(false);
                }
                catch (Exception ex) { AppLogger.Log($"[Unifi] Uloskirjautuminen: {ex.Message}"); }
            }

            private async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, object body)
            {
                using var req = new HttpRequestMessage(method, Root + path);
                if (body != null) req.Content = Json(body);
                if (!string.IsNullOrEmpty(CsrfToken)) req.Headers.Add("X-CSRF-Token", CsrfToken);
                return await Http.SendAsync(req).ConfigureAwait(false);
            }
        }

        private async Task<UnifiSession> UnifiLoginAsync(WifiConfig cfg)
        {
            string root = cfg.UnifiControllerUrl.TrimEnd('/');
            // Erillinen ohjain ohjaa etusivulta kirjautumissivulle, UniFi OS vastaa suoraan
            bool isOs;
            using (var home = await _http.GetAsync(root + "/").ConfigureAwait(false))
                isOs = home.IsSuccessStatusCode;

            using var login = await _http.PostAsync(root + (isOs ? "/api/auth/login" : "/api/login"),
                Json(new { username = cfg.UnifiUsername ?? "", password = cfg.UnifiPassword ?? "" })).ConfigureAwait(false);
            if (!login.IsSuccessStatusCode)
            {
                AppLogger.Log($"[Unifi] Kirjautuminen epäonnistui: HTTP {(int)login.StatusCode}");
                return null;
            }
            string csrf = login.Headers.TryGetValues("X-CSRF-Token", out var values) ? string.Join("", values) : "";
            return new UnifiSession(_http, root, isOs, csrf);
        }

        /// <summary>
        /// Kokeilee yhteyttä ja tunnuksia muuttamatta mitään. Palauttaa jokaisesta määritetystä reitittimestä (nimi, toimiiko).
        /// </summary>
        public async Task<List<(string Name, bool Ok)>> CheckAsync()
        {
            var cfg = _cfg;
            var result = new List<(string, bool)>();
            async Task Add(string name, string url, Func<Task<bool>> check)
            {
                if (string.IsNullOrWhiteSpace(url)) return;
                bool ok = false;
                try { ok = await check().ConfigureAwait(false); }
                catch (Exception ex) { AppLogger.Log($"[{name}] {ex.Message}{(ex.InnerException == null ? "" : " " + ex.InnerException.Message)}"); }
                result.Add((name, ok));
            }
            async Task<bool> Get(HttpRequestMessage req)
            {
                using (req)
                using (var resp = await _http.SendAsync(req).ConfigureAwait(false))
                {
                    AppLogger.Log($"[Reititin] {req.RequestUri.AbsolutePath}: HTTP {(int)resp.StatusCode}");
                    return resp.IsSuccessStatusCode;
                }
            }
            await Add("Unifi", cfg.UnifiControllerUrl, async () =>
            {
                var session = await UnifiLoginAsync(cfg).ConfigureAwait(false);
                if (session == null) return false;
                await session.LogoutAsync().ConfigureAwait(false);
                return true;
            });
            await Add("pfSense", cfg.PfSenseUrl, () =>
            {
                var req = new HttpRequestMessage(HttpMethod.Get, cfg.PfSenseUrl.TrimEnd('/') + "/api/v1/firewall/alias");
                AddPfSenseLogin(req, cfg);
                return Get(req);
            });
            await Add("OPNsense", cfg.OPNsenseUrl, () =>
            {
                var req = new HttpRequestMessage(HttpMethod.Get,
                    $"{cfg.OPNsenseUrl.TrimEnd('/')}/api/firewall/alias_util/list/{Uri.EscapeDataString(OPNsenseAlias(cfg))}");
                req.Headers.Add("Authorization", Basic(cfg.OPNsenseKey, cfg.OPNsenseSecret));
                return Get(req);
            });
            return result;
        }

        private static string OPNsenseAlias(WifiConfig cfg)
            => string.IsNullOrWhiteSpace(cfg.OPNsenseMacAlias) ? "wifi_blacklist" : cfg.OPNsenseMacAlias;

        private static void AddPfSenseLogin(HttpRequestMessage req, WifiConfig cfg)
        {
            if (!string.IsNullOrWhiteSpace(cfg.PfSenseApiKey)) req.Headers.Add("X-API-Key", cfg.PfSenseApiKey);
            else req.Headers.Add("Authorization", Basic(cfg.PfSenseUsername ?? "admin", cfg.PfSensePassword));
        }

        // ── pfSense REST API ──────────────────────────────────────

        /// <summary>
        /// Lisää osoitteen aliakseen tai poistaa sen (/api/v1/firewall/alias/host).
        /// Alias on kytkettävä palomuurisääntöön, joka estää sen liikenteen.
        /// </summary>
        private async Task<bool> PfSenseAsync(WifiConfig cfg, string mac, string reason, bool block, Action sent)
        {
            string alias = string.IsNullOrWhiteSpace(cfg.PfSenseMacAlias) ? "wifi_blacklist" : cfg.PfSenseMacAlias;
            string url   = $"{cfg.PfSenseUrl.TrimEnd('/')}/api/v1/firewall/alias/host";
            using var req = block
                ? new HttpRequestMessage(HttpMethod.Post, url)
                    { Content = Json(new { name = alias, address = mac, detail = $"WifiAnalyzerPro: {reason}" }) }
                : new HttpRequestMessage(HttpMethod.Delete,
                    $"{url}?alias={Uri.EscapeDataString(alias)}&host={Uri.EscapeDataString(mac)}");
            AddPfSenseLogin(req, cfg);
            sent();
            using var resp = await _http.SendAsync(req).ConfigureAwait(false);
            return resp.IsSuccessStatusCode;
        }

        // ── OPNsense REST API ─────────────────────────────────────

        /// <summary>
        /// Lisää osoitteen aliakseen tai poistaa sen (/api/firewall/alias_util) ja ottaa muutoksen käyttöön.
        /// Alias on luotava OPNsenseen etukäteen. Virhe voi tulla myös HTTP 200 -vastauksessa.
        /// </summary>
        private async Task<bool> OPNsenseAsync(WifiConfig cfg, string mac, bool block, Action sent)
        {
            string root  = cfg.OPNsenseUrl.TrimEnd('/');
            string alias = Uri.EscapeDataString(OPNsenseAlias(cfg));
            foreach (var (path, body) in new (string, object)[]
            {
                ($"/api/firewall/alias_util/{(block ? "add" : "delete")}/{alias}", new { address = mac }),
                ("/api/firewall/alias/reconfigure", new { })
            })
            {
                using var req = new HttpRequestMessage(HttpMethod.Post, root + path) { Content = Json(body) };
                req.Headers.Add("Authorization", Basic(cfg.OPNsenseKey, cfg.OPNsenseSecret));
                sent();
                using var resp = await _http.SendAsync(req).ConfigureAwait(false);
                string text = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
                if (!resp.IsSuccessStatusCode || text.Contains("\"failed\""))
                {
                    AppLogger.Log($"[OPNsense] {path}: HTTP {(int)resp.StatusCode}");
                    return false;
                }
            }
            return true;
        }

        public void Dispose() { _http.Dispose(); _gate.Dispose(); }
    }
}
