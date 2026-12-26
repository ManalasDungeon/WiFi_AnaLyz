#nullable disable
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using WifiAnalyzerPro;
using Xunit;

namespace WifiAnalyzerPro.Tests
{
    internal sealed class FakeRouter : IRouterBlocker
    {
        public bool HasTargets { get; set; } = true;
        public RouterResult Answer = new(1, 0, 0);
        public readonly List<string> Blocked = new(), Unblocked = new();
        public Task<RouterResult> BlockAsync(string mac, string reason) { Blocked.Add(mac); return Task.FromResult(Answer); }
        public Task<RouterResult> UnblockAsync(string mac) { Unblocked.Add(mac); return Task.FromResult(Answer); }
    }

    public class BlockingTests : IDisposable
    {
        private readonly string _file = Path.Combine(Path.GetTempPath(), "audit_" + Guid.NewGuid().ToString("N") + ".json");
        private readonly FakeRouter _router = new();
        private DateTime _now = new(2026, 1, 1, 12, 0, 0);
        private readonly BlockAuditLog _audit;

        public BlockingTests() => _audit = Open();
        public void Dispose() { try { File.Delete(_file); } catch { } }

        private BlockAuditLog Open() => new(_router, _file, () => _now);
        private static string Mac(int n) => $"02:00:00:00:{n / 256:X2}:{n % 256:X2}";
        private Task Block(int n, int max = 5, int minutes = 60) => _audit.BlockAsync(Mac(n), "testi", 3, max, minutes);

        private List<BlockAuditEntry> Try(EnforcementMode mode, string mac, bool spoofable = false)
        {
            var cfg = new WifiConfig { EnforcementMode = mode, ProtectedMacs = new List<string> { Mac(10) } };
            new BlockEnforcer(new EngineServices { Config = cfg }, _router, _audit, () => Mac(20), () => Mac(30))
                .TryBlock(mac, "testi", spoofable);
            return _audit.GetRecent();
        }

        [Theory]
        [InlineData(10)] // asetuksissa suojattu
        [InlineData(20)] // yhdistetty tukiasema
        [InlineData(30)] // reititin
        public void ProtectedDevices_AreNeverBlocked(int n) => Assert.Empty(Try(EnforcementMode.Enforce, Mac(n)));

        [Fact]
        public void Observe_RecordsNothing() => Assert.Empty(Try(EnforcementMode.Observe, Mac(99)));

        [Theory]
        [InlineData(EnforcementMode.Recommend, false, true)]
        [InlineData(EnforcementMode.Enforce, true, true)]   // väärennettävä havainto
        [InlineData(EnforcementMode.Enforce, false, false)] // reititintä ei ole
        public void OnlyRecommendation(EnforcementMode mode, bool spoofable, bool hasRouter)
        {
            _router.HasTargets = hasRouter;
            Assert.Equal(BlockState.Recommended, Assert.Single(Try(mode, Mac(99), spoofable)).State);
            Assert.Empty(_router.Blocked);
        }

        [Fact]
        public void Enforce_BlocksOnce()
        {
            Try(EnforcementMode.Enforce, Mac(99));
            Assert.Equal(BlockState.Blocked, Assert.Single(Try(EnforcementMode.Enforce, Mac(99))).State);
            Assert.Single(_router.Blocked);
        }

        [Fact]
        public async Task HourlyLimit_StopsFlood()
        {
            for (int i = 0; i < 300; i++) await Block(i);
            Assert.Equal(5, _router.Blocked.Count);
            Assert.Contains(_audit.GetRecent(500), e => e.Note == "limit");
            Assert.InRange(_audit.GetRecent(500).Count, 6, 65);
            _now = _now.AddMinutes(61);
            await Block(1000);
            Assert.Equal(6, _router.Blocked.Count);
        }

        [Fact]
        public async Task RejectedBlock_IsNotRecordedAsDone()
        {
            _router.Answer = new(0, 1, 0);
            await Block(1);
            Assert.Equal(BlockState.Failed, _audit.GetRecent().Single().State);
            Assert.False(await _audit.UndoAsync(_audit.GetRecent().Single().Id));
        }

        [Fact]
        public async Task MissingAnswer_CanStillBeUndone()
        {
            _router.Answer = new(0, 0, 1);
            await Block(1);
            _router.Answer = new(1, 0, 0);
            Assert.True(await _audit.UndoAsync(_audit.GetRecent().Single().Id));
        }

        [Fact]
        public async Task Block_ExpiresEvenAfterRestart_AndIsRetried()
        {
            await Block(1); await Block(2, minutes: 0);
            _now = _now.AddMinutes(61);
            var restarted = Open();
            _router.Answer = new(0, 1, 0);
            await restarted.ExpireAsync();
            Assert.Equal(2, restarted.GetRecent().Count(e => e.State == BlockState.Blocked)); // reititin ei vastannut
            _router.Answer = new(1, 0, 0);
            _now = _now.AddMinutes(6);
            await restarted.ExpireAsync();
            Assert.Equal(Mac(2), restarted.GetRecent().Single(e => e.State == BlockState.Blocked).MacAddress);
            Assert.Equal(BlockState.Undone, Open().GetRecent().Single(e => e.MacAddress == Mac(1)).State);
        }

        [Fact]
        public async Task UndoneByUser_IsNotBlockedAgainSoon()
        {
            await Block(1);
            Assert.True(await _audit.UndoAsync(_audit.GetRecent().Single().Id));
            _now = _now.AddHours(2);
            await Block(1);
            Assert.Single(_router.Blocked);
            Assert.Contains(_audit.GetRecent(), e => e.Note == "undone");
        }

        [Fact]
        public async Task ActiveBlock_IsNotPushedOutByRecommendations()
        {
            await Block(1, minutes: 0);
            for (int i = 0; i < 700; i++) { _now = _now.AddMinutes(2); _audit.Recommend(Mac(1000 + i), "testi", 2); }
            Assert.Equal(Mac(1), _audit.GetRecent().First().MacAddress);
            Assert.Equal(500, _audit.GetRecent(1000).Count);
        }

        [Theory]
        [InlineData(false, ThreatIndicator.ArpPoisoning, ThreatIndicator.RogueDhcp)]
        [InlineData(false, ThreatIndicator.ArpPoisoning, ThreatIndicator.ThreatIntelHit)]
        [InlineData(true,  ThreatIndicator.Beaconing, ThreatIndicator.ThreatIntelHit)]
        public void SpoofableEvidence_DoesNotCountTowardsBlocking(bool expected, ThreatIndicator a, ThreatIndicator b)
            => Assert.Equal(expected, ThreatWeights.IsSeriousWithoutSpoofable(new[] { a, b }));

        [Fact]
        public async Task RealClient_ReportsRouterAnswer()
        {
            int port = Ports.Free();
            int status = 200; var paths = new List<string>();
            using var server = new HttpListener();
            server.Prefixes.Add($"http://localhost:{port}/");
            server.Start();
            _ = Task.Run(async () =>
            {
                while (server.IsListening)
                {
                    HttpListenerContext c;
                    try { c = await server.GetContextAsync(); } catch { return; }
                    lock (paths) paths.Add(c.Request.Url.AbsolutePath);
                    c.Response.StatusCode = status;
                    byte[] body = Encoding.UTF8.GetBytes(c.Request.Url.AbsolutePath.EndsWith("/puuttuu") ? "{\"status\":\"failed\"}" : "{\"status\":\"ok\"}");
                    c.Response.OutputStream.Write(body, 0, body.Length);
                    c.Response.Close();
                }
            });
            string url = $"http://localhost:{port}";
            async Task<RouterResult> Send(WifiConfig cfg) { using var r = new RouterContainment(cfg); return await ((IRouterBlocker)r).BlockAsync(Mac(1), "x"); }

            Assert.Equal(new RouterResult(2, 0, 0), await Send(new WifiConfig { UnifiControllerUrl = url, OPNsenseUrl = url }));
            lock (paths) Assert.Contains("/api/firewall/alias_util/add/wifi_blacklist", paths);
            Assert.Equal(new RouterResult(0, 1, 0), await Send(new WifiConfig { OPNsenseUrl = url, OPNsenseMacAlias = "puuttuu" }));
            status = 401;
            Assert.Equal(new RouterResult(0, 1, 0), await Send(new WifiConfig { UnifiControllerUrl = url }));
        }
    }

    internal static class Ports
    {
        public static int Free()
        {
            var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            int port = ((IPEndPoint)l.LocalEndpoint).Port;
            l.Stop();
            return port;
        }
    }

    public class DashboardSecurityTests : IDisposable
    {
        private const string Token = "salainen-tunnus";
        private readonly string _dir = Directory.CreateTempSubdirectory("wifiweb_").FullName;
        private readonly WebDashboard _web;
        private readonly HttpClient _http;
        private readonly string _root;

        public DashboardSecurityTests()
        {
            var cfg = new WifiConfig
            {
                SaveDirectory = _dir, WebDashboardPort = Ports.Free(), DashboardToken = Token, EnablePrometheusExport = true
            };
            File.WriteAllText(Path.Combine(_dir, "wifi_config.json"),
                JsonSerializer.Serialize(new { SaveDirectory = _dir, cfg.WebDashboardPort }));
            _web = new WebDashboard(cfg, () => new DashboardData());
            _web.Start();
            _root = $"http://localhost:{cfg.WebDashboardPort}";
            _http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseProxy = false, UseCookies = false });
        }

        public void Dispose()
        {
            _web.Dispose(); _http.Dispose();
            try { Directory.Delete(_dir, true); } catch { }
        }

        private Task<HttpResponseMessage> Get(string path, string token = null) => Send(HttpMethod.Get, path, token);
        private Task<HttpResponseMessage> Send(HttpMethod method, string path, string token, string body = null)
        {
            var req = new HttpRequestMessage(method, _root + path);
            if (token != null) req.Headers.Add("Authorization", "Bearer " + token);
            if (body != null) req.Content = new StringContent(body, Encoding.UTF8, "application/json");
            return _http.SendAsync(req);
        }

        [Theory]
        [InlineData("/")]
        [InlineData("/metrics")]
        [InlineData("/api/data")]
        [InlineData("/api/config")]
        [InlineData("/wifi_report.js")]
        public async Task EveryPage_NeedsToken(string path)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await Get(path)).StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, (await Get(path, "wrong")).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await Get(path, Token)).StatusCode);
        }

        [Fact]
        public async Task LaunchUrl_SignsBrowserIn()
        {
            var first = await _http.GetAsync(_web.LaunchUrl);
            Assert.Equal(HttpStatusCode.Redirect, first.StatusCode);
            string cookie = first.Headers.GetValues("Set-Cookie").Single();
            Assert.Contains("HttpOnly", cookie);
            Assert.DoesNotContain(Token, cookie);
            var req = new HttpRequestMessage(HttpMethod.Get, _root + "/");
            req.Headers.Add("Cookie", cookie.Split(';')[0]);
            Assert.Equal(HttpStatusCode.OK, (await _http.SendAsync(req)).StatusCode);
        }

        [Fact]
        public async Task Page_CannotBeFramed()
        {
            foreach (string path in new[] { "/", "/api/data" })
            {
                var r = await Get(path, Token);
                Assert.Equal("DENY", r.Headers.GetValues("X-Frame-Options").Single());
                Assert.Contains("frame-ancestors 'none'", r.Headers.GetValues("Content-Security-Policy").Single());
            }
        }

        [Theory]
        [InlineData("/api/config")]
        [InlineData("/api/trust")]
        [InlineData("/api/scan")]
        [InlineData("/api/history/resolve")]
        public async Task LargeRequest_IsRejected(string path)
            => Assert.Equal(HttpStatusCode.RequestEntityTooLarge,
                (await Send(HttpMethod.Post, path, Token, "{\"x\":\"" + new string('a', 70_000) + "\"}")).StatusCode);

        [Theory]
        [InlineData("127.0.0.1", "localhost:8765", true)]
        [InlineData("::1", "[::1]:8765", true)]
        [InlineData("127.0.0.1", "127.0.0.1", true)]
        [InlineData("192.168.1.50", "localhost:8765", false)]
        [InlineData("127.0.0.1", "evil.example:8765", false)]
        [InlineData("127.0.0.1", "localhost.evil.example", false)]
        public void OnlyThisComputer_IsAllowed(string from, string host, bool expected)
            => Assert.Equal(expected, WebDashboard.IsLocal(IPAddress.Parse(from), host));

        [Theory]
        [InlineData("uusi.example", "")]
        [InlineData("SMTP.example", "salasana")]
        public async Task ChangingSmtpServer_ClearsPassword(string host, string expected)
        {
            File.WriteAllText(Path.Combine(_dir, "wifi_config.json"),
                JsonSerializer.Serialize(new { SaveDirectory = _dir, SmtpHost = "smtp.example", SmtpPassword = "salasana" }));
            WifiConfig applied = null;
            _web.OnConfigChanged = c => applied = c;
            var r = await Send(HttpMethod.Post, "/api/config", Token, JsonSerializer.Serialize(new { SmtpHost = host }));
            Assert.Equal(HttpStatusCode.OK, r.StatusCode);
            Assert.Equal(expected, applied.SmtpPassword);
            Assert.Equal(expected == "", (await r.Content.ReadAsStringAsync()).Contains("warnings"));
        }

        [Fact]
        public void ReloadedConfigWithoutToken_KeepsLogin()
        {
            _web.ApplyConfig(new WifiConfig());
            Assert.EndsWith(Token, _web.LaunchUrl);
        }
    }

    public class ConfigSecurityTests : IDisposable
    {
        private readonly string _file = Path.Combine(Path.GetTempPath(), "cfg_" + Guid.NewGuid().ToString("N") + ".json");
        public void Dispose() { try { File.Delete(_file); } catch { } }

        [Theory]
        [InlineData("{}")]
        [InlineData("{\n  // kommentti\n  \"MinScanIntervalSeconds\": 17\n}")]
        [InlineData("{ \"DashboardToken\": \"\", \"MinScanIntervalSeconds\": 17 }")]
        [InlineData("{ \"MinScanIntervalSeconds\": 17, \"dashboardtoken\": null }")]
        public void SetInFile_KeepsRestOfFile(string json)
        {
            File.WriteAllText(_file, json);
            // "dpapi:"-alkuinen arvo kirjoitetaan sellaisenaan, joten testi toimii myös ilman DPAPI:a
            SecretProtector.SetInFile(_file, "DashboardToken", "dpapi:QUJD", SecretScope.CurrentUser);
            string text = File.ReadAllText(_file);
            Assert.Equal(json.Contains("kommentti"), text.Contains("// kommentti"));
            var cfg = JsonSerializer.Deserialize<WifiConfig>(text, new JsonSerializerOptions
                { PropertyNameCaseInsensitive = true, AllowTrailingCommas = true, ReadCommentHandling = JsonCommentHandling.Skip });
            Assert.Equal("dpapi:QUJD", cfg.DashboardToken);
            if (json.Length > 2) Assert.Equal(17, cfg.MinScanIntervalSeconds);
        }

        [Fact]
        public void MissingToken_IsCreatedAndSaved()
        {
            var cfg = new WifiConfig { DashboardToken = "oma" };
            WifiConfigLoader.EnsureDashboardToken(cfg, path: _file);
            Assert.Equal("oma", cfg.DashboardToken);

            File.WriteAllText(_file, "{ }");
            cfg = new WifiConfig();
            WifiConfigLoader.EnsureDashboardToken(cfg, path: _file);
            Assert.Equal(64, cfg.DashboardToken.Length);
            if (!OperatingSystem.IsWindows()) return; // DPAPI
            Assert.DoesNotContain(cfg.DashboardToken, File.ReadAllText(_file));
            Assert.True(WifiConfigLoader.TryLoad(_file, out var loaded, out _));
            Assert.Equal(cfg.DashboardToken, loaded.DashboardToken);
        }

        [Fact]
        public void ConfigFile_IsPrivate()
        {
            if (!OperatingSystem.IsWindows()) return;
            File.WriteAllText(_file, "{ }");
            Assert.True(WifiConfigLoader.TryLoad(_file, out var cfg, out _));
            Check();
            WifiConfigLoader.Save(cfg, _file); // oikeudet säilyvät, vaikka tiedosto korvataan uudella
            Check();
            Assert.True(WifiConfigLoader.TryLoad(_file, out _, out _));

            void Check()
            {
                var acl = new FileInfo(_file).GetAccessControl();
                Assert.True(acl.AreAccessRulesProtected);
                var who = acl.GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier))
                    .Cast<System.Security.AccessControl.AuthorizationRule>().Select(r => r.IdentityReference.Value).ToList();
                Assert.Contains("S-1-5-18", who);
                Assert.DoesNotContain("S-1-5-32-545", who); // tavalliset käyttäjät
                Assert.DoesNotContain("S-1-1-0", who);      // kaikki
                Assert.DoesNotContain("S-1-5-11", who);     // kirjautuneet käyttäjät
            }
        }

        [Fact]
        public void SystemTools_ExistInWindows()
        {
            if (!OperatingSystem.IsWindows()) return;
            foreach (string tool in new[] { "arp", "netsh", "ipconfig", "wevtutil" })
                Assert.True(File.Exists(SystemTools.PathOf(tool)), tool);
        }

        [Fact]
        public void UnencryptedRouterAddress_IsWarnedAbout()
        {
            Assert.Contains(L.T("warn_router_http"), WifiConfigLoader.Validate(new WifiConfig { UnifiControllerUrl = "http://192.168.1.1" }));
            Assert.DoesNotContain(L.T("warn_router_http"), WifiConfigLoader.Validate(new WifiConfig { UnifiControllerUrl = "https://192.168.1.1" }));
        }
    }

    public class BeaconingTests
    {
        private static int Alerts(IEnumerable<double> seconds)
        {
            var d = new BeaconingDetector();
            int alerts = 0;
            d.BeaconingDetected += _ => alerts++;
            var start = new DateTime(2026, 1, 1, 12, 0, 0);
            foreach (double s in seconds) d.RecordQuery("02:00:00:00:00:01", "palvelu.example", start.AddSeconds(s));
            return alerts;
        }

        [Fact]
        public void PageLoad_IsNotBeaconing() => Assert.Equal(0, Alerts(Enumerable.Range(0, 40).Select(i => i * 0.05)));

        [Fact]
        public void ContinuousTraffic_IsNotBeaconing() => Assert.Equal(0, Alerts(Enumerable.Range(0, 600).Select(i => i * 2.0)));

        [Theory]
        [InlineData(15)]
        [InlineData(60)]
        [InlineData(120)]
        public void RegularContact_IsReported(int interval)
            => Assert.Equal(1, Alerts(Enumerable.Range(0, 9).Select(i => i * (double)interval)));

        /// <summary>DNS-haku ja heti perään TLS-yhteys ovat yksi yhteydenotto.</summary>
        [Fact]
        public void RegularContact_WithSeveralLookups_IsReported()
            => Assert.Equal(1, Alerts(Enumerable.Range(0, 9).SelectMany(i => new[] { i * 60.0, i * 60 + 0.1, i * 60 + 0.4 })));
    }

    public class ArpConflictTests
    {
        private const string Ip = "192.168.1.100", Gateway = "192.168.1.1";
        private const string Wifi = "02:00:00:00:00:01", Wired = "02:00:00:00:00:02";
        private readonly ArpPoisoningDetector _detector = new() { AlertCooldown = TimeSpan.Zero };
        private readonly List<ArpPoisoningAlert> _alerts = new();

        public ArpConflictTests()
        {
            _detector.SetGateway(Gateway, "");
            _detector.ArpPoisoningDetected += _alerts.Add;
        }

        private void Packet(string mac, string ip = Ip) => _detector.RecordArpPacket(mac, ip, "192.168.1.50", false);
        private void Cache(string mac, string ip = Ip)  => _detector.RecordCache(new() { (ip, mac) });

        /// <summary>Televisio vaihtaa Wi-Fistä kaapeliin, ja Windows muistaa vanhan osoitteen vielä hetken.</summary>
        [Fact]
        public void OneChange_WithOutdatedWindowsCache_IsNotConflict()
        {
            Cache(Wifi); Packet(Wifi);
            Packet(Wired);
            Cache(Wifi); Cache(Wifi);
            Packet(Wired);
            Cache(Wired);
            Assert.Empty(_alerts);
        }

        [Fact]
        public void TwoDevicesTakingTurns_IsConflict()
        {
            Packet(Wifi); Packet(Wired); Packet(Wifi);
            Assert.False(Assert.Single(_alerts).IsGatewaySpoofing);
        }

        [Fact]
        public void CacheChangingBackAndForth_IsConflict()
        {
            Cache(Wifi); Cache(Wired); Cache(Wifi);
            Assert.Single(_alerts);
        }

        [Fact]
        public void ForgedGateway_IsReportedAsLongAsItStaysInCache()
        {
            Cache(Wifi, Gateway); Cache(Wired, Gateway); Cache(Wired, Gateway);
            Assert.Equal(2, _alerts.Count);
            Assert.True(_alerts.TrueForAll(a => a.IsGatewaySpoofing));
        }
    }

    public class DeviceLimitTests : IDisposable
    {
        private readonly string _dir = Directory.CreateTempSubdirectory("wifidev_").FullName;
        public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }

        [Fact]
        public void TwoDevicesWithSameAddress_IsWarningNotAttack()
        {
            using var engine = new WifiAnalyzerEngine(new WifiConfig { SaveDirectory = _dir, EnableLongTermExport = false });
            var sensor = new FakeSensor();
            var mgr = new SensorManager(); mgr.Add(sensor);
            engine.AttachSensorEvents(mgr);
            foreach (string mac in new[] { "AC:F1:08:00:00:01", "B4:B2:91:00:00:02", "AC:F1:08:00:00:01" })
                sensor.Arp(mac, "192.168.1.100");
            var alert = engine.GetAlerts().Single(a => a.Type == "AddressConflict");
            Assert.Equal(2, alert.Severity);
            Assert.Contains("B4:B2:91:00:00:02", alert.Message);
            Assert.False(engine.GetAlerts().Exists(a => a.Type == "ArpPoisoning"));
        }

        [Fact]
        public void ForgedAddresses_DoNotFillDatabaseOrHistory()
        {
            using var engine = new WifiAnalyzerEngine(new WifiConfig { SaveDirectory = _dir, EnableLongTermExport = false });
            var sensor = new FakeSensor();
            var mgr = new SensorManager(); mgr.Add(sensor);
            engine.AttachSensorEvents(mgr);
            sensor.Arp("02:AA:00:00:00:01", "192.168.1.9");
            engine.TrustDevice("02:AA:00:00:00:01", true);
            for (int i = 0; i < WifiDatabase.MaxDevices + 300; i++)
                sensor.Arp($"02:BB:00:00:{i / 256:X2}:{i % 256:X2}", "10.0.0.1");

            var devices = engine.GetBaselineDevices();
            Assert.InRange(devices.Count, WifiDatabase.MaxDevices - 200, WifiDatabase.MaxDevices);
            Assert.Contains(devices, d => d.MacAddress == "02:AA:00:00:00:01");
            Assert.InRange(engine.GetAlerts().Count(a => a.Type == "NewDevice"), 25, 30);
            Assert.Single(engine.GetAlerts().Where(a => a.Type == "DeviceFlood"));
        }
    }
}
