#nullable disable
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using WifiAnalyzerPro;
using Xunit;

namespace WifiAnalyzerPro.Tests
{
    public class NetworkChangeTests
    {
        private const string Gw = "192.168.1.1", Home = "02:00:00:00:00:01", Other = "02:00:00:00:00:99";
        private NetworkId _now = new(Gw, "wlan", "Koti");
        private readonly NetworkTracker _network;
        private readonly ArpPoisoningDetector _arp = new() { AlertCooldown = TimeSpan.Zero };
        private readonly List<ArpPoisoningAlert> _alerts = new();

        public NetworkChangeTests()
        {
            _network = new NetworkTracker(() => _now);
            _network.Changed += n => _arp.Reset(n.Gateway);
            _arp.NetworkChanged = _network.Check;
            _arp.ArpPoisoningDetected += _alerts.Add;
            _network.Check();
        }

        private void Router(string mac, string ip = Gw) => _arp.RecordArpPacket(mac, ip, "192.168.1.5", false);

        [Fact]
        public void OtherNetwork_WithSameRouterAddress_IsNotAttack()
        {
            Router(Home);
            _now = new(Gw, "wlan", "Kirjasto");
            Router(Other); Router(Other);
            Assert.Empty(_alerts);
            Assert.Equal(Other, _arp.GatewayMac);
            Router(Home); // uudessakin verkossa väärennös huomataan
            Assert.Single(_alerts);
        }

        [Fact]
        public void SameNetworkName_WithOtherRouter_IsStillAttack()
        {
            Router(Home); Router(Other);
            Assert.True(Assert.Single(_alerts).IsGatewaySpoofing);
        }

        [Fact]
        public void ReconnectingToSameWifi_KeepsKnownRouter()
        {
            Router(Home);
            _now = new("", "", ""); Assert.False(_network.Check());
            _now = new(Gw, "wlan", "Koti"); Assert.False(_network.Check());
            Router(Other);
            Assert.Single(_alerts);
        }

        [Fact]
        public void CableMovedToOtherNetwork_IsNewNetwork()
        {
            _now = new(Gw, "eth", ""); Assert.True(_network.Check());
            Assert.False(_network.Check());
            _now = new("", "", ""); _network.Check();
            _now = new(Gw, "eth", ""); Assert.True(_network.Check());
        }

        [Fact]
        public void IsChanging_UntilNewNetworkIsKnown()
        {
            Assert.False(_network.IsChanging());
            _now = new("", "", "");               Assert.True(_network.IsChanging());
            _now = new("10.0.0.1", "wlan", "Uusi"); Assert.True(_network.IsChanging());
            _network.Check();
            Assert.False(_network.IsChanging());
        }
    }

    public class SlowBeaconingTests
    {
        private static int Alerts(string domain, params double[] seconds)
        {
            var d = new BeaconingDetector { IsKnownService = x => x == "tunnettu.example" };
            int alerts = 0;
            d.BeaconingDetected += _ => alerts++;
            var t = new DateTime(2026, 1, 1);
            foreach (double s in seconds) { t = t.AddSeconds(s); d.RecordQuery("02:00:00:00:00:01", domain, t); }
            return alerts;
        }

        [Theory]
        [InlineData(300)]
        [InlineData(600)]
        [InlineData(900)]
        [InlineData(1800)]
        public void SlowRegularContact_IsReported(int interval)
        {
            var times = Enumerable.Repeat((double)interval, 9).ToArray();
            Assert.Equal(1, Math.Min(1, Alerts("outo.example", times)));
            Assert.Equal(0, Alerts("www.tunnettu.example", times)); // esim. Windowsin omat haut
        }

        [Fact]
        public void KnownService_IsStillReportedWhenFrequent()
            => Assert.Equal(1, Alerts("tunnettu.example", Enumerable.Repeat(60.0, 9).ToArray()));

        [Fact]
        public void RandomVisitsDuringDay_AreNotReported()
        {
            var r = new Random(3);
            Assert.Equal(0, Alerts("lehti.example", Enumerable.Range(0, 200).Select(_ => 30 + r.NextDouble() * 2400).ToArray()));
        }
    }

    /// <summary>Monitor-tilan kortit alusta loppuun: 802.11-kehys sisään, hälytys tai havainto ulos.</summary>
    public class MonitorFrameTests : IDisposable
    {
        private readonly string _dir = Directory.CreateTempSubdirectory("wifimon_").FullName;
        private readonly WifiAnalyzerEngine _engine;
        private readonly PassiveChannelScanner _scanner = new() { LinkType = 127 };

        public MonitorFrameTests()
        {
            _engine = new WifiAnalyzerEngine(new WifiConfig { SaveDirectory = _dir, EnableLongTermExport = false });
            _engine.AttachPassiveScannerEvents(_scanner);
        }
        public void Dispose() { _engine.Dispose(); try { Directory.Delete(_dir, true); } catch { } }

        private static byte[] Mac(string m) => m.Split(':').Select(x => Convert.ToByte(x, 16)).ToArray();
        private static string Ap(int n) => $"02:AA:00:00:00:{n:X2}";
        private const string Client = "02:CC:00:00:00:01", Broadcast = "FF:FF:FF:FF:FF:FF";

        // Kaksi bittikarttaa, kuten monilla ajureilla: kentät alkavat vasta niiden jälkeen
        private static readonly byte[] Radiotap = { 0, 0, 14, 0, 0x20, 0, 0, 0x80, 0, 0, 0, 0, 0xCE, 0 };

        private void Frame(byte fc0, byte fc1, string a1, string a2, string a3, params byte[] body)
            => _scanner.ProcessPacket(Radiotap.Concat(new byte[] { fc0, fc1, 0, 0 }).Concat(Mac(a1)).Concat(Mac(a2)).Concat(Mac(a3))
                .Concat(new byte[] { 0, 0 }).Concat(body).ToArray(), DateTime.Now);

        private static readonly byte[] Eapol = { 0xAA, 0xAA, 3, 0, 0, 0, 0x88, 0x8E, 2, 3, 0, 0 };

        [Fact]
        public void HandshakesStartedByAccessPoints_AreCountedForClient()
        {
            // hcxdumptool saa PMKID:n tukiaseman ensimmäisestä viestistä eikä itse vastaa siihen
            for (int i = 1; i <= 5; i++) Frame(0x08, 0x02, Client, Ap(i), Ap(i), Eapol);
            Assert.Equal(Client, _engine.GetEapolSummary().Single().ClientMac);
            Assert.True(_engine.GetEapolSummary().Single().Suspicious);
            _engine.RunPeriodicSideEffects(new List<AnalyzedAccessPoint>());
            Assert.Contains(_engine.GetAlerts(), a => a.Type == "EapolAttack");
        }

        [Fact]
        public void NormalHandshake_IsNotSuspicious()
        {
            for (int i = 0; i < 4; i++)
            {
                Frame(0x08, 0x02, Client, Ap(1), Ap(1), Eapol);
                Frame(0x08, 0x01, Ap(1), Client, Ap(1), Eapol);
            }
            Assert.Empty(_engine.GetEapolSummary());
        }

        [Fact]
        public void DeauthFlood_IsReported()
        {
            for (int i = 0; i < 40; i++) Frame(0xC0, 0, Broadcast, Ap(1), Ap(1), 7, 0);
            _engine.Update();
            Assert.Contains(_engine.GetAlerts(), a => a.Type == "DeauthBroadcast");
            Assert.NotEmpty(_engine.GetRecentDeauths());
        }

        [Fact]
        public void ProbeForDecoyNetwork_IsShownInHoneypot()
        {
            byte[] name = Encoding.ASCII.GetBytes("Free_Public_WiFi");
            Frame(0x40, 0, Broadcast, Client, Broadcast, new byte[] { 0, (byte)name.Length }.Concat(name).ToArray());
            Assert.Equal(Client, _engine.GetHoneypotEvents().Single().SourceMac);
        }

        [Fact]
        public void Beacon_SignalIsReadAfterSeveralBitmaps()
        {
            PassiveBeaconInfo seen = null;
            _scanner.BeaconReceived += b => seen = b;
            Frame(0x80, 0, Broadcast, Ap(1), Ap(1), 0, 0, 0, 0, 0, 0, 0, 0, 100, 0, 1, 0, 0, 1, 65, 3, 1, 6);
            Assert.Equal("A", seen.Ssid);
            Assert.Equal(-50, seen.Rssi);
        }

        [Fact]
        public void ClientDnsInOpenNetwork_IsAttributedToClient()
        {
            var seen = new List<string>();
            _scanner.DnsQueryDetected += (host, mac, bssid) => seen.Add($"{host} {mac} {bssid}");
            Frame(0x80, 0, Broadcast, Ap(1), Ap(1), 0, 0, 0, 0, 0, 0, 0, 0, 100, 0, 1, 0, 0, 1, 65, 3, 1, 6);
            var dns = new List<byte> { 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 4, (byte)'t', (byte)'e', (byte)'s', (byte)'t', 2, (byte)'f', (byte)'i', 0, 0, 1, 0, 1 };
            int len = 28 + dns.Count;
            var ip = new List<byte> { 0xAA, 0xAA, 3, 0, 0, 0, 8, 0, 0x45, 0, 0, (byte)len, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 5, 10, 0, 0, 1,
                                      0xC0, 0, 0, 53, 0, (byte)(len - 20), 0, 0 };
            Frame(0x08, 0x01, Ap(1), Client, "02:EE:00:00:00:01", ip.Concat(dns).ToArray()); // kohde on reititin, ei tukiasema
            Assert.Equal($"test.fi {Client} {Ap(1)}", Assert.Single(seen));
        }
    }

    [CollectionDefinition("Monitor", DisableParallelization = true)]
    public class MonitorCollection { }

    [Collection("Monitor")]
    public class MonitorModeTests : IDisposable
    {
        private readonly Func<string[], string> _original = WlanHelper.Run;
        private readonly List<string> _commands = new();
        private readonly List<FakeDevice> _opened = new();
        private string _modes = "managed, monitor";
        private string _error;
        private int _ownChannel = 6;

        public MonitorModeTests() => WlanHelper.Run = a =>
        {
            _commands.Add(string.Join(" ", a));
            return a[1] == "modes" ? _modes : "Success";
        };
        public void Dispose() => WlanHelper.Run = _original;

        private CaptureService Start(WifiConfig cfg = null)
        {
            cfg ??= new WifiConfig();
            cfg.EnableMonitorMode = true;
            var c = new CaptureService(new EngineServices { Config = cfg }, null, _ => { }, CancellationToken.None,
                () => { var (d, f) = FakeDevice.Create(); f.MonitorError = _error; _opened.Add(f); return d; }, _ => 0)
                { ReadOwnChannel = () => _ownChannel };
            c.Start();
            return c;
        }

        [Fact]
        public void SupportedAdapter_ListensToOwnChannel_AndIsRestored()
        {
            var c = Start();
            Assert.Equal(127, c.CaptureLinkType);
            Assert.Equal("", c.MonitorProblem);
            Assert.Contains("aaaa-1 channel 6", _commands);
            _ownChannel = 36; c.CheckHealth(); c.CheckHealth();
            Assert.Equal(1, _commands.Count(x => x == "aaaa-1 freq 36"));
            _ownChannel = 0; c.CheckHealth(); // yhteys katkesi: jäädään viimeksi tunnetulle kanavalle
            Assert.Equal("aaaa-1 freq 36", _commands.Last());
            c.Stop();
            Assert.Equal("aaaa-1 mode managed", _commands.Last());
        }

        [Fact]
        public void ChannelFromSettings_IsUsed()
        {
            using var _ = new Stopper(Start(new WifiConfig { MonitorChannel = 11 }));
            Assert.Contains("aaaa-1 channel 11", _commands);
        }

        [Fact]
        public void UnsupportedAdapter_FallsBackAndTellsWhy()
        {
            _modes = "managed";
            var c = Start();
            Assert.Equal(1, c.CaptureLinkType);
            Assert.True(c.IsCapturing);
            Assert.Contains("testikortti", c.MonitorProblem);
            c.Stop();
            Assert.DoesNotContain("aaaa-1 mode managed", _commands); // tilaa ei muutettu
        }

        [Fact]
        public void FailedStart_FallsBackAndTellsWhy()
        {
            _modes = null; _error = "ajuri ei suostu";
            var c = Start();
            Assert.Equal(1, c.CaptureLinkType);
            Assert.True(c.IsCapturing);
            Assert.Contains("ajuri ei suostu", c.MonitorProblem);
            c.Stop();
        }

        private sealed class Stopper : IDisposable
        {
            private readonly CaptureService _c;
            public Stopper(CaptureService c) => _c = c;
            public void Dispose() => _c.Stop();
        }

        [Theory]
        [InlineData("WLAN", "RZ616 Wi-Fi 6E 160MHz", true)]
        [InlineData("Wi-Fi 2", "Realtek 8812AU", true)]
        [InlineData("WLAN-QoS Packet Scheduler-0000", "RZ616 Wi-Fi 6E 160MHz-QoS Packet Scheduler-0000", false)]
        [InlineData("Lähiverkkoyhteys* 1", "Microsoft Wi-Fi Direct Virtual Adapter", false)]
        public void FiltersAndVirtualAdapters_AreNotListed(string name, string description, bool expected)
            => Assert.Equal(expected, NetworkInfo.IsRealAdapter(name, description));

        [Theory]
        [InlineData("managed, monitor", true)]
        [InlineData("managed, master", false)]
        [InlineData("Error: makeOIDRequest", null)]
        [InlineData("jotain muuta", null)]
        [InlineData(null, null)]
        public void MonitorSupport_IsUnknownUnlessToolSaysSo(string output, object expected)
        {
            _modes = output;
            Assert.Equal(expected, (object)WlanHelper.SupportsMonitor("{AAAA-1}"));
        }

        [Fact]
        public void AdapterChoice()
        {
            var online = new CaptureService.WlanAdapter("1", "Wi-Fi", "Intel AX200", true, true);
            var usb    = new CaptureService.WlanAdapter("2", "Wi-Fi 2", "Realtek 8812AU USB", true, false);
            CaptureService.WlanAdapter First(bool monitor, string wanted) => CaptureService.Order(new[] { online, usb }, monitor, wanted)[0];
            Assert.Equal(online, First(false, ""));
            Assert.Equal(usb, First(true, ""));
            Assert.Equal(online, First(true, "Wi-Fi"));
            Assert.Equal(usb, First(true, "8812"));
        }
    }

    public class RouterFieldTests
    {
        private const string Mac = "02:00:00:00:00:05";

        /// <summary>UniFi OS -laite tai vanha ohjain, siinä määrin kuin ohjelma niitä käyttää.</summary>
        private static (HttpListener Server, string Url, List<string> Requests) Unifi(bool os, string answer = "{\"meta\":{\"rc\":\"ok\"}}")
        {
            int port = Ports.Free();
            var server = new HttpListener();
            server.Prefixes.Add($"http://localhost:{port}/");
            server.Start();
            var requests = new List<string>();
            _ = Task.Run(async () =>
            {
                while (server.IsListening)
                {
                    HttpListenerContext c;
                    try { c = await server.GetContextAsync(); } catch { return; }
                    string body = new StreamReader(c.Request.InputStream).ReadToEnd();
                    string path = c.Request.Url.AbsolutePath;
                    lock (requests) requests.Add($"{c.Request.HttpMethod} {path} {body}");
                    string text = "{}";
                    if (path == "/") { if (!os) { c.Response.StatusCode = 302; c.Response.Headers["Location"] = "/manage"; } }
                    else if (path == (os ? "/api/auth/login" : "/api/login"))
                    {
                        if (!body.Contains("oikea")) c.Response.StatusCode = 401;
                        else { c.Response.Headers["Set-Cookie"] = "TOKEN=abc; Path=/"; if (os) c.Response.Headers["X-CSRF-Token"] = "csrf-1"; }
                    }
                    else if (path == (os ? "/proxy/network" : "") + "/api/s/default/cmd/stamgr")
                    {
                        bool allowed = (c.Request.Headers["Cookie"] ?? "").Contains("TOKEN=abc") && (!os || c.Request.Headers["X-CSRF-Token"] == "csrf-1");
                        if (allowed) text = answer; else c.Response.StatusCode = 403;
                    }
                    else if (!path.EndsWith("/logout")) c.Response.StatusCode = 404;
                    byte[] bytes = Encoding.UTF8.GetBytes(text);
                    c.Response.OutputStream.Write(bytes, 0, bytes.Length);
                    c.Response.Close();
                }
            });
            return (server, $"http://localhost:{port}", requests);
        }

        private static WifiConfig Config(string url, string password = "oikea")
            => new() { UnifiControllerUrl = url, UnifiUsername = "wifi", UnifiPassword = password };

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public async Task Unifi_BlockAndUnblock(bool os)
        {
            var (server, url, requests) = Unifi(os);
            using (server)
            using (var router = new RouterContainment(Config(url)))
            {
                Assert.True(Diagnostics.RunTest(router, Mac, TimeSpan.Zero, _ => { }));
                Assert.Contains(requests, r => r.Contains("\"block-sta\"") && r.Contains(Mac.ToLowerInvariant()));
                Assert.Contains(requests, r => r.Contains("unblock-sta"));
                Assert.True((await router.CheckAsync()).Single().Ok);
            }
        }

        [Fact]
        public async Task Unifi_ErrorsAreNotReportedAsSuccess()
        {
            var (server, url, _) = Unifi(true, "{\"meta\":{\"rc\":\"error\",\"msg\":\"api.err.UnknownStation\"}}");
            using (server)
            {
                using var router = new RouterContainment(Config(url));
                Assert.Equal(new RouterResult(0, 1, 0), await ((IRouterBlocker)router).BlockAsync(Mac, "x"));
                using var wrong = new RouterContainment(Config(url, "väärä"));
                Assert.False((await wrong.CheckAsync()).Single().Ok);
            }
        }

        [Fact]
        public void TestBlock_RetriesUntilReleased()
        {
            var router = new FlakyRouter { FailuresLeft = 2 };
            Assert.True(Diagnostics.RunTest(router, Mac, TimeSpan.Zero, _ => { }));
            Assert.Equal(3, router.Unblocks);
            Assert.False(Diagnostics.RunTest(new FlakyRouter { FailuresLeft = 9 }, Mac, TimeSpan.Zero, _ => { }));
        }

        private sealed class FlakyRouter : IRouterBlocker
        {
            public int FailuresLeft, Unblocks;
            public bool HasTargets => true;
            public Task<RouterResult> BlockAsync(string mac, string reason) => Task.FromResult(new RouterResult(1, 0, 0));
            public Task<RouterResult> UnblockAsync(string mac)
            {
                Unblocks++;
                return Task.FromResult(FailuresLeft-- > 0 ? new RouterResult(0, 1, 0) : new RouterResult(1, 0, 0));
            }
        }

        [Theory]
        [InlineData("02-00-00-00-00-05", true, true)]
        [InlineData("02:00:00:00:00:05", false, false)] // reititintä ei ole
        [InlineData("02:00:00:00:00:01", true, false)]  // reititin itse
        [InlineData("02:00:00:00:00:02", true, false)]  // oma kone
        [InlineData("laite", true, false)]
        [InlineData("", true, false)]
        public void TestBlock_RefusesUnsafeTargets(string mac, bool hasRouter, bool allowed)
            => Assert.Equal(allowed, Diagnostics.WhyNotTestable(mac, hasRouter, "02:00:00:00:00:01", new[] { "02:00:00:00:00:02" }) == null);
    }
}
