#nullable disable
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using WifiAnalyzerPro;
using Xunit;

namespace WifiAnalyzerPro.Tests
{
    public class IpReputationTests
    {
        private const string Own = "AA:BB:CC:00:00:01";

        /// <summary>Vastaa verkon sijaan ja kirjaa, mitä olisi lähetetty.</summary>
        private sealed class FakeNet : HttpMessageHandler
        {
            public readonly ConcurrentQueue<HttpRequestMessage> Sent = new();
            public Func<string, (HttpStatusCode, string)> Reply = _ => (HttpStatusCode.OK, "{}");
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct)
            {
                Sent.Enqueue(req);
                var (code, body) = Reply(req.RequestUri.ToString());
                return Task.FromResult(new HttpResponseMessage(code) { Content = new StringContent(body) });
            }
            public string[] Hosts => Sent.Select(r => r.RequestUri.Host).OrderBy(h => h).ToArray();
        }

        private static WifiConfig Config(bool ip = true, string abuse = "", string vt = "", string info = "", string otx = "")
            => new() { EnableThreatIntel = true, EnableIpReputation = ip, AbuseIpDbApiKey = abuse,
                       VirusTotalApiKey = vt, IpInfoApiKey = info, OtxApiKey = otx, EnableTraceroute = false };

        /// <summary>Kiinteä odotus kaatui satunnaisesti hitaalla testikoneella.</summary>
        private static void WaitUntilDone(ThreatIntelClient ti)
            => Assert.True(SpinWait.SpinUntil(() => ti.IsIdle, TimeSpan.FromSeconds(30)), "haku ei valmistunut");

        private static List<ThreatIntelResult> Run(WifiConfig cfg, FakeNet net, params string[] ips)
        {
            var hits = new List<ThreatIntelResult>();
            using var ti = new ThreatIntelClient(cfg, net);
            foreach (var ip in ips) ti.EnqueueIpLookup(ip, r => { lock (hits) hits.Add(r); });
            WaitUntilDone(ti);
            return hits;
        }

        [Theory]
        [InlineData("8.8.8.8", true)]
        [InlineData("2606:4700:4700::1111", true)]
        [InlineData("192.168.1.1", false)]
        [InlineData("10.0.0.5", false)]
        [InlineData("172.20.1.1", false)]
        [InlineData("172.32.1.1", true)]
        [InlineData("100.64.0.1", false)]
        [InlineData("100.128.0.1", true)]
        [InlineData("127.0.0.1", false)]
        [InlineData("169.254.1.1", false)]
        [InlineData("224.0.0.251", false)]
        [InlineData("255.255.255.255", false)]
        [InlineData("203.0.113.9", false)]
        [InlineData("fe80::1", false)]
        [InlineData("fd00::1", false)]
        [InlineData("ff02::1", false)]
        [InlineData("::1", false)]
        [InlineData("::ffff:192.168.1.1", false)]
        [InlineData("2001:db8::1", false)]
        [InlineData("example.com", false)]
        [InlineData(null, false)]
        public void IsPublicIp(string ip, bool expected) => Assert.Equal(expected, NetworkInfo.IsPublicIp(ip));

        private static byte[] Ipv4(byte protocol, byte[] transport)
        {
            var ip = new byte[20]; ip[0] = 0x45; ip[9] = protocol;
            ip[16] = 9; ip[17] = 9; ip[18] = 9; ip[19] = 9;
            return new byte[14].Concat(ip).Concat(transport).ToArray();
        }

        [Theory]
        [InlineData(0x02, true)]   // SYN
        [InlineData(0x12, false)]  // SYN+ACK: vastaus muualta
        [InlineData(0x10, false)]  // ACK
        [InlineData(0x04, false)]  // RST
        public void NewTcpConnection_IsRecognisedFromSyn(byte flags, bool expected)
        {
            var tcp = new byte[20]; tcp[13] = flags;
            Assert.Equal(expected, IpPacket.TryGetNewConnection(Ipv4(6, tcp), 14, Own, out var c));
            Assert.Equal(expected ? "9.9.9.9" : null, c?.RemoteIp);
        }

        [Fact]
        public void QuicIsRecognised_OtherUdpIsNot()
        {
            Assert.True(IpPacket.TryGetNewConnection(Ipv4(17, new byte[] { 200, 0, 1, 0xBB, 0, 8, 0, 0 }), 14, Own, out _));
            Assert.False(IpPacket.TryGetNewConnection(Ipv4(17, new byte[] { 200, 0, 0, 53, 0, 8, 0, 0 }), 14, Own, out _));
        }

        [Fact]
        public void TruncatedPacket_DoesNotThrow()
        {
            var full = Ipv4(6, new byte[20]);
            for (int n = 0; n < full.Length; n++)
                IpPacket.TryGetNewConnection(full.Take(n).ToArray(), 14, Own, out _);
        }

        [Fact]
        public void Watcher_ChecksOnlyOwnTrafficAndOncePerTenMinutes()
        {
            var now = new DateTime(2026, 1, 1);
            var w = new ConnectionWatcher(() => new[] { Own }, () => now);
            Assert.False(w.ShouldCheck("8.8.8.8", "11:22:33:44:55:66"));
            Assert.False(w.ShouldCheck("8.8.8.8", null));
            Assert.False(w.ShouldCheck("192.168.1.1", Own));
            Assert.True(w.ShouldCheck("8.8.8.8", Own.ToLowerInvariant()));
            Assert.False(w.ShouldCheck("8.8.8.8", Own));
            now = now.AddMinutes(11);
            Assert.True(w.ShouldCheck("8.8.8.8", Own));
        }

        [Fact]
        public void Watcher_NoticesChangedOwnMac()
        {
            var now = new DateTime(2026, 1, 1); string mac = Own;
            var w = new ConnectionWatcher(() => new[] { mac }, () => now);
            Assert.True(w.ShouldCheck("8.8.8.8", Own));
            mac = "AA:BB:CC:00:00:02"; now = now.AddMinutes(2);
            Assert.True(w.ShouldCheck("8.8.4.4", mac));
        }

        [Fact]
        public void Budget_MinuteDayAnd429()
        {
            var now = new DateTime(2026, 1, 1, 23, 50, 0);
            var b = new ServiceBudget(2, 3, () => now);
            Assert.True(b.TryTake()); Assert.True(b.TryTake()); Assert.False(b.TryTake());
            now = now.AddMinutes(1);
            Assert.True(b.TryTake()); Assert.False(b.TryTake());   // päiväraja
            now = now.AddMinutes(15);
            Assert.True(b.TryTake());                              // uusi vuorokausi
            b.Block(TimeSpan.FromMinutes(5));
            now = now.AddMinutes(4); Assert.False(b.TryTake());
            now = now.AddMinutes(2); Assert.True(b.TryTake());
        }

        [Fact]
        public void IsOffByDefault() => Assert.False(new WifiConfig().EnableIpReputation);

        [Fact]
        public void WhenOff_NothingIsSent()
        {
            var net = new FakeNet();
            Run(Config(ip: false, abuse: "k"), net, "8.8.8.8");
            Assert.Empty(net.Sent);
        }

        [Fact]
        public void WithoutScoringKey_NothingIsSent()
        {
            var net = new FakeNet();
            Run(Config(info: "k"), net, "8.8.8.8");
            Assert.Empty(net.Sent);
        }

        [Fact]
        public void PrivateAddress_IsNeverSent()
        {
            var net = new FakeNet();
            Run(Config(abuse: "k"), net, "192.168.1.5", "fd00::1", "100.64.0.1");
            Assert.Empty(net.Sent);
        }

        [Fact]
        public void CleanAddress_GoesOnlyToScoringService()
        {
            var net = new FakeNet { Reply = _ => (HttpStatusCode.OK, "{\"data\":{\"abuseConfidenceScore\":0}}") };
            Assert.Empty(Run(Config(abuse: "k", vt: "k", info: "k"), net, "8.8.8.8"));
            Assert.Equal(new[] { "api.abuseipdb.com" }, net.Hosts);
        }

        [Fact]
        public void BadAddress_IsReportedWithBackground_AndKeysStayOutOfUrls()
        {
            var net = new FakeNet { Reply = u =>
                u.Contains("abuseipdb") ? (HttpStatusCode.OK, "{\"data\":{\"abuseConfidenceScore\":95,\"isWhitelisted\":null}}")
              : u.Contains("ipinfo")    ? (HttpStatusCode.OK, "{\"asn\":\"AS64500\",\"as_name\":\"Esimerkki Oy\",\"country_code\":\"FI\"}")
              : (HttpStatusCode.OK, "{\"data\":{\"resource\":\"9.9.9.0/24\",\"asns\":[{\"asn\":64500,\"holder\":\"ESIM\"}]}}") };
            var hit = Assert.Single(Run(Config(abuse: "SALAINEN", info: "SALAINEN"), net, "9.9.9.9"));
            Assert.Equal(ThreatLevel.Malicious, hit.Level);
            Assert.Equal("FI", hit.Country);
            Assert.Equal("AS64500 Esimerkki Oy", hit.Org);
            Assert.Equal("9.9.9.0/24", hit.BgpPrefix);
            Assert.Equal("AS64500", hit.BgpOriginAsn);
            Assert.False(net.Sent.Any(r => r.RequestUri.ToString().Contains("SALAINEN")));
        }

        [Fact]
        public void WhitelistedByAbuseIpDb_IsNotReported()
        {
            var net = new FakeNet { Reply = _ => (HttpStatusCode.OK, "{\"data\":{\"abuseConfidenceScore\":95,\"isWhitelisted\":true}}") };
            Assert.Empty(Run(Config(abuse: "k"), net, "9.9.9.9"));
        }

        [Fact]
        public void OnlyVirusTotalKey_UsesAtMostTwoCallsPerMinuteForAddresses()
        {
            var net = new FakeNet();
            Run(Config(vt: "k"), net, "1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.4", "1.1.1.5");
            Assert.Equal(2, net.Sent.Count);
            Assert.True(net.Sent.All(r => r.RequestUri.AbsolutePath.StartsWith("/api/v3/ip_addresses/")));
        }

        [Fact]
        public void TooManyRequests_StopsFurtherCalls()
        {
            var net = new FakeNet { Reply = _ => ((HttpStatusCode)429, "") };
            using var ti = new ThreatIntelClient(Config(abuse: "k"), net);
            ti.EnqueueIpLookup("9.9.9.9", _ => { });  WaitUntilDone(ti);
            ti.EnqueueIpLookup("9.9.9.10", _ => { }); WaitUntilDone(ti);
            Assert.Single(net.Sent);
        }

        [Fact]
        public void Otx_UsesAddressPath_AndNeverCallsSharedAddressMalicious()
        {
            var net = new FakeNet { Reply = _ => (HttpStatusCode.OK, "{\"pulse_info\":{\"count\":50}}") };
            var hit = Assert.Single(Run(Config(otx: "k"), net, "2606:4700::1"));
            Assert.Equal(ThreatLevel.Suspicious, hit.Level);
            Assert.True(net.Sent.Any(r => r.RequestUri.AbsolutePath.Contains("/indicators/IPv6/")));
        }

        [Fact]
        public void DomainLookup_StillWorksWithoutIpChecks()
        {
            var net = new FakeNet { Reply = _ => (HttpStatusCode.OK,
                "{\"data\":{\"attributes\":{\"last_analysis_stats\":{\"malicious\":9,\"harmless\":60}}}}") };
            ThreatIntelResult hit = null;
            using var ti = new ThreatIntelClient(Config(ip: false, vt: "k"), net);
            ti.EnqueueLookup("www.huono-esimerkki.net", r => hit = r);
            WaitUntilDone(ti);
            Assert.Equal(ThreatLevel.Malicious, hit?.Level);
            Assert.Equal(69, hit.VtTotal);
            Assert.Equal("/api/v3/domains/huono-esimerkki.net", Assert.Single(net.Sent).RequestUri.AbsolutePath);
        }
    }
}
