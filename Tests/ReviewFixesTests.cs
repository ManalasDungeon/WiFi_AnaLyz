#nullable disable
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using ManagedNativeWifi;
using WifiAnalyzerPro;
using Xunit;

namespace WifiAnalyzerPro.Tests
{
    /// <summary>Joulukuun 2026 tarkastuksessa löytyneet virheet — yksi testi per virhe.</summary>
    public class ReviewFixesTests
    {
        private static readonly byte[] Gw = { 0xD8, 0xCF, 0x61, 1, 2, 3 }, Pc = { 0xA4, 0x11, 0x22, 3, 4, 5 };

        private static byte[] Ethernet(int type, byte[] payload)
            => Gw.Concat(Pc).Concat(new[] { (byte)(type >> 8), (byte)type }).Concat(payload).ToArray();

        private static byte[] DnsQuery(string host)
        {
            var q = new List<byte> { 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
            foreach (var l in host.Split('.')) { q.Add((byte)l.Length); q.AddRange(System.Text.Encoding.ASCII.GetBytes(l)); }
            q.AddRange(new byte[] { 0, 0, 1, 0, 1 });
            var ip = new byte[20]; ip[0] = 0x45; ip[9] = 17;
            var udp = new byte[] { 0xC0, 0, 0, 53, 0, (byte)(8 + q.Count), 0, 0 };
            return ip.Concat(udp).Concat(q).ToArray();
        }

        private static byte[] Arp(byte[] mac, byte[] sender, byte[] target)
            => new byte[] { 0, 1, 8, 0, 6, 4, 0, 2 }.Concat(mac).Concat(sender).Concat(new byte[6]).Concat(target).ToArray();

        // ── Kaappaus ─────────────────────────────────────────────

        [Fact]
        public void EthernetCapture_DnsAndArpAreAnalyzed()
        {
            var s = new PassiveChannelScanner { LinkType = 1 };
            string dns = null, arp = null;
            s.DnsQueryDetected  += (h, m, b) => dns = $"{h}|{m}";
            s.ArpPacketDetected += (m, ip, t, g) => arp = $"{m}|{ip}|{t}";
            s.ProcessPacket(Ethernet(0x0800, DnsQuery("example.com")), DateTime.Now);
            s.ProcessPacket(Ethernet(0x0806, Arp(Gw, new byte[] { 192, 168, 1, 1 }, new byte[] { 192, 168, 1, 5 })), DateTime.Now);
            Assert.Equal("example.com|A4:11:22:03:04:05", dns);
            Assert.Equal("D8:CF:61:01:02:03|192.168.1.1|192.168.1.5", arp);
        }

        [Fact]
        public void EthernetFrames_NeverProduce80211Events()
        {
            var s = new PassiveChannelScanner { LinkType = 1 };
            int events = 0;
            s.DeauthReceived += _ => events++; s.BeaconReceived += _ => events++;
            s.ProbeRequestDetected += (_, _, _, _) => events++; s.EapolFrameDetected += (_, _) => events++;
            var rnd = new Random(1);
            for (int i = 0; i < 20000; i++)
            {
                var d = new byte[rnd.Next(14, 400)]; rnd.NextBytes(d);
                s.ProcessPacket(d, DateTime.Now);
            }
            Assert.Equal(0, events);
        }

        [Fact]
        public void RadioSensor_DoesNotClaimManagementCoverageOnEthernet()
        {
            var scanner = new PassiveChannelScanner { LinkType = 1 };
            var r = new RadioSensor(scanner);
            r.Start(new WifiConfig());
            Assert.False(r.GetCoverage().Covers80211Management);
            scanner.LinkType = 127;
            Assert.True(r.GetCoverage().Covers80211Management);
        }

        // ── Wi-Fi ────────────────────────────────────────────────

        [Fact]
        public void Wpa3IsRecognized()
        {
            Assert.Equal("WPA3", AccessPointTracker.MapAuthAlgorithm(AuthenticationAlgorithm.WPA3_SAE));
            Assert.Equal("OWE",  AccessPointTracker.MapAuthAlgorithm(AuthenticationAlgorithm.OWE));
            Assert.Equal("WPA2", AccessPointTracker.MapAuthAlgorithm(AuthenticationAlgorithm.RSNA_PSK));
        }

        [Fact]
        public void TrafficDelta_CountsOnlyNewBytes()
        {
            var b = new ConcurrentDictionary<string, long>();
            Assert.Equal(100L, AccessPointTracker.TrafficDelta(b, "x", 100));
            Assert.Equal(0L,   AccessPointTracker.TrafficDelta(b, "x", 100));
            Assert.Equal(50L,  AccessPointTracker.TrafficDelta(b, "x", 150));
            Assert.Equal(10L,  AccessPointTracker.TrafficDelta(b, "x", 10)); // laskuri nollattiin
        }

        [Theory]
        [InlineData("00:11:22:00:00:01", "Open", 2)]
        [InlineData("00:11:22:00:00:01", "WPA3", 1)]
        [InlineData("D8:CF:61:00:00:09", "WPA3", 0)]
        [InlineData("DA:CF:61:00:00:09", "WPA3", 0)]
        [InlineData("D8:CF:61:00:00:09", "Open", 2)]
        [InlineData("D8:CF:61:00:00:09", "WPA2", 1)]
        public void EvilTwin_ComparesNewApToKnownOnes(string bssid, string sec, int expected)
        {
            var known = new[] { new EvilTwinEvaluator.KnownAp("D8:CF:61:00:00:01", "WPA3") };
            string why = EvilTwinEvaluator.Evaluate(bssid, sec, known, true, out int conf);
            Assert.Equal(expected, conf);
            Assert.Equal(expected == 0, why == null);
        }

        // ── ARP ja IPv6 ──────────────────────────────────────────

        [Fact]
        public void Arp_ProbesAndDhcpReuseAreNotAttacks()
        {
            var d = new ArpPoisoningDetector(); int alerts = 0;
            d.ArpPoisoningDetected += _ => alerts++;
            d.SetGateway("192.168.1.1", "");
            for (int i = 10; i < 20; i++) d.RecordArpPacket($"A4:00:00:00:00:{i}", "0.0.0.0", "192.168.1.9", false);
            d.RecordArpPacket("A4:00:00:00:00:01", "192.168.1.50", "192.168.1.1", false);
            d.RecordArpPacket("A4:00:00:00:00:02", "192.168.1.50", "192.168.1.1", false);
            Assert.Equal(0, alerts);
        }

        [Fact]
        public void Arp_GatewaySpoofIsDetected_AndRealGatewayIsNeverTheAttacker()
        {
            var d = new ArpPoisoningDetector { AlertCooldown = TimeSpan.Zero };
            var attackers = new List<string>();
            d.ArpPoisoningDetected += a => attackers.Add(a.AttackerMac);
            d.SetGateway("192.168.1.1", "");
            d.RecordArpPacket("D8:00:00:00:00:01", "192.168.1.1", "192.168.1.5", false);
            d.RecordArpPacket("66:00:00:00:00:66", "192.168.1.1", "192.168.1.5", false);
            d.RecordArpPacket("D8:00:00:00:00:01", "192.168.1.1", "192.168.1.5", false);
            Assert.Single(attackers);
            Assert.Equal("66:00:00:00:00:66", attackers[0]);
            Assert.Equal("D8:00:00:00:00:01", d.GatewayMac);
        }

        [Fact]
        public void Arp_TwoDevicesClaimingSameIpIsDetected()
        {
            var d = new ArpPoisoningDetector(); int alerts = 0;
            d.ArpPoisoningDetected += _ => alerts++;
            foreach (var m in new[] { "A4:00:00:00:00:01", "A4:00:00:00:00:02", "A4:00:00:00:00:01" })
                d.RecordArpPacket(m, "192.168.1.50", "192.168.1.1", false);
            Assert.Equal(1, alerts);
        }

        [Fact]
        public void IPv6_FirstRouterIsLearned_SecondIsRogue()
        {
            var m = new IPv6Monitor(); var rogue = new List<string>();
            m.RogueRaDetected += a => rogue.Add(a.SrcMac);
            byte[] Ra(byte last) { var p = new byte[60]; p[0] = 0x60; p[6] = 58; p[8] = 0xFE; p[9] = 0x80; p[23] = last; p[40] = 134; return p; }
            m.SetKnownGatewayIpv6("fe80::1%12");
            m.ProcessIpv6Packet(Ra(1), 0, "D8:00:00:00:00:01");
            Assert.Empty(rogue);
            m.ProcessIpv6Packet(Ra(2), 0, "66:00:00:00:00:66");
            Assert.Single(rogue);
        }

        // ── Käyttäytymisprofiili ─────────────────────────────────

        [Fact]
        public void Night_InactiveDeviceDoesNotAlert_NewNightActivityDoes()
        {
            var now = new DateTime(2026, 3, 2, 12, 0, 0);
            var b = new BehaviorProfiler { Clock = () => now };
            for (int d = 0; d < 5; d++) { b.RecordTraffic("AA", "", 1000); now = now.AddDays(1); }
            now = now.Date.AddHours(3);
            Assert.Empty(b.RunChecks());                       // laite nukkuu
            b.RecordTraffic("AA", "", 1000);
            Assert.Equal("NIGHT_ACTIVITY", Assert.Single(b.RunChecks()).Rule);
        }

        [Fact]
        public void Dns_RepeatedNormalHostsAreNotAnExplosion()
        {
            var now = new DateTime(2026, 3, 2, 8, 0, 0);
            var b = new BehaviorProfiler { Clock = () => now };
            b.RecordDns("AA", "start.example");
            now = now.AddHours(5);
            for (int i = 0; i < 200; i++) b.RecordDns("AA", $"site{i % 20}.example");
            Assert.Empty(b.RunChecks());
            for (int i = 0; i < 1000; i++) b.RecordDns("AA", $"rnd{i}.example");
            Assert.Equal("DNS_EXPLOSION", Assert.Single(b.RunChecks()).Rule);
        }

        [Fact]
        public void Arp_SweepNeedsDistinctTargets()
        {
            var now = new DateTime(2026, 3, 2, 8, 0, 0);
            var b = new BehaviorProfiler { Clock = () => now };
            b.RecordArp("AA", "192.168.1.1");
            now = now.AddHours(5);
            for (int i = 0; i < 100; i++) b.RecordArp("AA", "192.168.1.1");
            Assert.Empty(b.RunChecks());
            for (int i = 0; i < 100; i++) b.RecordArp("AA", $"192.168.1.{i}");
            Assert.Equal("ARP_SWEEP", Assert.Single(b.RunChecks()).Rule);
        }

        // ── Uhkatiedot ───────────────────────────────────────────

        [Theory]
        [InlineData("t13d1516h2_8daaf6152771_02713d6af862")] // Chromium
        [InlineData("t12d190800_d83cc789557e_7af1ed941c26")] // Windows WinINET
        [InlineData("t13d190900_9dc949149365_97f8aa674fd9")] // Go-ohjelmat
        public void CommonClientsAreNotMalware(string ja4)
            => Assert.False(JA4Fingerprinter.IsKnownMalicious(ja4, out _));

        [Fact]
        public void Correlator_CountsEqualWeightIndicatorsSeparately()
        {
            var c = new ThreatCorrelator(); CorrelatedThreatAlert hit = null;
            c.ThreatEscalated += a => hit = a;
            c.AddIndicator("AA", ThreatIndicator.NightActivity);
            c.AddIndicator("AA", ThreatIndicator.TrafficSpike);
            Assert.NotNull(hit);
            Assert.Equal(2, hit.Indicators.Count);
            Assert.Equal(60, hit.CorrelatedScore);
        }

        [Theory]
        [InlineData("a.b.example.com", "example.com")]
        [InlineData("www.example.co.uk", "example.co.uk")]
        [InlineData("1.2.3.4", "1.2.3.4")]
        [InlineData("localhost", "localhost")]
        public void RegistrableDomain(string input, string expected)
            => Assert.Equal(expected, NetworkInfo.GetRegistrableDomain(input));

        [Theory]
        [InlineData("x.emotet.ru", true)]
        [InlineData("abc.onion.ly", true)]
        [InlineData("cdn.nanopool.org", true)]
        [InlineData("iodine-health.com", false)]
        [InlineData("notnanopool.org", false)]
        public void Blacklist_MatchesWholeNames(string domain, bool expected)
            => Assert.Equal(expected, new DpiAnalyzer().Analyze(domain).Hit != null);

        // ── Torjunta ─────────────────────────────────────────────

        [Theory]
        [InlineData("D8:CF:61:00:00:01", true)]
        [InlineData("d8-cf-61-00-00-01", true)]
        [InlineData("FF:FF:FF:FF:FF:FF", true)]
        [InlineData("roska", true)]
        [InlineData("66:00:00:00:00:66", false)]
        public void BlockGuard_ProtectsOwnDevices(string mac, bool expected)
            => Assert.Equal(expected, BlockGuard.IsProtected(mac, new[] { "D8:CF:61:00:00:01" }));

        [Fact]
        public void RouterFingerprint_MustMatchExactly()
        {
            string fp = new string('A', 64);
            Assert.True(RouterContainment.FingerprintMatches(string.Join(":", Enumerable.Repeat("aa", 32)), fp));
            Assert.False(RouterContainment.FingerprintMatches("", fp));
            Assert.False(RouterContainment.FingerprintMatches(new string('B', 64), fp));
        }

        // ── Asetukset ja dashboard ───────────────────────────────

        [Fact]
        public void BrokenConfig_IsReportedAndNotOverwritten()
        {
            string path = Path.GetTempFileName();
            try
            {
                string broken = "{\n  \"OtxApiKey\": \"avain\"\n  \"SmtpPort\": 25\n}";
                File.WriteAllText(path, broken);
                Assert.False(WifiConfigLoader.TryLoad(path, out _, out string error));
                Assert.Contains("rivillä 3", error);
                WifiConfigLoader.Load(path);
                Assert.NotNull(WifiConfigLoader.LastError);
                Assert.Equal(broken, File.ReadAllText(path));
            }
            finally { File.Delete(path); }
        }

        [Theory]
        [InlineData(null, "application/json", true)]
        [InlineData("http://localhost:8765", "application/json; charset=utf-8", true)]
        [InlineData("https://evil.example", "application/json", false)]
        [InlineData("null", "application/json", false)]
        [InlineData("http://localhost:8765", "text/plain", false)]
        [InlineData(null, null, false)]
        public void Dashboard_RejectsCrossSitePosts(string origin, string type, bool expected)
            => Assert.Equal(expected, WebDashboard.IsSafePost(origin, "localhost:8765", type));

        [Fact]
        public void FirstPortScan_HasNoNewPorts()
        {
            var s = new PortScanner { Ports = Array.Empty<int>() };
            Assert.Empty(s.ScanAsync("127.0.0.1").GetAwaiter().GetResult().NewPorts);
        }

        [Fact]
        public void Database_StoresDevicesAndPrunesIncidents()
        {
            string dir = Directory.CreateTempSubdirectory().FullName;
            using (var db = new WifiDatabase(Path.Combine(dir, "t.db")))
            {
                Assert.True(db.UpsertDevice("AA", "V"));
                Assert.False(db.UpsertDevice("AA"));
                Assert.Equal("V", db.GetDevice("AA").Vendor);
                db.AddIncident("X", "AA", "d", 2);
                db.PruneIncidents(90); Assert.Equal(1, db.OpenIncidentCount());
                db.PruneIncidents(-1); Assert.Equal(0, db.OpenIncidentCount());
            }
        }
    }
}
