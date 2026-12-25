#nullable disable
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using WifiAnalyzerPro;
using Xunit;

namespace WifiAnalyzerPro.Tests
{
    public class AlertDetailTests
    {
        private static ThreatIntelResult Hit(string asn, int score, ThreatLevel level = ThreatLevel.Suspicious) => new()
        {
            Domain = "20.0.0.1", Level = level, AbuseScore = score, BgpOriginAsn = asn,
            Org = "AS8075 Microsoft Corporation", Country = "NL", ProcessName = "SystemSettings", ServerName = "graph.microsoft.com"
        };

        [Fact]
        public void Description_NamesProgramServerAndRisk()
        {
            string d = ThreatDetectionHub.DescribeThreat(Hit("AS8075", 50));
            Assert.StartsWith("SystemSettings → graph.microsoft.com (20.0.0.1) — matala riski: AbuseIPDB 50 %", d);
            Assert.Contains("[NL]", d);
        }

        [Fact]
        public void Description_WorksWithoutProgramAndServer()
            => Assert.StartsWith("9.9.9.9 — epäilyttävä: AbuseIPDB 60 %",
                ThreatDetectionHub.DescribeThreat(new ThreatIntelResult { Domain = "9.9.9.9", Level = ThreatLevel.Suspicious, AbuseScore = 60 }));

        [Fact]
        public void LowRisk_OnlyForBorderlineCloudAddress()
        {
            Assert.True(Hit("AS8075", 50).IsLowRisk);
            Assert.False(Hit("AS64500", 50).IsLowRisk);                       // muu verkko
            Assert.False(Hit("AS8075", 95, ThreatLevel.Malicious).IsLowRisk); // selvä osuma pilvessäkin
            var tor = Hit("AS8075", 50); tor.IsTor = true;      Assert.False(tor.IsLowRisk);
            var vt  = Hit("AS8075", 50); vt.VtMalicious = 2;    Assert.False(vt.IsLowRisk);
            var dom = Hit("AS8075", 50); dom.Domain = "a.fi";   Assert.False(dom.IsLowRisk);
        }

        [Fact]
        public void Cooldown_DoesNotHideSecondTargetFromSameDevice()
        {
            var a = new AlertManager(new WifiConfig { AlertCooldownSeconds = 60 });
            a.Add("ThreatIntel", "02:00:00:00:00:01", "eka",  cooldownKey: "1.1.1.1");
            a.Add("ThreatIntel", "02:00:00:00:00:01", "toka", cooldownKey: "2.2.2.2");
            a.Add("ThreatIntel", "02:00:00:00:00:01", "eka uudelleen", cooldownKey: "1.1.1.1");
            Assert.Equal(2, a.GetAll().Count);
        }

        private static byte[] DnsReply(string name, params byte[][] addresses)
        {
            byte[] U16(int v) => new[] { (byte)(v >> 8), (byte)v };
            var q = name.Split('.').SelectMany(l => new[] { (byte)l.Length }.Concat(Encoding.ASCII.GetBytes(l))).Append((byte)0)
                .Concat(U16(1)).Concat(U16(1));
            // Ensin CNAME, jonka lukija ohittaa
            var cname = U16(0xC00C).Concat(U16(5)).Concat(U16(1)).Concat(new byte[4]).Concat(U16(4)).Concat(new byte[] { 1, (byte)'a', 0xC0, 12 });
            var body = U16(1).Concat(U16(0x8180)).Concat(U16(1)).Concat(U16(addresses.Length + 1)).Concat(new byte[4]).Concat(q).Concat(cname);
            foreach (var a in addresses)
                body = body.Concat(U16(0xC00C)).Concat(U16(a.Length == 4 ? 1 : 28)).Concat(U16(1)).Concat(new byte[4]).Concat(U16(a.Length)).Concat(a);
            var ip = new byte[20]; ip[0] = 0x45; ip[9] = 17;
            return ip.Concat(U16(53)).Concat(U16(50000)).Concat(new byte[4]).Concat(body).ToArray();
        }

        [Fact]
        public void DnsReply_GivesNameForEveryAddress()
        {
            var v6 = IPAddress.Parse("2001:4860::1").GetAddressBytes();
            Assert.True(DnsAnswer.TryParse(DnsReply("graph.microsoft.com", new byte[] { 20, 0, 0, 1 }, v6), 0, out var name, out var ips));
            Assert.Equal("graph.microsoft.com", name);
            Assert.Equal(new[] { "20.0.0.1", "2001:4860::1" }, ips.ToArray());
        }

        [Fact]
        public void DnsReply_TruncatedOrRandom_DoesNotThrow()
        {
            var full = DnsReply("esimerkki.fi", new byte[] { 1, 2, 3, 4 });
            for (int n = 0; n < full.Length; n++) DnsAnswer.TryParse(full.Take(n).ToArray(), 0, out _, out _);
            var r = new Random(1);
            for (int i = 0; i < 5000; i++)
            {
                var d = (byte[])full.Clone();
                for (int k = 0; k < 6; k++) d[28 + r.Next(d.Length - 28)] = (byte)r.Next(256);
                DnsAnswer.TryParse(d, 0, out _, out _);
            }
        }

        [Fact]
        public void ServerNames_RejectsTextThatIsNotADomain()
        {
            var n = new ServerNames();
            n.Remember("1.1.1.1", "<script>"); Assert.Null(n.Get("1.1.1.1"));
            n.Remember("1.1.1.1", "Esimerkki.FI"); Assert.Equal("esimerkki.fi", n.Get("1.1.1.1"));
        }

        [Theory]
        [InlineData(false, false, 24, 8, 12, 20)]
        [InlineData(false, true, 56, 20, 24, 52)]
        [InlineData(true, false, 12, 4, -1, 8)]
        [InlineData(true, true, 28, 20, -1, 24)]
        public void FindPid_ReadsSecondRow(bool udp, bool v6, int size, int port, int remoteAt, int pid)
        {
            var remote = Enumerable.Repeat((byte)7, v6 ? 16 : 4).ToArray();
            var t = new byte[4 + size * 2]; t[0] = 2;
            int row = 4 + size;
            t[row + port] = 50000 >> 8; t[row + port + 1] = 50000 & 0xFF;
            if (remoteAt >= 0) remote.CopyTo(t, row + remoteAt);
            BitConverter.GetBytes(1234).CopyTo(t, row + pid);
            Assert.Equal(1234, ConnectionOwner.FindPid(t, udp, v6, 50000, remote));
            Assert.Equal(0, ConnectionOwner.FindPid(t, udp, v6, 50001, remote));
        }

        /// <summary>Oikea Windowsin yhteystaulu: testin oman yhteyden omistaja on testiohjelma.</summary>
        [Theory]
        [InlineData("127.0.0.1")]
        [InlineData("::1")]
        public void RealConnection_BelongsToThisProcess(string address)
        {
            if (!OperatingSystem.IsWindows()) return;
            var ip = IPAddress.Parse(address);
            var server = new TcpListener(ip, 0); server.Start();
            try
            {
                using var client = new TcpClient(ip.AddressFamily);
                client.Connect(ip, ((IPEndPoint)server.LocalEndpoint).Port);
                int port = ((IPEndPoint)client.Client.LocalEndPoint).Port;
                using var me = Process.GetCurrentProcess();
                Assert.Equal(me.ProcessName, ConnectionOwner.FindProcessName(new NewConnection(address, "", port, false)));
            }
            finally { server.Stop(); }
        }

        [Fact]
        public void RealUdpSocket_BelongsToThisProcess()
        {
            if (!OperatingSystem.IsWindows()) return;
            using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            using var me  = Process.GetCurrentProcess();
            Assert.Equal(me.ProcessName, ConnectionOwner.FindProcessName(
                new NewConnection("9.9.9.9", "", ((IPEndPoint)udp.Client.LocalEndPoint).Port, true)));
        }
    }
}
