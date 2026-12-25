#nullable disable
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using WifiAnalyzerPro;
using Xunit;

namespace WifiAnalyzerPro.Tests
{
    public class IpPacketTests
    {
        private static byte[] ClientHello(string sni)
        {
            var name = Encoding.ASCII.GetBytes(sni);
            byte[] U16(int v) => new[] { (byte)(v >> 8), (byte)v };
            var ext = U16(0).Concat(U16(name.Length + 5)).Concat(U16(name.Length + 3)).Append((byte)0)
                .Concat(U16(name.Length)).Concat(name).ToArray();
            var body = new byte[] { 3, 3 }.Concat(new byte[32]).Append((byte)0)
                .Concat(U16(2)).Concat(U16(0x1301)).Concat(new byte[] { 1, 0 })
                .Concat(U16(ext.Length)).Concat(ext).ToArray();
            var hs = new byte[] { 1, 0 }.Concat(U16(body.Length)).Concat(body).ToArray();
            return new byte[] { 0x16, 3, 1 }.Concat(U16(hs.Length)).Concat(hs).ToArray();
        }

        private static byte[] TcpFrame(bool ipv6, byte[] payload, bool extensionHeader = false)
        {
            var tcp = new byte[20]; tcp[2] = 443 >> 8; tcp[3] = 443 & 0xFF; tcp[12] = 5 << 4;
            byte[] ip;
            if (ipv6)
            {
                ip = new byte[extensionHeader ? 48 : 40];
                ip[0] = 0x60; ip[6] = (byte)(extensionHeader ? 0 : 6);
                if (extensionHeader) ip[40] = 6;
            }
            else { ip = new byte[20]; ip[0] = 0x45; ip[9] = 6; }
            var eth = new byte[14]; eth[12] = (byte)(ipv6 ? 0x86 : 0x08); eth[13] = (byte)(ipv6 ? 0xDD : 0x00);
            return eth.Concat(ip).Concat(tcp).Concat(payload).ToArray();
        }

        [Theory]
        [InlineData(false, false)]
        [InlineData(true, false)]
        [InlineData(true, true)]
        public void TlsNameIsReadFromIpv4AndIpv6(bool ipv6, bool extensionHeader)
        {
            var s = new PassiveChannelScanner { LinkType = 1 };
            string sni = null; int ja4 = 0;
            s.TlsSniDetected += (n, _, _) => sni = n;
            s.JA4Detected    += (_, _, _) => ja4++;
            s.ProcessPacket(TcpFrame(ipv6, ClientHello("example.com"), extensionHeader), DateTime.Now);
            Assert.Equal("example.com", sni);
            Assert.Equal(1, ja4);
        }

        [Fact]
        public void TruncatedClientHello_GivesNoFingerprint()
        {
            var s = new PassiveChannelScanner { LinkType = 1 };
            int prints = 0;
            s.JA3Detected += (_, _, _) => prints++; s.JA4Detected += (_, _, _) => prints++;
            var hello = ClientHello("example.com").Concat(new byte[1]).ToArray();
            hello[4] += 100; // tietue jatkuu seuraavassa paketissa
            s.ProcessPacket(TcpFrame(true, hello), DateTime.Now);
            Assert.Equal(0, prints);
        }

        [Fact]
        public void MalformedPacketsNeverThrow()
        {
            var rnd = new Random(2);
            for (int i = 0; i < 50000; i++)
            {
                var d = new byte[rnd.Next(0, 120)]; rnd.NextBytes(d);
                if (d.Length > 6) { d[0] = (byte)(i % 2 == 0 ? 0x60 : 0x45); d[6] = (byte)(i % 5 == 0 ? 44 : i % 3 == 0 ? 0 : 6); }
                if (IpPacket.TryGetTransport(d, 0, out _, out int off)) Assert.True(off < d.Length);
                IpPacket.TcpPayloadOffset(d, 0);
                HiddenNodeTracker.TryParseDnsQuery(d, 0);
                HiddenNodeTracker.TryParseTlsSni(d, 0);
            }
        }

        // ── Dashboard ────────────────────────────────────────────

        [Fact]
        public void LivePage_IsBuiltWithoutDataAndUsesBundledCharts()
        {
            string html = ReportExporter.BuildLivePage(null);
            Assert.Contains("coverage-sensors", html);
            Assert.Contains("src='" + ReportExporter.ChartFile + "'", html);
            Assert.DoesNotContain("cdn.", html);
            Assert.True(ReportExporter.GetChartJs().Length > 100_000);
        }

        [Fact]
        public void DashboardScript_HasNoDoubledQuotes()
            => Assert.DoesNotContain("class=\"\"", ReportExporter.GetDashboardJsPublic());

        [Fact]
        public void AccessPointVendor_IgnoresLocallyAdministeredBit()
        {
            var oui = new OuiDatabase();
            string known = oui.Lookup("D8:CF:61:00:00:01");
            Assert.Equal(known, oui.LookupAccessPoint("DA:CF:61:00:00:01"));
            Assert.Equal("Unknown", oui.Lookup("DA:CF:61:00:00:01"));
        }
    }
}
