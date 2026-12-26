using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text;

namespace WifiAnalyzerPro
{
    // ── Datatyypit ─────────────────────────────────────────────────

    public enum NdpMessageType
    {
        RouterSolicitation    = 133,  // RS  — asiakas etsii reititintä
        RouterAdvertisement   = 134,  // RA  — reititin mainostaa itseään
        NeighborSolicitation  = 135,  // NS  — ARP-vastine IPv6:ssa
        NeighborAdvertisement = 136,  // NA  — vastaus NS:ään
        Redirect              = 137,  // Redirect — reititin ohjaa liikennettä
    }

    public class NdpPacket
    {
        public NdpMessageType Type     { get; set; }
        public string         SrcMac   { get; set; }
        public string         SrcIp6   { get; set; }
        public string         DstIp6   { get; set; }
        public string         TargetIp6 { get; set; }  // NS/NA/Redirect
        public bool           RouterFlag { get; set; } // NA: onko lähettäjä reititin
        public DateTime       Time     { get; set; } = DateTime.Now;
    }

    public class RaGuardAlert
    {
        public DateTime Time        { get; set; } = DateTime.Now;
        public string   SrcMac     { get; set; }
        public string   SrcIp6     { get; set; }
        public string   Detail     { get; set; }
        public bool     IsRogue    { get; set; }  // tuntematon reititin
    }

    public class Dhcp6Alert
    {
        public DateTime Time           { get; set; } = DateTime.Now;
        public string   ServerMac      { get; set; }
        public string   ServerIp6      { get; set; }
        public string   KnownGatewayIp { get; set; }
        public string   Detail         { get; set; }
    }

    /// <summary>
    /// IPv6 Neighbor Discovery Protocol (NDP) ja DHCPv6 -valvonta.
    ///
    /// NDP on IPv6:n vastine ARP:lle ja ICMP:lle:
    ///   RS  (133) — Client → All-Routers (etsii reititintä)
    ///   RA  (134) — Router → All-Nodes  (reititin mainostaa)
    ///   NS  (135) — ??? IP käytössä?     (= ARP Request)
    ///   NA  (136) — Kyllä, minulla on IP (= ARP Reply)
    ///   Redirect (137) — Käytä tätä reitittintä
    ///
    /// Tunnistettavat hyökkäykset:
    ///   1) Rogue RA — tuntematon laite lähettää Router Advertisement:in
    ///      → Man-in-the-Middle IPv6-liikenteelle (= IPv6 ARP-myrkytys)
    ///   2) NA Spoofing — laite väittää olevansa jokin muu IPv6-osoite
    ///   3) Rogue DHCPv6 — tuntematon DHCPv6-palvelin (UDP 546/547)
    ///
    /// Kutsutaan PassiveChannelScanner:sta kun EtherType = 0x86DD (IPv6).
    /// </summary>
    public sealed class IPv6Monitor
    {
        // Tunnetut reitittimet (IPv6-osoite → MAC)
        private readonly ConcurrentDictionary<string, string> _knownRouters =
            new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        // NA-mapping: IPv6 → MAC (kuten ARP-välimuisti)
        private readonly ConcurrentDictionary<string, string> _naMappings =
            new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        private readonly ConcurrentDictionary<string, DateTime> _lastAlert =
            new ConcurrentDictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);

        public TimeSpan AlertCooldown { get; set; } = TimeSpan.FromMinutes(5);

        // ── Tapahtumat ────────────────────────────────────────────

        public event Action<NdpPacket>   NdpPacketReceived;
        public event Action<RaGuardAlert> RogueRaDetected;
        public event Action<Dhcp6Alert>  RogueDhcp6Detected;

        // ── Tunnetun reitittimen rekisteröinti ────────────────────

        public void SetKnownRouter(string ip6, string mac)
        {
            if (!string.IsNullOrEmpty(ip6) && !string.IsNullOrEmpty(mac))
                _knownRouters[ip6] = mac;
        }

        /// <summary>Uusi verkko: edellisen verkon reitittimet eivät päde.</summary>
        public void Reset(string gatewayIp6)
        {
            _knownRouters.Clear();
            _naMappings.Clear();
            _lastAlert.Clear();
            SetKnownGatewayIpv6(gatewayIp6);
        }

        // ── Paketin käsittely ─────────────────────────────────────

        /// <summary>
        /// Parsii IPv6-paketin Ethernet-kehyksestä (EtherType 0x86DD).
        /// Kutsutaan PassiveChannelScanner.HandleDataFrame():sta.
        /// ipv6Off = offset IPv6-otsikon alkuun datassa.
        /// </summary>
        public void ProcessIpv6Packet(byte[] data, int ipv6Off, string srcMac)
        {
            // IPv6-otsikko: version(4b)+TC(8b)+FL(20b)+len(2)+next(1)+hop(1)+src(16)+dst(16) = 40 B
            if (ipv6Off + 40 > data.Length) return;

            byte nextHeader = data[ipv6Off + 6];
            string srcIp6   = ParseIpv6(data, ipv6Off + 8);
            string dstIp6   = ParseIpv6(data, ipv6Off + 24);

            // ICMPv6 (next header = 58)
            if (nextHeader == 58)
                ProcessIcmpv6(data, ipv6Off + 40, srcMac, srcIp6, dstIp6);

            // UDP (next header = 17) — DHCPv6
            if (nextHeader == 17)
                ProcessUdpIpv6(data, ipv6Off + 40, srcMac, srcIp6);
        }

        // ── ICMPv6 (NDP) ──────────────────────────────────────────

        private void ProcessIcmpv6(byte[] data, int off,
            string srcMac, string srcIp6, string dstIp6)
        {
            if (off + 4 > data.Length) return;
            byte type = data[off];
            byte code = data[off + 1];

            // Vain NDP-tyypit (133-137)
            if (type < 133 || type > 137) return;

            var msgType = (NdpMessageType)type;

            // ── Router Advertisement (134) ─────────────────────
            if (msgType == NdpMessageType.RouterAdvertisement)
            {
                ProcessRouterAdvertisement(srcMac, srcIp6, dstIp6, data, off);
                return;
            }

            // ── Neighbor Advertisement (136) — NA Spoofing ────
            if (msgType == NdpMessageType.NeighborAdvertisement)
            {
                ProcessNeighborAdvertisement(srcMac, srcIp6, data, off);
            }

            // Lähetetään kaikki NDP-paketit tapahtumana
            NdpPacketReceived?.Invoke(new NdpPacket
            {
                Type    = msgType,
                SrcMac  = srcMac,
                SrcIp6  = srcIp6,
                DstIp6  = dstIp6,
                Time    = DateTime.Now
            });
        }

        private void ProcessRouterAdvertisement(string srcMac, string srcIp6,
            string dstIp6, byte[] data, int off)
        {
            // Onko lähettäjä tunnettu reititin?
            // Ensimmäinen reititin opitaan vertailukohdaksi. Jos Windows tietää yhdyskäytävän,
            // vain se kelpaa.
            if (_knownRouters.IsEmpty &&
                (_knownGatewayIp6.Length == 0 ||
                 string.Equals(srcIp6, _knownGatewayIp6, StringComparison.OrdinalIgnoreCase)))
                _knownRouters.TryAdd(srcIp6, srcMac);

            bool knownRouter = _knownRouters.ContainsKey(srcIp6) ||
                               _knownRouters.Values.Contains(srcMac,
                                   StringComparer.OrdinalIgnoreCase);

            if (!knownRouter)
            {
                string alertKey = $"ra:{srcMac}";
                var now = DateTime.Now;
                if (!_lastAlert.TryGetValue(alertKey, out var last) ||
                    (now - last) > AlertCooldown)
                {
                    _lastAlert[alertKey] = now;
                    var alert = new RaGuardAlert
                    {
                        SrcMac  = srcMac,
                        SrcIp6  = srcIp6,
                        IsRogue = true,
                        Detail  = L.F("msg_rogue_ra", srcMac, srcIp6)
                    };
                    AppLogger.Log($"[IPv6] {alert.Detail}");
                    RogueRaDetected?.Invoke(alert);
                }
            }

            // Rekisteröi ensimmäistä kertaa nähty reititin (jos trusted-lista tyhjä)
        }

        private void ProcessNeighborAdvertisement(string srcMac, string srcIp6,
            byte[] data, int off)
        {
            // NA: Flags(4B) + Target IPv6(16B)
            if (off + 24 > data.Length) return;
            bool routerFlag = (data[off + 4] & 0x80) != 0;
            string targetIp = ParseIpv6(data, off + 8);

            if (!_naMappings.TryGetValue(targetIp, out var knownMac))
            {
                _naMappings[targetIp] = srcMac;
                return;
            }

            if (!string.Equals(knownMac, srcMac, StringComparison.OrdinalIgnoreCase))
            {
                // MAC vaihtui targetIp:lle → NA Spoofing
                string alertKey = $"na:{targetIp}";
                var now = DateTime.Now;
                if (!_lastAlert.TryGetValue(alertKey, out var last) ||
                    (now - last) > AlertCooldown)
                {
                    _lastAlert[alertKey] = now;
                    AppLogger.Log($"[IPv6] NA Spoofing: {targetIp} " +
                                  $"MAC vaihtui {knownMac} → {srcMac}");
                }
                _naMappings[targetIp] = srcMac;
            }
        }

        // ── DHCPv6 (UDP 546/547) ──────────────────────────────────

        private string _knownGatewayIp6 = "";
        public void SetKnownGatewayIpv6(string ip6) => _knownGatewayIp6 = NetworkInfo.StripScope(ip6);

        private void ProcessUdpIpv6(byte[] data, int udpOff, string srcMac, string srcIp6)
        {
            if (udpOff + 8 > data.Length) return;
            ushort dstPort = (ushort)((data[udpOff + 2] << 8) | data[udpOff + 3]);

            // DHCPv6: server→client käyttää porttia 546, client→server 547
            if (dstPort != 546 && dstPort != 547) return;

            int dhcp6Off = udpOff + 8;
            if (dhcp6Off >= data.Length) return;

            byte msgType = data[dhcp6Off]; // 2=Advertise, 7=Reply
            if (msgType != 2 && msgType != 7) return;

            // Rogue DHCPv6: lähettäjä ei ole tunnettu gateway
            bool isRogue = !string.IsNullOrEmpty(_knownGatewayIp6) &&
                           !string.Equals(srcIp6, _knownGatewayIp6,
                               StringComparison.OrdinalIgnoreCase);
            if (!isRogue) return;

            string alertKey = $"dhcp6:{srcMac}";
            var now2 = DateTime.Now;
            if (_lastAlert.TryGetValue(alertKey, out var last2) &&
                (now2 - last2) < AlertCooldown) return;
            _lastAlert[alertKey] = now2;

            var a = new Dhcp6Alert
            {
                ServerMac      = srcMac,
                ServerIp6      = srcIp6,
                KnownGatewayIp = _knownGatewayIp6,
                Detail         = L.F("msg_rogue_dhcp6", srcMac, srcIp6, msgType == 2 ? "Advertise" : "Reply", _knownGatewayIp6)
            };
            AppLogger.Log($"[IPv6] {a.Detail}");
            RogueDhcp6Detected?.Invoke(a);
        }

        // ── IPv6-osoitteen parsinta ───────────────────────────────

        public static string ParseIpv6(byte[] data, int off)
        {
            if (off + 16 > data.Length) return "::";
            try
            {
                var bytes = new byte[16];
                Array.Copy(data, off, bytes, 0, 16);
                return new IPAddress(bytes).ToString();
            }
            catch { return "::"; }
        }

        public int KnownRouterCount => _knownRouters.Count;
        public int NaMappingCount   => _naMappings.Count;
    }
}
