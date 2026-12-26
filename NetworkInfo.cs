using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace WifiAnalyzerPro
{
    /// <summary>Verkkoon ja osoitteisiin liittyvät yhteiset apufunktiot.</summary>
    public static class NetworkInfo
    {
        /// <summary>Oletusyhdyskäytävän IPv4-osoite, tai "" jos sitä ei ole.</summary>
        public static string GetDefaultGateway()
        {
            var gw = Gateways(AddressFamily.InterNetwork)
                .FirstOrDefault(a => !a.Equals(IPAddress.Any));
            return gw?.ToString() ?? "";
        }

        /// <summary>IPv6-yhdyskäytävä ilman scope-tunnistetta (%12), jotta se vertautuu paketin osoitteeseen.</summary>
        public static string GetDefaultGatewayIpv6()
            => StripScope(Gateways(AddressFamily.InterNetworkV6).FirstOrDefault()?.ToString() ?? "");

        public static string StripScope(string ip6)
        {
            int i = (ip6 ?? "").IndexOf('%');
            return i >= 0 ? ip6.Substring(0, i) : ip6 ?? "";
        }

        /// <summary>
        /// Koneen Wi-Fi-sovittimet ilman virtuaalisia. Windows luettelee myös sovittimen päällä olevat
        /// suodattimet, esim. "WLAN-QoS Packet Scheduler-0000", eivätkä ne ole sovittimia.
        /// </summary>
        public static List<NetworkInterface> GetWifiAdapters()
            => NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 &&
                            IsRealAdapter(n.Name, n.Description)).ToList();

        internal static bool IsRealAdapter(string name, string description)
            => !description.Contains("virtual", StringComparison.OrdinalIgnoreCase) &&
               !System.Text.RegularExpressions.Regex.IsMatch(name, @"-\d{4}$");

        /// <summary>Kanava, jolla kone on yhdistettynä Wi-Fiin, tai 0.</summary>
        public static int GetConnectedChannel()
        {
            try
            {
                foreach (var itf in ManagedNativeWifi.NativeWifi.EnumerateInterfaces())
                {
                    var (result, conn) = ManagedNativeWifi.NativeWifi.GetCurrentConnection(itf.Id);
                    if (result != ManagedNativeWifi.ActionResult.Success || conn?.Bssid == null) continue;
                    string bssid = conn.Bssid.ToString();
                    foreach (var bss in ManagedNativeWifi.NativeWifi.EnumerateBssNetworks())
                        if (bss.Bssid.ToString() == bssid) return bss.Channel;
                }
            }
            catch { /* Wi-Fi pois päältä tai sovitin monitor-tilassa */ }
            return 0;
        }

        /// <summary>Tämän koneen omat MAC-osoitteet.</summary>
        public static List<string> GetOwnMacs()
        {
            try
            {
                return NetworkInterface.GetAllNetworkInterfaces()
                    .Select(n => n.GetPhysicalAddress().GetAddressBytes())
                    .Where(b => b.Length == 6 && b.Any(x => x != 0))
                    .Select(b => string.Join(":", b.Select(x => x.ToString("X2"))))
                    .Distinct().ToList();
            }
            catch { return new List<string>(); }
        }

        private static List<IPAddress> Gateways(AddressFamily family)
        {
            try
            {
                return NetworkInterface.GetAllNetworkInterfaces()
                    .Where(n => n.OperationalStatus == OperationalStatus.Up)
                    .SelectMany(n => n.GetIPProperties().GatewayAddresses)
                    .Select(g => g.Address)
                    .Where(a => a.AddressFamily == family).ToList();
            }
            catch (Exception ex)
            {
                AppLogger.Log($"[GW] {ex.Message}");
                return new List<IPAddress>();
            }
        }

        public static bool IsPrivateIpv4(string ip)
        {
            if (!IPAddress.TryParse(ip, out var a) || a.AddressFamily != AddressFamily.InterNetwork)
                return false;
            byte[] b = a.GetAddressBytes();
            return b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                   (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254);
        }

        /// <summary>Onko osoite julkisessa internetissä. Muita ei koskaan lähetetä ulkoisille palveluille.</summary>
        public static bool IsPublicIp(string text)
        {
            if (!IPAddress.TryParse(text, out var a)) return false;
            if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
            byte[] b = a.GetAddressBytes();
            if (a.AddressFamily == AddressFamily.InterNetworkV6)
                return (b[0] & 0xE0) == 0x20 &&                                        // 2000::/3
                       !(b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8); // dokumentaatio
            return !(IsPrivateIpv4(a.ToString()) || b[0] == 0 || b[0] == 127 || b[0] >= 224 ||
                     (b[0] == 100 && b[1] >= 64 && b[1] <= 127) ||                     // operaattorin NAT
                     (b[0] == 192 && b[1] == 0 && b[2] is 0 or 2) ||
                     (b[0] == 198 && b[1] is 18 or 19) ||
                     (b[0] == 198 && b[1] == 51 && b[2] == 100) ||
                     (b[0] == 203 && b[1] == 0 && b[2] == 113));
        }

        // Yleisimmät kaksiosaiset päätteet. Ei täydellinen Public Suffix List.
        private static readonly HashSet<string> TwoPartSuffixes = new(StringComparer.OrdinalIgnoreCase)
        {
            "co.uk","org.uk","ac.uk","gov.uk","com.au","net.au","org.au","co.nz","co.jp","ne.jp","or.jp",
            "co.kr","com.cn","com.tw","com.hk","com.sg","co.in","com.br","com.mx","com.ar","com.tr",
            "co.za","co.il","com.ua","com.pl","com.lv","gov.lv","edu.lv","org.lv","id.lv","net.lv"
        };

        /// <summary>"a.b.example.co.uk" → "example.co.uk". IP-osoite palautuu sellaisenaan.</summary>
        public static string GetRegistrableDomain(string domain)
        {
            if (string.IsNullOrEmpty(domain)) return domain;
            string d = domain.TrimEnd('.');
            if (IPAddress.TryParse(d, out _)) return d;
            var p = d.Split('.');
            if (p.Length <= 2) return d;
            int take = TwoPartSuffixes.Contains(p[^2] + "." + p[^1]) ? 3 : 2;
            return string.Join(".", p.Skip(p.Length - take));
        }
    }

    /// <summary>Estää automaattisen torjunnan kohdistumisen omiin laitteisiin.</summary>
    public static class BlockGuard
    {
        public static bool IsProtected(string mac, IEnumerable<string> protectedMacs)
        {
            string m = Normalize(mac);
            if (m.Length != 12) return true;                                   // viallinen osoite
            if ((Convert.ToInt32(m.Substring(0, 2), 16) & 1) != 0) return true; // broadcast/multicast
            return protectedMacs != null && protectedMacs.Any(p => Normalize(p) == m);
        }

        private static string Normalize(string mac)
        {
            string s = new string((mac ?? "").Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();
            return s;
        }
    }
}
