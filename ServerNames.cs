using System;
using System.Collections.Generic;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace WifiAnalyzerPro
{
    /// <summary>Muistaa, millä nimellä kuhunkin IP-osoitteeseen on viimeksi otettu yhteys.</summary>
    public sealed class ServerNames
    {
        private const int MaxRemembered = 5000;
        private static readonly Regex Valid = new(@"^[A-Za-z0-9._-]{1,253}$", RegexOptions.Compiled);
        private readonly object _lock = new();
        private readonly Dictionary<string, string> _names = new();

        public void Remember(string ip, string name)
        {
            // Nimi tulee verkosta, joten hyväksytään vain verkkotunnuksen merkit
            if (string.IsNullOrEmpty(ip) || name == null || !Valid.IsMatch(name)) return;
            lock (_lock)
            {
                if (_names.Count >= MaxRemembered) _names.Clear();
                _names[ip] = name.ToLowerInvariant();
            }
        }

        public string Get(string ip)
        {
            lock (_lock) return ip != null && _names.TryGetValue(ip, out var n) ? n : null;
        }
    }

    /// <summary>Lukee DNS-vastauksesta, mitkä osoitteet kysytty nimi sai.</summary>
    public static class DnsAnswer
    {
        public static bool TryParse(byte[] data, int ipOff, out string name, out List<string> addresses)
        {
            name = null; addresses = new List<string>();
            if (!IpPacket.TryGetTransport(data, ipOff, out int protocol, out int udp) ||
                protocol != IpPacket.Udp || udp + 20 > data.Length || U16(data, udp) != 53) return false;

            int dns = udp + 8;
            if ((U16(data, dns + 2) & 0x8000) == 0 || U16(data, dns + 4) != 1) return false;
            int answers = U16(data, dns + 6);

            int pos = dns + 12;
            var sb = new StringBuilder();
            while (true)
            {
                if (pos >= data.Length) return false;
                int len = data[pos++];
                if (len == 0) break;
                if (len > 63 || pos + len > data.Length) return false;
                if (sb.Length > 0) sb.Append('.');
                sb.Append(Encoding.ASCII.GetString(data, pos, len));
                pos += len;
            }
            pos += 4; // kysymyksen tyyppi ja luokka

            for (int i = 0; i < answers; i++)
            {
                if (!SkipName(data, ref pos) || pos + 10 > data.Length) break;
                int type = U16(data, pos), length = U16(data, pos + 8);
                pos += 10;
                if (pos + length > data.Length) break;
                if ((type == 1 && length == 4) || (type == 28 && length == 16))
                    addresses.Add(new IPAddress(data.AsSpan(pos, length)).ToString());
                pos += length;
            }
            name = sb.ToString();
            return name.Length > 0 && addresses.Count > 0;
        }

        private static bool SkipName(byte[] d, ref int pos)
        {
            while (pos < d.Length)
            {
                int len = d[pos++];
                if (len == 0) return true;
                if ((len & 0xC0) == 0xC0) { pos++; return pos <= d.Length; }
                pos += len;
            }
            return false;
        }

        private static int U16(byte[] d, int i) => (d[i] << 8) | d[i + 1];
    }
}
