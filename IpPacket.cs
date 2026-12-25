using System;

namespace WifiAnalyzerPro
{
    /// <summary>IP- ja TCP-otsikoiden yhteinen luku. Tukee IPv4:ää ja IPv6:ta.</summary>
    public static class IpPacket
    {
        public const int Tcp = 6, Udp = 17;

        /// <summary>Palauttaa kuljetuskerroksen protokollan ja sen alkukohdan.</summary>
        public static bool TryGetTransport(byte[] data, int off, out int protocol, out int transportOff)
        {
            protocol = -1; transportOff = -1;
            if (data == null || off < 0 || off + 20 > data.Length) return false;

            int version = data[off] >> 4;
            if (version == 4)
            {
                int headerLen = (data[off] & 0x0F) * 4;
                // Myöhemmissä fragmenteissa ei ole TCP/UDP-otsikkoa
                int fragment = ((data[off + 6] & 0x1F) << 8) | data[off + 7];
                if (headerLen < 20 || fragment != 0) return false;
                protocol     = data[off + 9];
                transportOff = off + headerLen;
                return transportOff < data.Length;
            }
            if (version != 6 || off + 40 > data.Length) return false;

            int next = data[off + 6];
            int pos  = off + 40;
            for (int i = 0; i < 8; i++)
            {
                switch (next)
                {
                    case 0: case 43: case 60:            // hop-by-hop, routing, destination options
                        if (pos + 2 > data.Length) return false;
                        next = data[pos];
                        pos += (data[pos + 1] + 1) * 8;
                        continue;
                    case 44:                             // fragmentti
                        if (pos + 8 > data.Length) return false;
                        if (((data[pos + 2] << 8) | (data[pos + 3] & 0xF8)) != 0) return false;
                        next = data[pos];
                        pos += 8;
                        continue;
                }
                protocol = next; transportOff = pos;
                return pos < data.Length;
            }
            return false;
        }

        /// <summary>
        /// Tunnistaa uuden lähtevän yhteyden: TCP SYN tai QUIC (UDP 443).
        /// </summary>
        public static bool TryGetNewConnection(byte[] data, int off, string sourceMac, out NewConnection connection)
        {
            connection = null;
            if (!TryGetTransport(data, off, out int protocol, out int t)) return false;
            bool isNew = protocol switch
            {
                Tcp => t + 14 <= data.Length && (data[t + 13] & 0x12) == 0x02,  // SYN ilman ACKia
                Udp => t + 4 <= data.Length && ((data[t + 2] << 8) | data[t + 3]) == 443,
                _   => false
            };
            if (!isNew) return false;
            connection = new NewConnection(DestinationIp(data, off), sourceMac,
                (data[t] << 8) | data[t + 1], protocol == Udp);
            return true;
        }

        /// <summary>Kohdeosoite paketista, jonka TryGetTransport on hyväksynyt.</summary>
        public static string DestinationIp(byte[] data, int off)
            => new System.Net.IPAddress(data[off] >> 4 == 4
                ? data.AsSpan(off + 16, 4) : data.AsSpan(off + 24, 16)).ToString();

        /// <summary>TCP-hyötykuorman alku, tai -1.</summary>
        public static int TcpPayloadOffset(byte[] data, int ipOff)
        {
            if (!TryGetTransport(data, ipOff, out int protocol, out int tcp) || protocol != Tcp) return -1;
            if (tcp + 20 > data.Length) return -1;
            int headerLen = (data[tcp + 12] >> 4) * 4;
            return headerLen >= 20 && tcp + headerLen < data.Length ? tcp + headerLen : -1;
        }

        /// <summary>
        /// Onko koko TLS-tietue mukana. Usealle paketille jakautuneesta ClientHellosta
        /// laskettu JA3/JA4 olisi väärä.
        /// </summary>
        public static bool HasCompleteTlsRecord(byte[] data, int off)
            => off >= 0 && off + 5 <= data.Length &&
               off + 5 + ((data[off + 3] << 8) | data[off + 4]) <= data.Length;
    }
}
