using System;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;

namespace WifiAnalyzerPro
{
    /// <summary>Uusi lähtevä yhteys.</summary>
    public sealed record NewConnection(string RemoteIp, string SourceMac, int LocalPort, bool IsUdp);

    /// <summary>Selvittää Windowsin yhteystauluista, mikä ohjelma avasi yhteyden.</summary>
    public static class ConnectionOwner
    {
        private const int AfInet = 2, AfInet6 = 23, TcpAll = 5, UdpAll = 1;

        [DllImport("iphlpapi.dll")]
        private static extern uint GetExtendedTcpTable(byte[] table, ref int size, bool sort, int family, int tableClass, uint reserved);
        [DllImport("iphlpapi.dll")]
        private static extern uint GetExtendedUdpTable(byte[] table, ref int size, bool sort, int family, int tableClass, uint reserved);

        /// <summary>Ohjelman nimi ilman .exe-päätettä, tai null jos yhteys ehti jo sulkeutua.</summary>
        public static string FindProcessName(NewConnection c)
        {
            if (!OperatingSystem.IsWindows() || !IPAddress.TryParse(c.RemoteIp, out var remote)) return null;
            try
            {
                bool v6   = remote.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6;
                byte[] table = ReadTable(c.IsUdp, v6 ? AfInet6 : AfInet);
                int pid   = FindPid(table, c.IsUdp, v6, c.LocalPort, remote.GetAddressBytes());
                if (pid <= 0) return null;
                using var p = Process.GetProcessById(pid);
                return p.ProcessName;
            }
            catch (Exception ex) { AppLogger.Log($"[Yhteys] Ohjelman haku: {ex.Message}"); return null; }
        }

        private static byte[] ReadTable(bool udp, int family)
        {
            int size = 32 * 1024;
            for (int attempt = 0; attempt < 5; attempt++) // taulu voi kasvaa kutsujen välissä
            {
                var buffer = new byte[size];
                uint result = udp ? GetExtendedUdpTable(buffer, ref size, false, family, UdpAll, 0)
                                  : GetExtendedTcpTable(buffer, ref size, false, family, TcpAll, 0);
                if (result == 0) return buffer;
                if (result != 122) break; // 122 = puskuri liian pieni
                size += 4096;
            }
            return Array.Empty<byte>();
        }

        /// <summary>
        /// Rivien rakenne: MIB_TCPROW_OWNER_PID, MIB_TCP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID ja MIB_UDP6ROW_OWNER_PID.
        /// UDP-taulussa ei ole vastapuolen osoitetta, joten siinä verrataan vain omaa porttia.
        /// </summary>
        internal static int FindPid(byte[] table, bool udp, bool v6, int localPort, byte[] remote)
        {
            if (table.Length < 4) return 0;
            var (rowSize, port, remoteAt, pid) = (udp, v6) switch
            {
                (false, false) => (24, 8, 12, 20),
                (false, true)  => (56, 20, 24, 52),
                (true, false)  => (12, 4, -1, 8),
                (true, true)   => (28, 20, -1, 24),
            };
            int rows = BitConverter.ToInt32(table, 0);
            for (int i = 0; i < rows; i++)
            {
                int row = 4 + i * rowSize;
                if (row + rowSize > table.Length) break;
                if (((table[row + port] << 8) | table[row + port + 1]) != localPort) continue;
                if (remoteAt >= 0 && !table.AsSpan(row + remoteAt, remote.Length).SequenceEqual(remote)) continue;
                return BitConverter.ToInt32(table, row + pid);
            }
            return 0;
        }
    }
}
