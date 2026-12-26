using System;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using ManagedNativeWifi;

namespace WifiAnalyzerPro
{
    /// <summary>Verkko, johon kone on yhdistetty. Gateway on tyhjä, jos yhteyttä ei ole.</summary>
    public readonly record struct NetworkId(string Gateway, string AdapterId, string Ssid)
    {
        public bool IsConnected => !string.IsNullOrEmpty(Gateway);

        public static NetworkId Current()
        {
            try
            {
                var nic = NetworkInterface.GetAllNetworkInterfaces()
                    .Where(n => n.OperationalStatus == OperationalStatus.Up)
                    .Select(n => (Nic: n, Gw: n.GetIPProperties().GatewayAddresses.Select(g => g.Address)
                        .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !a.Equals(IPAddress.Any))))
                    .FirstOrDefault(x => x.Gw != null);
                return nic.Nic == null ? new NetworkId("", "", "")
                                       : new NetworkId(nic.Gw.ToString(), nic.Nic.Id, ReadSsid(nic.Nic));
            }
            catch (Exception ex)
            {
                AppLogger.Log($"[Verkko] {ex.Message}");
                return new NetworkId("", "", "");
            }
        }

        private static string ReadSsid(NetworkInterface nic)
        {
            if (nic.NetworkInterfaceType != NetworkInterfaceType.Wireless80211 || !Guid.TryParse(nic.Id, out var id)) return "";
            try
            {
                var (result, conn) = NativeWifi.GetCurrentConnection(id);
                return result == ActionResult.Success ? conn?.Ssid?.ToString() ?? "" : "";
            }
            catch { return ""; } // esim. sijaintilupa puuttuu
        }
    }

    /// <summary>
    /// Huomaa, kun kone siirtyy toiseen verkkoon. Ilman tätä uusi reititin näyttäisi hyökkääjältä,
    /// koska monessa verkossa reitittimen osoite on sama 192.168.1.1.
    /// Saman nimisen verkon reitittimen vaihtuminen EI ole verkon vaihto: se voi olla hyökkäys.
    /// </summary>
    public sealed class NetworkTracker
    {
        private readonly Func<NetworkId> _read;
        private readonly object _lock = new();
        private NetworkId _known;
        private bool _wasDisconnected;

        /// <summary>Kone on uudessa verkossa.</summary>
        public event Action<NetworkId> Changed;

        public NetworkTracker(Func<NetworkId> read = null) => _read = read ?? NetworkId.Current;

        /// <summary>Lukee verkon tilan. Palauttaa true, jos verkko vaihtui.</summary>
        public bool Check()
        {
            NetworkId now;
            lock (_lock)
            {
                now = _read();
                if (!now.IsConnected) { _wasDisconnected = _known.IsConnected; return false; }
                // Kaapeliverkolla ei ole nimeä, joten irrotus ja uusi kytkentä tulkitaan uudeksi verkoksi
                bool replugged = _wasDisconnected && now.Ssid.Length == 0;
                _wasDisconnected = false;
                if (now == _known && !replugged) return false;
                _known = now;
            }
            AppLogger.Log($"[Verkko] Yhdistetty: reititin {now.Gateway}");
            Changed?.Invoke(now);
            return true;
        }

        /// <summary>Onko kone juuri siirtymässä verkosta toiseen. Tällöin uuden verkon palvelimia ei tunneta vielä.</summary>
        public bool IsChanging()
        {
            var now = _read();
            lock (_lock) return !now.IsConnected || now != _known;
        }
    }
}
