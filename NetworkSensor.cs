using System;
using System.Collections.Generic;
using System.Linq;
using SharpPcap;
using SharpPcap.LibPcap;

namespace WifiAnalyzerPro
{
    /// <summary>
    /// Verkkosensori — Ethernet-adapteri, SPAN-portti tai TAP-laite.
    ///
    /// Käyttötapaukset:
    ///   A) SPAN-portti: kytkin peilaa kaiken lähiverkon liikenteen
    ///      yhdelle portille → nähdään KAIKKI laitteiden liikenne
    ///   B) Erillinen NIC: kytketään verkko-kytkimen mirror-porttiin
    ///   C) Sama NIC kuin Wi-Fi mutta Ethernet-tilassa (rajoitetumpi)
    ///
    /// Ero RadioSensor:iin:
    ///   + Näkee tukiaseman/reitittimen Ethernet-puolella post-WPA-liikenteen
    ///   + WPA2/3-radiosalaus on tässä kaappauspisteessä jo purettu
    ///   + Ethernet II -kehykset, DNS, TLS-metatiedot, ARP, DHCP ja IPv6
    ///   − Ei 802.11 management-kehyksiä (Beacon, Probe, Deauth)
    ///   − Ei EAPOL-tunnistusta 802.11-tasolla
    ///   − Ei pura TLS/HTTPS-sovellussisältöä
    ///
    /// Konfiguraatio:
    ///   WifiConfig.NetworkSensorInterface = "Ethernet" tai "Intel(R) Ethernet..."
    ///   Tyhjä = ensimmäinen saatavilla oleva Ethernet-adapteri
    /// </summary>
    public sealed class NetworkSensor : ISensorSource
    {
        // ── Tapahtumat ────────────────────────────────────────────

        public event Action<PassiveBeaconInfo>             BeaconReceived       { add { } remove { } }
        public event Action<DeauthEvent>                   DeauthReceived       { add { } remove { } }
        public event Action<int>                           RtsReceived          { add { } remove { } }
        public event Action<int>                           CtsReceived          { add { } remove { } }
        public event Action<string, string, string>        DnsQueryDetected;
        public event Action<string, int, string>           DnsWithProcessContext { add { } remove { } }
        public event Action<string, string, string>        TlsSniDetected;
        public event Action<string, string, string>        JA3Detected;
        public event Action<string, string, string>        JA4Detected;
        public event Action<string, string, string, bool>  ArpPacketDetected;
        public event Action<byte[], int, string>           Ipv6PacketDetected;
        public event Action<RogueDhcpAlert>                RogueDhcpDetected;
        public event Action<string, string, byte[], int>   ProbeRequestDetected { add { } remove { } }
        public event Action<string, string>                EapolFrameDetected   { add { } remove { } }

        // ── Tila ──────────────────────────────────────────────────

        public SensorMode Mode      => SensorMode.Network;
        public string     Name      => "Verkkosensori";
        public string     Status    => _status;
        public bool       IsRunning => _device != null && _running;

        private string _status = "Pysäytetty";
        private bool   _running;
        private bool   _disposed;

        private ICaptureDevice  _device;
        private string          _interfaceName;
        private string          _knownGatewayIp = "";

        // ── Lifecycle ─────────────────────────────────────────────

        /// <summary>Automaattisesti havaittu yhdyskäytävä. Asetustiedoston arvo menee edelle.</summary>
        public void SetKnownGateway(string ip) => _knownGatewayIp = ip ?? "";

        public void Start(WifiConfig cfg)
        {
            if (_running || _disposed) return;

            _interfaceName  = cfg?.NetworkSensorInterface ?? "";
            if (!string.IsNullOrWhiteSpace(cfg?.KnownGatewayIp)) _knownGatewayIp = cfg.KnownGatewayIp;

            try
            {
                var devices = CaptureDeviceList.Instance;
                if (devices.Count == 0)
                {
                    _status = "Ei Npcap-laitteita";
                    return;
                }

                // Valitse adapteri: nimen perusteella tai ensimmäinen Ethernet
                _device = SelectDevice(devices, _interfaceName);
                if (_device == null)
                {
                    _status = $"Ethernet-adapteria '{_interfaceName}' ei löydy";
                    AppLogger.Log($"[NetworkSensor] {_status}");
                    AppLogger.Log($"[NetworkSensor] Saatavilla: " +
                        string.Join(", ", devices.Select(d => d.Name)));
                    return;
                }

                _device.OnPacketArrival += OnPacketArrival;
                _device.Open(DeviceModes.Promiscuous, 50);
                _device.StartCapture();

                _running = true;
                _status  = $"Kaappaa: {_device.Description ?? _device.Name}";
                AppLogger.Log($"[NetworkSensor] Käynnistyi: {_status}");
            }
            catch (Exception ex)
            {
                _status = $"Virhe: {ex.Message}";
                AppLogger.Log($"[NetworkSensor] Käynnistysvirhe: {ex.Message}");
            }
        }

        public void Stop()
        {
            _running = false;
            try
            {
                _device?.StopCapture();
                _device?.Close();
            }
            catch { }
            _device  = null;
            _status  = "Pysäytetty";
            AppLogger.Log("[NetworkSensor] Pysäytetty");
        }

        // ── Pakettikäsittely ──────────────────────────────────────

        private void OnPacketArrival(object sender, PacketCapture e)
        {
            try
            {
                var raw = e.GetPacket().Data;
                if (raw == null || raw.Length < 14) return;
                ProcessEthernetFrame(raw);
            }
            catch { }
        }

        private void ProcessEthernetFrame(byte[] data)
        {
            if (data.Length < 14) return;

            // Ethernet II: dst(6) + src(6) + ethertype(2)
            string srcMac    = FormatMac(data, 6);
            ushort etherType = (ushort)((data[12] << 8) | data[13]);
            int    ipOff     = 14;

            // ── VLAN-tagien purku (802.1Q 0x8100 ja QinQ 0x88A8) ──
            // Käytetään while-silmukkaa joka purkaa kaikki tagikerrokset oikeassa järjestyksessä:
            //   ulompi tagi (0x88A8) → sisempi tagi (0x8100) → varsinainen EtherType
            int vlanDepth = 0;
            while ((etherType == 0x8100 || etherType == 0x88A8) && vlanDepth < 2)
            {
                if (ipOff + 4 > data.Length) return;
                etherType = (ushort)((data[ipOff + 2] << 8) | data[ipOff + 3]);
                ipOff    += 4;
                vlanDepth++;
            }

            // ── ARP (0x0806) ──
            if (etherType == 0x0806)
            {
                TryHandleArp(data, ipOff, srcMac);
                return;
            }

            // ── IPv6 (0x86DD) — välitä IPv6Monitor:lle ──
            if (etherType == 0x86DD)
            {
                Ipv6PacketDetected?.Invoke(data, ipOff, srcMac);
                return;
            }

            if (etherType != 0x0800) return; // vain IPv4
            if (ipOff + 20 > data.Length) return;

            byte ipVer = (byte)((data[ipOff] >> 4) & 0xF);
            if (ipVer != 4) return;

            // ── DNS ──
            // Ei return:ia — sama paketti voi sisältää DNS-kyselyn JA DHCP-datan
            // eri kerroksilla. TLS ja DHCP tarkistetaan aina.
            string dns = HiddenNodeTracker.TryParseDnsQuery(data, ipOff);
            if (dns != null)
                DnsQueryDetected?.Invoke(dns, srcMac, "");

            // ── TLS SNI + JA3 ──
            string sni = HiddenNodeTracker.TryParseTlsSni(data, ipOff);
            if (sni != null)
            {
                TlsSniDetected?.Invoke(sni, srcMac, "");
                int tcpOff = TryGetTcpPayloadOffset(data, ipOff);
                if (tcpOff > 0)
                {
                    var ja3 = _ja3?.TryExtractJA3(data, srcMac, tcpOff);
                    if (ja3 != null)
                        JA3Detected?.Invoke(ja3.JA3Hash, srcMac, sni);
                    var ja4 = _ja4?.TryComputeJA4(data, srcMac, tcpOff);
                    if (ja4 != null)
                        JA4Detected?.Invoke(ja4.JA4, srcMac, sni);
                }
            }

            // ── DHCP (UDP 67/68) ──
            TryHandleDhcp(data, ipOff, srcMac);
        }

        // ── ARP-parsinta ──────────────────────────────────────────

        private void TryHandleArp(byte[] data, int off, string srcMac)
        {
            if (off + 28 > data.Length) return;
            ushort op = (ushort)((data[off + 6] << 8) | data[off + 7]);
            if (op != 1 && op != 2) return;

            string senderMac = FormatMac(data, off + 8);
            string senderIp  = $"{data[off+14]}.{data[off+15]}.{data[off+16]}.{data[off+17]}";
            string targetIp  = $"{data[off+24]}.{data[off+25]}.{data[off+26]}.{data[off+27]}";
            bool gratuitous  = senderIp == targetIp;

            ArpPacketDetected?.Invoke(senderMac, senderIp, targetIp, gratuitous);
        }

        // ── DHCP-parsinta ─────────────────────────────────────────

        private void TryHandleDhcp(byte[] data, int ipOff, string srcMac)
        {
            if (ipOff + 9 >= data.Length || data[ipOff + 9] != 17) return;

            int ipHdrLen = (data[ipOff] & 0x0F) * 4;
            int udpOff   = ipOff + ipHdrLen;
            if (udpOff + 8 > data.Length) return;

            ushort dstPort = (ushort)((data[udpOff + 2] << 8) | data[udpOff + 3]);
            if (dstPort != 67 && dstPort != 68) return;

            int dhcpOff = udpOff + 8;
            if (dhcpOff + 236 > data.Length) return;
            if (data[dhcpOff] != 2) return; // BOOTREPLY only

            string serverIp = $"{data[dhcpOff+20]}.{data[dhcpOff+21]}.{data[dhcpOff+22]}.{data[dhcpOff+23]}";

            byte msgType = 0; string router = null;
            int o = dhcpOff + 240;
            while (o < data.Length)
            {
                byte code = data[o];
                if (code == 255) break;
                if (code == 0)  { o++; continue; }
                if (o + 1 >= data.Length) break;
                int len = data[o + 1];
                if (code == 53 && len == 1 && o + 2 < data.Length) msgType = data[o + 2];
                // Optio 54 on palvelimen oma osoite; siaddr on usein tyhjä.
                if (code == 54 && len == 4 && o + 5 < data.Length)
                    serverIp = $"{data[o+2]}.{data[o+3]}.{data[o+4]}.{data[o+5]}";
                if (code == 3  && len == 4 && o + 5 < data.Length)
                    router = $"{data[o+2]}.{data[o+3]}.{data[o+4]}.{data[o+5]}";
                o += 2 + len;
            }

            if (msgType != 2 && msgType != 5) return;

            bool isRogue = !string.IsNullOrEmpty(_knownGatewayIp) &&
                           !string.IsNullOrEmpty(serverIp) &&
                           serverIp != "0.0.0.0" &&
                           !string.Equals(serverIp, _knownGatewayIp,
                               StringComparison.OrdinalIgnoreCase);
            if (!isRogue) return;

            RogueDhcpDetected?.Invoke(new RogueDhcpAlert
            {
                ServerMac      = srcMac,
                ServerIp       = serverIp,
                OfferedGateway = router ?? "?",
                KnownGatewayIp = _knownGatewayIp,
                Detail         = $"[Network] Rogue DHCP: {srcMac} ({serverIp}) tarjoaa GW={router ?? "?"}"
            });
        }

        // ── Kattavuus ─────────────────────────────────────────────

        public SensorCoverage GetCoverage() => new SensorCoverage
        {
            Mode                 = SensorMode.Network,
            Name                 = Name,
            IsRunning            = IsRunning,
            Status               = Status,
            InterfaceName        = _device?.Description ?? _interfaceName,
            Covers80211Management = false,
            CoversDns            = true,
            CoversTls            = true,
            CoversArp            = true,
            CoversDhcp           = true,
            CoversEapol          = false,
            CoversProcessContext = false,

            // Nykyisen SensorCoverage-mallin merkitys:
            // SPAN/TAP/Ethernet-puolella WPA2/3-radiosalaus on jo purettu.
            // TLS/HTTPS-sovellussisältö pysyy edelleen salattuna.
            CoversEncrypted      = IsRunning,
            FedModules           = new List<string>
            {
                "BeaconingDetector", "DnsTunnelDetector", "HiddenNodeTracker",
                "JA3Fingerprinter",  "ArpPoisoningDetector", "ThreatCorrelator",
                "BehaviorProfiler"
            }
        };

        // ── Apumetodit ────────────────────────────────────────────

        private static ICaptureDevice SelectDevice(
            CaptureDeviceList devices, string preference)
        {
            // 1. Nimen perusteella
            if (!string.IsNullOrWhiteSpace(preference))
            {
                var byName = devices.FirstOrDefault(d =>
                    (d.Description ?? "").Contains(preference, StringComparison.OrdinalIgnoreCase) ||
                    d.Name.Contains(preference, StringComparison.OrdinalIgnoreCase));
                if (byName != null) return byName;
            }
            // 2. Ensimmäinen Ethernet-tyyppinen (ei Wi-Fi, ei loopback)
            return devices.FirstOrDefault(d =>
            {
                string desc = (d.Description ?? "").ToLowerInvariant();
                return !desc.Contains("wireless") &&
                       !desc.Contains("wi-fi") &&
                       !desc.Contains("loopback") &&
                       !desc.Contains("bluetooth") &&
                       !desc.Contains("virtual");
            });
        }

        private static int TryGetTcpPayloadOffset(byte[] data, int ipOff)
        {
            if (ipOff + 20 > data.Length) return -1;
            if (data[ipOff + 9] != 6) return -1;
            int ipHdrLen  = (data[ipOff] & 0x0F) * 4;
            int tcpOff    = ipOff + ipHdrLen;
            if (tcpOff + 20 > data.Length) return -1;
            int tcpHdrLen = ((data[tcpOff + 12] >> 4) & 0xF) * 4;
            return tcpOff + tcpHdrLen;
        }

        private static string FormatMac(byte[] data, int off)
        {
            if (off + 6 > data.Length) return "";
            return $"{data[off]:X2}:{data[off+1]:X2}:{data[off+2]:X2}:" +
                   $"{data[off+3]:X2}:{data[off+4]:X2}:{data[off+5]:X2}";
        }

        // JA3Fingerprinter (käytetään Network-tasolla)
        private readonly JA3Fingerprinter _ja3 = new JA3Fingerprinter();
        private readonly JA4Fingerprinter _ja4 = new JA4Fingerprinter();

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            Stop();
        }
    }
}
