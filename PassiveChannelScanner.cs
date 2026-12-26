using System;
using System.Threading;
using System.Collections.Concurrent;
using System.Collections.Generic;

namespace WifiAnalyzerPro
{
    // ═══════════════════════════════════════════════════════════
    // PASSIIVINEN KANAVASKANNAUS
    //
    // KORJAUKSET tähän versioon:
    //   • Dictionary<string,PassiveBeaconInfo>:n käyttö Listin sijaan → O(1) per pkt.
    //   • BSS Load Element (IE 11) -parserointi → todellinen kanavakuorma.
    //   • Frekvenssin (MHz) talteenotto radiotapin Channel-kentästä → 6 GHz erottuu.
    //   • TSFT-kentän 8-tavun tasaus dokumentoitu (oli aiemmin clampattu 4:ään).
    // ═══════════════════════════════════════════════════════════

    public class PassiveChannelScanner : IDisposable
    {
        private volatile Func<string> _status = () => L.T("scanner_waiting");

        private readonly ConcurrentDictionary<string, PassiveBeaconInfo> _beacons =
            new(StringComparer.OrdinalIgnoreCase);

        public string Status => CaptureActive ? _status() : L.F("capture_line", InactiveReason());
        public event Action<PassiveBeaconInfo> BeaconReceived;

        /// <summary>Deauth/Disassoc-kehys havaittu — DeauthTracker kutsuu Record().</summary>
        public event Action<DeauthEvent> DeauthReceived;

        /// <summary>RTS-kehys havaittu kanavalla N.</summary>
        public event Action<int> RtsReceived;
        /// <summary>CTS-kehys havaittu kanavalla N.</summary>
        public event Action<int> CtsReceived;

        /// <summary>
        /// DNS-hostname havaittu avoimesta Data-kehyksestä.
        /// Parametrit: (hostname, sourceMac, bssid)
        /// </summary>
        public event Action<string, string, string> DnsQueryDetected;

        /// <summary>
        /// TLS SNI havaittu avoimesta Data-kehyksestä.
        /// Parametrit: (sni, sourceMac, bssid)
        /// </summary>
        public event Action<string, string, string> TlsSniDetected;

        /// <summary>JA3-sormenjälki TLS ClientHello:sta. Parametrit: (ja3Hash, srcMac, sni_or_empty)</summary>
        public event Action<string, string, string> JA3Detected;

        /// <summary>JA4-sormenjälki TLS ClientHello:sta. Parametrit: (ja4, srcMac, sni_or_empty)</summary>
        public event Action<string, string, string> JA4Detected;

        /// <summary>ARP-paketti. Parametrit: (senderMac, senderIp, targetIp, isGratuitous)</summary>
        public event Action<string, string, string, bool> ArpPacketDetected;

        /// <summary>IPv6-paketti havaittu. Parametrit: (rawData, ipv6Offset, srcMac)</summary>
        public event Action<byte[], int, string> Ipv6PacketDetected;

        /// <summary>Rogue DHCP OFFER — luvaton DHCP-palvelin havaittu.</summary>
        public event Action<RogueDhcpAlert> RogueDhcpDetected;

        /// <summary>
        /// Probe Request (subtype 4) havaittu.
        /// Parametrit: (sourceMac, probedSsid, rawData, macFrameOffset)
        /// WifiHoneypot tarkistaa kohdistuuko probe decoy-SSID:hen.
        /// </summary>
        public event Action<string, string, byte[], int> ProbeRequestDetected;

        // Avoimet BSSID:t DNS/TLS-analyysiin (päivitetään BeaconReceived:stä)
        private readonly ConcurrentDictionary<string, bool> _openNetworkBssids =
            new(StringComparer.OrdinalIgnoreCase);

        // Moottori kutsuu tätä jokaiselle kaapatulle paketille
        /// <summary>1 = Ethernet (tavallinen Windows-kaappaus), 127 = 802.11 + radiotap (monitor-tila).</summary>
        public int LinkType { get; set; } = 127;
        public bool Is80211 => LinkType == 127;

        /// <summary>false, jos kaappauslaitetta ei saatu auki. Silloin kattavuutta ei väitetä olevan.</summary>
        public bool CaptureActive { get; set; } = true;
        public Func<string> InactiveReason { get; set; } = () => L.T("capture_unavailable_short");

        /// <summary>Seuraa moottorin kaappausta, myös silloin kun se katkeaa tai vaihtaa sovitinta.</summary>
        public void Follow(WifiAnalyzerEngine engine)
        {
            void Update()
            {
                LinkType       = engine.CaptureLinkType;
                InactiveReason = () => engine.CaptureStatus;
                CaptureActive  = engine.IsCapturing;
            }
            engine.CaptureStateChanged += Update;
            engine.GatewayChanged      += SetKnownGateway;
            Update();
        }

        /// <summary>Pois päältä, kun Host-sensori analysoi saman liikenteen.</summary>
        public bool AnalyzeEthernet { get; set; } = true;

        private long _ethernetFrames;

        public void ProcessPacket(byte[] data, DateTime ts)
        {
            // Windows antaa WLAN-liikenteen Ethernet-kehyksinä, ellei monitor-tila ole käytössä.
            // Aiemmin ne tulkittiin radiotap-kehyksiksi, joten liikenne hylättiin
            // tai satunnaiset tavut luettiin 802.11-hallintakehyksiksi.
            if (LinkType == 1) { ProcessEthernetFrame(data); return; }
            if (LinkType != 127) return;

            try
            {
                if (data == null || data.Length < 8 || data[0] != 0) return; // radiotap-versio on aina 0
                int rtLen = data[2] | (data[3] << 8);
                if (rtLen < 8 || rtLen >= data.Length) return;

                int off = rtLen;
                if (off + 2 >= data.Length) return;

                byte fc0 = data[off];
                byte fc1 = data[off + 1];

                int frameType = (fc0 >> 2) & 0x3;
                int frameSubtype = (fc0 >> 4) & 0xF;

                switch (frameType)
                {
                    case 0: // Management
                        HandleManagementFrame(data, ts, off, frameSubtype, rtLen);
                        break;
                    case 1: // Control
                        HandleControlFrame(data, off, frameSubtype);
                        break;
                    case 2: // Data
                        HandleDataFrame(data, off, frameSubtype, fc1);
                        break;
                }
            }
            catch (Exception ex) { AppLogger.Log($"[Passive] ProcessPacket: {ex.Message}"); }
        }

        // ── Management-kehykset ───────────────────────────────────────

        /// <summary>Analysoi tämän koneen oman, jo puretun liikenteen: ARP, DHCP, DNS, TLS ja IPv6.</summary>
        private void ProcessEthernetFrame(byte[] data)
        {
            if (!AnalyzeEthernet || data == null || data.Length < 14) return;
            try
            {
                if (Interlocked.Increment(ref _ethernetFrames) % 500 == 1)
                    _status = () => L.F("scanner_own", _ethernetFrames);

                string srcMac = FormatMac(data, 6);
                int etherType = (data[12] << 8) | data[13];
                int off = 14;
                for (int i = 0; i < 2 && (etherType == 0x8100 || etherType == 0x88A8); i++)
                {
                    if (off + 4 > data.Length) return;
                    etherType = (data[off + 2] << 8) | data[off + 3];
                    off += 4;
                }

                switch (etherType)
                {
                    case 0x0806: TryHandleArp(data, off, srcMac); break;
                    case 0x86DD:
                        Ipv6PacketDetected?.Invoke(data, off, srcMac);
                        AnalyzeIp(data, off, srcMac, "");
                        break;
                    case 0x0800: AnalyzeIp(data, off, srcMac, ""); break;
                }
            }
            catch (Exception ex) { AppLogger.Log($"[Passive] Ethernet: {ex.Message}"); }
        }

        private void HandleManagementFrame(byte[] data, DateTime ts,
            int off, int subtype, int rtLen)
        {
            switch (subtype)
            {
                case 8:  // Beacon
                case 5:  // Probe Response
                    var info = Parse80211Beacon(data, ts, rtLen);
                    if (info == null || string.IsNullOrEmpty(info.Bssid)) return;
                    _beacons[info.Bssid] = info;
                    // Rekisteröi avoin verkko DNS/TLS-analyysiin
                    if (info.Security == "Open")
                        _openNetworkBssids[info.Bssid] = true;
                    else
                        _openNetworkBssids.TryRemove(info.Bssid, out _);
                    _status = () => L.F("scanner_passive", _beacons.Count);
                    BeaconReceived?.Invoke(info);
                    break;

                case 10: // Disassociation
                case 12: // Deauthentication
                    // fc1 bit 6 = Protected Frame — välitetään PMF-ristikäyttöä varten
                    bool isProtectedMgmt = data.Length > off + 1 && (data[off + 1] & 0x40) != 0;
                    HandleDeauthFrame(data, off, subtype == 12, ts, isProtectedMgmt);
                    break;

                case 4:  // Probe Request — laite etsii tiettyä SSID:tä
                    if (off + 24 < data.Length)
                    {
                        string srcMac = FormatMac(data, off + 10);
                        string probed = ParseProbeRequestSsid(data, off + 24);
                        // ?.Invoke on atomiinen: ei race conditionia null-checkin ja kutsun välillä
                        if (!string.IsNullOrEmpty(probed))
                            ProbeRequestDetected?.Invoke(srcMac, probed, data, off);
                    }
                    break;

                case 0:  // Association Request — tulevaisuutta varten
                case 1:  // Association Response
                case 2:  // Reassociation Request
                case 3:  // Reassociation Response
                    // Failed Association -seuranta voidaan lisätä tänne
                    break;
            }
        }

        private void HandleDeauthFrame(byte[] data, int off, bool isDeauth,
            DateTime ts, bool isFrameProtected = false)
        {
            // Lähettäjä: Address 2 (bytes off+10..off+15)
            // Kohde:     Address 1 (bytes off+4..off+9)
            if (off + 24 > data.Length) return;

            string sender = FormatMac(data, off + 10);
            string target = FormatMac(data, off + 4);

            var evt = DeauthTracker.ParseFrame(data, off, sender, target,
                isDeauth, ts, isFrameProtected);
            DeauthReceived?.Invoke(evt);
        }

        // ── Control-kehykset (RTS/CTS) ────────────────────────────────

        private void HandleControlFrame(byte[] data, int off, int subtype)
        {
            // Kanavan selvitys: radiotap freq → kanava
            // Yksinkertaistettu: käytetään viimeksi parsittua kanavaa per BSSID
            // tai laskemme frekvenssin radiotapista (kts. Parse80211Beacon)
            switch (subtype)
            {
                case 11: RtsReceived?.Invoke(0); break; // kanava 0 = tuntematon
                case 12: CtsReceived?.Invoke(0); break;
            }
        }

        // ── Data-kehykset (DNS + TLS SNI) ────────────────────────────

        /// <summary>
        /// Tapahtuma kun EAPOL-protokollan kehys (EtherType 0x888E) havaitaan.
        /// Parametrit: (clientMac, bssidMac) — EapolTracker laskee eri AP:t per laite.
        /// EAPOL-Key-kehyksen kryptografisia kenttiä (nonce, MIC, Key Data) ei parsita.
        /// </summary>
        public event Action<string, string> EapolFrameDetected;
        public event Action<NewConnection> RemoteConnection;
        /// <summary>IP-osoitteelle selvisi nimi: (IP, nimi).</summary>
        public event Action<string, string> ServerNameSeen;

        private void HandleDataFrame(byte[] data, int off, int subtype, byte fc1)
        {
            if (off + 30 > data.Length) return;

            // Osoitteiden järjestys riippuu suunnasta: ToDS = laitteelta tukiasemalle, FromDS = tukiasemalta laitteelle
            bool toDs = (fc1 & 0x01) != 0, fromDs = (fc1 & 0x02) != 0;
            string addr1 = FormatMac(data, off + 4), addr2 = FormatMac(data, off + 10), addr3 = FormatMac(data, off + 16);
            if (toDs && fromDs) return; // tukiasemien välinen linkki
            string bssid  = toDs ? addr1 : fromDs ? addr2 : addr3;
            string srcMac = fromDs ? addr3 : addr2;
            string client = fromDs ? addr1 : addr2;

            // 802.11 LLC/SNAP offset: MAC(24) + [QoS(2)] → LLC alkaa tässä
            bool isQos = (subtype & 0x8) != 0;
            int llcOff = off + 24 + (isQos ? 2 : 0);

            if (llcOff + 8 > data.Length) return;

            // Tarkista LLC/SNAP tunniste (AA AA 03 + 3B OUI + 2B EtherType)
            if (data[llcOff] != 0xAA || data[llcOff + 1] != 0xAA || data[llcOff + 2] != 0x03)
                return;

            ushort etherType = (ushort)((data[llcOff + 6] << 8) | data[llcOff + 7]);
            int payloadOff = llcOff + 8;

            // ── EAPOL (EtherType 0x888E) — tunnistus riippumatta suojauksesta ──
            // 4-way handshaken Message 1 ja 2 lähetetään aina salaamattomina,
            // koska istuntoavain muodostuu vasta handshaken aikana.
            // Havaitsemme EAPOL-kättelyn käynnistymisen käyttäytymismallina
            // (kuinka monta eri AP:ta sama laite kättelee lyhyessä ajassa)
            // — emme parssi EAPOL-Key-kenttiä kryptografisten arvojen osalta.
            if (etherType == 0x888E)
            {
                EapolFrameDetected?.Invoke(client, bssid);
                return;
            }

            // ── ARP (EtherType 0x0806) — kaikista verkoista (ei Protected-vaatimusta) ──
            if (etherType == 0x0806)
            {
                TryHandleArp(data, payloadOff, srcMac);
                return;
            }

            // ── IPv6 (EtherType 0x86DD) — NDP/RA/DHCPv6 ─────────────────────────
            if (etherType == 0x86DD)
            {
                Ipv6PacketDetected?.Invoke(data, payloadOff, srcMac);
            }

            // ── IPv4 (EtherType 0x0800) — vain avoimet verkot ──────────────
            bool isProtected = (fc1 & 0x40) != 0;
            if (isProtected) return;
            if (!_openNetworkBssids.ContainsKey(bssid)) return;
            if (etherType != 0x0800 && etherType != 0x86DD) return;

            AnalyzeIp(data, payloadOff, srcMac, bssid);
        }

        private void AnalyzeIp(byte[] data, int payloadOff, string srcMac, string bssid)
        {
            if (payloadOff + 20 > data.Length) return;

            if (IpPacket.TryGetNewConnection(data, payloadOff, srcMac, out var connection))
                RemoteConnection?.Invoke(connection);
            if (DnsAnswer.TryParse(data, payloadOff, out string answerName, out var addresses))
                foreach (string ip in addresses) ServerNameSeen?.Invoke(ip, answerName);

            // DNS
            string dns = HiddenNodeTracker.TryParseDnsQuery(data, payloadOff);
            if (dns != null)
            {
                DnsQueryDetected?.Invoke(dns, srcMac, bssid);
                return;
            }
            // TLS SNI + JA3
            string sni = HiddenNodeTracker.TryParseTlsSni(data, payloadOff);
            if (sni != null)
            {
                ServerNameSeen?.Invoke(IpPacket.DestinationIp(data, payloadOff), sni);
                TlsSniDetected?.Invoke(sni, srcMac, bssid);
                // JA3 + JA4: parsitaan TCP-hyötykuormasta suoraan
                int tcpOff = IpPacket.TcpPayloadOffset(data, payloadOff);
                if (IpPacket.HasCompleteTlsRecord(data, tcpOff))
                {
                    var ja3 = _ja3.TryExtractJA3(data, srcMac, tcpOff);
                    if (ja3 != null)
                        JA3Detected?.Invoke(ja3.JA3Hash, srcMac, sni);

                    var ja4 = _ja4.TryComputeJA4(data, srcMac, tcpOff);
                    if (ja4 != null)
                        JA4Detected?.Invoke(ja4.JA4, srcMac, sni);
                }
            }

            // DHCP (UDP dst port 67/68)
            if (data[payloadOff] >> 4 == 4) TryHandleDhcp(data, payloadOff, srcMac);
        }

        // ── ARP-parsinta ──────────────────────────────────────────────

        private void TryHandleArp(byte[] data, int off, string srcMac)
        {
            // ARP: hw_type(2), proto_type(2), hw_len(1), proto_len(1), op(2),
            //      sender_hw(6), sender_proto(4), target_hw(6), target_proto(4) = 28 B
            if (off + 28 > data.Length) return;
            ushort op = (ushort)((data[off + 6] << 8) | data[off + 7]);
            if (op != 1 && op != 2) return; // 1=Request, 2=Reply

            string senderMac = FormatMac(data, off + 8);
            string senderIp = $"{data[off + 14]}.{data[off + 15]}.{data[off + 16]}.{data[off + 17]}";
            string targetIp = $"{data[off + 24]}.{data[off + 25]}.{data[off + 26]}.{data[off + 27]}";
            bool gratuitous = senderIp == targetIp; // GratuitousARP

            ArpPacketDetected?.Invoke(senderMac, senderIp, targetIp, gratuitous);
        }

        // ── DHCP-parsinta ─────────────────────────────────────────────

        private string _knownGatewayIp = "";
        public void SetKnownGateway(string ip) => _knownGatewayIp = ip ?? "";

        private void TryHandleDhcp(byte[] data, int ipOff, string srcMac)
        {
            // UDP dst port 67 tai 68
            if (ipOff + 9 >= data.Length) return;
            if (data[ipOff + 9] != 17) return; // proto != UDP

            int ipHdrLen = (data[ipOff] & 0x0F) * 4;
            int udpOff = ipOff + ipHdrLen;
            if (udpOff + 8 > data.Length) return;

            ushort dstPort = (ushort)((data[udpOff + 2] << 8) | data[udpOff + 3]);
            if (dstPort != 67 && dstPort != 68) return;

            int dhcpOff = udpOff + 8;
            // BOOTP: op(1), htype(1), hlen(1), hops(1), xid(4), secs(2), flags(2),
            //        ciaddr(4), yiaddr(4), siaddr(4), giaddr(4), chaddr(16)...
            if (dhcpOff + 44 > data.Length) return;
            byte op = data[dhcpOff]; // 2 = BOOTREPLY (DHCP OFFER/ACK)
            if (op != 2) return;

            // siaddr (next server, dhcpOff+20) on usein 0.0.0.0 — käytetään vain fallbackina.
            // Option 54 (Server Identifier) on DHCP-palvelimen virallinen IP-osoite.
            string siaddrIp = $"{data[dhcpOff + 20]}.{data[dhcpOff + 21]}.{data[dhcpOff + 22]}.{data[dhcpOff + 23]}";

            // Parsitaan options: DHCP Message Type (53), Router (3), Server Identifier (54)
            int optOff = dhcpOff + 236; // BOOTP-otsikko (236 B)
            if (optOff + 4 > data.Length) return;

            byte msgType = 0;
            string router = null;
            string serverIdOpt = null; // Option 54 — luotettavin palvelimen IP

            int o = optOff + 4; // ohita magic cookie 63825363
            while (o < data.Length)
            {
                byte code = data[o];
                if (code == 255) break; // END
                if (code == 0) { o++; continue; } // PAD
                if (o + 1 >= data.Length) break;
                int len = data[o + 1];
                if (o + 2 + len > data.Length) break; // bounds guard

                switch (code)
                {
                    case 53 when len == 1:
                        msgType = data[o + 2];
                        break;
                    case 3 when len >= 4:
                        router = $"{data[o + 2]}.{data[o + 3]}.{data[o + 4]}.{data[o + 5]}";
                        break;
                    case 54 when len == 4:
                        // Server Identifier — tämä on DHCP-palvelimen oikea IP
                        serverIdOpt = $"{data[o + 2]}.{data[o + 3]}.{data[o + 4]}.{data[o + 5]}";
                        break;
                }
                o += 2 + len;
            }

            if (msgType != 2 && msgType != 5) return; // vain OFFER (2) ja ACK (5)

            // Option 54 on auktoritatiivinen; siaddr fallback jos 54 puuttuu
            string serverIp = serverIdOpt
                ?? (siaddrIp != "0.0.0.0" ? siaddrIp : null);
            if (string.IsNullOrEmpty(serverIp)) return;

            // Rogue DHCP: palvelimen IP ei täsmää tunnetun gatewayn/DHCP-palvelimen kanssa
            bool isRogue = !string.IsNullOrEmpty(_knownGatewayIp) &&
                           serverIp != "0.0.0.0" &&
                           !serverIp.StartsWith("0.") &&
                           !string.Equals(serverIp, _knownGatewayIp,
                               StringComparison.OrdinalIgnoreCase);

            if (!isRogue) return;

            var alert = new RogueDhcpAlert
            {
                ServerMac = srcMac,
                ServerIp = serverIp,
                OfferedGateway = router ?? "?",
                KnownGatewayIp = _knownGatewayIp,
                Detail = L.F("msg_rogue_dhcp", srcMac, serverIp,
                             serverIdOpt != null ? "via Opt54" : "via siaddr", router ?? "?", _knownGatewayIp)
            };
            AppLogger.Log($"[RogueDHCP] {alert.Detail}");
            RogueDhcpDetected?.Invoke(alert);
        }

        // ── JA3/JA4 sormenjälki-instanssit ────────────────────────────

        private readonly JA3Fingerprinter _ja3 = new JA3Fingerprinter();
        private readonly JA4Fingerprinter _ja4 = new JA4Fingerprinter();

        // ── Beacon-parsinta (alkuperäinen + kyvykkyyslaajennus) ──────

        private static PassiveBeaconInfo Parse80211Beacon(byte[] data, DateTime ts, int rtLen)
        {
            try
            {
                if (data == null || data.Length < 36) return null;
                if (rtLen < 8 || rtLen >= data.Length) return null;

                uint present = (uint)(data[4] | (data[5] << 8) | (data[6] << 16) | (data[7] << 24));

                // Perus radiotap-kenttäparsinta (TSFT=0, Flags=1, Rate=2, Channel=3, FHSS=4, Signal=5)
                int[] fieldSizes = { 8, 1, 1, 4, 2, 1 };
                int[] alignSizes = { 8, 1, 1, 2, 2, 1 };

                int rssi = -100;
                int frequencyMhz = 0;
                int fieldOff = FrameCapabilityParser.RadiotapFieldsStart(data, rtLen);

                for (int bit = 0; bit < fieldSizes.Length; bit++)
                {
                    if ((present & (1u << bit)) == 0) continue;
                    int align = alignSizes[bit];
                    if (align > 1 && (fieldOff % align) != 0)
                        fieldOff += align - (fieldOff % align);
                    if (fieldOff + fieldSizes[bit] > data.Length) break;
                    if (bit == 3) frequencyMhz = data[fieldOff] | (data[fieldOff + 1] << 8);
                    else if (bit == 5) rssi = (sbyte)data[fieldOff];
                    fieldOff += fieldSizes[bit];
                }

                // ── Radiotap-laajennukset: Rate (bit 2) ja Noise (bit 6) ──
                var (framRateMbps, noiseDdBm) = FrameCapabilityParser.ParseRadiotapExtras(
                    data, present, rtLen);

                int off = rtLen;
                if (off + 24 >= data.Length) return null;

                byte fc0 = data[off];
                if (((fc0 >> 2) & 0x3) != 0) return null;
                int fsubtype = (fc0 >> 4) & 0xF;
                if (fsubtype != 8 && fsubtype != 5) return null;

                int bssidOff = off + 16;
                if (bssidOff + 6 > data.Length) return null;
                string bssid = FormatMac(data, bssidOff);

                int beaconTu = 0;
                if (off + 24 + 10 <= data.Length)
                    beaconTu = data[off + 24 + 8] | (data[off + 24 + 9] << 8);

                int bodyOff = off + 24 + 12;
                if (bodyOff >= data.Length) return null;

                // ── IE-parsinta (perustiedot) ─────────────────────────
                string ssid = ""; int channel = 0; string security = "Open";
                int? channelUtilization = null;
                int? stationCount = null;
                bool wpsEnabled = false;
                int pos = bodyOff;

                while (pos + 1 < data.Length)
                {
                    byte tagId = data[pos];
                    byte tagLen = data[pos + 1];
                    pos += 2;
                    if (pos + tagLen > data.Length) break;
                    switch (tagId)
                    {
                        case 0:
                            if (tagLen > 0)
                                try { ssid = System.Text.Encoding.UTF8.GetString(data, pos, tagLen); }
                                catch { ssid = System.Text.Encoding.GetEncoding("iso-8859-1").GetString(data, pos, tagLen); }
                            break;
                        case 3: if (tagLen == 1) channel = data[pos]; break;
                        case 11:
                            if (tagLen >= 5)
                            {
                                stationCount = data[pos] | (data[pos + 1] << 8);
                                int rawUtil = data[pos + 2];
                                channelUtilization = (rawUtil * 100) / 255;
                            }
                            break;
                        case 48: security = ParseRsnSecurity(data, pos, tagLen); break;
                        case 221:
                            if (tagLen >= 4 &&
                                data[pos] == 0x00 && data[pos + 1] == 0x50 && data[pos + 2] == 0xF2)
                            {
                                if (data[pos + 3] == 0x01 && security == "Open") security = "WPA";
                                else if (data[pos + 3] == 0x04) wpsEnabled = true;
                            }
                            break;
                    }
                    pos += tagLen;
                }

                var info = new PassiveBeaconInfo
                {
                    Bssid = bssid,
                    Ssid = ssid,
                    Channel = channel,
                    Rssi = rssi,
                    BeaconIntervalTu = beaconTu,
                    Security = security,
                    WpsEnabled = wpsEnabled,
                    Seen = ts,
                    ChannelUtilization = channelUtilization,
                    StationCount = stationCount,
                    FrequencyMhz = frequencyMhz,
                    NoisedBm = noiseDdBm,
                    FrameRateMbps = framRateMbps,
                };

                // ── IE-kyvykkyyslaajennukset (HT/VHT/HE, roaming) ────
                FrameCapabilityParser.ParseCapabilityIEs(data, bodyOff, data.Length, info);

                return info;
            }
            catch (Exception ex) { AppLogger.Log($"[Passive] Parsinta: {ex.Message}"); return null; }
        }

        private static string ParseRsnSecurity(byte[] data, int pos, int len)
        {
            try
            {
                if (len < 8) return "WPA2";
                int offset = pos + 2 + 4;
                if (offset + 2 > pos + len) return "WPA2";
                int pairwiseCount = data[offset] | (data[offset + 1] << 8);
                offset += 2 + pairwiseCount * 4;
                if (offset + 2 > pos + len) return "WPA2";
                int akmCount = data[offset] | (data[offset + 1] << 8);
                offset += 2;
                bool hasPsk = false, hasSae = false, hasEap = false;
                for (int i = 0; i < akmCount && offset + 4 <= pos + len; i++, offset += 4)
                {
                    byte t = data[offset + 3];
                    if (t == 2) hasPsk = true;
                    if (t == 8) hasSae = true;
                    if (t == 1) hasEap = true;
                }
                if (hasSae && hasPsk) return "WPA2/3";
                if (hasSae) return "WPA3";
                if (hasEap) return "WPA2-Ent";
                return "WPA2";
            }
            catch { return "WPA2"; }
        }

        private static string FormatMac(byte[] data, int off)
            => string.Format("{0:X2}:{1:X2}:{2:X2}:{3:X2}:{4:X2}:{5:X2}",
                data[off], data[off + 1], data[off + 2], data[off + 3], data[off + 4], data[off + 5]);

        /// <summary>Parsii Probe Request -kehyksen SSID Information Elementistä (IE 0).</summary>
        private static string ParseProbeRequestSsid(byte[] data, int bodyOff)
        {
            if (bodyOff + 2 > data.Length) return "";
            if (data[bodyOff] != 0) return ""; // ei SSID-IE
            int len = data[bodyOff + 1];
            if (len == 0 || bodyOff + 2 + len > data.Length) return "";
            try { return System.Text.Encoding.UTF8.GetString(data, bodyOff + 2, len); }
            catch { return ""; }
        }

        public List<PassiveBeaconInfo> GetBeacons()
            => new List<PassiveBeaconInfo>(_beacons.Values);

        public PassiveBeaconInfo TryGet(string bssid)
            => bssid != null && _beacons.TryGetValue(bssid, out var v) ? v : null;

        public void Dispose() { }
    }

}
