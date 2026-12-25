using System;
using System.Collections.Generic;

namespace WifiAnalyzerPro
{
    // ── Sensoritilat ──────────────────────────────────────────────

    public enum SensorMode
    {
        /// <summary>
        /// 802.11 radio-kaappaus promiscuous-tilassa (Npcap/WLAN-adapteri).
        /// Näkee: Beacon, Probe, Deauth, Management-kehykset, avoimet data-kehykset.
        /// Ei näe: salattu liikenne omassa verkoissa.
        /// </summary>
        Radio   = 1,

        /// <summary>
        /// Windows-koneen oma liikenne (Pktmon + ETW).
        /// Näkee: kaikki tämän koneen IP-liikenne (salattukin), DNS-kyselyt prosessikohtaisesti.
        /// Ei näe: muiden laitteiden liikenne.
        /// </summary>
        Host    = 2,

        /// <summary>
        /// SPAN/TAP-portti tai Ethernet-adapteri (Npcap).
        /// Näkee: koko lähiverkon liikenne (jos SPAN konfiguroitu), ARP, DHCP, kaikki L3.
        /// Ei näe: salattu HTTPS/TLS, Wi-Fi management (802.11).
        /// </summary>
        Network = 4,
    }

    // ── Kattavuusmalli ─────────────────────────────────────────────

    /// <summary>Kuvaa mitä analyysimoduuleja tämä sensori syöttää.</summary>
    public class SensorCoverage
    {
        public SensorMode   Mode              { get; init; }
        public string       Name              { get; init; }
        public bool         IsRunning         { get; set; }
        public string       Status            { get; set; } = "Pysäytetty";
        public string       InterfaceName     { get; set; } = "";

        // Mitä liikennetyyppiä tämä sensori tuottaa
        public bool Covers80211Management { get; init; }   // Beacon, Probe, Deauth
        public bool CoversDns             { get; init; }   // DNS-kyselyt
        public bool CoversTls             { get; init; }   // TLS SNI / JA3
        public bool CoversArp             { get; init; }   // ARP-paketit
        public bool CoversDhcp            { get; init; }   // DHCP-tapahtumat
        public bool CoversEapol           { get; init; }   // 802.1X/EAPOL
        public bool CoversProcessContext  { get; init; }   // Prosessikohtainen tieto (ETW)
        public bool CoversEncrypted       { get; init; }   // Salattu liikenne (Host/WFP)

        // Analyysimoduulit jotka saavat dataa tästä sensorista
        public List<string> FedModules { get; init; } = new List<string>();
    }

    // ── ISensorSource-rajapinta ────────────────────────────────────

    /// <summary>
    /// Yhteinen rajapinta kaikille sensorilähteille.
    ///
    /// Tapahtumat ovat täsmälleen samat kuin PassiveChannelScanner:ssa
    /// jotta WifiAnalyzerEngine.AttachPassiveScannerEvents() toimii
    /// muuttumattomana — engine ei tiedä onko lähde radio, host vai verkko.
    /// </summary>
    public interface ISensorSource : IDisposable
    {
        SensorMode Mode    { get; }
        string     Name    { get; }
        string     Status  { get; }
        bool       IsRunning { get; }

        void Start(WifiConfig cfg);
        void Stop();

        SensorCoverage GetCoverage();

        // ── Tapahtumat (identtiset PassiveChannelScanner:n kanssa) ──

        event Action<PassiveBeaconInfo>             BeaconReceived;
        event Action<DeauthEvent>                   DeauthReceived;
        event Action<int>                           RtsReceived;
        event Action<int>                           CtsReceived;
        event Action<string, string, string>        DnsQueryDetected;
        event Action<string, int, string>           DnsWithProcessContext;
        event Action<string, string, string>        TlsSniDetected;
        event Action<string, string, string>        JA3Detected;
        event Action<string, string, string>        JA4Detected;
        event Action<string, string, string, bool>  ArpPacketDetected;
        event Action<byte[], int, string>           Ipv6PacketDetected;
        event Action<RogueDhcpAlert>                RogueDhcpDetected;
        event Action<string, string, byte[], int>   ProbeRequestDetected;
        event Action<string, string>                EapolFrameDetected;
        event Action<NewConnection>                 RemoteConnection;
        /// <summary>IP-osoitteelle selvisi nimi DNS-vastauksesta tai TLS-yhteydestä: (IP, nimi).</summary>
        event Action<string, string>                ServerNameSeen;
    }

    // ── Yhdistetty kattavuusyhteenveto ────────────────────────────

    public class AggregatedCoverage
    {
        public bool Has80211Management { get; set; }
        public bool HasDns             { get; set; }
        public bool HasTls             { get; set; }
        public bool HasArp             { get; set; }
        public bool HasDhcp            { get; set; }
        public bool HasEapol           { get; set; }
        public bool HasProcessContext  { get; set; }
        public bool HasEncrypted       { get; set; }
        public System.Collections.Generic.List<string> ActiveSensors { get; set; }
            = new System.Collections.Generic.List<string>();
        public System.Collections.Generic.List<string> BlindSpots    { get; set; }
            = new System.Collections.Generic.List<string>();
    }
}
