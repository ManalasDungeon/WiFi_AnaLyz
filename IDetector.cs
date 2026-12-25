using System;
using System.Collections.Generic;

namespace WifiAnalyzerPro
{
    // ═══════════════════════════════════════════════════════════
    // Plugin-detektorirajapinta
    // ═══════════════════════════════════════════════════════════
    //
    // Mahdollistaa uusien tunnistimien lisäämisen ilman engine-muutoksia.
    // Detektori saa tapahtumia DetectorContext:n kautta (DNS, ARP, TLS,
    // paketti) ja tuottaa DetectionResult-hälytyksiä.
    //
    // Sisäänrakennetut detektorit (BeaconingDetector jne.) voidaan käärittää
    // tähän rajapintaan tai jättää ennalleen — molemmat toimivat rinnakkain.
    //
    // Custom-detektorin luonti:
    //   1) Toteuta IDetector
    //   2) Rekisteröi: detectorManager.Register(new MyDetector())
    //   3) Detektori saa OnDns/OnArp/OnTls/OnPacket-kutsut automaattisesti
    //
    // Sääntöpohjaiset detektorit:
    //   RuleDetector lukee JSON-määrityksiä (detector_rules.json) ilman
    //   koodia — kevyt tapa lisätä yksinkertaisia sääntöjä.

    // ── Syötetyypit ────────────────────────────────────────────────

    /// <summary>Millaista dataa detektori haluaa vastaanottaa.</summary>
    [Flags]
    public enum DetectorInputs
    {
        None    = 0,
        Dns     = 1 << 0,   // DNS-kyselyt (hostname, srcMac)
        Tls     = 1 << 1,   // TLS SNI + JA3/JA4
        Arp     = 1 << 2,   // ARP-paketit
        Dhcp    = 1 << 3,   // DHCP-tapahtumat
        Beacon  = 1 << 4,   // 802.11 Beacon
        Deauth  = 1 << 5,   // Deauth/Disassoc
        Eapol   = 1 << 6,   // EAPOL/802.1X
        RawIp   = 1 << 7,   // Raaka IP-paketti (edistynyt)
        All     = ~0,
    }

    // ── Tapahtumakontekstit ────────────────────────────────────────

    public readonly struct DnsContext
    {
        public string Hostname { get; }
        public string SrcMac   { get; }
        public string Bssid    { get; }
        public DateTime Time   { get; }
        public DnsContext(string hostname, string srcMac, string bssid)
        { Hostname = hostname; SrcMac = srcMac; Bssid = bssid; Time = DateTime.Now; }
    }

    public readonly struct TlsContext
    {
        public string Sni      { get; }
        public string SrcMac   { get; }
        public string Ja3Hash  { get; }
        public string Ja4Hash  { get; }
        public DateTime Time   { get; }
        public TlsContext(string sni, string srcMac, string ja3 = null, string ja4 = null)
        { Sni = sni; SrcMac = srcMac; Ja3Hash = ja3; Ja4Hash = ja4; Time = DateTime.Now; }
    }

    public readonly struct ArpContext
    {
        public string SenderMac  { get; }
        public string SenderIp   { get; }
        public string TargetIp   { get; }
        public bool   Gratuitous { get; }
        public DateTime Time     { get; }
        public ArpContext(string senderMac, string senderIp, string targetIp, bool gratuitous)
        { SenderMac = senderMac; SenderIp = senderIp; TargetIp = targetIp; Gratuitous = gratuitous; Time = DateTime.Now; }
    }

    // ── Detektorin tulos ───────────────────────────────────────────

    /// <summary>Detektorin tuottama havainto.</summary>
    public class DetectionResult
    {
        public string          DetectorName { get; set; }
        public string          MacAddress   { get; set; }
        public string          Detail       { get; set; }
        public int             Severity     { get; set; } = 2;  // 1–3
        public ThreatIndicator? Indicator   { get; set; }        // syöttö korrelaattorille (valinnainen)
        public string          AlertCategory { get; set; } = "Custom";
        public DateTime        Time         { get; set; } = DateTime.Now;
    }

    // ── IDetector-rajapinta ────────────────────────────────────────

    /// <summary>
    /// Modulaarinen tunnistin. Toteuta tämä lisätäksesi uuden detektorin
    /// ilman engine-koodin muokkaamista.
    /// </summary>
    public interface IDetector
    {
        /// <summary>Yksilöllinen nimi (näkyy hälytyksissä ja dashboardissa).</summary>
        string Name { get; }

        /// <summary>Lyhyt kuvaus mitä detektori tunnistaa.</summary>
        string Description { get; }

        /// <summary>Mitä syötteitä detektori haluaa vastaanottaa.</summary>
        DetectorInputs Inputs { get; }

        /// <summary>Onko detektori käytössä (voidaan kytkeä pois konfiguraatiosta).</summary>
        bool Enabled { get; set; }

        /// <summary>Kutsutaan kun detektori rekisteröidään.</summary>
        void Initialize(WifiConfig cfg);

        // ── Tapahtumakäsittelijät (kutsutaan Inputs-lipun mukaan) ──
        // Palauttavat DetectionResult:n jos havainto tehtiin, muuten null.

        DetectionResult OnDns(in DnsContext ctx)  => null;
        DetectionResult OnTls(in TlsContext ctx)  => null;
        DetectionResult OnArp(in ArpContext ctx)  => null;

        /// <summary>Kutsutaan periodisesti (siivous, aikaikkuna-analyysi).</summary>
        void Prune() { }
    }
}
