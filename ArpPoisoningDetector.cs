using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Text.RegularExpressions;

namespace WifiAnalyzerPro
{
    // ── Datatyypit ────────────────────────────────────────────────

    public class ArpPoisoningAlert
    {
        public DateTime Time          { get; set; } = DateTime.Now;
        public string   AttackerMac   { get; set; }
        public string   VictimIp      { get; set; }   // IP jota spoofattaan
        public string   OriginalMac   { get; set; }   // oikea MAC tälle IP:lle
        public string   SpoofedMac    { get; set; }   // hyökkääjän MAC
        public bool     IsGatewaySpoofing { get; set; }
        /// <summary>Kaksi laitetta käyttää samaa osoitetta, joka ei ole yhdyskäytävän. Usein vika, ei hyökkäys.</summary>
        public bool     IsAddressConflict => !IsGatewaySpoofing && OriginalMac != null;
        public string   Detail        { get; set; }
    }

    /// <summary>
    /// Tunnistaa ARP-myrkytysyritykset (ARP Cache Poisoning / Gateway Spoofing).
    ///
    /// Tunnistettavat hyökkäystyypit:
    ///
    ///   1) Gateway Spoofing — laite väittää olevansa oletusreititin.
    ///      MAC-osoite vaihtuu gateway-IP:lle → MitM-hyökkäys mahdollinen.
    ///
    ///   2) IP-MAC -parin muutos — jokin IP-osoite alkaa vastata eri MAC:lla.
    ///      Voi olla laillinen muutos (laitteen vaihto) tai ARP-myrkytys.
    ///
    ///   3) Gratuitous ARP -tulva — sama laite lähettää paljon grARP-viestejä
    ///      lyhyessä ajassa (tyypillinen arpspoof/ettercap -työkalu).
    ///
    /// Toteutus:
    ///   Lukee Windows ARP-välimuistin `arp -a` -komennolla (ei vaadi raw sockets).
    ///   Kutsutaan periodisesti (kerran per skannausiteraatio ~4 s).
    ///   GratuitousARP-tunnistus vaatii Npcap-kaappausta (PassiveChannelScanner).
    /// </summary>
    public sealed class ArpPoisoningDetector
    {
        // IP → viimeisin MAC (oikea mapping)
        private readonly ConcurrentDictionary<string, string> _knownMappings =
            new(StringComparer.OrdinalIgnoreCase);

        // MAC → GratuitousARP-aikaleimajono
        private readonly ConcurrentDictionary<string, Queue<DateTime>> _grarpFlood =
            new(StringComparer.OrdinalIgnoreCase);

        private readonly ConcurrentDictionary<string, DateTime> _lastAlert =
            new(StringComparer.OrdinalIgnoreCase);

        private string _gatewayIp = "";
        private string _gatewayMac = "";

        /// <summary>GrARP-kynnys: yli tämän määrän 30 s:ssa → hälytys.</summary>
        public int GrarpFloodThreshold { get; set; } = 10;

        /// <summary>Cooldown saman IP:n hälytykselle.</summary>
        public TimeSpan AlertCooldown { get; set; } = TimeSpan.FromMinutes(5);

        /// <summary>Laukaistaan kun ARP-myrkytys havaitaan.</summary>
        public event Action<ArpPoisoningAlert> ArpPoisoningDetected;

        // ── Julkinen API ──────────────────────────────────────────

        /// <summary>Aseta tunnettu gateway-IP ja MAC.</summary>
        public void SetGateway(string gatewayIp, string gatewayMac)
        {
            _gatewayIp  = gatewayIp  ?? "";
            _gatewayMac = gatewayMac ?? "";
            if (!string.IsNullOrEmpty(_gatewayIp) && !string.IsNullOrEmpty(_gatewayMac))
                _knownMappings[_gatewayIp] = _gatewayMac;
        }

        /// <summary>Kysytään ennen reititinhälytystä: palauttaa true, jos kone onkin siirtynyt toiseen verkkoon.</summary>
        public Func<bool> NetworkChanged { get; set; }

        /// <summary>Uusi verkko: edellisen verkon osoitteet eivät päde.</summary>
        public void Reset(string gatewayIp)
        {
            _knownMappings.Clear();
            _changes.Clear();
            _grarpFlood.Clear();
            _lastAlert.Clear();
            _lastCache = new();
            SetGateway(gatewayIp, "");
        }

        private const int MaxMappings = 5000;

        /// <summary>Poistaa vanhentuneet tiedot, jotta keksityt osoitteet eivät täytä muistia.</summary>
        private void Prune()
        {
            var now = DateTime.Now;
            foreach (var kv in _grarpFlood)
                lock (kv.Value)
                    if (kv.Value.Count == 0 || now - kv.Value.Last() > TimeSpan.FromSeconds(30)) _grarpFlood.TryRemove(kv.Key, out _);
            foreach (var kv in _lastAlert) if (now - kv.Value > AlertCooldown)               _lastAlert.TryRemove(kv.Key, out _);
            foreach (var kv in _changes)   if (now - kv.Value.At > TimeSpan.FromMinutes(2))  _changes.TryRemove(kv.Key, out _);
        }

        /// <summary>
        /// Lukee Windows ARP-välimuistin ja tarkistaa muutokset.
        /// Kutsutaan kerran per skannausiteraatio.
        /// </summary>
        public void PollArpCache()
        {
            Prune();
            try
            {
                RecordCache(ReadArpCache());
            }
            catch (Exception ex) { AppLogger.Log($"[ARP] Cache poll: {ex.Message}"); }
        }

        private Dictionary<string, string> _lastCache = new();

        /// <summary>
        /// Windowsin välimuisti päivittyy viiveellä, joten sen vanha rivi ei todista, että laite yhä käyttää
        /// osoitetta. Rivi huomioidaan vain, kun se muuttuu. Yhdyskäytävä tarkistetaan aina.
        /// </summary>
        internal void RecordCache(List<(string Ip, string Mac)> mappings)
        {
            var current = new Dictionary<string, string>();
            foreach (var (ip, mac) in mappings)
            {
                current[ip] = mac;
                if (ip == _gatewayIp || !_lastCache.TryGetValue(ip, out string previous) || previous != mac)
                    CheckMapping(ip, mac);
            }
            _lastCache = current;
        }

        /// <summary>
        /// Kutsutaan PassiveChannelScanner:sta kun ARP-paketti havaitaan.
        /// Käytetään GratuitousARP-tulvan tunnistamiseen.
        /// </summary>
        public void RecordArpPacket(string senderMac, string senderIp,
                                    string targetIp, bool isGratuitous)
        {
            if (string.IsNullOrEmpty(senderMac)) return;

            // Päivitä mapping suoraan paketista
            if (!string.IsNullOrEmpty(senderIp))
                CheckMapping(senderIp, senderMac);

            // GratuitousARP-tulva: sender IP == target IP
            if (!isGratuitous) return;

            var q = _grarpFlood.GetOrAdd(senderMac, _ => new Queue<DateTime>());
            var now = DateTime.Now;
            lock (q)
            {
                q.Enqueue(now);
                var cutoff = now.AddSeconds(-30);
                while (q.Count > 0 && q.Peek() < cutoff) q.Dequeue();

                if (q.Count >= GrarpFloodThreshold)
                {
                    string key = $"flood:{senderMac}";
                    if (!_lastAlert.TryGetValue(key, out var last) ||
                        (now - last) > AlertCooldown)
                    {
                        _lastAlert[key] = now;
                        var alert = new ArpPoisoningAlert
                        {
                            AttackerMac = senderMac,
                            VictimIp    = senderIp,
                            Detail      = L.F("msg_arp_flood", senderMac, q.Count)
                        };
                        AppLogger.Log($"[ARP] Tulva: {alert.Detail}");
                        ArpPoisoningDetected?.Invoke(alert);
                    }
                }
            }
        }

        // ── Sisäinen logiikka ─────────────────────────────────────

        private readonly ConcurrentDictionary<string, (string PreviousMac, DateTime At)> _changes =
            new(StringComparer.OrdinalIgnoreCase);

        /// <summary>MAC, joka hyväksyttiin yhdyskäytävälle ensimmäisenä. Tyhjä, jos ei vielä nähty.</summary>
        public string GatewayMac =>
            _knownMappings.TryGetValue(_gatewayIp, out var m) ? m : _gatewayMac;

        private void CheckMapping(string ip, string mac)
        {
            if (string.IsNullOrEmpty(ip) || string.IsNullOrEmpty(mac)) return;
            // 0.0.0.0 on osoitteen varauksen tarkistus (ARP probe): sitä käyttävät kaikki laitteet.
            if (ip == "0.0.0.0" || ip.StartsWith("169.254.")) return;
            if (string.Equals(mac, "ff:ff:ff:ff:ff:ff", StringComparison.OrdinalIgnoreCase) ||
                mac.StartsWith("01:")) return;

            if (!_knownMappings.TryGetValue(ip, out var knownMac))
            {
                if (_knownMappings.Count < MaxMappings || ip == _gatewayIp) _knownMappings[ip] = mac;
                return;
            }
            if (string.Equals(knownMac, mac, StringComparison.OrdinalIgnoreCase)) return;

            var now  = DateTime.Now;
            bool isGw = _gatewayIp.Length > 0 && ip == _gatewayIp;

            if (!isGw)
            {
                // DHCP voi antaa saman IP:n toiselle laitteelle, joten yksi vaihto ei ole hyökkäys.
                // Epäilyttävää on, jos osoite palaa heti takaisin: kaksi laitetta väittää samaa IP:tä.
                bool flipBack = _changes.TryGetValue(ip, out var c) &&
                                string.Equals(c.PreviousMac, mac, StringComparison.OrdinalIgnoreCase) &&
                                now - c.At < TimeSpan.FromMinutes(2);
                _changes[ip] = (knownMac, now);
                _knownMappings[ip] = mac;
                if (!flipBack) return;
            }
            // Yhdyskäytävän alkuperäistä MAC:ia ei korvata. Muuten oikea reititin
            // näyttäisi seuraavaksi hyökkääjältä.

            if (_lastAlert.TryGetValue(ip, out var last) && (now - last) < AlertCooldown) return;
            if (isGw && NetworkChanged?.Invoke() == true)
            {
                _knownMappings[ip] = mac;
                return;
            }
            _lastAlert[ip] = now;

            var alert = new ArpPoisoningAlert
            {
                AttackerMac       = mac,
                VictimIp          = ip,
                OriginalMac       = knownMac,
                SpoofedMac        = mac,
                IsGatewaySpoofing = isGw,
                Detail = isGw
                    ? L.F("msg_arp_gateway", ip, knownMac, mac)
                    : L.F("msg_arp_conflict", knownMac, mac, ip)
            };
            AppLogger.Log($"[ARP] {(isGw ? "KRIITTINEN " : "")}{alert.Detail}");
            ArpPoisoningDetected?.Invoke(alert);
        }

        // ── ARP-välimuistin lukeminen (Windows) ───────────────────

        private static List<(string Ip, string Mac)> ReadArpCache()
        {
            var result = new List<(string, string)>();
            var psi = new ProcessStartInfo(SystemTools.PathOf("arp"), "-a")
            {
                RedirectStandardOutput = true,
                UseShellExecute        = false,
                CreateNoWindow         = true
            };
            using var proc = Process.Start(psi);
            string output = proc?.StandardOutput.ReadToEnd() ?? "";
            proc?.WaitForExit(3000);

            // Parsii rivit muodossa: "  192.168.1.1          aa-bb-cc-dd-ee-ff     dynaaminen"
            var re = new Regex(
                @"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+([0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2})",
                RegexOptions.IgnoreCase);

            foreach (Match m in re.Matches(output))
            {
                string ip  = m.Groups[1].Value;
                string mac = m.Groups[2].Value.Replace('-', ':').ToLowerInvariant();
                result.Add((ip, mac));
            }
            return result;
        }

        public int KnownMappings => _knownMappings.Count;
    }
}
