using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Xml.Linq;

namespace WifiAnalyzerPro
{
    /// <summary>
    /// Host-sensori — tämän Windows-koneen oma liikenne.
    ///
    /// Tietolähteet:
    ///   1) Windows DNS Client Operational -tapahtumaloki
    ///      • DNS-kyselyt prosessikohtaisesti
    ///      • Event ID 3008, EventRecordID-deduplikointi
    ///      • PID muunnetaan prosessinimeksi Process.GetProcessById():llä
    ///
    ///   2) Pktmon — Windows Packet Monitor (Windows 10 2004+)
    ///      • Kaappaa tämän koneen post-WPA-verkkoliikenteen Windows-verkkopinosta
    ///      • WPA2/3-radiosalaus on tässä vaiheessa jo purettu
    ///      • TLS/HTTPS-sovellussisältö pysyy salattuna; SNI/JA3/JA4-metadata voi näkyä
    ///      • Vaatii yleensä järjestelmänvalvojan oikeudet
    ///
    /// Kattavuus:
    ///   + Tämän koneen DNS-kyselyt ja niiden prosessikonteksti
    ///   + Post-WPA IPv4/IPv6-, ARP-, DNS- ja TLS-metatiedot Pktmonin kautta
    ///   − Ei 802.11 management-kehyksiä
    ///   − Ei muiden laitteiden liikennettä
    ///   − Ei TLS/HTTPS-selväkielistä sisältöä
    ///
    /// Ei uusia NuGet-riippuvuuksia: tapahtumaloki luetaan Windowsin wevtutil-työkalulla.
    /// </summary>
    public sealed class HostSensor : ISensorSource
    {
        private const string DnsChannel =
            "Microsoft-Windows-DNS-Client/Operational";

        private const int DnsEventId = 3008;
        private const int DnsPollIntervalMs = 2000;
        private const int DnsBatchSize = 256;

        // ── ISensorSource-tapahtumat ───────────────────────────────

        public event Action<PassiveBeaconInfo>             BeaconReceived       { add { } remove { } }
        public event Action<DeauthEvent>                   DeauthReceived       { add { } remove { } }
        public event Action<int>                           RtsReceived          { add { } remove { } }
        public event Action<int>                           CtsReceived          { add { } remove { } }
        public event Action<string, string, string>        DnsQueryDetected;
        public event Action<string, string, string>        TlsSniDetected;
        public event Action<string, string, string>        JA3Detected;
        public event Action<string, string, string>        JA4Detected;
        public event Action<string, string, string, bool>  ArpPacketDetected;
        public event Action<byte[], int, string>           Ipv6PacketDetected;
        public event Action<RogueDhcpAlert>                RogueDhcpDetected    { add { } remove { } }
        public event Action<string, string, byte[], int>   ProbeRequestDetected { add { } remove { } }
        public event Action<string, string>                EapolFrameDetected   { add { } remove { } }

        // ── HostSensor-spesifinen metatapahtuma ────────────────────

        /// <summary>
        /// DNS-kysely, Windowsin raportoima PID ja prosessinimi.
        /// PID voi olla 0 vain, jos tapahtumaloki ei sisällä prosessitunnusta.
        /// </summary>
        public event Action<string, int, string> DnsWithProcessContext;

        // ── Tila ──────────────────────────────────────────────────

        public SensorMode Mode      => SensorMode.Host;
        public string     Name      => "Host-sensori";
        public string     Status    => _status;
        public bool       IsRunning => _running;

        private volatile string _status = "Pysäytetty";
        private volatile bool   _running;
        private bool            _disposed;

        private volatile bool _dnsEventLogActive;
        private volatile bool _dnsFallbackActive;
        private volatile bool _processContextAvailable;
        private volatile bool _pktmonActive;
        private volatile bool _postWifiTrafficAvailable;

        private CancellationTokenSource _cts;
        private Task _dnsTask;
        private Task _pktmonTask;
        private string _pktmonEtl;
        private long _lastDnsRecordId;
        private long _processedPktmonPackets;

        private WifiConfig _cfg;

        private readonly ConcurrentDictionary<int, string> _processCache =
            new ConcurrentDictionary<int, string>();

        private readonly JA3Fingerprinter _ja3 = new JA3Fingerprinter();
        private readonly JA4Fingerprinter _ja4 = new JA4Fingerprinter();

        // ── Lifecycle ─────────────────────────────────────────────

        public void Start(WifiConfig cfg)
        {
            if (_running || _disposed) return;

            _cfg = cfg ?? new WifiConfig();
            _cts = new CancellationTokenSource();

            _lastDnsRecordId       = 0;
            _processedPktmonPackets = 0;
            _dnsEventLogActive     = false;
            _dnsFallbackActive     = false;
            _processContextAvailable = false;
            _pktmonActive          = false;
            _postWifiTrafficAvailable = false;

            _running = true;
            UpdateStatus();
            AppLogger.Log("[HostSensor] Käynnistetään");

            _dnsTask    = Task.Run(() => RunDnsMonitor(_cts.Token));
            _pktmonTask = Task.Run(() => RunPktmon(_cts.Token));
        }

        public void Stop()
        {
            if (!_running) return;

            _running = false;
            try { _cts?.Cancel(); } catch { }

            try { _dnsTask?.Wait(3000); }    catch { }
            try { _pktmonTask?.Wait(5000); } catch { }

            StopPktmon();

            _dnsEventLogActive       = false;
            _dnsFallbackActive       = false;
            _processContextAvailable = false;
            _pktmonActive            = false;
            _postWifiTrafficAvailable = false;

            try { _cts?.Dispose(); } catch { }
            _cts = null;
            _dnsTask = null;
            _pktmonTask = null;

            _status = "Pysäytetty";
            AppLogger.Log("[HostSensor] Pysäytetty");
        }

        private void UpdateStatus()
        {
            if (!_running)
            {
                _status = "Pysäytetty";
                return;
            }

            string dns = _dnsEventLogActive
                ? (_processContextAvailable ? "DNS+PID" : "DNS-loki")
                : _dnsFallbackActive ? "DNS-cache" : "DNS käynnistyy";

            string packet = _pktmonActive ? "Pktmon" : "ei Pktmonia";
            _status = $"Käynnissä: {dns}, {packet}";
        }

        // ── DNS Client Operational -tapahtumaloki ─────────────────

        private void RunDnsMonitor(CancellationToken ct)
        {
            if (IsDnsEventLogAvailable())
            {
                _dnsEventLogActive = true;
                _dnsFallbackActive = false;

                // Aloita nykyisestä lokin päästä, jotta vanhaa historiaa ei tulkita
                // uusiksi reaaliaikaisiksi kyselyiksi.
                _lastDnsRecordId = GetLatestDnsRecordId();
                UpdateStatus();

                AppLogger.Log(
                    $"[HostSensor] DNS Client Operational -seuranta käynnissä, " +
                    $"alku-ID={_lastDnsRecordId}");

                int consecutiveFailures = 0;

                while (!ct.IsCancellationRequested)
                {
                    try
                    {
                        var events = ReadRecentDnsEvents();
                        foreach (var evt in events
                            .Where(e => e.RecordId > Interlocked.Read(ref _lastDnsRecordId))
                            .OrderBy(e => e.RecordId))
                        {
                            EmitDnsEvent(evt);
                            Interlocked.Exchange(ref _lastDnsRecordId, evt.RecordId);
                        }

                        consecutiveFailures = 0;
                    }
                    catch (Exception ex)
                    {
                        consecutiveFailures++;
                        AppLogger.Log(
                            $"[HostSensor] DNS-tapahtumaloki: {ex.Message}");

                        // Jos lokin lukeminen lakkaa toimimasta, siirry
                        // turvalliseen cache-fallbackiin ilman prosessiväitettä.
                        if (consecutiveFailures >= 3)
                        {
                            AppLogger.Log(
                                "[HostSensor] DNS-tapahtumaloki ei ole käytettävissä; " +
                                "siirrytään ipconfig-fallbackiin");
                            _dnsEventLogActive = false;
                            _processContextAvailable = false;
                            UpdateStatus();
                            RunDnsCacheFallback(ct);
                            return;
                        }
                    }

                    if (!DelayWithCancellation(DnsPollIntervalMs, ct))
                        break;
                }

                return;
            }

            RunDnsCacheFallback(ct);
        }

        private void EmitDnsEvent(DnsProcessEvent evt)
        {
            if (string.IsNullOrWhiteSpace(evt.Domain)) return;

            string domain = NormalizeDomain(evt.Domain);
            if (string.IsNullOrWhiteSpace(domain)) return;

            int pid = evt.ProcessId;
            string processName = pid > 0
                ? GetProcessName(pid)
                : "";

            if (pid > 0)
            {
                _processContextAvailable = true;
                UpdateStatus();
            }

            string hostMac = GetHostMac();
            DnsQueryDetected?.Invoke(domain, hostMac, "");
            DnsWithProcessContext?.Invoke(
                domain,
                pid,
                string.IsNullOrWhiteSpace(processName)
                    ? (pid > 0 ? $"pid:{pid}" : "tuntematon")
                    : processName);
        }

        private void RunDnsCacheFallback(CancellationToken ct)
        {
            _dnsEventLogActive = false;
            _dnsFallbackActive = true;
            _processContextAvailable = false;
            UpdateStatus();

            AppLogger.Log(
                "[HostSensor] DNS-seuranta ipconfig /displaydns -fallbackilla; " +
                "prosessikontekstia ei ole");

            var seenDomains = new ConcurrentDictionary<string, DateTime>(
                StringComparer.OrdinalIgnoreCase);

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    foreach (var domain in ReadDnsCacheViaIpconfig())
                    {
                        bool isNew = !seenDomains.ContainsKey(domain);
                        // Aika päivitetään niin kauan kuin nimi on välimuistissa. Muuten sama nimi
                        // ilmoitettiin 5 min välein, mikä näytti säännölliseltä C2-liikenteeltä.
                        seenDomains[domain] = DateTime.UtcNow;
                        if (isNew) DnsQueryDetected?.Invoke(domain, GetHostMac(), "");
                    }

                    var cutoff = DateTime.UtcNow.AddMinutes(-5);
                    foreach (var kv in seenDomains)
                        if (kv.Value < cutoff)
                            seenDomains.TryRemove(kv.Key, out _);
                }
                catch (Exception ex)
                {
                    AppLogger.Log($"[HostSensor] DNS-cache: {ex.Message}");
                }

                if (!DelayWithCancellation(5000, ct))
                    break;
            }
        }

        private static bool IsDnsEventLogAvailable()
        {
            if (!TryRunProcess(
                "wevtutil",
                $"gl \"{DnsChannel}\"",
                4000,
                out string output,
                out _))
                return false;

            // Jos Operational-kanava on poistettu käytöstä, historiallinen
            // kysely voi onnistua mutta uusia tapahtumia ei synny.
            return output.IndexOf(
                "enabled: false",
                StringComparison.OrdinalIgnoreCase) < 0;
        }

        private static long GetLatestDnsRecordId()
        {
            try
            {
                var events = ReadRecentDnsEvents(maxEvents: 1);
                return events.Count == 0 ? 0 : events.Max(e => e.RecordId);
            }
            catch
            {
                return 0;
            }
        }

        private static List<DnsProcessEvent> ReadRecentDnsEvents(
            int maxEvents = DnsBatchSize)
        {
            string query =
                $"qe \"{DnsChannel}\" " +
                $"/q:\"*[System[(EventID={DnsEventId})]]\" " +
                $"/rd:true /f:xml /c:{Math.Max(1, maxEvents)}";

            if (!TryRunProcess(
                "wevtutil",
                query,
                8000,
                out string output,
                out string error))
            {
                throw new InvalidOperationException(
                    string.IsNullOrWhiteSpace(error)
                        ? "wevtutil-kysely epäonnistui"
                        : error.Trim());
            }

            var result = new List<DnsProcessEvent>();
            if (string.IsNullOrWhiteSpace(output)) return result;

            foreach (Match match in Regex.Matches(
                output,
                @"<Event\b[\s\S]*?</Event>",
                RegexOptions.IgnoreCase))
            {
                try
                {
                    var evt = ParseDnsEventXml(match.Value);
                    if (evt != null) result.Add(evt);
                }
                catch
                {
                    // Yksittäinen tuntematon tapahtumarakenne ei kaada seurantaa.
                }
            }

            return result;
        }

        private static DnsProcessEvent ParseDnsEventXml(string xml)
        {
            var doc = XDocument.Parse(xml, LoadOptions.None);
            if (doc.Root == null) return null;

            XNamespace ns =
                "http://schemas.microsoft.com/win/2004/08/events/event";

            var system = doc.Root.Element(ns + "System");
            if (system == null) return null;

            long recordId = ParseLong(
                system.Element(ns + "EventRecordID")?.Value);

            var dataElements = doc.Descendants(ns + "Data").ToList();

            // EventData:n ProcessId kuvaa DNS-kyselyn tehnyttä prosessia.
            // System/Execution ProcessID on usein providerin (esim. svchost)
            // prosessi, joten sitä käytetään vain fallbackina.
            var pidData = dataElements.FirstOrDefault(d =>
                string.Equals(
                    d.Attribute("Name")?.Value,
                    "ProcessId",
                    StringComparison.OrdinalIgnoreCase) ||
                string.Equals(
                    d.Attribute("Name")?.Value,
                    "ProcessID",
                    StringComparison.OrdinalIgnoreCase) ||
                string.Equals(
                    d.Attribute("Name")?.Value,
                    "ClientProcessId",
                    StringComparison.OrdinalIgnoreCase));

            int pid = ParseInt(pidData?.Value);

            if (pid <= 0)
            {
                var execution = system.Element(ns + "Execution");
                if (execution != null)
                {
                    pid = ParseInt(
                        execution.Attribute("ProcessID")?.Value ??
                        execution.Attribute("ProcessId")?.Value);
                }
            }

            string domain = FindDomain(dataElements);
            if (recordId <= 0 || string.IsNullOrWhiteSpace(domain))
                return null;

            return new DnsProcessEvent
            {
                RecordId = recordId,
                ProcessId = pid,
                Domain = domain
            };
        }

        private static string FindDomain(List<XElement> dataElements)
        {
            string[] preferredNames =
            {
                "QueryName", "Name", "HostName", "Hostname", "Query"
            };

            foreach (string preferred in preferredNames)
            {
                var element = dataElements.FirstOrDefault(d =>
                    string.Equals(
                        d.Attribute("Name")?.Value,
                        preferred,
                        StringComparison.OrdinalIgnoreCase));

                string candidate = NormalizeDomain(element?.Value);
                if (LooksLikeDomain(candidate))
                    return candidate;
            }

            foreach (var element in dataElements)
            {
                string candidate = NormalizeDomain(element.Value);
                if (LooksLikeDomain(candidate))
                    return candidate;
            }

            return "";
        }

        private static bool LooksLikeDomain(string value)
        {
            if (string.IsNullOrWhiteSpace(value) ||
                value.Length > 253 ||
                value.Contains(' ') ||
                !value.Contains('.'))
                return false;

            if (System.Net.IPAddress.TryParse(value, out _))
                return false;

            return Regex.IsMatch(
                value,
                @"^[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_])?$");
        }

        private static string NormalizeDomain(string value)
        {
            return (value ?? "")
                .Trim()
                .Trim('"')
                .TrimEnd('.');
        }

        private string GetProcessName(int pid)
        {
            if (pid <= 0) return "";

            if (_processCache.TryGetValue(pid, out string cached))
                return cached;

            try
            {
                using var process = Process.GetProcessById(pid);
                string name = process.ProcessName ?? $"pid:{pid}";
                _processCache[pid] = name;
                return name;
            }
            catch
            {
                return $"pid:{pid}";
            }
        }

        private static List<string> ReadDnsCacheViaIpconfig()
        {
            var domains = new List<string>();

            if (!TryRunProcess(
                "ipconfig",
                "/displaydns",
                5000,
                out string output,
                out _))
                return domains;

            var re = new Regex(
                @"(?:Record Name|Tietueen nimi)[^:\r\n]*:\s+(\S+)",
                RegexOptions.IgnoreCase);

            foreach (Match match in re.Matches(output))
            {
                string domain = NormalizeDomain(
                    match.Groups[1].Value);

                if (LooksLikeDomain(domain))
                    domains.Add(domain);
            }

            return domains
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        // ── Pktmon-integraatio ────────────────────────────────────

        private void RunPktmon(CancellationToken ct)
        {
            if (!IsPktmonAvailable())
            {
                AppLogger.Log(
                    "[HostSensor] Pktmon ei saatavilla " +
                    "(Windows 10 2004+ ja järjestelmänvalvojan oikeudet tarvitaan)");
                UpdateStatus();
                return;
            }

            string directory =
                string.IsNullOrWhiteSpace(_cfg?.SaveDirectory)
                    ? "."
                    : _cfg.SaveDirectory;

            try { Directory.CreateDirectory(directory); } catch { }

            _pktmonEtl = Path.Combine(directory, "pktmon_host.etl");

            try
            {
                // Pktmon on järjestelmänlaajuinen työkalu. Pysäytys/resetointi
                // pidetään lokitettuna, jotta mahdollinen yhteiskäyttö on näkyvää.
                RunProcess("pktmon", "stop", 3000);
                RunProcess("pktmon", "reset", 2000);

                // 1024 tavua antaa ClientHello/SNI-parsinnalle selvästi enemmän
                // tilaa kuin aiempi 128 tavun snaplen. TLS-sisältöä ei pureta.
                bool started =
                    RunProcess("pktmon", $"start --capture --comp nics --pkt-size 1024 --file-name \"{_pktmonEtl}\"", 5000) ||
                    RunProcess("pktmon", $"start --etw --comp nics --pkt-size 1024 -f \"{_pktmonEtl}\"", 5000);

                if (!started)
                {
                    AppLogger.Log(
                        "[HostSensor] Pktmon-käynnistys epäonnistui");
                    UpdateStatus();
                    return;
                }

                _pktmonActive = true;
                _postWifiTrafficAvailable = true;
                UpdateStatus();
                AppLogger.Log(
                    "[HostSensor] Pktmon kaappaa post-WPA-verkkoliikennettä; " +
                    "TLS-sisältö pysyy salattuna");

                while (!ct.IsCancellationRequested)
                {
                    if (!DelayWithCancellation(10000, ct))
                        break;

                    ConvertAndProcessPktmon(ct);
                }
            }
            catch (Exception ex)
            {
                AppLogger.Log($"[HostSensor] Pktmon: {ex.Message}");
            }
            finally
            {
                _pktmonActive = false;
                _postWifiTrafficAvailable = false;
                UpdateStatus();
                StopPktmon();
            }
        }

        private void ConvertAndProcessPktmon(CancellationToken ct)
        {
            if (ct.IsCancellationRequested ||
                string.IsNullOrWhiteSpace(_pktmonEtl))
                return;

            try
            {
                string pcapng = Path.ChangeExtension(
                    _pktmonEtl,
                    ".tmp.pcapng");

                // Windows 11 käyttää nimeä etl2pcap, Windows 10 nimeä pcapng.
                bool converted =
                    RunProcess("pktmon", $"etl2pcap \"{_pktmonEtl}\" --out \"{pcapng}\"", 8000) ||
                    RunProcess("pktmon", $"pcapng \"{_pktmonEtl}\" -o \"{pcapng}\"", 8000);

                if (!converted || !File.Exists(pcapng))
                    return;

                ProcessPcapngFile(pcapng);
            }
            catch (Exception ex)
            {
                AppLogger.Log(
                    $"[HostSensor] PCAPNG-muunnos: {ex.Message}");
            }
        }

        private void ProcessPcapngFile(string path)
        {
            try
            {
                using var device =
                    new SharpPcap.LibPcap.CaptureFileReaderDevice(path);

                device.Open(new SharpPcap.DeviceConfiguration());

                long packetIndex = 0;
                long previousCount =
                    Interlocked.Read(ref _processedPktmonPackets);

                SharpPcap.PacketCapture capture;
                while (device.GetNextPacket(out capture) ==
                       SharpPcap.GetPacketStatus.PacketRead)
                {
                    packetIndex++;
                    if (packetIndex <= previousCount) continue;

                    var raw = capture.GetPacket().Data;
                    if (raw == null || raw.Length < 14) continue;

                    ProcessEthernetFrame(raw);
                }

                // Jos ETL/PCAPNG käynnistyi alusta, laskuri mukautuu pienempään
                // arvoon seuraavaa kierrosta varten.
                Interlocked.Exchange(
                    ref _processedPktmonPackets,
                    packetIndex);
            }
            catch (Exception ex)
            {
                AppLogger.Log(
                    $"[HostSensor] PCAPNG-luku: {ex.Message}");
            }
        }

        private void ProcessEthernetFrame(byte[] data)
        {
            if (data == null || data.Length < 14) return;

            string srcMac = FormatMac(data, 6);
            ushort etherType =
                (ushort)((data[12] << 8) | data[13]);
            int payloadOffset = 14;

            // VLAN / QinQ.
            int vlanDepth = 0;
            while ((etherType == 0x8100 ||
                    etherType == 0x88A8) &&
                   vlanDepth < 2)
            {
                if (payloadOffset + 4 > data.Length) return;

                etherType = (ushort)(
                    (data[payloadOffset + 2] << 8) |
                     data[payloadOffset + 3]);

                payloadOffset += 4;
                vlanDepth++;
            }

            if (etherType == 0x0806)
            {
                ProcessArp(data, payloadOffset);
                return;
            }

            if (etherType == 0x86DD)
            {
                Ipv6PacketDetected?.Invoke(
                    data,
                    payloadOffset,
                    srcMac);
                return;
            }

            if (etherType != 0x0800 ||
                payloadOffset + 20 > data.Length)
                return;

            string dns =
                HiddenNodeTracker.TryParseDnsQuery(
                    data,
                    payloadOffset);

            if (!string.IsNullOrWhiteSpace(dns))
            {
                DnsQueryDetected?.Invoke(
                    NormalizeDomain(dns),
                    srcMac,
                    "");
            }

            string sni =
                HiddenNodeTracker.TryParseTlsSni(
                    data,
                    payloadOffset);

            if (string.IsNullOrWhiteSpace(sni))
                return;

            sni = NormalizeDomain(sni);
            TlsSniDetected?.Invoke(sni, srcMac, "");

            int tcpPayloadOffset =
                TryGetTcpPayloadOffset(data, payloadOffset);

            if (tcpPayloadOffset <= 0) return;

            var ja3 = _ja3.TryExtractJA3(
                data,
                srcMac,
                tcpPayloadOffset);

            if (ja3 != null)
                JA3Detected?.Invoke(
                    ja3.JA3Hash,
                    srcMac,
                    sni);

            var ja4 = _ja4.TryComputeJA4(
                data,
                srcMac,
                tcpPayloadOffset);

            if (ja4 != null)
                JA4Detected?.Invoke(
                    ja4.JA4,
                    srcMac,
                    sni);
        }

        private void ProcessArp(byte[] data, int offset)
        {
            if (offset + 28 > data.Length) return;

            ushort op = (ushort)(
                (data[offset + 6] << 8) |
                 data[offset + 7]);

            if (op != 1 && op != 2) return;

            string senderMac =
                FormatMac(data, offset + 8);

            string senderIp =
                $"{data[offset + 14]}." +
                $"{data[offset + 15]}." +
                $"{data[offset + 16]}." +
                $"{data[offset + 17]}";

            string targetIp =
                $"{data[offset + 24]}." +
                $"{data[offset + 25]}." +
                $"{data[offset + 26]}." +
                $"{data[offset + 27]}";

            ArpPacketDetected?.Invoke(
                senderMac,
                senderIp,
                targetIp,
                senderIp == targetIp);
        }

        private static int TryGetTcpPayloadOffset(
            byte[] data,
            int ipOffset)
        {
            if (ipOffset + 20 > data.Length ||
                data[ipOffset + 9] != 6)
                return -1;

            int ipHeaderLength =
                (data[ipOffset] & 0x0F) * 4;

            if (ipHeaderLength < 20)
                return -1;

            int tcpOffset = ipOffset + ipHeaderLength;
            if (tcpOffset + 20 > data.Length)
                return -1;

            int tcpHeaderLength =
                ((data[tcpOffset + 12] >> 4) & 0x0F) * 4;

            if (tcpHeaderLength < 20 ||
                tcpOffset + tcpHeaderLength > data.Length)
                return -1;

            return tcpOffset + tcpHeaderLength;
        }

        // ── Kattavuus ─────────────────────────────────────────────

        public SensorCoverage GetCoverage() => new SensorCoverage
        {
            Mode                  = SensorMode.Host,
            Name                  = Name,
            IsRunning             = IsRunning,
            Status                = Status,
            InterfaceName         = "Windows Network Stack",

            Covers80211Management = false,
            CoversDns             = IsRunning &&
                                    (_dnsEventLogActive ||
                                     _dnsFallbackActive ||
                                     _pktmonActive),

            CoversTls             = IsRunning && _pktmonActive,
            CoversArp             = IsRunning && _pktmonActive,
            CoversDhcp            = false,
            CoversEapol           = false,

            // True vain, kun Windowsin DNS-tapahtumasta on saatu oikea PID.
            CoversProcessContext  = IsRunning && _processContextAvailable,

            // Nykyisen SensorCoverage-mallin merkitys:
            // WPA2/3-radiosalaus on purettu ennen tätä kaappauspistettä.
            // Tämä EI tarkoita, että TLS/HTTPS-sisältö olisi selväkielinen.
            CoversEncrypted       =
                IsRunning && _postWifiTrafficAvailable,

            FedModules = new List<string>
            {
                "BeaconingDetector",
                "DnsTunnelDetector",
                "HiddenNodeTracker",
                "JA3Fingerprinter",
                "JA4Fingerprinter",
                "ArpPoisoningDetector",
                "ThreatCorrelator",
                "BehaviorProfiler"
            }
        };

        // ── Apumetodit ────────────────────────────────────────────

        private static bool IsPktmonAvailable()
        {
            return TryRunProcess(
                "pktmon",
                "list",
                4000,
                out _,
                out _);
        }

        private static bool RunProcess(
            string executable,
            string arguments,
            int timeoutMs)
        {
            return TryRunProcess(
                executable,
                arguments,
                timeoutMs,
                out _,
                out _);
        }

        private static bool TryRunProcess(
            string executable,
            string arguments,
            int timeoutMs,
            out string standardOutput,
            out string standardError)
        {
            standardOutput = "";
            standardError = "";

            try
            {
                var psi = new ProcessStartInfo(
                    executable,
                    arguments)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };

                using var process = Process.Start(psi);
                if (process == null) return false;

                Task<string> outputTask =
                    process.StandardOutput.ReadToEndAsync();
                Task<string> errorTask =
                    process.StandardError.ReadToEndAsync();

                if (!process.WaitForExit(timeoutMs))
                {
                    try
                    {
                        process.Kill(entireProcessTree: true);
                    }
                    catch { }

                    standardOutput =
                        outputTask.IsCompleted
                            ? outputTask.Result
                            : "";

                    standardError =
                        errorTask.IsCompleted
                            ? errorTask.Result
                            : "Aikakatkaisu";

                    return false;
                }

                try
                {
                    Task.WaitAll(
                        new Task[] { outputTask, errorTask },
                        1000);
                }
                catch { }

                standardOutput =
                    outputTask.IsCompleted
                        ? outputTask.Result
                        : "";

                standardError =
                    errorTask.IsCompleted
                        ? errorTask.Result
                        : "";

                return process.ExitCode == 0;
            }
            catch (Exception ex)
            {
                standardError = ex.Message;
                return false;
            }
        }

        private static bool DelayWithCancellation(
            int milliseconds,
            CancellationToken ct)
        {
            try
            {
                Task.Delay(milliseconds, ct)
                    .Wait(ct);

                return !ct.IsCancellationRequested;
            }
            catch
            {
                return false;
            }
        }

        private static void StopPktmon()
        {
            RunProcess("pktmon", "stop", 4000);
        }

        private static string GetHostMac()
        {
            try
            {
                foreach (var networkInterface in
                    System.Net.NetworkInformation.NetworkInterface
                        .GetAllNetworkInterfaces())
                {
                    if (networkInterface.OperationalStatus !=
                            System.Net.NetworkInformation.OperationalStatus.Up ||
                        networkInterface.NetworkInterfaceType ==
                            System.Net.NetworkInformation.NetworkInterfaceType.Loopback)
                        continue;

                    byte[] bytes =
                        networkInterface
                            .GetPhysicalAddress()
                            .GetAddressBytes();

                    if (bytes.Length == 6)
                        return string.Join(
                            ":",
                            bytes.Select(b => b.ToString("X2")));
                }
            }
            catch { }

            return "00:00:00:00:00:00";
        }

        private static string FormatMac(
            byte[] data,
            int offset)
        {
            if (data == null ||
                offset < 0 ||
                offset + 6 > data.Length)
                return "";

            return
                $"{data[offset]:X2}:" +
                $"{data[offset + 1]:X2}:" +
                $"{data[offset + 2]:X2}:" +
                $"{data[offset + 3]:X2}:" +
                $"{data[offset + 4]:X2}:" +
                $"{data[offset + 5]:X2}";
        }

        private static int ParseInt(string value)
        {
            return int.TryParse(value, out int parsed)
                ? parsed
                : 0;
        }

        private static long ParseLong(string value)
        {
            return long.TryParse(value, out long parsed)
                ? parsed
                : 0;
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            Stop();
        }

        private sealed class DnsProcessEvent
        {
            public long RecordId { get; init; }
            public int ProcessId { get; init; }
            public string Domain { get; init; }
        }
    }
}
