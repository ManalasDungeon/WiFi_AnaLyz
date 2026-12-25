using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace WifiAnalyzerPro
{
    // ── Datatyypit ─────────────────────────────────────────────────

    /// <summary>DNS-kysely johon liittyy prosessikonteksti (HostSensor/ETW).</summary>
    public class ProcessDnsObservation
    {
        public DateTime Time        { get; set; } = DateTime.Now;
        public string   Domain      { get; set; }
        public int      ProcessId   { get; set; }
        public string   ProcessName { get; set; }
    }

    public class PortScanResult
    {
        public string       IpAddress  { get; set; }
        public string       MacAddress { get; set; }
        public List<int>    OpenPorts  { get; set; } = new List<int>();
        public DateTime     Time       { get; set; } = DateTime.Now;
        public TimeSpan     Duration   { get; set; }
        public bool         IsNewDevice { get; set; }
        public List<int>    NewPorts   { get; set; } = new List<int>();  // verrattuna baselineen
    }

    /// <summary>
    /// Asynkroninen TCP connect -porttiskanneri.
    ///
    /// Tekniikka: TCP SYN connect (ei raw sockets) → ei vaadi Admin-oikeuksia.
    /// Jokainen portti yritetään yhdistää TimeoutMs millisekunnissa.
    /// Samanaikaiset yhteydet rajoitetaan MaxConcurrent:lla kuormituksen hillitsemiseksi.
    ///
    /// Tunnistaa 30+ yleistä palvelua portin numeron perusteella.
    ///
    /// Integraatio:
    ///   engine.ScanDeviceAsync(ip, mac) → PortScanResult
    ///   Tulos tallennetaan WifiDatabase.UpdatePorts()
    ///   Jos uusia portteja baseline:en verrattuna → hälytys
    /// </summary>
    public sealed class PortScanner
    {
        // Tunnetut portit ja palvelut
        private static readonly Dictionary<int, string> WellKnownPorts =
            new Dictionary<int, string>
        {
            { 21,    "FTP" },       { 22,    "SSH" },      { 23,   "Telnet" },
            { 25,    "SMTP" },      { 53,    "DNS" },      { 80,   "HTTP" },
            { 110,   "POP3" },      { 119,   "NNTP" },     { 123,  "NTP" },
            { 135,   "RPC" },       { 139,   "NetBIOS" },  { 143,  "IMAP" },
            { 161,   "SNMP" },      { 389,   "LDAP" },     { 443,  "HTTPS" },
            { 445,   "SMB" },       { 465,   "SMTPS" },    { 514,  "Syslog" },
            { 515,   "LPD" },       { 587,   "SMTP-sub" }, { 631,  "IPP" },
            { 636,   "LDAPS" },     { 993,   "IMAPS" },    { 995,  "POP3S" },
            { 1194,  "OpenVPN" },   { 1433,  "MSSQL" },    { 1723, "PPTP" },
            { 3306,  "MySQL" },     { 3389,  "RDP" },      { 5000, "UPnP" },
            { 5432,  "PostgreSQL" },{ 5900,  "VNC" },      { 6379, "Redis" },
            { 8080,  "HTTP-alt" },  { 8443,  "HTTPS-alt" },{ 8888, "HTTP-dev" },
            { 9200,  "Elasticsearch" }, { 27017, "MongoDB" },
        };

        // Skannattavat portit oletuksena (tärkein ensin)
        private static readonly int[] DefaultPorts =
        {
            22, 23, 25, 53, 80, 110, 135, 139, 143, 161,
            389, 443, 445, 515, 587, 631, 993, 995,
            1433, 3306, 3389, 5900, 8080, 8443, 27017
        };

        public int     TimeoutMs     { get; set; } = 500;
        public int     MaxConcurrent { get; set; } = 20;
        public int[]   Ports         { get; set; } = DefaultPorts;

        /// <summary>Laukaistaan kun skannaus valmistuu.</summary>
        public event Action<PortScanResult> ScanCompleted;

        // Viimeisin tulos per IP
        private readonly ConcurrentDictionary<string, PortScanResult> _cache =
            new ConcurrentDictionary<string, PortScanResult>(StringComparer.OrdinalIgnoreCase);

        // ── Julkinen API ──────────────────────────────────────────

        /// <summary>
        /// Skannaa yksittäinen laite asynkronisesti.
        /// previousPorts = baseline-portit (tyhjä = uusi laite).
        /// </summary>
        public async Task<PortScanResult> ScanAsync(
            string ipAddress, string macAddress = null,
            IEnumerable<int> previousPorts = null,
            CancellationToken ct = default)
        {
            if (string.IsNullOrEmpty(ipAddress)) return null;

            var started   = DateTime.Now;
            var openPorts = new ConcurrentBag<int>();
            var sem       = new SemaphoreSlim(MaxConcurrent);

            var tasks = Ports.Select(async port =>
            {
                await sem.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    if (await IsPortOpenAsync(ipAddress, port, ct).ConfigureAwait(false))
                        openPorts.Add(port);
                }
                finally { sem.Release(); }
            });

            await Task.WhenAll(tasks).ConfigureAwait(false);

            var open    = openPorts.OrderBy(p => p).ToList();
            var prevSet = new HashSet<int>(previousPorts ?? Array.Empty<int>());
            // Ensimmäinen skannaus on vertailukohta — ilman aiempaa tietoa mikään portti ei ole "uusi".
            var newPorts = previousPorts == null
                ? new List<int>()
                : open.Where(p => !prevSet.Contains(p)).ToList();

            var result = new PortScanResult
            {
                IpAddress   = ipAddress,
                MacAddress  = macAddress ?? "",
                OpenPorts   = open,
                Time        = started,
                Duration    = DateTime.Now - started,
                IsNewDevice = previousPorts == null,
                NewPorts    = newPorts,
            };

            _cache[ipAddress] = result;
            ScanCompleted?.Invoke(result);

            AppLogger.Log($"[PortScan] {ipAddress} — {open.Count} avointa porttia " +
                          $"({result.Duration.TotalSeconds:F1} s)" +
                          (newPorts.Any() ? $" — UUDET: {string.Join(",", newPorts)}" : ""));

            return result;
        }

        /// <summary>
        /// Skannaa useita laitteita peräkkäin (ei samanaikaisesti koko verkko).
        /// </summary>
        public async Task ScanMultipleAsync(
            IEnumerable<(string Ip, string Mac)> devices,
            WifiDatabase db = null,
            CancellationToken ct = default)
        {
            foreach (var (ip, mac) in devices)
            {
                if (ct.IsCancellationRequested) break;
                try
                {
                    // Hae baseline tietokannasta
                    var baseline = db?.GetDevice(mac);
                    List<int> prevPorts = null;
                    if (baseline?.OpenPorts != null)
                    {
                        try
                        {
                            prevPorts = System.Text.Json.JsonSerializer
                                .Deserialize<List<int>>(baseline.OpenPorts);
                        }
                        catch { }
                    }

                    var result = await ScanAsync(ip, mac, prevPorts, ct)
                        .ConfigureAwait(false);

                    // Tallenna tietokantaan
                    if (result != null && db != null)
                    {
                        string json = System.Text.Json.JsonSerializer
                            .Serialize(result.OpenPorts);
                        db.UpdatePorts(mac, json);
                    }

                    // Pieni viive laitteiden välillä — ei tulvi verkkoa
                    await Task.Delay(200, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex)
                {
                    AppLogger.Log($"[PortScan] {ip} virhe: {ex.Message}");
                }
            }
        }

        // ── Apumetodit ────────────────────────────────────────────

        private async Task<bool> IsPortOpenAsync(string ip, int port, CancellationToken ct)
        {
            try
            {
                using var tcp  = new TcpClient();
                using var cts  = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(TimeoutMs);

                await tcp.ConnectAsync(IPAddress.Parse(ip), port, cts.Token)
                         .ConfigureAwait(false);
                return true;
            }
            catch { return false; }
        }

        /// <summary>Palauttaa palvelun nimen portille tai "?".</summary>
        public static string GetServiceName(int port)
            => WellKnownPorts.TryGetValue(port, out var name) ? name : "?";

        /// <summary>Muotoilee porttilistan ihmisluettavaksi: "80/HTTP 443/HTTPS 22/SSH"</summary>
        public static string FormatPorts(IEnumerable<int> ports)
            => string.Join(" ", ports.Select(p =>
                $"{p}/{GetServiceName(p)}"));

        public PortScanResult GetCached(string ip)
            => _cache.TryGetValue(ip, out var r) ? r : null;

        public List<PortScanResult> GetAllCached()
            => _cache.Values.OrderByDescending(r => r.Time).ToList();
    }
}
