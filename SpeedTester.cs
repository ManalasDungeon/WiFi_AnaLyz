using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace WifiAnalyzerPro
{
    public sealed record SpeedTestResult(double Mbps, double MegabytesUsed, DateTime Time, string Error);

    /// <summary>
    /// Mittaa latausnopeuden usealla yhtäaikaisella latauksella. Alkukiihdytys jätetään pois.
    /// Tavut luetaan verkkokortin laskurista, koska virustorjunta voi puskuroida latauksen ja
    /// antaa sen ohjelmalle vasta valmiina.
    /// </summary>
    public sealed class SpeedTester
    {
        private const int Streams = 6;
        private static readonly HttpClient SharedClient = new() { Timeout = Timeout.InfiniteTimeSpan };

        private readonly HttpClient _http;
        private readonly Func<long> _adapterBytes;
        private readonly TimeSpan   _warmup, _window;

        public SpeedTester() : this(SharedClient, null, TimeSpan.FromSeconds(1.5), TimeSpan.FromSeconds(4)) { }

        internal SpeedTester(HttpClient http, Func<long> adapterBytes, TimeSpan warmup, TimeSpan window)
        {
            _http = http; _adapterBytes = adapterBytes; _warmup = warmup; _window = window;
        }

        public async Task<SpeedTestResult> RunAsync(string url, CancellationToken ct)
        {
            var  counter  = _adapterBytes ?? FindAdapterCounter();
            long streamed = 0;
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);

            async Task DownloadAsync()
            {
                var buffer = new byte[64 * 1024];
                while (true) // sama tiedosto uudelleen, jos se loppuu kesken mittauksen
                {
                    using var response = await _http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, stop.Token)
                                                    .ConfigureAwait(false);
                    response.EnsureSuccessStatusCode();
                    using var body = await response.Content.ReadAsStreamAsync(stop.Token).ConfigureAwait(false);
                    int read; long fileBytes = 0;
                    while ((read = await body.ReadAsync(buffer, stop.Token).ConfigureAwait(false)) > 0)
                    {
                        Interlocked.Add(ref streamed, read);
                        fileBytes += read;
                    }
                    if (fileBytes == 0) throw new HttpRequestException("palvelin palautti tyhjän tiedoston");
                }
            }

            long Bytes() => counter?.Invoke() ?? Interlocked.Read(ref streamed);

            long begin     = Bytes();
            var  downloads = Enumerable.Range(0, Streams).Select(_ => Task.Run(DownloadAsync, CancellationToken.None)).ToList();
            double mbps = 0; string error = null;
            try
            {
                // Lataukset päättyvät itsestään vain virheeseen
                var allFailed = Task.WhenAll(downloads.Select(d => d.ContinueWith(_ => { }, TaskScheduler.Default)));
                if (await Task.WhenAny(allFailed, Task.Delay(_warmup, ct)).ConfigureAwait(false) != allFailed)
                {
                    long from = Bytes(); var sw = Stopwatch.StartNew();
                    await Task.WhenAny(allFailed, Task.Delay(_window, ct)).ConfigureAwait(false);
                    mbps = ToMbps(Bytes() - from, sw.Elapsed.TotalSeconds);
                }
                ct.ThrowIfCancellationRequested();
                if (allFailed.IsCompleted)
                {
                    mbps  = 0;
                    error = downloads.Select(d => d.Exception?.GetBaseException().Message).FirstOrDefault(m => m != null)
                            ?? "lataus keskeytyi";
                }
                else if (mbps <= 0) error = "palvelin ei lähettänyt dataa";
            }
            finally
            {
                stop.Cancel();
                try { await Task.WhenAll(downloads).ConfigureAwait(false); } catch { }
            }
            return new SpeedTestResult(mbps, Math.Max(0, Bytes() - begin) / 1e6, DateTime.Now, error);
        }

        internal static double ToMbps(long bytes, double seconds)
            => bytes <= 0 || seconds <= 0 ? 0 : bytes * 8 / 1e6 / seconds;

        /// <summary>Internet-liikenteen kulkeman verkkokortin laskuri, tai null jos korttia ei löydy.</summary>
        private static Func<long> FindAdapterCounter()
        {
            try
            {
                // UDP-yhdistäminen ei lähetä mitään, se vain valitsee reitin
                using var probe = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                probe.Connect(IPAddress.Parse("1.1.1.1"), 53);
                var local = ((IPEndPoint)probe.LocalEndPoint).Address;
                var nic = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n =>
                    n.GetIPProperties().UnicastAddresses.Any(a => a.Address.Equals(local)));
                if (nic == null) return null;
                nic.GetIPStatistics();
                return () => nic.GetIPStatistics().BytesReceived;
            }
            catch (Exception ex) { AppLogger.Log($"[Speed] Verkkokortin laskuri: {ex.Message}"); return null; }
        }
    }
}
