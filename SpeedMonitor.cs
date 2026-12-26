using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace WifiAnalyzerPro
{
    public class SpeedMonitor : IDisposable
    {
        private readonly ConcurrentQueue<SpeedSample> _samples = new();
        private readonly CancellationTokenSource      _cts     = new();
        private volatile string                       _status       = "Ei käynnissä";
        private volatile SpeedSample                  _latestSample;
        private Task                                  _task;

        private const int    MaxSamples        = 60;
        private const int    PingIntervalSec   = 30;
        // Aiempi oletus: 1 Mt on nopealla yhteydellä liian pieni, mittaus ehtii loppua ennen täyttä vauhtia
        private const string OldDefaultUrl     = "http://speedtest.tele2.net/1MB.zip";
        private const string DefaultUrl        = "http://speedtest.tele2.net/100MB.zip";

        private readonly SpeedTester     _tester;
        private string                   _testUrl = DefaultUrl;
        private volatile SpeedTestResult _result;
        private int                      _testing;

        public SpeedMonitor() : this(new SpeedTester()) { }
        internal SpeedMonitor(SpeedTester tester) => _tester = tester;

        public string Status => _status;

        public void Start(string gatewayIp, WifiConfig cfg)
        {
            string url = cfg?.SpeedTestUrl;
            if (!string.IsNullOrWhiteSpace(url) && url != OldDefaultUrl) _testUrl = url;
            _gateway = gatewayIp;
            _task = Task.Run(() => MeasureLoopAsync(_cts.Token));
        }

        /// <summary>
        /// Käynnistää nopeusmittauksen taustalla. Palauttaa false, jos edellinen on kesken.
        /// Mittaus tehdään vain pyynnöstä, koska se käyttää nopealla yhteydellä satoja megatavuja.
        /// </summary>
        public bool StartTest()
        {
            if (Interlocked.Exchange(ref _testing, 1) != 0) return false;
            _ = Task.Run(async () =>
            {
                try
                {
                    var r = await _tester.RunAsync(_testUrl, _cts.Token).ConfigureAwait(false);
                    _result = r;
                    AppLogger.Log(r.Error == null
                        ? $"[Speed] Lataus {r.Mbps:F0} Mbit/s, dataa {r.MegabytesUsed:F0} Mt"
                        : $"[Speed] Mittaus epäonnistui: {r.Error}");
                }
                catch (OperationCanceledException) { }
                catch (Exception ex)
                {
                    AppLogger.Log($"[Speed] {ex.Message}");
                    _result = new SpeedTestResult(0, 0, DateTime.Now, ex.Message);
                }
                finally { Volatile.Write(ref _testing, 0); }
            });
            return true;
        }

        private volatile string _gateway;
        /// <summary>Verkko vaihtui: mitataan uuden reitittimen vasteaikaa.</summary>
        public void SetGateway(string ip) => _gateway = ip;

        private async Task MeasureLoopAsync(CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    string gateway = _gateway;
                    double pingMs = await MeasurePingAsync(gateway, ct).ConfigureAwait(false);
                    _status = $"Ping {gateway}: {(pingMs < 0 ? "aikakatkaisu" : $"{pingMs:F0} ms")}";
                    var sample = new SpeedSample { Time = DateTime.Now, PingMs = pingMs, Gateway = gateway };
                    _samples.Enqueue(sample);
                    _latestSample = sample;
                    while (_samples.Count > MaxSamples) _samples.TryDequeue(out _);
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { AppLogger.Log($"[Speed] Loop: {ex.Message}"); }

                try { await Task.Delay(TimeSpan.FromSeconds(PingIntervalSec), ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
        }

        private static async Task<double> MeasurePingAsync(string host, CancellationToken ct)
        {
            try
            {
                using var ping = new System.Net.NetworkInformation.Ping();
                var replyTask = ping.SendPingAsync(host, 2000);
                var done      = await Task.WhenAny(replyTask, Task.Delay(2500, ct)).ConfigureAwait(false);
                if (done != replyTask) return -1;
                var reply = await replyTask.ConfigureAwait(false);
                return reply.Status == System.Net.NetworkInformation.IPStatus.Success
                    ? reply.RoundtripTime : -1;
            }
            catch { return -1; }
        }

        /// <summary>Viimeisin ping ja nopeusmittaus, tai null ennen ensimmäistäkin.</summary>
        public SpeedSample GetLatest()
        {
            var ping = _latestSample; var r = _result;
            bool testing = Volatile.Read(ref _testing) != 0;
            if (ping == null && r == null && !testing) return null;
            return new SpeedSample
            {
                Time = ping?.Time ?? DateTime.Now, PingMs = ping?.PingMs ?? -1, Gateway = ping?.Gateway,
                ThroughputKBs = (r?.Mbps ?? 0) * 1e6 / 8 / 1024,
                IsTesting = testing, TestedAt = r?.Time, TestMegabytes = r?.MegabytesUsed ?? 0, TestError = r?.Error
            };
        }
        public IEnumerable<SpeedSample> GetSamples() => _samples;

        /// <summary>
        /// Jokainen rivi on oma alkio palautustaulukossa.
        /// </summary>
        public string[] GetPingChart(int width = 40)
            => SignalChartRenderer.GetPingChart(_samples, width);

        public void Stop()    => _cts.Cancel();
        public void Dispose() { _cts.Cancel(); try { _task?.Wait(500); } catch { } _cts.Dispose(); }
    }
}
