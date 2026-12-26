#nullable disable
using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using WifiAnalyzerPro;
using Xunit;

namespace WifiAnalyzerPro.Tests
{
    public class SpeedTesterTests
    {
        /// <summary>Lähettää 1 000 tavua noin 10 ms:n välein, kunnes lataus perutaan.</summary>
        private sealed class SlowStream : Stream
        {
            public override async ValueTask<int> ReadAsync(Memory<byte> b, CancellationToken ct = default)
            { await Task.Delay(10, ct); return Math.Min(1000, b.Length); }
            public override int Read(byte[] b, int o, int c) => throw new NotSupportedException();
            public override bool CanRead => true; public override bool CanSeek => false; public override bool CanWrite => false;
            public override long Length => throw new NotSupportedException();
            public override long Position { get => 0; set { } }
            public override void Flush() { }
            public override long Seek(long o, SeekOrigin s) => throw new NotSupportedException();
            public override void SetLength(long v) { }
            public override void Write(byte[] b, int o, int c) { }
        }

        private sealed class Server : HttpMessageHandler
        {
            public Func<HttpResponseMessage> Reply; public int Requests;
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct)
            { Interlocked.Increment(ref Requests); return Task.FromResult(Reply()); }
        }

        private static SpeedTester Tester(Server s, Func<long> adapter = null)
            => new(new HttpClient(s), adapter, TimeSpan.FromMilliseconds(100), TimeSpan.FromMilliseconds(400));

        private static Server Endless() => new()
            { Reply = () => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new SlowStream()) } };

        [Theory]
        [InlineData(400_000_000, 4, 800)]
        [InlineData(1_250_000, 1, 10)]
        [InlineData(0, 4, 0)]
        [InlineData(100, 0, 0)]
        public void Mbps(long bytes, double seconds, double expected)
            => Assert.Equal(expected, SpeedTester.ToMbps(bytes, seconds), 0);

        [Fact]
        public void UsesAdapterCounter_NotWhatTheProgramReceives()
        {
            // Kortti vastaanottaa 100 Mt/s, vaikka ohjelma saa dataa hitaasti
            var clock = System.Diagnostics.Stopwatch.StartNew();
            var r = Tester(Endless(), () => (long)(clock.Elapsed.TotalSeconds * 100e6)).RunAsync("http://testi/", default).Result;
            Assert.Null(r.Error);
            Assert.True(r.Mbps > 700 && r.Mbps < 900, $"{r.Mbps}");
            Assert.True(r.MegabytesUsed > 30);
        }

        [Fact]
        public void SeveralDownloadsRunAtOnce()
        {
            var s = Endless();
            Tester(s, () => 0).RunAsync("http://testi/", default).Wait();
            Assert.Equal(6, s.Requests);
        }

        [Fact]
        public void ServerError_IsReportedAndStopsEarly()
        {
            var s = new Server { Reply = () => new HttpResponseMessage(HttpStatusCode.NotFound) };
            var r = Tester(s, () => Environment.TickCount64 * 1000).RunAsync("http://testi/", default).Result;
            Assert.Equal(0, r.Mbps, 0);
            Assert.Contains("404", r.Error);
            Assert.Equal(6, s.Requests);
        }

        [Fact]
        public void EmptyFile_DoesNotLoopForever()
        {
            var s = new Server { Reply = () => new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(Array.Empty<byte>()) } };
            Assert.NotNull(Tester(s, () => 0).RunAsync("http://testi/", default).Result.Error);
            Assert.Equal(6, s.Requests);
        }

        [Fact]
        public void Monitor_RunsOneTestAtATime_AndKeepsResult()
        {
            var clock = System.Diagnostics.Stopwatch.StartNew();
            using var m = new SpeedMonitor(Tester(Endless(), () => (long)(clock.Elapsed.TotalSeconds * 100e6)));
            Assert.Null(m.GetLatest());
            Assert.True(m.StartTest());
            Assert.False(m.StartTest());
            Assert.True(m.GetLatest().IsTesting);
            Assert.True(SpinWait.SpinUntil(() => !m.GetLatest().IsTesting, TimeSpan.FromSeconds(30)));
            Assert.True(m.GetLatest().ThroughputKBs > 0);
            Assert.NotNull(m.GetLatest().TestedAt);
        }

        /// <summary>Asetustiedostossa on yhä poistettu SpeedTestIntervalMinutes.</summary>
        [Fact]
        public void OldConfigFile_StillLoads()
        {
            string f = Path.GetTempFileName();
            try
            {
                File.WriteAllText(f, "{ \"SpeedTestIntervalMinutes\": 5, \"WebDashboardPort\": 9001 }");
                Assert.True(WifiConfigLoader.TryLoad(f, out var cfg, out var error, protect: false), error);
                Assert.Equal(9001, cfg.WebDashboardPort);
            }
            finally { File.Delete(f); }
        }
    }
}
