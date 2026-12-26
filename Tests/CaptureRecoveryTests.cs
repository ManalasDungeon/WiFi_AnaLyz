#nullable disable
using System;
using System.Collections.Generic;
using System.Reflection;
using System.Threading;
using PacketDotNet;
using SharpPcap;
using SharpPcap.LibPcap;
using WifiAnalyzerPro;
using Xunit;

namespace WifiAnalyzerPro.Tests
{
    /// <summary>Verkkokortti, jonka testi voi irrottaa tai hiljentää.</summary>
    public class FakeDevice : DispatchProxy
    {
        public PacketArrivalEventHandler Arrival;
        public CaptureStoppedEventHandler Stopped;
        public bool Closed;
        public LinkLayers Link = LinkLayers.Ethernet;
        public string MonitorError;

        public static (ICaptureDevice, FakeDevice) Create()
        {
            var d = Create<ICaptureDevice, FakeDevice>();
            return (d, (FakeDevice)(object)d);
        }

        protected override object Invoke(MethodInfo m, object[] args)
        {
            switch (m.Name)
            {
                case "add_OnPacketArrival":     Arrival += (PacketArrivalEventHandler)args[0]; break;
                case "remove_OnPacketArrival":  Arrival -= (PacketArrivalEventHandler)args[0]; break;
                case "add_OnCaptureStopped":    Stopped += (CaptureStoppedEventHandler)args[0]; break;
                case "remove_OnCaptureStopped": Stopped -= (CaptureStoppedEventHandler)args[0]; break;
                case "Close": Closed = true; break;
                case "Open" when args[0] is DeviceConfiguration { Monitor: MonitorMode.Active }:
                    if (MonitorError != null) throw new InvalidOperationException(MonitorError);
                    Link = (LinkLayers)127; break;
                case "Open": Link = LinkLayers.Ethernet; break;
                case "get_LinkType": return Link;
                case "get_Name": return @"\Device\NPF_{AAAA-1}";
                case "get_Description": return "testikortti";
            }
            return m.ReturnType.IsValueType && m.ReturnType != typeof(void) ? Activator.CreateInstance(m.ReturnType) : null;
        }

        public void Packet() => Arrival?.Invoke(this, new PacketCapture((ICaptureDevice)(object)this, new PcapHeader(1, 0, 60, 60), new byte[60]));
        public void Unplug() => Stopped?.Invoke(this, CaptureStoppedEventStatus.ErrorWhileCapturing);
    }

    public class CaptureRecoveryTests
    {
        private long _now = 1_000_000, _adapter = 1000;
        private bool _available = true;
        private int _frames;
        private readonly List<FakeDevice> _opened = new();
        private readonly List<string> _events = new();
        private readonly CancellationTokenSource _cts = new();

        private CaptureService Start()
        {
            var c = new CaptureService(new EngineServices { Config = new WifiConfig() }, null, _ => _frames++, _cts.Token,
                () =>
                {
                    if (!_available) throw new InvalidOperationException("kortti puuttuu");
                    var (device, fake) = FakeDevice.Create(); _opened.Add(fake); return device;
                },
                _ => _adapter, () => _now);
            c.Lost         += (reason, _) => _events.Add("poikki");
            c.Restored     += _           => _events.Add("palautui");
            c.StateChanged += ()          => _events.Add(c.IsCapturing ? "päällä" : "pois");
            c.Start();
            return c;
        }

        private void Check(CaptureService c, int seconds = 10) { _now += seconds * 1000; c.CheckHealth(); }

        [Fact]
        public void HealthyCapture_IsLeftAlone()
        {
            var c = Start();
            for (int i = 0; i < 20; i++) { _opened[0].Packet(); _adapter += 1000; Check(c); }
            Assert.Single(_opened);
            Assert.Equal(20, _frames);
            Assert.Equal(new[] { "päällä" }, _events.ToArray());
            c.Stop();
        }

        [Fact]
        public void QuietNetwork_IsNotAFault()
        {
            var c = Start();
            _opened[0].Packet(); Check(c);
            for (int i = 0; i < 60; i++) Check(c); // kymmenen minuuttia ilman liikennettä missään
            Assert.Single(_opened);
            Assert.True(c.IsCapturing);
            c.Stop();
        }

        [Fact]
        public void SilentCaptureWhileAdapterWorks_IsReopenedAndReported()
        {
            var c = Start();
            _opened[0].Packet(); Check(c);
            for (int i = 0; i < 4; i++) { _adapter += 500; Check(c); } // esim. lepotilan jälkeen
            Assert.Equal(2, _opened.Count);
            Assert.True(_opened[0].Closed);
            Assert.DoesNotContain("poikki", _events);                  // palautui heti
            _opened[1].Packet(); Check(c);
            Assert.Equal("palautui", _events[^1]);
            Assert.Equal(2, _frames);
            c.Stop();
        }

        [Fact]
        public void RemovedAdapter_IsReportedOnceAndRecovers()
        {
            var c = Start();
            _opened[0].Packet(); Check(c);
            _available = false;
            _opened[0].Unplug();
            Assert.False(c.IsCapturing);                               // tila on heti oikein
            for (int i = 0; i < 100; i++) Check(c);
            Assert.Single(_events.FindAll(e => e == "poikki"));
            Assert.Contains("yritetään uudelleen", c.CaptureStatus);
            _available = true;
            for (int i = 0; i < 40 && !c.IsCapturing; i++) Check(c);
            Assert.True(c.IsCapturing);
            _opened[^1].Packet(); Check(c);
            Assert.Equal("palautui", _events[^1]);
            c.Stop();
        }

        [Fact]
        public void MissingAdapterAtStart_IsPickedUpLater()
        {
            _available = false;
            var c = Start();
            Assert.False(c.IsCapturing);
            Check(c);
            _available = true;
            for (int i = 0; i < 40 && !c.IsCapturing; i++) Check(c);
            Assert.True(c.IsCapturing);
            Assert.DoesNotContain("poikki", _events); // ei katkos, koska kaappaus ei ollut alkanut
            c.Stop();
        }

        [Fact]
        public void AfterStop_CaptureIsNotReopened()
        {
            var c = Start();
            _cts.Cancel(); c.Stop();
            for (int i = 0; i < 10; i++) Check(c);
            Assert.Single(_opened);
            Assert.True(_opened[0].Closed);
        }

        [Fact]
        public void ErrorInFrameHandling_DoesNotEscapeToCaptureThread()
        {
            var c = new CaptureService(new EngineServices { Config = new WifiConfig() }, null,
                _ => throw new InvalidOperationException("testi"), _cts.Token,
                () => { var (d, f) = FakeDevice.Create(); _opened.Add(f); return d; }, _ => 0, () => _now);
            c.Start();
            _opened[0].Packet();
            Assert.True(c.IsCapturing);
            c.Stop();
        }
    }

    public class LoopGuardTests
    {
        [Fact]
        public void FailingStep_DoesNotStopOthers_AndIsLoggedOncePerMinute()
        {
            var log = new List<string>(); var now = new DateTime(2026, 1, 1);
            var g = new LoopGuard(log.Add, () => now);
            int ok = 0;
            for (int i = 0; i < 10; i++)
            {
                Assert.False(g.Run("raportti", () => throw new InvalidOperationException("levy täynnä")));
                Assert.True(g.Run("dashboard", () => ok++));
            }
            Assert.Equal(10, ok);
            Assert.Single(log);
            now = now.AddMinutes(2);
            g.Run("raportti", () => throw new InvalidOperationException("levy täynnä"));
            Assert.Contains("9 kertaa", log[1]);
        }

        [Fact]
        public void PauseGrowsAndResets()
        {
            var g = new LoopGuard(_ => { });
            Assert.Equal(1, (int)g.RoundFailed(new Exception()).TotalSeconds);
            Assert.Equal(2, (int)g.RoundFailed(new Exception()).TotalSeconds);
            for (int i = 0; i < 50; i++) g.RoundFailed(new Exception());
            Assert.Equal(30, (int)g.RoundFailed(new Exception()).TotalSeconds);
            g.RoundSucceeded();
            Assert.Equal(1, (int)g.RoundFailed(new Exception()).TotalSeconds);
        }
    }
}
