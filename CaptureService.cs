using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using SharpPcap;

namespace WifiAnalyzerPro
{
    /// <summary>
    /// Avaa verkkosovittimen ja jakaa kaapatut kehykset niitä tarvitseville osille.
    /// </summary>
    internal sealed class CaptureService
    {
        private readonly EngineServices    _services;
        private readonly PcapRecorder      _pcapRecorder;
        private readonly Action<byte[]>    _onFrame;
        private readonly CancellationToken _stopping;
        private WifiConfig _cfg => _services.Config;

        private readonly object _processorLock = new();
        private volatile Action<byte[], DateTime>[] _processors =
            Array.Empty<Action<byte[], DateTime>>();

        private ICaptureDevice            _device;
        private PacketArrivalEventHandler _packetHandler;

        /// <param name="onFrame">Kutsutaan jokaisesta kehyksestä ennen prosessoreita.</param>
        public CaptureService(EngineServices services, PcapRecorder pcapRecorder,
            Action<byte[]> onFrame, CancellationToken stopping)
        {
            _services     = services;
            _pcapRecorder = pcapRecorder;
            _onFrame      = onFrame;
            _stopping     = stopping;
        }

        /// <summary>1 = Ethernet, 127 = 802.11 + radiotap. Voimassa Start-kutsun jälkeen.</summary>
        public int CaptureLinkType { get; private set; } = 1;
        public bool   IsCapturing   => _device != null;
        public string CaptureStatus { get; private set; } = "ei käynnistetty";

        public void Start()
        {
            try { OpenCaptureDevice(); }
            catch (Exception ex)
            {
                // Tukiasemien skannaus toimii ilman Npcapiakin, joten ohjelma jatkaa.
                _device = null;
                CaptureStatus = $"ei käytössä (onko Npcap asennettu?): {ex.Message.Split('\n')[0].Trim()}";
                AppLogger.Log($"[Engine] Pakettikaappaus {CaptureStatus}");
                return;
            }

            _packetHandler = (_, e) =>
            {
                if (_stopping.IsCancellationRequested) return;
                var raw = e.GetPacket();
                if (raw?.Data == null) return;
                byte[] frameData = raw.Data;

                _onFrame(frameData);

                // Volatile array — lukitusvapaa luku, ei kopiota per paketti
                var procs = _processors;
                var ts    = raw.Timeval.Date;
                foreach (var proc in procs)
                    try { proc(frameData, ts); }
                    catch (Exception ex) { AppLogger.Log($"[Engine] Processor: {ex.Message}"); }
            };

            _device.OnPacketArrival += _packetHandler;
            _device.StartCapture();
        }

        private void OpenCaptureDevice()
        {
            var devices = CaptureDeviceList.Instance;
            if (devices == null || devices.Count < 1)
                throw new InvalidOperationException("Npcap-laitteita ei löytynyt");
            _device = SelectWifiDevice(devices)
                ?? throw new InvalidOperationException("sopivaa verkkokorttia ei löytynyt");

            bool monitor = false;
            if (_cfg.EnableMonitorMode)
            {
                try
                {
                    _device.Open(new DeviceConfiguration
                    {
                        Mode = DeviceModes.Promiscuous, ReadTimeout = 1000, Monitor = MonitorMode.Active
                    });
                    monitor = true;
                }
                catch (Exception ex)
                {
                    AppLogger.Log($"[Engine] Monitor-tila ei onnistunut, jatketaan ilman: {ex.Message}");
                    try { _device.Close(); } catch { }
                }
            }
            if (!monitor) _device.Open(DeviceModes.Promiscuous, 1000);

            CaptureLinkType = (int)_device.LinkType;
            if (_pcapRecorder != null) _pcapRecorder.LinkType = CaptureLinkType;
            CaptureStatus = $"{_device.Description} (linkkityyppi {CaptureLinkType}" +
                            $"{(monitor ? ", monitor-tila" : "")})";
            AppLogger.Log($"[Engine] Kaappaus: {CaptureStatus}");
        }

        /// <summary>
        /// Valitsee aktiivisen WLAN-sovittimen. Pelkkä nimihaku osui helposti
        /// "Microsoft Wi-Fi Direct Virtual Adapter" -sovittimeen, jossa ei kulje liikennettä.
        /// </summary>
        private static ICaptureDevice SelectWifiDevice(CaptureDeviceList devices)
        {
            try
            {
                var wlanIds = System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
                    .Where(n => n.NetworkInterfaceType ==
                                System.Net.NetworkInformation.NetworkInterfaceType.Wireless80211)
                    .OrderByDescending(n => n.OperationalStatus ==
                                System.Net.NetworkInformation.OperationalStatus.Up)
                    .ThenByDescending(n => n.GetIPProperties().GatewayAddresses.Count)
                    .Select(n => n.Id);
                foreach (string id in wlanIds)
                {
                    var match = devices.FirstOrDefault(d =>
                        (d.Name ?? "").Contains(id, StringComparison.OrdinalIgnoreCase));
                    if (match != null) return match;
                }
            }
            catch (Exception ex) { AppLogger.Log($"[Engine] Sovittimen valinta: {ex.Message}"); }

            bool Has(ICaptureDevice d, string w)
                => (d.Description ?? "").Contains(w, StringComparison.OrdinalIgnoreCase);
            return devices.FirstOrDefault(d =>
                       (Has(d, "wi-fi") || Has(d, "wlan") || Has(d, "wireless")) &&
                       !Has(d, "virtual") && !Has(d, "direct"))
                   ?? devices.FirstOrDefault(d => !Has(d, "loopback"));
        }

        public void AttachPacketProcessor(Action<byte[], DateTime> processor)
        {
            if (processor == null) return;
            lock (_processorLock)
            {
                var list = new List<Action<byte[], DateTime>>(_processors) { processor };
                _processors = list.ToArray();
            }
        }

        public void DetachPacketProcessor(Action<byte[], DateTime> processor)
        {
            if (processor == null) return;
            lock (_processorLock)
            {
                var list = new List<Action<byte[], DateTime>>(_processors);
                list.Remove(processor);
                _processors = list.ToArray();
            }
        }

        /// <summary>Nauhoittaa liikennettä, jos nauhoitus on käytössä.</summary>
        public void TriggerPcap(string bssid, string reason)
        {
            _pcapRecorder?.Start(bssid, reason, AttachPacketProcessor, DetachPacketProcessor);
        }

        public void Stop()
        {
            try { if (_device != null && _packetHandler != null) _device.OnPacketArrival -= _packetHandler; } catch { }
            try { _device?.StopCapture(); } catch { }
            try { _device?.Close(); } catch { }
            try { (_device as IDisposable)?.Dispose(); } catch { }
        }
    }
}
