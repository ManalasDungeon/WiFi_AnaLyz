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

        // ── Kaappauksen valvonta ──────────────────────────────────
        private const int  CheckIntervalMs = 10_000;
        private const long SilenceMs       = 30_000;  // näin pitkä hiljaisuus on epäilyttävä…
        private const long MissedPackets   = 50;      // …jos verkkokortti on samalla välittänyt näin monta pakettia
        private const long MaxBackoffMs    = 5 * 60_000;

        private readonly Func<ICaptureDevice> _selectDevice;
        private readonly Func<string, long>   _adapterPackets;
        private readonly Func<long>           _clockMs;
        private readonly object _deviceLock = new();
        private Timer            _timer;
        private ICaptureDevice   _device;
        private volatile bool    _running;        // laite on auki ja kaappaus käynnistetty
        private volatile bool    _stoppedByDevice;
        private long             _lastFrameMs, _frames, _checkedFrames, _packetBaseline, _nextAttemptMs;
        private int              _attempts;
        private bool             _everReceived, _lostReported;
        private DateTime?        _outageSince;
        private string           _lastError = "";

        /// <summary>Kaappauksen tila muuttui. Kutsutaan myös käynnistyksessä.</summary>
        public event Action StateChanged;
        /// <summary>Kaappaus on poikki eikä palautunut heti: (syy, viimeisin paketti).</summary>
        public event Action<string, DateTime> Lost;
        /// <summary>Paketteja tulee taas: viimeisin paketti ennen katkosta.</summary>
        public event Action<DateTime> Restored;

        /// <param name="onFrame">Kutsutaan jokaisesta kehyksestä ennen prosessoreita.</param>
        public CaptureService(EngineServices services, PcapRecorder pcapRecorder,
            Action<byte[]> onFrame, CancellationToken stopping,
            Func<ICaptureDevice> selectDevice = null, Func<string, long> adapterPackets = null, Func<long> clockMs = null)
        {
            _services       = services;
            _pcapRecorder   = pcapRecorder;
            _onFrame        = onFrame;
            _stopping       = stopping;
            _selectDevice   = selectDevice   ?? SelectWifiDevice;
            _adapterPackets = adapterPackets ?? ReadAdapterPackets;
            _clockMs        = clockMs        ?? (() => Environment.TickCount64);
        }

        /// <summary>1 = Ethernet, 127 = 802.11 + radiotap. Voimassa Start-kutsun jälkeen.</summary>
        public int CaptureLinkType { get; private set; } = 1;
        public bool   IsCapturing   => _running && !_stoppedByDevice;
        public string CaptureStatus { get; private set; } = "ei käynnistetty";

        public void Start()
        {
            lock (_deviceLock) TryOpen();
            StateChanged?.Invoke();
            _timer = new Timer(_ => CheckHealth(), null, CheckIntervalMs, CheckIntervalMs);
        }

        /// <summary>
        /// Avaa kaappauksen uudelleen, jos laite katosi tai paketit loppuivat. Hiljaisuus yksin ei
        /// riitä syyksi: vertailukohtana on Windowsin oma laskuri samasta verkkokortista.
        /// </summary>
        internal void CheckHealth()
        {
            if (_stopping.IsCancellationRequested || !Monitor.TryEnter(_deviceLock)) return;
            Action report = null;
            bool changed = false;
            try
            {
                long now = _clockMs(), last = Volatile.Read(ref _lastFrameMs), frames = Volatile.Read(ref _frames);
                string reason;
                if (IsCapturing)
                {
                    long packets = _adapterPackets(_device.Name);
                    if (frames != _checkedFrames)
                    {
                        _checkedFrames  = frames;
                        _packetBaseline = packets;
                        _attempts       = 0;
                        _everReceived   = true;
                        if (_outageSince is DateTime since)
                        {
                            _outageSince  = null;
                            _lostReported = false;
                            AppLogger.Log($"[Kaappaus] Toimii taas, katkos alkoi {since:HH:mm:ss}");
                            report = () => Restored?.Invoke(since);
                        }
                        return;
                    }
                    if (packets < _packetBaseline || _packetBaseline < 0) _packetBaseline = packets; // laskuri nollautui
                    if (now - last < SilenceMs || packets - _packetBaseline < MissedPackets) return;
                    reason = "paketteja ei tule, vaikka verkkokortti toimii";
                }
                else reason = _running ? "verkkokortti poistui tai sammui" : _lastError;

                if (_everReceived && _outageSince == null) _outageSince = DateTime.Now.AddMilliseconds(last - now);
                if (now < _nextAttemptMs) return;

                AppLogger.Log($"[Kaappaus] Avataan uudelleen: {reason}");
                bool before = IsCapturing;
                CloseDevice();
                bool opened = TryOpen();
                changed = opened || before;
                _nextAttemptMs = now + Math.Min(MaxBackoffMs, CheckIntervalMs << Math.Min(_attempts, 5));
                _attempts++;

                // Lyhyt katkos, josta toivutaan heti, kerrotaan vasta kun paketteja tulee taas
                if (_outageSince is DateTime start && !_lostReported && (!opened || _attempts >= 3))
                {
                    _lostReported = true;
                    report = () => Lost?.Invoke(reason, start);
                }
            }
            catch (Exception ex) { AppLogger.Log($"[Kaappaus] Valvonta: {ex.Message}"); }
            finally
            {
                Monitor.Exit(_deviceLock);
                // Kuuntelijat vasta lukon ulkopuolella
                try { if (changed) StateChanged?.Invoke(); report?.Invoke(); }
                catch (Exception ex) { AppLogger.Log($"[Kaappaus] Ilmoitus: {ex.Message}"); }
            }
        }

        private bool TryOpen()
        {
            try
            {
                OpenCaptureDevice();
                _stoppedByDevice = false;
                long now = _clockMs();
                Volatile.Write(ref _lastFrameMs, now);
                _checkedFrames   = Volatile.Read(ref _frames);
                _packetBaseline  = _adapterPackets(_device.Name);
                _device.OnPacketArrival  += OnPacketArrival;
                _device.OnCaptureStopped += OnCaptureStopped;
                _device.StartCapture();
                _running = true;
                return true;
            }
            catch (Exception ex)
            {
                // Tukiasemien skannaus toimii ilman Npcapiakin, joten ohjelma jatkaa.
                CloseDevice();
                string error = ex.Message.Split('\n')[0].Trim();
                CaptureStatus = _everReceived ? $"katkennut, yritetään uudelleen: {error}"
                                              : $"ei käytössä (onko Npcap asennettu?): {error}";
                if (error != _lastError) AppLogger.Log($"[Kaappaus] {CaptureStatus}");
                _lastError = error;
                return false;
            }
        }

        private void OnCaptureStopped(object sender, CaptureStoppedEventStatus status) => _stoppedByDevice = true;

        private void OnPacketArrival(object sender, PacketCapture e)
        {
            if (_stopping.IsCancellationRequested) return;
            try
            {
                var raw = e.GetPacket();
                if (raw?.Data == null) return;
                Volatile.Write(ref _lastFrameMs, _clockMs());
                Interlocked.Increment(ref _frames);
                Dispatch(raw.Data, raw.Timeval.Date);
            }
            // Virhe tässä säikeessä pysäyttäisi kaappauksen
            catch (Exception ex) { AppLogger.Log($"[Kaappaus] Paketti: {ex.Message}"); }
        }

        internal void Dispatch(byte[] frameData, DateTime ts)
        {
            _onFrame(frameData);

            // Volatile array — lukitusvapaa luku, ei kopiota per paketti
            var procs = _processors;
            foreach (var proc in procs)
                try { proc(frameData, ts); }
                catch (Exception ex) { AppLogger.Log($"[Engine] Processor: {ex.Message}"); }
        }

        /// <summary>Windowsin laskema pakettimäärä kaapattavalle sovittimelle, tai -1 jos se ei ole käytössä.</summary>
        private static long ReadAdapterPackets(string deviceName)
        {
            try
            {
                var nic = System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
                    .FirstOrDefault(n => (deviceName ?? "").Contains(n.Id, StringComparison.OrdinalIgnoreCase));
                if (nic == null || nic.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up) return -1;
                var stats = nic.GetIPStatistics();
                return stats.UnicastPacketsReceived + stats.UnicastPacketsSent;
            }
            catch { return -1; }
        }

        private void OpenCaptureDevice()
        {
            _device = _selectDevice()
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
        private static ICaptureDevice SelectWifiDevice()
        {
            // Uusi luettelo joka kerta: valmiiksi haettu ei huomaa irrotettua tai lisättyä sovitinta
            var devices = CaptureDeviceList.New();
            if (devices.Count < 1) throw new InvalidOperationException("Npcap-laitteita ei löytynyt");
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

        /// <summary>Pysäytyspyyntö (<c>stopping</c>) on annettava ennen tätä, jotta kaappausta ei avata uudelleen.</summary>
        public void Stop()
        {
            _timer?.Dispose();
            lock (_deviceLock) CloseDevice();
        }

        private void CloseDevice()
        {
            _running = false;
            var device = _device;
            _device = null;
            if (device == null) return;
            try { device.OnPacketArrival  -= OnPacketArrival; }  catch { }
            try { device.OnCaptureStopped -= OnCaptureStopped; } catch { }
            try { device.StopCapture(); } catch { }
            try { device.Close(); } catch { }
            try { (device as IDisposable)?.Dispose(); } catch { }
        }
    }
}
