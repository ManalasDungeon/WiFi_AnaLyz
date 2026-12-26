using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using ManagedNativeWifi;

namespace WifiAnalyzerPro
{
    /// <summary>
    /// Ajoittaa WLAN-skannaukset ja pitää kirjaa niiden tilasta.
    /// </summary>
    internal sealed class WlanScanController
    {
        private readonly EngineServices    _services;
        private readonly CancellationToken _stopping;
        private WifiConfig _cfg => _services.Config;

        private DateTime _lastActiveScanAttempt = DateTime.MinValue;
        private DateTime _lastBssRefresh        = DateTime.MinValue;
        private long     _lastScanFailureTicks  = 0;
        private DateTime LastScanFailure
        {
            get => new DateTime(Interlocked.Read(ref _lastScanFailureTicks));
            set => Interlocked.Exchange(ref _lastScanFailureTicks, value.Ticks);
        }
        private int _scanInProgress = 0;

        private volatile string _scanStatus        = "scan_idle"; // tekstin avain
        private volatile string _scanLastErrorHint = ""; // tekstin avain tai järjestelmän virheviesti
        private volatile int    _scanLastOkInterfaces    = -1;
        private volatile int    _scanLastTotalInterfaces = -1;
        private long            _scanStartedTicks  = 0;
        private long            _scanFinishedTicks = 0;
        private volatile int    _scanTimeoutSec    = 6;

        private volatile int _scanOutcomeRaw = (int)ScanOutcome.None;
        private ScanOutcome ScanLastOutcome
        {
            get => (ScanOutcome)_scanOutcomeRaw;
            set => Interlocked.Exchange(ref _scanOutcomeRaw, (int)value);
        }

        private TimeSpan _minScanInterval;
        private TimeSpan _bssStaleThreshold;
        private static readonly char[] _spinnerSeq = { '|', '/', '-', '\\' };

        public WlanScanController(EngineServices services, CancellationToken stopping)
        {
            _services = services;
            _stopping = stopping;
            ApplyConfig(services.Config);
        }

        /// <summary>None, Running, Ok, Cancelled tai Error.</summary>
        public string Outcome => ScanLastOutcome.ToString();

        public bool   IsScanRunning => Interlocked.CompareExchange(ref _scanInProgress, 0, 0) == 1;

        /// <summary>Käyttäjälle näytettävä vihje, esimerkiksi puuttuva sijaintilupa.</summary>
        public void SetHint(string textKey) => _scanLastErrorHint = textKey;

        /// <summary>Kirjaa, että verkkolista saatiin luettua.</summary>
        public void MarkRefreshed(DateTime now) => _lastBssRefresh = now;

        public void ApplyConfig(WifiConfig cfg)
        {
            _minScanInterval   = TimeSpan.FromSeconds(cfg.MinScanIntervalSeconds);
            _bssStaleThreshold = TimeSpan.FromSeconds(cfg.BssStaleThresholdSeconds);
            _scanTimeoutSec    = cfg.ScanTimeoutSeconds;
        }

        public string GetScanStatusLine(bool withSpinner)
        {
            long started  = Interlocked.Read(ref _scanStartedTicks);
            long finished = Interlocked.Read(ref _scanFinishedTicks);
            string when   = finished > 0 ? new DateTime(finished).ToString("HH:mm:ss")
                          : started  > 0 ? new DateTime(started).ToString("HH:mm:ss") : "--:--:--";
            string okInfo = (_scanLastOkInterfaces >= 0 && _scanLastTotalInterfaces >= 0)
                ? L.F("scan_interfaces", _scanLastOkInterfaces, _scanLastTotalInterfaces) : "—";
            char spin = withSpinner && IsScanRunning
                ? _spinnerSeq[(Environment.TickCount / 200) % _spinnerSeq.Length] : ' ';
            string hint = string.IsNullOrWhiteSpace(_scanLastErrorHint) ? "" : $" | {L.T(_scanLastErrorHint)}";
            string outcome = ScanLastOutcome switch
            {
                ScanOutcome.None      => "N/A",
                ScanOutcome.Running   => L.T("outcome_running"),
                ScanOutcome.Ok        => L.T("outcome_ok"),
                ScanOutcome.Cancelled => L.T("outcome_cancelled"),
                ScanOutcome.Error     => L.T("outcome_error"),
                _                     => "?"
            };
            return $"{spin} {L.F("scan_line", L.T(_scanStatus), outcome, okInfo, when)}{hint}";
        }

        /// <summary>Aloittaa skannauksen, jos edellisestä on riittävästi aikaa tai tiedot ovat vanhentuneet.</summary>
        public void TriggerIfNeeded(DateTime now, int apCount)
        {
            if (ShouldTriggerScan(now, apCount)) TryStartActiveScan(now, forced: false);
        }

        public void ForceScan()
        {
            if (_stopping.IsCancellationRequested || IsScanRunning) return;
            TryStartActiveScan(DateTime.Now, forced: true);
        }

        private bool ShouldTriggerScan(DateTime now, int apCount)
        {
            if (IsScanRunning) return false;
            var lastFail = LastScanFailure;
            if (ScanLastOutcome == ScanOutcome.Error && lastFail != DateTime.MinValue &&
                (now - lastFail) > TimeSpan.FromSeconds(_cfg.ScanRetryAfterFailureSeconds)) return true;
            if ((now - _lastActiveScanAttempt) < _minScanInterval) return false;
            bool bssStale = _lastBssRefresh == DateTime.MinValue || (now - _lastBssRefresh) > _bssStaleThreshold;
            return bssStale || apCount <= _cfg.MinApCountBeforeForceScan;
        }

        private void TryStartActiveScan(DateTime now, bool forced)
        {
            if (Interlocked.CompareExchange(ref _scanInProgress, 1, 0) != 0) return;
            _lastActiveScanAttempt   = now;
            _scanStatus              = forced ? "scan_running_forced" : "scan_running";
            ScanLastOutcome          = ScanOutcome.Running;
            _scanLastErrorHint       = forced ? "hint_force" : "";
            _scanLastOkInterfaces    = -1;
            _scanLastTotalInterfaces = -1;
            Interlocked.Exchange(ref _scanStartedTicks,  now.Ticks);
            Interlocked.Exchange(ref _scanFinishedTicks, 0);
            int total = 0;
            try { total = NativeWifi.EnumerateInterfaces().Count(); } catch { }
            _scanLastTotalInterfaces = total;
            int timeoutSec = _scanTimeoutSec;

            Task.Run(async () =>
            {
                try
                {
                    var scanned     = await NativeWifi.ScanNetworksAsync(
                        TimeSpan.FromSeconds(timeoutSec), _stopping);
                    int ok          = scanned?.Count() ?? 0;
                    _scanLastOkInterfaces = ok;
                    ScanLastOutcome = ScanOutcome.Ok;
                    _scanStatus     = "scan_done";
                    Interlocked.Exchange(ref _scanFinishedTicks, DateTime.Now.Ticks);
                    int newSec = total > 0 && ok < total
                        ? Math.Min(10, timeoutSec + 2)
                        : Math.Max(6,  timeoutSec - 1);
                    Volatile.Write(ref _scanTimeoutSec, newSec);
                }
                catch (UnauthorizedAccessException)
                {
                    ScanLastOutcome    = ScanOutcome.Error;
                    _scanStatus        = "scan_error";
                    _scanLastErrorHint = "hint_location";
                    LastScanFailure    = DateTime.Now;
                    Interlocked.Exchange(ref _scanFinishedTicks, DateTime.Now.Ticks);
                }
                catch (OperationCanceledException)
                {
                    ScanLastOutcome = ScanOutcome.Cancelled;
                    _scanStatus     = "scan_cancelled";
                    Interlocked.Exchange(ref _scanFinishedTicks, DateTime.Now.Ticks);
                }
                catch (Exception ex)
                {
                    ScanLastOutcome = ScanOutcome.Error;
                    _scanStatus     = "scan_error";
                    LastScanFailure = DateTime.Now;
                    AppLogger.Log($"[Scan] {ex.Message}");
                    Interlocked.Exchange(ref _scanFinishedTicks, DateTime.Now.Ticks);
                }
                finally { Interlocked.Exchange(ref _scanInProgress, 0); }
            });
        }
    }
}
