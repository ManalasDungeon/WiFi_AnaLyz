using System;
using System.Collections.Generic;

namespace WifiAnalyzerPro
{
    /// <summary>
    /// Pitää pääsilmukan käynnissä virheistä huolimatta. Yhden vaiheen virhe ei estä muita,
    /// ja toistuva virhe kirjataan enintään kerran minuutissa.
    /// </summary>
    public sealed class LoopGuard
    {
        private static readonly TimeSpan LogInterval = TimeSpan.FromMinutes(1);
        private readonly Action<string> _log;
        private readonly Func<DateTime> _now;
        private readonly Dictionary<string, (string Message, DateTime Logged, int Skipped)> _errors = new();
        private int _roundFailures;

        public LoopGuard(Action<string> log = null, Func<DateTime> now = null)
        {
            _log = log ?? AppLogger.Log;
            _now = now ?? (() => DateTime.UtcNow);
        }

        /// <summary>Suorittaa vaiheen. Palauttaa false, jos se epäonnistui.</summary>
        public bool Run(string step, Action action)
        {
            try { action(); return true; }
            catch (Exception ex) { Report(step, ex); return false; }
        }

        public void RoundSucceeded() => _roundFailures = 0;

        /// <summary>Koko kierros epäonnistui. Palauttaa tauon ennen uutta yritystä: 1 s, 2 s, 4 s … 30 s.</summary>
        public TimeSpan RoundFailed(Exception ex)
        {
            Report("Pääsilmukka", ex);
            return TimeSpan.FromSeconds(Math.Min(30, 1 << Math.Min(_roundFailures++, 5)));
        }

        private void Report(string step, Exception ex)
        {
            string message = $"{ex.GetType().Name}: {ex.Message}";
            var now = _now();
            if (_errors.TryGetValue(step, out var e) && e.Message == message && now - e.Logged < LogInterval)
            {
                _errors[step] = (message, e.Logged, e.Skipped + 1);
                return;
            }
            string repeated = e.Skipped > 0 ? $" (toistui sitä ennen {e.Skipped} kertaa)" : "";
            _errors[step] = (message, now, 0);
            _log($"[Silmukka] {step}: {ex}{repeated}");
        }
    }

    /// <summary>Kirjaa lokiin virheet, joita mikään muu ei ottanut kiinni.</summary>
    public static class CrashLog
    {
        public static void Install()
        {
            AppDomain.CurrentDomain.UnhandledException += (_, e) =>
                AppLogger.Log($"[Kaatuminen] Ohjelma päättyy: {e.ExceptionObject}");
            System.Threading.Tasks.TaskScheduler.UnobservedTaskException += (_, e) =>
            {
                AppLogger.Log($"[Taustatyö] {e.Exception}");
                e.SetObserved();
            };
        }
    }
}
