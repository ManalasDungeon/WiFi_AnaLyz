using System;
using System.IO;

namespace WifiAnalyzerPro
{
    public interface IWifiLogger
    {
        void Log(string message);
    }

    /// <summary>Kirjoittaa System.Diagnostics.Debug-kanavaan (kehitysympäristö).</summary>
    public sealed class DebugLogger : IWifiLogger
    {
        public void Log(string message) => System.Diagnostics.Debug.WriteLine(message);
    }

    /// <summary>
    /// Pyörivä lokitiedosto — automaattinen kierrätys päivittäin tai kokorajan mukaan.
    ///
    /// Tiedostonnimistandardi: wifi_analyzer_2026-05-28.log
    /// Vanhentuneet tiedostot poistetaan automaattisesti (RetentionDays).
    /// Ei ulkoisia riippuvuuksia.
    /// </summary>
    public sealed class RollingFileLogger : IWifiLogger
    {
        private readonly string _directory;
        private readonly string _baseName;
        private readonly long   _maxFileSizeBytes;
        private readonly int    _retentionDays;
        private readonly object _lock = new();

        private string   _currentPath = "";
        private DateTime _currentDate = DateTime.MinValue;

        /// <param name="directory">Hakemisto johon lokitiedostot kirjoitetaan.</param>
        /// <param name="baseName">Tiedostopohja, esim. "wifi_analyzer" → "wifi_analyzer_2026-05-28.log"</param>
        /// <param name="maxFileSizeBytes">Maksimikoko ennen kierrätystä (0 = vain päivittäinen kierrätys).</param>
        /// <param name="retentionDays">Kuinka monta päivää vanhoja tiedostoja säilytetään. 0 = ei poisteta.</param>
        public RollingFileLogger(
            string directory        = ".",
            string baseName         = "wifi_analyzer",
            long   maxFileSizeBytes = 10 * 1024 * 1024,   // 10 Mt
            int    retentionDays    = 7)
        {
            _directory        = directory;
            _baseName         = baseName;
            _maxFileSizeBytes = maxFileSizeBytes;
            _retentionDays    = retentionDays;

            try { Directory.CreateDirectory(directory); } catch { }
        }

        public void Log(string message)
        {
            try
            {
                lock (_lock)
                {
                    EnsureCurrentFile();
                    File.AppendAllText(_currentPath,
                        $"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} {message}\r\n",
                        System.Text.Encoding.UTF8);
                    PurgeOldLogs();
                }
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"[Logger] {ex.Message}");
            }
        }

        private void EnsureCurrentFile()
        {
            var today = DateTime.Today;
            bool dateChanged = today != _currentDate;
            bool sizeExceeded = _maxFileSizeBytes > 0 &&
                                !string.IsNullOrEmpty(_currentPath) &&
                                File.Exists(_currentPath) &&
                                new FileInfo(_currentPath).Length >= _maxFileSizeBytes;

            if (dateChanged || sizeExceeded || string.IsNullOrEmpty(_currentPath))
            {
                _currentDate = today;
                string datePart = today.ToString("yyyy-MM-dd");

                // Jos sama päivä mutta koko ylitetty, lisää numerosuffiksi
                int suffix = 0;
                string candidate;
                do
                {
                    candidate = Path.Combine(_directory,
                        suffix == 0
                            ? $"{_baseName}_{datePart}.log"
                            : $"{_baseName}_{datePart}_{suffix}.log");
                    suffix++;
                }
                while (_maxFileSizeBytes > 0 &&
                       File.Exists(candidate) &&
                       new FileInfo(candidate).Length >= _maxFileSizeBytes);

                _currentPath = candidate;
            }
        }

        private DateTime _lastPurge = DateTime.MinValue;

        private void PurgeOldLogs()
        {
            if (_retentionDays <= 0) return;
            if ((DateTime.Now - _lastPurge).TotalHours < 1) return;
            _lastPurge = DateTime.Now;

            try
            {
                var cutoff = DateTime.Today.AddDays(-_retentionDays);
                foreach (var f in Directory.GetFiles(_directory, $"{_baseName}_*.log"))
                {
                    if (File.GetLastWriteTime(f) < cutoff)
                        try { File.Delete(f); } catch { }
                }
            }
            catch { }
        }

        /// <summary>Palauttaa nykyisen lokitiedoston polun (diagnostiikka).</summary>
        public string CurrentLogPath { get { lock (_lock) { EnsureCurrentFile(); return _currentPath; } } }
    }

    /// <summary>
    /// Yksinkertainen ei-pyörivä lokitiedosto (taaksepäin yhteensopivuus).
    /// Suositellaan käyttämään RollingFileLogger:ia uusissa asennuksissa.
    /// </summary>
    public sealed class FileLogger : IWifiLogger
    {
        private readonly string _path;
        private readonly object _lock = new();

        public FileLogger(string path) => _path = path;

        public void Log(string message)
        {
            try
            {
                lock (_lock)
                    File.AppendAllText(_path,
                        $"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} {message}\r\n",
                        System.Text.Encoding.UTF8);
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"[Logger] {ex.Message}");
            }
        }
    }

    /// <summary>Staattinen lokittaja — konfiguroidaan kerran käynnistyksen yhteydessä.</summary>
    public static class AppLogger
    {
        private static IWifiLogger _logger = new DebugLogger();

        public static void Configure(IWifiLogger logger) => _logger = logger ?? new DebugLogger();

        public static void Log(string message)
        {
            _logger.Log(message);
            try { Console.WriteLine(message); } catch { } // konsolia ei aina ole
        }
    }
}
