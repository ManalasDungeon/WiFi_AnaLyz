using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;

namespace WifiAnalyzerPro
{
    /// <summary>
    /// Npcapin mukana tuleva WlanHelper.exe: kertoo, tukeeko sovitin monitor-tilaa, ja asettaa kanavan.
    /// Sovittimen tunniste on sen GUID ilman aaltosulkeita.
    /// </summary>
    internal static class WlanHelper
    {
        // Vaihdettavissa testejä varten
        internal static Func<string[], string> Run = RunProcess;

        private static string ExePath => Path.Combine(Environment.SystemDirectory, "Npcap", "WlanHelper.exe");
        public static bool IsInstalled => File.Exists(ExePath);

        /// <summary>true/false = tukee tai ei tue, null = ei selvinnyt.</summary>
        public static bool? SupportsMonitor(string adapterId)
        {
            string output = Run(new[] { Id(adapterId), "modes" });
            if (string.IsNullOrWhiteSpace(output) || output.Contains("error", StringComparison.OrdinalIgnoreCase)) return null;
            if (output.Contains("monitor", StringComparison.OrdinalIgnoreCase)) return true;
            return output.Contains("managed", StringComparison.OrdinalIgnoreCase) ? false : null;
        }

        /// <summary>Asettaa kuunneltavan kanavan. Toimii vain monitor-tilassa.</summary>
        public static bool SetChannel(string adapterId, int channel)
        {
            // channel-komento tuntee kanavat 1–14, 5 GHz:n kanavat annetaan freq-komennolla
            string output = Run(new[] { Id(adapterId), channel <= 14 ? "channel" : "freq", channel.ToString() });
            bool ok = output != null && output.Contains("success", StringComparison.OrdinalIgnoreCase);
            AppLogger.Log($"[Monitor] Kanava {channel}: {(ok ? "ok" : $"ei onnistunut ({output?.Trim()})")}");
            return ok;
        }

        /// <summary>Palauttaa sovittimen tavalliseen tilaan, jotta Wi-Fi-yhteys toimii taas.</summary>
        public static void RestoreManaged(string adapterId) => Run(new[] { Id(adapterId), "mode", "managed" });

        private static string Id(string adapterId) => (adapterId ?? "").Trim('{', '}').ToLowerInvariant();

        private static string RunProcess(string[] args)
        {
            if (!OperatingSystem.IsWindows() || !IsInstalled) return null;
            try
            {
                var psi = new ProcessStartInfo(ExePath)
                {
                    RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = true,
                    UseShellExecute = false, CreateNoWindow = true
                };
                foreach (string a in args) psi.ArgumentList.Add(a);
                using var proc = Process.Start(psi);
                proc.StandardInput.Close();
                var output = proc.StandardOutput.ReadToEndAsync();
                var error  = proc.StandardError.ReadToEndAsync();
                if (!proc.WaitForExit(5000)) { proc.Kill(); return null; }
                return output.Result + error.Result;
            }
            catch (Exception ex) { AppLogger.Log($"[Monitor] WlanHelper: {ex.Message}"); return null; }
        }
    }
}
