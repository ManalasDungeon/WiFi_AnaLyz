using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;

namespace WifiAnalyzerPro
{
    /// <summary>Tiivistää hälytyslistan dashboardin uhkapaneeleihin.</summary>
    internal static class ThreatSummary
    {
        /// <summary>Viimeisen viiden minuutin deauth-hyökkäyksen taso 0–3 ja kuvaus.</summary>
        public static (int Level, string Summary) AttackLevel(List<AlertEntry> allAlerts, DateTime now)
        {
            var recentDeauthAlerts = allAlerts
                .Where(a => (a.Type == "DeauthBroadcast" || a.Type == "DeauthStorm") &&
                            (now - a.Time).TotalMinutes < 5)
                .OrderByDescending(a => a.Time).ToList();

            // Varmin hyökkäys ensin, samanlaisista uusin
            var worst = recentDeauthAlerts.OrderByDescending(a => a.Details?.Confidence ?? 1).FirstOrDefault();
            return worst == null ? (0, "") : (worst.Details?.Confidence ?? 1, worst.Message);
        }

        /// <summary>Viimeisen kymmenen minuutin Evil Twin -hälytykset, uusin ensin.</summary>
        public static List<EvilTwinAlert> EvilTwins(List<AlertEntry> allAlerts, DateTime now)
        {
            var etAlerts = allAlerts
                .Where(a => a.Type == "EvilTwin" && (now - a.Time).TotalMinutes < 10)
                .OrderByDescending(a => a.Time)
                .Take(20).ToList();

            return etAlerts.Select(a => new EvilTwinAlert
            {
                Ssid            = a.Details?.Ssid ?? "",
                SuspectBssid    = a.Bssid,
                LegitBssid      = "",
                ConfidenceLevel = a.Details?.Confidence ?? 1,
                Reason          = string.IsNullOrEmpty(a.Details?.Reason) ? a.Message : a.Details.Reason,
                DetectedAt      = a.Time
            }).ToList();
        }
    }
}
