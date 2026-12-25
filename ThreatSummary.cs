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
            int    attackLevel   = 0;
            string attackSummary = "";
            var recentDeauthAlerts = allAlerts
                .Where(a => (a.Type == "DeauthBroadcast" || a.Type == "DeauthStorm") &&
                            (now - a.Time).TotalMinutes < 5)
                .OrderByDescending(a => a.Time).ToList();

            if (recentDeauthAlerts.Any(a => a.Message.Contains("VARMENNETTU")))
            {
                attackLevel   = 3;
                attackSummary = recentDeauthAlerts
                    .First(a => a.Message.Contains("VARMENNETTU")).Message;
            }
            else if (recentDeauthAlerts.Any(a => a.Message.Contains("TODENN")))
            {
                attackLevel   = 2;
                attackSummary = recentDeauthAlerts.First(a => a.Message.Contains("TODENN")).Message;
            }
            else if (recentDeauthAlerts.Any())
            {
                attackLevel   = 1;
                attackSummary = recentDeauthAlerts.First().Message;
            }

            return (attackLevel, attackSummary);
        }

        /// <summary>Viimeisen kymmenen minuutin Evil Twin -hälytykset, uusin ensin.</summary>
        public static List<EvilTwinAlert> EvilTwins(List<AlertEntry> allAlerts, DateTime now)
        {
            var etAlerts = allAlerts
                .Where(a => a.Type == "EvilTwin" && (now - a.Time).TotalMinutes < 10)
                .OrderByDescending(a => a.Time)
                .Take(20).ToList();

            return etAlerts.Select(a =>
            {
                // Viesti: "Epäilyttävä 'SSID': eri valmistaja (OUI1 vs OUI2)"
                // tai "heikompi salaus (WPA2 → WPA)"
                // tai "*** VARMENNETTU HYÖKKÄYS: MFPR=1 ..."
                int conf = a.Message.Contains("VARMENNETTU") ? 3 :
                           a.Message.Contains("TODENN")      ? 2 : 1;
                string reason = a.Message.Contains("valmistaja") ? "Eri OUI-valmistaja" :
                                a.Message.Contains("salaus")     ? "Heikompi salaus" :
                                a.Message.Contains("PMF")        ? "PMF-protokollarikkomus" :
                                "Epäilyttävä SSID";
                // SSID otetaan heittomerkkien välistä viestistä
                string ssid = "";
                int q1 = a.Message.IndexOf('\'');
                int q2 = q1 >= 0 ? a.Message.IndexOf('\'', q1 + 1) : -1;
                if (q1 >= 0 && q2 > q1) ssid = a.Message.Substring(q1 + 1, q2 - q1 - 1);

                return new EvilTwinAlert
                {
                    Ssid            = ssid,
                    SuspectBssid    = a.Bssid,
                    LegitBssid      = "",
                    ConfidenceLevel = conf,
                    Reason          = reason,
                    DetectedAt      = a.Time
                };
            }).ToList();
        }
    }
}
