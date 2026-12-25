using System;
using System.Collections.Generic;
using System.Linq;

namespace WifiAnalyzerPro
{
    /// <summary>
    /// Vertaa uutta tukiasemaa saman SSID:n tunnettuihin tukiasemiin.
    /// Erillinen, tilaton luokka, jotta logiikan voi testata ilman Wi-Fi-sovitinta.
    /// </summary>
    public static class EvilTwinEvaluator
    {
        public readonly record struct KnownAp(string Bssid, string Security);

        /// <returns>Selitys, tai null jos mitään epäilyttävää ei löydy.</returns>
        /// <param name="confidence">1 = eri valmistaja, 2 = heikompi salaus.</param>
        public static string Evaluate(string bssid, string security,
            IEnumerable<KnownAp> siblings, bool ignoreRandomizedMac, out int confidence)
        {
            confidence = 0;
            var known = (siblings ?? Enumerable.Empty<KnownAp>())
                .Where(s => !string.Equals(s.Bssid, bssid, StringComparison.OrdinalIgnoreCase))
                .ToList();
            if (known.Count == 0) return null;

            var parts = new List<string>(2);

            var stronger = known.FirstOrDefault(s => AlertManager.IsSecurityDowngrade(s.Security, security));
            if (stronger.Bssid != null)
            {
                // WPA3 → WPA2 voi johtua reitittimen yhteistilasta, joten se on vain heikko merkki.
                bool weak = security is "Open" or "WEP" or "WPA";
                parts.Add($"{(weak ? "heikompi salaus" : "eri salaus")} ({stronger.Security} → {security})");
                confidence = weak ? 2 : 1;
            }

            // Reitittimet johtavat lisäverkkojen BSSID:t omasta osoitteestaan asettamalla
            // "locally administered" -bitin (D8:.. → DA:..), joten bitti ohitetaan vertailussa.
            string oui = VendorPrefix(bssid);
            bool sameVendor = known.Any(s => VendorPrefix(s.Bssid) == oui);
            bool randomized = ignoreRandomizedMac && AlertManager.IsMacRandomized(bssid);
            if (!sameVendor && !randomized && oui.Length == 6)
            {
                parts.Add($"eri valmistaja ({oui} vs {VendorPrefix(known[0].Bssid)})");
                confidence = Math.Max(confidence, 1);
            }

            return parts.Count == 0 ? null : string.Join(", ", parts);
        }

        private static string VendorPrefix(string bssid)
        {
            string hex = new string((bssid ?? "").Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();
            if (hex.Length < 6) return "";
            int first = Convert.ToInt32(hex.Substring(0, 2), 16) & ~0x02;
            return first.ToString("X2") + hex.Substring(2, 4);
        }
    }
}
