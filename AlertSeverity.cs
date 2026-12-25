using System;

namespace WifiAnalyzerPro
{
    /// <summary>Hälytystyyppien vakavuus ja se, mitkä tallennetaan historiaan.</summary>
    public static class AlertSeverity
    {
        /// <summary>1 = tiedoksi, 2 = varoitus, 3 = vakava.</summary>
        public static int Of(string type) => type switch
        {
            "EvilTwin" or "DeauthBroadcast" or "ArpPoisoning" or "RogueDhcp" or "RogueRA" or "RogueDHCPv6"
                or "CorrelatedThreat" or "EapolAttack"                                   => 3,
            "NewAP" or "NewDevice" or "ThreatIntelLow" or "CaptureRestored"
                or "Roaming" or "RoamSuggestion" or "ChannelRecommendation" or "WeakSignal" => 1,
            _ => 2
        };

        /// <summary>
        /// Neuvot ja signaalin vaihtelu eivät ole turvallisuustapahtumia. Uudet tukiasemat tallentaa
        /// tukiasemaseuranta itse, koska käynnistyksen aikana löytyneistä ei hälytetä.
        /// </summary>
        public static bool BelongsToHistory(string type)
            => type is not ("NewAP" or "Roaming" or "RoamSuggestion" or "ChannelRecommendation" or "WeakSignal");
    }
}
