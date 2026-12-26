using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Threading;

namespace WifiAnalyzerPro
{
    /// <summary>
    /// Komennot --diagnose ja --test-block: kertovat, toimivatko pakettikaappaus, monitor-tila, palvelu
    /// ja reitittimen esto tällä koneella. Tulosteessa ei ole avaimia eikä salasanoja, joten sen voi lähettää avun pyytäjälle.
    /// </summary>
    internal static class Diagnostics
    {
        /// <summary>Kirjoittaa komentojen lokirivit näytölle.</summary>
        private sealed class ConsoleLog : IWifiLogger
        {
            public void Log(string message) => Console.WriteLine($"      {message}");
        }

        public static void Run(WifiConfig cfg, string configError)
        {
            AppLogger.Configure(new ConsoleLog());
            Console.WriteLine("Wi-Fi Analyzer Pro: tarkistus");
            if (configError != null) Line(false, $"Asetukset ovat viallisia: {configError}");
            if (OperatingSystem.IsWindows())
            {
                Section("Oikeudet ja Npcap");
                CheckNpcap();
                Section("Monitor-tila (deauth-, EAPOL- ja honeypot-kortit)");
                CheckMonitor(cfg);
                Section("Windows-palvelu");
                CheckService();
            }
            Section("Automaattinen esto");
            CheckRouter(cfg);
        }

        private static void Section(string title) => Console.WriteLine($"\n{title}");
        private static void Line(bool ok, string text) => Console.WriteLine($"  [{(ok ? "OK" : "--")}] {text}");

        // ── Npcap ja monitor-tila ─────────────────────────────────

        [SupportedOSPlatform("windows")]
        private static void CheckNpcap()
        {
            using var me = WindowsIdentity.GetCurrent();
            Line(new WindowsPrincipal(me).IsInRole(WindowsBuiltInRole.Administrator), "Järjestelmänvalvojan oikeudet");
            string dll = Path.Combine(Environment.SystemDirectory, "Npcap", "wpcap.dll");
            bool found = File.Exists(dll);
            Line(found, found ? $"Npcap {System.Diagnostics.FileVersionInfo.GetVersionInfo(dll).ProductVersion}"
                              : "Npcap puuttuu: https://npcap.com");
        }

        [SupportedOSPlatform("windows")]
        private static void CheckMonitor(WifiConfig cfg)
        {
            bool raw = Microsoft.Win32.Registry.GetValue(
                @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\npcap\Parameters", "Dot11Support", null) is int and not 0;
            var adapters = NetworkInfo.GetWifiAdapters();
            if (adapters.Count == 0) Line(false, "Wi-Fi-sovitinta ei löytynyt");
            bool any = false, spare = false, unknown = false;
            foreach (var n in adapters)
            {
                bool? supported = WlanHelper.SupportsMonitor(n.Id);
                bool online = n.GetIPProperties().GatewayAddresses.Count > 0;
                Line(supported == true, $"{n.Name} ({n.Description}): monitor-tila " +
                    (supported switch { true => "tuettu", false => "EI tuettu", null => "ei selvinnyt" }) +
                    (online ? ", käytössä nettiyhteydessä" : ""));
                any   |= supported == true;
                spare |= supported == true && !online;
                unknown |= supported == null;
            }
            // Npcapin valintaa kannattaa muuttaa vain, jos sovittimesta voi olla hyötyä
            if (any || unknown)
                Line(raw, raw ? "Npcapin \"Support raw 802.11 traffic\" on päällä"
                              : "Npcapin \"Support raw 802.11 traffic\" puuttuu: asenna Npcap uudelleen ja valitse se");
            Console.WriteLine($"  EnableMonitorMode = {(cfg.EnableMonitorMode ? "true" : "false")}");
            Console.WriteLine("  => " + (spare ? "Monitor-tilan voi ottaa käyttöön. Nettiyhteys säilyy."
                : any ? "Monitor-tila toimii, mutta Wi-Fi-yhteys katkeaa siksi aikaa. Toinen USB-sovitin ratkaisee sen."
                : unknown ? "Monitor-tilan tuki ei selvinnyt."
                : "Monitor-tilaa ei voi käyttää tällä koneella ilman toista, sitä tukevaa sovitinta. Muut toiminnot eivät tarvitse sitä."));
        }

        // ── Palvelu ───────────────────────────────────────────────

        /// <summary>Palvelun tila, esim. "Running", tai "" jos palvelua ei ole asennettu.</summary>
        public static string ServiceState()
        {
            if (!OperatingSystem.IsWindows()) return "";
            try
            {
                using var service = new System.ServiceProcess.ServiceController(WifiAnalyzerService.Name);
                return service.Status.ToString();
            }
            catch (InvalidOperationException) { return ""; } // ei asennettu
        }

        private static void CheckService()
        {
            string state = ServiceState();
            Line(state == "Running", state.Length == 0
                ? "Ei asennettu (tarvitaan vain, jos ohjelman halutaan toimivan ilman kirjautumista)"
                : $"Asennettu, tila: {state}");
        }

        // ── Reititin ──────────────────────────────────────────────

        private static void CheckRouter(WifiConfig cfg)
        {
            string gateway = NetworkInfo.GetDefaultGateway();
            string mac     = GatewayMac(gateway);
            var oui = new OuiDatabase();
            Console.WriteLine($"  Reititin: {(gateway.Length == 0 ? "ei yhteyttä" : gateway)}" +
                              (mac.Length == 0 ? "" : $" ({oui.Lookup(mac)})"));
            using var router = new RouterContainment(cfg);
            if (!router.HasTargets)
            {
                Line(false, "Reititintä ei ole määritetty. Tuetut: Unifi, pfSense ja OPNsense. Operaattorin reitittimiä ei tueta.");
                return;
            }
            foreach (var (name, ok) in router.CheckAsync().GetAwaiter().GetResult())
                Line(ok, $"{name}: {(ok ? "yhteys ja tunnukset toimivat" : "yhteys tai kirjautuminen ei onnistu")}");
            Console.WriteLine($"  EnforcementMode = {cfg.EnforcementMode}");
            Console.WriteLine("  Kokeile estoa omalla laitteellasi: WiFi_AnaLyz.exe --test-block <laitteen MAC>");
        }

        private static string GatewayMac(string gateway)
        {
            try { return NativeArpTable.GetEntries().FirstOrDefault(e => e.IpAddress == gateway).MacAddress ?? ""; }
            catch { return ""; }
        }

        /// <summary>Estää laitteen reitittimessä 30 sekunniksi ja purkaa eston.</summary>
        public static void TestBlock(WifiConfig cfg, string mac)
        {
            AppLogger.Configure(new ConsoleLog());
            using var router = new RouterContainment(cfg);
            string problem = WhyNotTestable(mac, router.HasTargets, GatewayMac(NetworkInfo.GetDefaultGateway()), NetworkInfo.GetOwnMacs());
            if (problem != null) { Console.WriteLine(problem); Environment.ExitCode = 1; return; }
            mac = Normalize(mac);

            Console.Write($"Laitteen {mac} yhteys katkaistaan 30 sekunniksi. Jatketaanko? (k/e) ");
            if (!string.Equals(Console.ReadLine()?.Trim(), "k", StringComparison.OrdinalIgnoreCase)) return;
            Environment.ExitCode = RunTest(router, mac, TimeSpan.FromSeconds(30), Thread.Sleep) ? 0 : 1;
        }

        internal static bool RunTest(IRouterBlocker router, string mac, TimeSpan duration, Action<TimeSpan> wait)
        {
            var blocked = router.BlockAsync(mac, "testi").GetAwaiter().GetResult();
            Line(blocked.Ok > 0, blocked.Ok > 0 ? "Reititin vahvisti eston. Kokeile, katkesiko laitteen yhteys." : "Reititin ei vahvistanut estoa.");
            if (blocked.Ok + blocked.Unknown == 0) return false;
            bool released = false;
            try { wait(duration); }
            finally
            {
                // Esto ei saa jäädä päälle, joten purkua yritetään useamman kerran
                for (int i = 0; i < 3 && !released; i++)
                {
                    if (i > 0) wait(TimeSpan.FromSeconds(3));
                    var r = router.UnblockAsync(mac).GetAwaiter().GetResult();
                    released = r.Ok > 0 && r.Failed + r.Unknown == 0;
                }
                Line(released, released ? "Esto on purettu. Laitteen pitäisi päästä takaisin verkkoon."
                                        : $"ESTOA EI SAATU PURETTUA. Poista laitteen {mac} esto reitittimen hallintasivulta.");
            }
            return released && blocked.Failed + blocked.Unknown == 0;
        }

        internal static string WhyNotTestable(string mac, bool hasRouter, string gatewayMac, IEnumerable<string> ownMacs)
        {
            string m = Normalize(mac);
            if (m == null) return "Anna laitteen MAC-osoite, esim. --test-block AA:BB:CC:DD:EE:FF";
            if (!hasRouter) return "Reititintä ei ole määritetty asetuksissa (Unifi, pfSense tai OPNsense).";
            if (m == Normalize(gatewayMac)) return "Tämä on reitittimen osoite, sitä ei estetä.";
            if (ownMacs.Any(o => Normalize(o) == m)) return "Tämä on tämän tietokoneen osoite. Kokeile toisella laitteella.";
            return null;
        }

        internal static string Normalize(string mac)
        {
            string hex = new((mac ?? "").Where(Uri.IsHexDigit).ToArray());
            return hex.Length == 12 && (mac ?? "").All(c => Uri.IsHexDigit(c) || c is ':' or '-')
                ? string.Join(":", Enumerable.Range(0, 6).Select(i => hex.Substring(i * 2, 2))).ToUpperInvariant() : null;
        }
    }
}
