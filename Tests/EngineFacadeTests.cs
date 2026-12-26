#nullable disable
#pragma warning disable CS0067
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using WifiAnalyzerPro;
using Xunit;

namespace WifiAnalyzerPro.Tests
{
    /// <summary>Syöttää moottorille havaintoja ilman verkkokorttia.</summary>
    public sealed class FakeSensor : ISensorSource
    {
        public SensorMode Mode => SensorMode.Radio;
        public string Name => "Testi";
        public string Status => "";
        public bool IsRunning => true;
        public void Start(WifiConfig cfg) { }
        public void Stop() { }
        public void Dispose() { }
        public SensorCoverage GetCoverage() => new() { Mode = Mode, Name = Name, CoversDns = true };

        public event Action<PassiveBeaconInfo> BeaconReceived;
        public event Action<DeauthEvent> DeauthReceived;
        public event Action<int> RtsReceived;
        public event Action<int> CtsReceived;
        public event Action<string, string, string> DnsQueryDetected;
        public event Action<string, int, string> DnsWithProcessContext;
        public event Action<string, string, string> TlsSniDetected;
        public event Action<string, string, string> JA3Detected;
        public event Action<string, string, string> JA4Detected;
        public event Action<string, string, string, bool> ArpPacketDetected;
        public event Action<byte[], int, string> Ipv6PacketDetected;
        public event Action<RogueDhcpAlert> RogueDhcpDetected;
        public event Action<string, string, byte[], int> ProbeRequestDetected;
        public event Action<string, string> EapolFrameDetected;
        public event Action<NewConnection> RemoteConnection;
        public event Action<string, string> ServerNameSeen;

        public void Dns(string host, string mac) => DnsQueryDetected?.Invoke(host, mac, "02:00:00:00:00:AA");
        public void Sni(string host, string mac) => TlsSniDetected?.Invoke(host, mac, "02:00:00:00:00:AA");
        public void Ja3(string hash, string mac) => JA3Detected?.Invoke(hash, mac, "esimerkki.fi");
        public void Arp(string mac, string ip) => ArpPacketDetected?.Invoke(mac, ip, "192.168.1.1", false);
        public void Dhcp(string mac) => RogueDhcpDetected?.Invoke(new RogueDhcpAlert { ServerMac = mac, Detail = "Vieras DHCP" });
        public void Deauth(string bssid) => DeauthReceived?.Invoke(new DeauthEvent
            { Time = DateTime.Now, SenderBssid = bssid, TargetMac = "FF:FF:FF:FF:FF:FF", IsDeauth = true, IsBroadcast = true });
        public void Connection(string ip, string mac) => RemoteConnection?.Invoke(new NewConnection(ip, mac, 50000, false));
    }

    /// <summary>Moottorin julkinen rajapinta: osien pitää toimia yhdessä kuten ennen pilkkomista.</summary>
    public class EngineFacadeTests : IDisposable
    {
        private const string Client = "02:00:00:00:00:01", Rogue = "02:00:00:00:00:66";
        private readonly string _dir = Path.Combine(Path.GetTempPath(), "wifitest_" + Guid.NewGuid().ToString("N"));
        private readonly List<IDisposable> _open = new();

        public void Dispose()
        {
            foreach (var d in _open) d.Dispose();
            try { Directory.Delete(_dir, true); } catch { } // SQLite voi pitää tiedostoa hetken auki
        }

        private (WifiAnalyzerEngine, FakeSensor) Create(Action<WifiConfig> change = null)
        {
            Directory.CreateDirectory(_dir);
            var cfg = new WifiConfig { SaveDirectory = _dir, EnableLongTermExport = false, EnableAutoCapture = false };
            change?.Invoke(cfg);
            var engine = new WifiAnalyzerEngine(cfg); _open.Add(engine);
            var sensor = new FakeSensor();
            var mgr = new SensorManager(); mgr.Add(sensor);
            engine.AttachSensorEvents(mgr);
            return (engine, sensor);
        }

        private static DashboardData Dashboard(WifiAnalyzerEngine e) => e.BuildDashboardData(new List<AnalyzedAccessPoint>(), null);

        [Fact]
        public void DnsAndSni_ReachEventAndDashboard()
        {
            var (e, s) = Create();
            var seen = new List<string>();
            e.DpiEventOccurred += o => seen.Add(o.Name);
            s.Dns("esimerkki.fi", Client);
            s.Sni("toinen.fi", Client);
            Assert.Contains("esimerkki.fi", seen);
            Assert.Contains("toinen.fi", seen);
            Assert.Contains(Dashboard(e).TrafficLog, o => o.Name == "esimerkki.fi");
            Assert.Contains(e.GetBaselineDevices(), d => string.Equals(d.MacAddress, Client, StringComparison.OrdinalIgnoreCase));
        }

        [Fact]
        public void NewArpDevice_CreatesAlertAndIncidentOnce()
        {
            var (e, s) = Create();
            s.Arp(Client, "192.168.1.20"); s.Arp(Client, "192.168.1.20");
            Assert.Single(e.GetAlerts().Where(a => a.Type == "NewDevice"));
            Assert.Single(e.GetRecentIncidents().Where(i => i.Category == "NewDevice"));
        }

        [Fact]
        public void RogueDhcp_ReachesAlertsAndDashboard()
        {
            var (e, s) = Create();
            s.Dhcp(Rogue);
            Assert.Contains(e.GetAlerts(), a => a.Type == "RogueDhcp" && a.Bssid == Rogue);
            Assert.Single(Dashboard(e).RogueDhcpAlerts);
        }

        [Fact]
        public void SeriousAlerts_AreStoredInHistoryAndSurviveRestart()
        {
            var (e, s) = Create();
            s.Dhcp(Rogue);
            for (int i = 0; i < 60; i++) s.Deauth(Rogue);
            e.Update();
            e.Dispose();
            var (again, _) = Create();
            var history = again.GetHistory(7, 3, false);
            Assert.Contains(history, i => i.Category == "RogueDhcp" && i.Severity == 3);
            Assert.Contains(history, i => i.Category.StartsWith("Deauth"));
        }

        [Fact]
        public void History_FiltersAndAcknowledges()
        {
            var (e, s) = Create();
            s.Arp(Client, "192.168.1.20"); // uusi laite, vakavuus 1
            s.Dhcp(Rogue);                 // vakavuus 3
            Assert.Equal(2, e.GetHistory(7, 1, false).Count);
            var serious = Assert.Single(e.GetHistory(7, 3, false));
            e.ResolveIncident(serious.Id);
            Assert.Empty(e.GetHistory(7, 3, false));
            Assert.Single(e.GetHistory(7, 3, true));
            e.ResolveIncidentsUpTo(long.MaxValue);
            Assert.Empty(e.GetHistory(7, 1, false));
        }

        /// <summary>Käsin tehdyt skannaukset peittivät oikeat hälytykset historiassa.</summary>
        [Fact]
        public void OldPortScans_AreHiddenFromHistory()
        {
            var (e, _) = Create();
            e.Dispose();
            using (var db = new WifiDatabase(Path.Combine(_dir, "wifi_data.db")))
            {
                db.AddIncident("PortScan", Client, "Skannaus: 0 avointa porttia", 1);
                db.AddIncident("NewPort", Client, "Uudet portit", 2);
                Assert.Single(db.GetRecentIncidents(category: "PortScan"));
            }
            var (again, _) = Create();
            Assert.Equal("NewPort", Assert.Single(again.GetHistory(7, 1, true)).Category);
        }

        [Fact]
        public void AdviceIsNotStoredInHistory()
        {
            var (e, _) = Create();
            e.AddAlert("ChannelRecommendation", Client, "Vaihda kanavaa");
            Assert.Single(e.GetAlerts());
            Assert.Empty(e.GetHistory(7, 1, true));
        }

        [Fact]
        public void DeviceName_IsStoredCleanedAndKeptOnUpdate()
        {
            var (e, s) = Create();
            string Name() => Assert.Single(e.GetBaselineDevices()).Name;
            s.Arp(Client, "192.168.1.20");
            Assert.True(e.RenameDevice(Client, "  Olohuoneen\n TV <b> "));
            Assert.Equal("Olohuoneen TV <b>", Name());   // merkit suojataan vasta sivulla
            s.Arp(Client, "192.168.1.21");
            Assert.Equal("Olohuoneen TV <b>", Name());
            Assert.True(e.RenameDevice(Client, new string('x', 200)));
            Assert.Equal(60, Name().Length);
            Assert.True(e.RenameDevice(Client, ""));
            Assert.Null(Name());
            Assert.False(e.RenameDevice("02:00:00:00:00:FF", "ei ole"));
        }

        [Fact]
        public void DeauthStorm_RaisesAttackLevelAfterUpdate()
        {
            var (e, s) = Create();
            for (int i = 0; i < 60; i++) s.Deauth(Rogue);
            e.Update();
            var d = Dashboard(e);
            Assert.True(d.ActiveAttackLevel >= 1);
            Assert.NotEmpty(d.AttackSummary);
            Assert.NotEmpty(d.RecentDeauths); // hälytys tyhjensi aiemmin myös näytettävän listan
        }

        [Fact]
        public void PeriodicTasks_RunWithoutNetworks()
        {
            var (e, _) = Create();
            e.Update();
            e.RunPeriodicSideEffects(e.GetAnalysisSnapshot());
            Assert.False(e.IsCapturing);
        }

        [Fact]
        public void ForceExport_WritesReport_AndStopIsRepeatable()
        {
            var (e, _) = Create();
            Assert.DoesNotContain("epäonnistui", e.ForceExport());
            Assert.True(Directory.GetFiles(_dir).Length > 0);
            e.Stop(); e.Stop(); e.Dispose(); e.Dispose();
        }

        [Fact]
        public void ApplyConfig_TurnsThreatIntelOnAndOff()
        {
            var (e, _) = Create();
            Assert.Contains("pois", e.ThreatIntelStatus);
            e.ApplyConfig(new WifiConfig { SaveDirectory = _dir, EnableThreatIntel = true, OtxApiKey = "x" });
            Assert.Contains("aktiivinen", e.ThreatIntelStatus);
            e.ApplyConfig(new WifiConfig { SaveDirectory = _dir });
            Assert.Contains("pois", e.ThreatIntelStatus);
        }

        [Fact]
        public void RemoteConnection_FromOtherDevice_IsIgnored()
        {
            var (e, s) = Create(c => { c.EnableThreatIntel = true; c.EnableIpReputation = true; c.AbuseIpDbApiKey = "x"; });
            s.Connection("9.9.9.9", Client);
            Assert.Equal(0L, e.GetThreatIntelClient().GetStats().Queries);
        }
    }

    public class ThreatSummaryTests
    {
        private static readonly DateTime Now = new(2026, 1, 1, 12, 0, 0);
        private static AlertEntry Alert(string type, string msg, int minutesAgo)
            => new() { Type = type, Bssid = "02:00:00:00:00:66", Message = msg, Time = Now.AddMinutes(-minutesAgo) };

        [Theory]
        [InlineData("DeauthBroadcast", "VARMENNETTU hyökkäys", 1, 3)]
        [InlineData("DeauthStorm", "TODENNÄKÖINEN hyökkäys", 1, 2)]
        [InlineData("DeauthStorm", "paljon kehyksiä", 1, 1)]
        [InlineData("DeauthStorm", "VARMENNETTU hyökkäys", 6, 0)]
        [InlineData("NewAP", "VARMENNETTU", 1, 0)]
        public void AttackLevel(string type, string msg, int minutesAgo, int expected)
            => Assert.Equal(expected, ThreatSummary.AttackLevel(new List<AlertEntry> { Alert(type, msg, minutesAgo) }, Now).Level);

        [Fact]
        public void EvilTwin_IsParsedFromMessage()
        {
            var t = Assert.Single(ThreatSummary.EvilTwins(new List<AlertEntry>
            {
                Alert("EvilTwin", "Epäilyttävä 'Kotiverkko': heikompi salaus (WPA2 → Open)", 2),
                Alert("EvilTwin", "Epäilyttävä 'Vanha': eri valmistaja", 11)
            }, Now));
            Assert.Equal("Kotiverkko", t.Ssid);
            Assert.Equal("Heikompi salaus", t.Reason);
        }
    }

    public class BlockEnforcerTests : IDisposable
    {
        private readonly string _file = Path.Combine(Path.GetTempPath(), "audit_" + Guid.NewGuid().ToString("N") + ".json");
        public void Dispose() { try { File.Delete(_file); } catch { } }

        private List<BlockAuditEntry> Block(EnforcementMode mode, string mac)
        {
            var cfg = new WifiConfig { EnforcementMode = mode, ProtectedMacs = new List<string> { "02:00:00:00:00:10" } };
            var router = new RouterContainment(cfg);
            var audit  = new BlockAuditLog(router, _file);
            new BlockEnforcer(new EngineServices { Config = cfg }, router, audit,
                () => "02:00:00:00:00:20", () => "02:00:00:00:00:30").TryBlock(mac, "testi");
            return audit.GetRecent();
        }

        [Theory]
        [InlineData("02:00:00:00:00:10")] // asetuksissa suojattu
        [InlineData("02:00:00:00:00:20")] // yhdistetty tukiasema
        [InlineData("02:00:00:00:00:30")] // reititin
        public void ProtectedDevices_AreNeverBlocked(string mac) => Assert.Empty(Block(EnforcementMode.Enforce, mac));

        [Fact]
        public void Observe_RecordsNothing() => Assert.Empty(Block(EnforcementMode.Observe, "02:00:00:00:00:99"));

        [Fact]
        public void WithoutRouter_BlockIsNotRecordedAsDone()
            => Assert.False(Assert.Single(Block(EnforcementMode.Enforce, "02:00:00:00:00:99")).Confirmed);
    }

    public class ServiceNameTests
    {
        [Theory]
        [InlineData("dns.msftncsi.com", "Microsoft")]
        [InlineData("c-ring.msedge.net", "Microsoft")]
        [InlineData("nimbus.bitdefender.net", "Bitdefender")]
        [InlineData("teams.microsoft.com", "Teams")]
        [InlineData("fe2.update.microsoft.com", "Windows Update")]
        [InlineData("drive.google.com", "Google Drive")]
        [InlineData("cdn.azureedge.net", "Azure")]
        [InlineData("notgoogle.com", null)]
        [InlineData("steam.huijaus.example", null)]
        [InlineData("microsoft.com.huijaus.example", null)]
        public void MostSpecificDomainWins(string domain, string expected)
            => Assert.Equal(expected, new DpiAnalyzer().Analyze(domain).ServiceName);
    }

    public class SpeedMonitorTests
    {
        [Theory]
        [InlineData(1048576, 1, 0, 0)]         // valmiiksi puskuroitu: ei tietoa, ennen 1 024 000 KB/s
        [InlineData(1048576, 100, 0, 10240)]
        [InlineData(1048576, 120, 20, 10240)]  // vasteaika vähennetään
        [InlineData(1048576, 100, 500, 20480)] // …enintään puolet mittauksesta
        [InlineData(0, 100, 0, 0)]
        public void Speed_IsCalculatedFromWholeRequest(long bytes, double totalMs, double latencyMs, double expected)
            => Assert.Equal(expected, SpeedMonitor.CalculateKBs(bytes, totalMs, latencyMs), 0);

        /// <summary>Nopeus näkyi vain puoli minuuttia viidestä, koska seuraava ping korvasi sen nollalla.</summary>
        [Fact]
        public void PingOnlyRound_KeepsLastMeasuredSpeed()
        {
            var s = SpeedMonitor.Display(new SpeedSample { PingMs = 6, ThroughputKBs = 0, Gateway = "192.168.1.1" }, 8400);
            Assert.Equal(8400, s.ThroughputKBs, 0);
            Assert.Equal(6, s.PingMs, 0);
        }
    }

    public class DashboardButtonTests
    {
        /// <summary>Skripti on funktion sisällä, joten napit eivät toimi, ellei niiden funktiota julkaista.</summary>
        [Fact]
        public void EveryOnclickFunction_IsPublished()
        {
            string js   = ReportExporter.GetDashboardJsPublic();
            string html = ReportExporter.BuildLivePage(new DashboardData());
            int at = js.IndexOf("Object.assign(window,{", StringComparison.Ordinal);
            Assert.True(at > 0);
            var published = js[(at + 22)..js.IndexOf('}', at)].Split(',').Select(x => x.Trim()).ToHashSet();
            var used = System.Text.RegularExpressions.Regex.Matches(html + js, @"on(?:click|change)=\\?[""'](?:if\([^)]*\))?(\w+)\(")
                .Select(m => m.Groups[1].Value).Distinct().ToList();
            Assert.Contains("openSettings", used);
            Assert.Contains("scanDevice", used);
            Assert.Contains("loadHistory", used);
            Assert.Empty(used.Where(f => !published.Contains(f)));
        }
    }
}
