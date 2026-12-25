using System;
using System.ServiceProcess;
using System.Threading;
using System.Threading.Tasks;

namespace WifiAnalyzerPro
{
    /// <summary>
    /// Windows Service -wrapperi WifiAnalyzerPro:lle.
    ///
    /// Asennus (Admin-komentokehote):
    ///   sc create WifiAnalyzerPro binPath= "C:\polku\WiFi_AnaLyz.exe --service"
    ///   sc description WifiAnalyzerPro "Reaaliaikainen Wi-Fi-analysointi ja tietoturva"
    ///   sc start WifiAnalyzerPro
    ///
    /// Poisto:
    ///   sc stop WifiAnalyzerPro
    ///   sc delete WifiAnalyzerPro
    ///
    /// HUOMIO: Npcap vaatii oikeudet — aja palvelu LocalSystem-tilillä tai
    /// lisää palvelutili Npcap-ryhmään.
    ///
    /// Aktivointi Program.cs:ssa:
    ///   if (args.Contains("--service"))
    ///       ServiceBase.Run(new WifiAnalyzerService());
    ///   else
    ///       RunConsole(args);
    /// </summary>
    public class WifiAnalyzerService : ServiceBase
    {
        private CancellationTokenSource _cts;
        private Task _mainTask;

        public WifiAnalyzerService()
        {
            ServiceName        = "WifiAnalyzerPro";
            CanStop            = true;
            CanPauseAndContinue = false;
            AutoLog            = true;
        }

        protected override void OnStart(string[] args)
        {
            _cts = new CancellationTokenSource();
            AppLogger.Log("[Service] Käynnistetään WifiAnalyzerPro Windows-palveluna");

            // Ajetaan päälogiikka taustasäikeessä — OnStart ei saa blokata
            _mainTask = Task.Run(() => ServiceMain(_cts.Token), _cts.Token);

            AppLogger.Log("[Service] Palvelu käynnistyi");
        }

        protected override void OnStop()
        {
            AppLogger.Log("[Service] Pysäytetään...");
            _cts?.Cancel();
            try { _mainTask?.Wait(TimeSpan.FromSeconds(10)); }
            catch (AggregateException) { }
            AppLogger.Log("[Service] Palvelu pysähtyi");
        }

        protected override void OnShutdown()
        {
            AppLogger.Log("[Service] Järjestelmä sammutetaan — pysäytetään palvelu");
            OnStop();
        }

        // ── Palvelun pääsilmukka ──────────────────────────────

        private static async Task ServiceMain(CancellationToken ct)
        {
            WifiAnalyzerEngine engine    = null;
            WebDashboard       dashboard = null;

            try
            {
                // Palvelun työhakemisto on System32, joten suhteelliset polut osoittaisivat sinne.
                System.IO.Directory.SetCurrentDirectory(AppContext.BaseDirectory);
                System.Globalization.CultureInfo.DefaultThreadCurrentCulture =
                    System.Globalization.CultureInfo.InvariantCulture;
                var cfg = WifiConfigLoader.Load();
                string configError = WifiConfigLoader.LastError;
                string gatewayIp = NetworkInfo.GetDefaultGateway();

                string exeDir = AppContext.BaseDirectory;
                AppLogger.Configure(new RollingFileLogger(
                    directory:     System.IO.Path.Combine(exeDir, "logs"),
                    baseName:      "wifi_analyzer",
                    retentionDays: 7));

                if (configError != null) AppLogger.Log($"[Service] ASETUKSET VIALLISET, käytetään oletuksia: {configError}");
                AppLogger.Log($"[Service] Konfiguraatio ladattu: port={cfg.WebDashboardPort}");

                engine = new WifiAnalyzerEngine(cfg);

                // ── Kaappaus: PassiveChannelScanner + SensorManager ──
                using var passiveScanner = new PassiveChannelScanner();
                using var speedMonitor   = new SpeedMonitor();
                using var sensorMgr      = new SensorManager();

                if (cfg.EnableRadioSensor)
                    sensorMgr.Add(new RadioSensor(passiveScanner));
                if (cfg.EnableHostSensor)
                    sensorMgr.Add(new HostSensor());
                if (cfg.EnableNetworkSensor)
                    {
                    var netSensor = new NetworkSensor();
                    netSensor.SetKnownGateway(gatewayIp);
                    sensorMgr.Add(netSensor);
                }

                passiveScanner.AnalyzeEthernet = !cfg.EnableHostSensor;
                engine.AttachSensorEvents(sensorMgr);
                engine.SetGatewayIp(gatewayIp);
                passiveScanner.SetKnownGateway(gatewayIp);

                sensorMgr.StartAll(cfg);
                speedMonitor.Start(gatewayIp, cfg);

                // Packet processor Npcap:lle
                engine.AttachPacketProcessor(
                    (data, ts) => passiveScanner.ProcessPacket(data, ts));
                engine.Start();   // puuttui: palvelu ei kaapannut mitään
                passiveScanner.LinkType = engine.CaptureLinkType;
                passiveScanner.CaptureActive = engine.IsCapturing;

                AppLogger.Log("[Service] Kaappaus käynnistetty");

                if (cfg.WebDashboardPort > 0)
                {
                    dashboard = new WebDashboard(cfg,
                        () => engine.BuildDashboardData(
                                  engine.GetAnalysisSnapshot(),
                                  speedMonitor.GetLatest()));
                    dashboard.OnConfigChanged = newCfg => engine.ApplyConfig(newCfg);
                    dashboard.OnScanDevice    = (ip, mac) => engine.ScanDeviceAsync(ip, mac);
                    dashboard.OnTrustDevice   = (mac, trusted) => engine.TrustDevice(mac, trusted);
                    dashboard.OnStartPcap     = reason => engine.StartManualPcap(reason);
                    dashboard.Start();
                    AppLogger.Log($"[Service] Dashboard: http://localhost:{cfg.WebDashboardPort}");
                }

                using var watcher = new WifiConfigWatcher(
                    System.IO.Path.Combine(exeDir, "wifi_config.json"),
                    newCfg =>
                    {
                        engine.ApplyConfig(newCfg);
                        AppLogger.Log("[Service] Konfiguraatio ladattu uudelleen");
                    });

                AppLogger.Log("[Service] Pääsilmukka käynnistyy");

                while (!ct.IsCancellationRequested)
                {
                    try
                    {
                        engine.Update();
                        var snap = engine.GetAnalysisSnapshot();
                        engine.RunPeriodicSideEffects(snap);
                        engine.SaveJsonReportThrottled(snap);
                        dashboard?.Push(engine.BuildDashboardData(snap, speedMonitor.GetLatest()));
                        await Task.Delay(TimeSpan.FromSeconds(4), ct).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) { break; }
                    catch (Exception ex) { AppLogger.Log($"[Service] Silmukka: {ex.Message}"); }
                }
            }
            catch (Exception ex)
            {
                AppLogger.Log($"[Service] Kriittinen virhe: {ex}");
                throw;
            }
            finally
            {
                dashboard?.Stop();
                engine?.Dispose();
                AppLogger.Log("[Service] Siivottu, palvelu sammutettu");
            }
        }
    }
}
