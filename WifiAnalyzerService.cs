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
    ///   sc create WifiAnalyzerPro binPath= "\"C:\Program Files\WifiAnalyzerPro\WiFi_AnaLyz.exe\" --service"
    ///   sc description WifiAnalyzerPro "Reaaliaikainen Wi-Fi-analysointi ja tietoturva"
    ///   sc start WifiAnalyzerPro
    ///
    /// Poisto:
    ///   sc stop WifiAnalyzerPro
    ///   sc delete WifiAnalyzerPro
    ///
    /// HUOMIO: Ohjelman on oltava kansiossa, johon vain järjestelmänvalvojat voivat kirjoittaa. Muuten
    /// kuka tahansa koneen käyttäjä voi vaihtaa ohjelman ja saada LocalSystem-oikeudet.
    ///
    /// Npcap vaatii oikeudet — aja palvelu LocalSystem-tilillä tai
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
                CrashLog.Install();

                if (configError != null) AppLogger.Log($"[Service] ASETUKSET VIALLISET, käytetään oletuksia: {configError}");
                AppLogger.Log($"[Service] Konfiguraatio ladattu: port={cfg.WebDashboardPort}");

                // Käyttäjä avaa sivun komennolla --open-dashboard, joten hänen pitää voida purkaa tunnus
                if (cfg.SecretScope == SecretScope.LocalMachine)
                    WifiConfigLoader.EnsureDashboardToken(cfg, save: configError == null);
                else if (string.IsNullOrEmpty(cfg.DashboardToken))
                    AppLogger.Log("[Service] VAROITUS: dashboard on ilman kirjautumista. Aseta \"SecretScope\": 1 ja käynnistä palvelu uudelleen.");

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
                passiveScanner.Follow(engine);

                AppLogger.Log("[Service] Kaappaus käynnistetty");

                if (cfg.WebDashboardPort > 0)
                {
                    dashboard = new WebDashboard(cfg,
                        () => engine.BuildDashboardData(
                                  engine.GetAnalysisSnapshot(),
                                  speedMonitor.GetLatest()));
                    dashboard.ConnectTo(engine, speedMonitor);
                    dashboard.Start();
                    AppLogger.Log($"[Service] Dashboard: http://localhost:{cfg.WebDashboardPort}");
                }

                using var watcher = new WifiConfigWatcher(
                    System.IO.Path.Combine(exeDir, "wifi_config.json"),
                    newCfg =>
                    {
                        engine.ApplyConfig(newCfg);
                        dashboard?.ApplyConfig(newCfg);
                        AppLogger.Log("[Service] Konfiguraatio ladattu uudelleen");
                    });

                AppLogger.Log("[Service] Pääsilmukka käynnistyy");

                var guard = new LoopGuard();
                while (!ct.IsCancellationRequested)
                {
                    TimeSpan pause = TimeSpan.FromSeconds(4);
                    try
                    {
                        engine.Update();
                        var snap = engine.GetAnalysisSnapshot();
                        guard.Run("Ajastetut työt", () => engine.RunPeriodicSideEffects(snap));
                        guard.Run("Raportti",       () => engine.SaveJsonReportThrottled(snap));
                        guard.Run("Dashboard",      () => dashboard?.Push(engine.BuildDashboardData(snap, speedMonitor.GetLatest())));
                        guard.RoundSucceeded();
                    }
                    catch (Exception ex) { pause = guard.RoundFailed(ex); }

                    try { await Task.Delay(pause, ct).ConfigureAwait(false); }
                    catch (OperationCanceledException) { break; }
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
