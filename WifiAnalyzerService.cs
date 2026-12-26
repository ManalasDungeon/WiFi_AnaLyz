using System;
using System.ServiceProcess;
using System.Threading;
using System.Threading.Tasks;

namespace WifiAnalyzerPro
{
    /// <summary>
    /// Windows Service -wrapperi WifiAnalyzerPro:lle.
    ///
    /// Asennus ja poisto: scripts/install-service.ps1 ja scripts/uninstall-service.ps1.
    /// Ohjelman on oltava kansiossa, johon vain järjestelmänvalvojat voivat kirjoittaa. Muuten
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
        public const string Name = "WifiAnalyzerPro";

        private CancellationTokenSource _cts;
        private Task _mainTask;

        public WifiAnalyzerService()
        {
            ServiceName        = Name;
            CanStop            = true;
            CanPauseAndContinue = false;
            AutoLog            = true;
        }

        protected override void OnStart(string[] args)
        {
            // Palvelun työhakemisto on System32, joten suhteelliset polut osoittaisivat sinne.
            System.IO.Directory.SetCurrentDirectory(AppContext.BaseDirectory);
            AppLogger.Configure(new RollingFileLogger(
                directory:     System.IO.Path.Combine(AppContext.BaseDirectory, "logs"),
                baseName:      "wifi_analyzer",
                retentionDays: 7));
            CrashLog.Install();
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

        private async Task ServiceMain(CancellationToken ct)
        {
            WifiAnalyzerEngine engine    = null;
            WebDashboard       dashboard = null;

            try
            {
                System.Globalization.CultureInfo.DefaultThreadCurrentCulture =
                    System.Globalization.CultureInfo.InvariantCulture;
                SecretProtector.RunningAsService = true;
                var cfg = WifiConfigLoader.Load();
                string configError = WifiConfigLoader.LastError;
                string gatewayIp = NetworkInfo.GetDefaultGateway();
                string exeDir = AppContext.BaseDirectory;

                if (configError != null) AppLogger.Log($"[Service] ASETUKSET VIALLISET, käytetään oletuksia: {configError}");
                AppLogger.Log($"[Service] Konfiguraatio ladattu: port={cfg.WebDashboardPort}");

                // Käyttäjä avaa sivun komennolla --open-dashboard
                WifiConfigLoader.EnsureDashboardToken(cfg, save: configError == null);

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
                    engine.GatewayChanged += netSensor.SetKnownGateway;
                    sensorMgr.Add(netSensor);
                }

                passiveScanner.AnalyzeEthernet = !cfg.EnableHostSensor;
                engine.AttachSensorEvents(sensorMgr);
                engine.SetGatewayIp(gatewayIp);
                passiveScanner.SetKnownGateway(gatewayIp);

                sensorMgr.StartAll(cfg);
                speedMonitor.Start(gatewayIp, cfg);
                engine.GatewayChanged += speedMonitor.SetGateway;
                if (cfg.EnableHoneypotSoftAp)
                    engine.StartHoneypotSoftAp(string.IsNullOrWhiteSpace(cfg.HoneypotSoftApSsid) ? null : cfg.HoneypotSoftApSsid);

                engine.LoadHistoryFromReport(System.IO.Path.Combine(
                    string.IsNullOrWhiteSpace(cfg.SaveDirectory) ? "." : cfg.SaveDirectory, "wifi_data.json"));
                engine.AttachPassiveScanner(passiveScanner);
                engine.Start();

                AppLogger.Log("[Service] Kaappaus käynnistetty");

                if (cfg.WebDashboardPort > 0)
                {
                    dashboard = new WebDashboard(cfg,
                        () => engine.BuildDashboardData(
                                  engine.GetAnalysisSnapshot(),
                                  speedMonitor.GetLatest()));
                    dashboard.ConnectTo(engine, speedMonitor);
                    engine.DpiEventOccurred += dashboard.PushDpiEvent;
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
                // Ilman tätä palvelu näyttäisi olevan käynnissä, vaikka se ei tee mitään.
                // Virhekoodin perusteella Windows käynnistää palvelun uudelleen.
                ExitCode = 1064; // ERROR_EXCEPTION_IN_SERVICE
                _ = Task.Run(Stop);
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
