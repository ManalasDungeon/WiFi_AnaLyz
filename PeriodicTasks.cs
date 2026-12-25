using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;

namespace WifiAnalyzerPro
{
    /// <summary>
    /// Kerran kierroksessa tai harvemmin ajettavat työt: kanava- ja roaming-suositukset,
    /// ajastettu compliance-raportti, siivous ja poikkeamien tarkistus.
    /// </summary>
    internal sealed class PeriodicTasks
    {
        private readonly EngineServices          _services;
        private readonly AlertManager            _alerts;
        private readonly SecurityAlertDispatcher _alertDispatcher;
        private readonly OuiDatabase             _oui;
        private readonly WifiDatabase            _db;
        private readonly AccessPointTracker      _aps;
        private readonly ThreatDetectionHub      _detection;
        private readonly ChannelAnalyzer         _channels;
        private readonly MeshTopologyTracker     _mesh;
        private readonly ReportExporter          _exporter;
        private WifiConfig _cfg => _services.Config;

        private DateTime _lastChannelRecommendationAt = DateTime.MinValue;
        private DateTime _lastComplianceReportAt = DateTime.MinValue;
        private DateTime _lastPcapCleanupAt = DateTime.MinValue;
        private DateTime _lastBehaviorCheck  = DateTime.MinValue;

        public PeriodicTasks(EngineServices services, AccessPointTracker aps, ThreatDetectionHub detection,
            ChannelAnalyzer channels, MeshTopologyTracker mesh, ReportExporter exporter)
        {
            _services        = services;
            _alerts          = services.Alerts;
            _alertDispatcher = services.Dispatcher;
            _oui             = services.Oui;
            _db              = services.Db;
            _aps             = aps;
            _detection       = detection;
            _channels        = channels;
            _mesh            = mesh;
            _exporter        = exporter;
        }

        public void Run(List<AnalyzedAccessPoint> snap)
        {
            foreach (var ap in snap) TrackTrafficAndSsid(ap);

            _channels.UpdateHourlyInterference(snap);
            CheckRoamSuggestion(snap);

            // Mesh-topologia päivitetään joka kierroksella
            _mesh.Update(snap, _aps.ConnectedBssidSafe, _oui);

            // Kanavasuositus kun häiriö ylittää kynnyksen (max 1 krt / 30 min)
            if ((DateTime.Now - _lastChannelRecommendationAt).TotalMinutes >= 30)
                CheckChannelRecommendation(snap);

            // Aikataulutettu compliance-raportti (viikonpäivä + tunti)
            if (_cfg.ComplianceScheduleDay >= 0)
                CheckScheduledCompliance(snap);

            // PCAP-hakemiston siivous (kerran tunnissa)
            if ((DateTime.Now - _lastPcapCleanupAt).TotalHours >= 1)
            {
                _lastPcapCleanupAt = DateTime.Now;
                try { _db?.PruneIncidents(90); } catch (Exception ex) { AppLogger.Log($"[DB] {ex.Message}"); }
                if (_cfg.EnableAutoCapture)
                    PcapRecorder.CleanupDirectory(
                        _cfg.CaptureDirectory,
                        _cfg.CaptureRetentionDays,
                        _cfg.CaptureMaxDirectorySizeMb);
            }

            // Poikkeamien tarkistus kerran minuutissa
            if ((DateTime.Now - _lastBehaviorCheck).TotalMinutes >= 1)
            {
                _lastBehaviorCheck = DateTime.Now;
                _detection.RunBehaviorChecks();
            }
        }

        /// <summary>
        /// Kutsutaan kerran kierroksessa. Tämä oli aiemmin GetAnalysisSnapshotissa, jota myös
        /// dashboardin HTTP-pyynnöt kutsuvat, joten samat tapahtumat kirjautuivat useasti.
        /// </summary>
        private void TrackTrafficAndSsid(AnalyzedAccessPoint ap)
        {
            long delta = _aps.TakeTrafficDelta(ap.Bssid, ap.TrafficBytes);
            if (delta > 0) _detection.Behavior.RecordTraffic(ap.Bssid, ap.Vendor ?? "", delta);
            if (ap.Ssid != "<piilotettu>") _detection.SsidChanges.Track(ap.Bssid, ap.Ssid);
        }

        private void CheckRoamSuggestion(List<AnalyzedAccessPoint> snap)
        {
            var ap = snap.FirstOrDefault(a => a.IsConnected);
            if (ap != null && ap.Rssi < -72 && !string.IsNullOrEmpty(ap.MeshNote))
                _alerts.Add("RoamSuggestion", ap.Bssid, $"Harkitse liittymistä: {ap.MeshNote}");
        }

        private void CheckChannelRecommendation(List<AnalyzedAccessPoint> snap)
        {
            var connAp = snap.FirstOrDefault(a => a.IsConnected);
            if (connAp == null) return;

            // Laske häiriö nykyisellä kanavalla
            if (connAp.InterferencePenalty < _cfg.ChannelRecommendationThreshold) return;

            // Etsi paras vaihtoehtokanava (2.4 GHz: 1, 6, 11)
            int[] candidates2G = { 1, 6, 11 };
            int[] candidates5G = { 36, 40, 44, 48, 149, 153, 157, 161 };
            var candidates = connAp.Band == "2.4 GHz" ? candidates2G : candidates5G;

            var countByChannel = snap.GroupBy(a => a.Channel)
                                     .ToDictionary(g => g.Key, g => g.Count());
            int bestCh    = connAp.Channel;
            int bestCount = int.MaxValue;

            foreach (int ch in candidates)
            {
                if (ch == connAp.Channel) continue;
                countByChannel.TryGetValue(ch, out int cnt);
                if (cnt < bestCount) { bestCount = cnt; bestCh = ch; }
            }

            if (bestCh == connAp.Channel) return;

            _lastChannelRecommendationAt = DateTime.Now;
            string msg = $"Kanavasuositus: vaihda kanavalta {connAp.Channel} kanavalle {bestCh} " +
                         $"— häiriö {connAp.InterferencePenalty:F1} → arv. {bestCount * _cfg.CoChannelPenaltyWeight:F1} " +
                         $"('{connAp.Ssid}', {connAp.Band})";

            AppLogger.Log($"[Channel] {msg}");
            _alerts.Add("ChannelRecommendation", connAp.Bssid, msg);

            if (_cfg.ChannelRecommendationWebhook)
                _alertDispatcher?.SendAsync("Kanavasuositus", connAp.Ssid, msg, 1);
        }

        private void CheckScheduledCompliance(List<AnalyzedAccessPoint> snap)
        {
            var now = DateTime.Now;
            // Laukaise vain oikeana viikonpäivänä + tunnin ikkunassa
            if ((int)now.DayOfWeek != _cfg.ComplianceScheduleDay) return;
            if (now.Hour != _cfg.ComplianceScheduleHour) return;
            // Vain kerran päivässä
            if ((now - _lastComplianceReportAt).TotalHours < 23) return;

            _lastComplianceReportAt = now;
            System.Threading.Tasks.Task.Run(() =>
            {
                try
                {
                    var report = ComplianceChecker.Check(snap, _alerts.GetAll(), _detection.Eapol.GetSummary());
                    string path = _exporter.ExportComplianceReport(report, _cfg.SaveDirectory ?? ".");
                    string summary = $"Automaattinen compliance-raportti: {report.OverallGrade} ({report.Score}/100) — {path}";
                    AppLogger.Log($"[Compliance] {summary}");
                    _alertDispatcher?.SendAsync("Compliance-raportti",
                        $"Arvosana {report.OverallGrade}", summary, 1);
                }
                catch (Exception ex) { AppLogger.Log($"[Compliance] Automaattinen: {ex.Message}"); }
            });
        }
    }
}
