using System;
using System.Collections.Generic;
using System.Linq;

namespace WifiAnalyzerPro
{
    /// <summary>
    /// Estää laitteen reitittimessä asetetun toimintatilan mukaan ja kirjaa päätöksen.
    /// </summary>
    internal sealed class BlockEnforcer
    {
        private readonly EngineServices    _services;
        private readonly WifiDatabase      _db;
        private readonly IRouterBlocker    _router;
        private readonly BlockAuditLog     _blockAudit;
        private readonly Func<string>      _connectedBssid;
        private readonly Func<string>      _gatewayMac;
        private WifiConfig _cfg => _services.Config;

        public BlockEnforcer(EngineServices services, IRouterBlocker router, BlockAuditLog blockAudit,
            Func<string> connectedBssid, Func<string> gatewayMac)
        {
            _services          = services;
            _db                = services.Db;
            _router            = router;
            _blockAudit        = blockAudit;
            _connectedBssid    = connectedBssid;
            _gatewayMac        = gatewayMac;
        }

        /// <summary>
        /// Estää laitteen, jos EnforcementMode on Enforce. Muuten kirjaa enintään suosituksen.
        /// </summary>
        /// <param name="spoofable">
        /// Havainto perustuu osoitteeseen, jonka kuka tahansa voi väärentää yhdellä paketilla. Siitä tehdään
        /// aina vain suositus: muuten hyökkääjä voisi katkaista minkä tahansa laitteen yhteyden.
        /// </param>
        public void TryBlock(string mac, string reason, bool spoofable, int severity = 2)
        {
            var cfg = _cfg;
            if (string.IsNullOrEmpty(mac) || cfg.EnforcementMode == EnforcementMode.Observe) return;
            if (BlockGuard.IsProtected(mac, GetProtectedMacs(mac)))
            {
                AppLogger.Log($"[Esto] {mac} on suojattu laite, ei estetä ({reason})");
                return;
            }
            if (cfg.EnforcementMode != EnforcementMode.Enforce || !_router.HasTargets)
                _blockAudit.Recommend(mac, reason, severity);
            else if (spoofable)
                _blockAudit.Recommend(mac, reason, severity, "spoofable");
            else
                _ = BlockInBackground(mac, reason, severity, cfg);
        }

        private async System.Threading.Tasks.Task BlockInBackground(string mac, string reason, int severity, WifiConfig cfg)
        {
            try { await _blockAudit.BlockAsync(mac, reason, severity, cfg.MaxBlocksPerHour, cfg.BlockDurationMinutes); }
            catch (Exception ex) { AppLogger.Log($"[Esto] {mac}: {ex.Message}"); }
        }

        /// <summary>Laitteet, joita ei koskaan estetä: omat, reititin, yhdistetty tukiasema ja luotetut.</summary>
        private IEnumerable<string> GetProtectedMacs(string candidate)
        {
            var list = new List<string>(_cfg.ProtectedMacs ?? new List<string>());
            list.AddRange(NetworkInfo.GetOwnMacs());
            if (_connectedBssid() != null) list.Add(_connectedBssid());
            list.Add(_gatewayMac());
            try { if (_db?.GetDevice(candidate)?.Trusted == true) list.Add(candidate); } catch { }
            return list.Where(m => !string.IsNullOrEmpty(m));
        }
    }
}
