using System;
using System.Collections.Concurrent;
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
        private readonly RouterContainment _routerContainment;
        private readonly BlockAuditLog     _blockAudit;
        private readonly Func<string>      _connectedBssid;
        private readonly Func<string>      _gatewayMac;
        private WifiConfig _cfg => _services.Config;

        public BlockEnforcer(EngineServices services, RouterContainment routerContainment, BlockAuditLog blockAudit,
            Func<string> connectedBssid, Func<string> gatewayMac)
        {
            _services          = services;
            _db                = services.Db;
            _routerContainment = routerContainment;
            _blockAudit        = blockAudit;
            _connectedBssid    = connectedBssid;
            _gatewayMac        = gatewayMac;
        }

        /// <summary>
        /// Estää MAC:n vain jos EnforcementMode == Enforce.
        /// Recommend-tilassa lähettää vain hälytyksen ilman estoa.
        /// Observe-tilassa ei tee mitään.
        /// </summary>
        public void TryBlock(string mac, string reason, int severity = 2)
        {
            if (string.IsNullOrEmpty(mac)) return;
            if (BlockGuard.IsProtected(mac, GetProtectedMacs(mac)))
            {
                AppLogger.Log($"[Enforce] {mac} on suojattu laite — ei estetä ({reason})");
                return;
            }
            AppLogger.Log($"[Enforce:{_cfg.EnforcementMode}] {mac} — {reason}");
            switch (_cfg.EnforcementMode)
            {
                case EnforcementMode.Enforce when !_routerContainment.HasTargets:
                    // Ilman reititintä estoa ei tapahdu, joten sitä ei kirjata toteutuneeksi
                    _blockAudit?.Record(mac, reason, severity, confirmed: false);
                    break;
                case EnforcementMode.Enforce:
                    _routerContainment?.BlockMac(mac, reason);
                    _blockAudit?.Record(mac, reason, severity, confirmed: true);
                    break;
                case EnforcementMode.Recommend:
                    // Hälytys on jo lähetetty kutsuvassa koodissa
                    _blockAudit?.Record(mac, reason, severity, confirmed: false);
                    break;
                case EnforcementMode.Observe:
                    // Vain lokitus — tehty AppLogger.Log:ssa yllä
                    break;
            }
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
