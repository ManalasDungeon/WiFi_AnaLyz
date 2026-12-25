using System;
using System.Collections.Generic;

namespace WifiAnalyzerPro
{
    /// <summary>
    /// Päättää, mitkä yhteydet saa tarkistaa ulkoisesta palvelusta: vain tämän koneen omat,
    /// julkiseen osoitteeseen menevät, ja kukin osoite korkeintaan kerran kymmenessä minuutissa.
    /// </summary>
    public sealed class ConnectionWatcher
    {
        private const int MaxRemembered = 5000;
        private static readonly TimeSpan RepeatInterval  = TimeSpan.FromMinutes(10);
        private static readonly TimeSpan OwnMacsLifetime = TimeSpan.FromMinutes(1);

        private readonly Func<IEnumerable<string>> _getOwnMacs;
        private readonly Func<DateTime> _now;
        private readonly object _lock = new();
        private readonly Dictionary<string, DateTime> _seen = new();
        private HashSet<string> _ownMacs = new();
        private DateTime _ownMacsRead = DateTime.MinValue;

        public ConnectionWatcher(Func<IEnumerable<string>> getOwnMacs = null, Func<DateTime> now = null)
        {
            _getOwnMacs = getOwnMacs ?? NetworkInfo.GetOwnMacs;
            _now        = now ?? (() => DateTime.UtcNow);
        }

        public bool ShouldCheck(string remoteIp, string sourceMac)
        {
            if (string.IsNullOrEmpty(sourceMac) || !NetworkInfo.IsPublicIp(remoteIp)) return false;
            lock (_lock)
            {
                var now = _now();
                // Windows voi vaihtaa satunnaistetun MAC-osoitteen verkon vaihtuessa
                if (now - _ownMacsRead >= OwnMacsLifetime)
                {
                    _ownMacs     = new HashSet<string>(_getOwnMacs(), StringComparer.OrdinalIgnoreCase);
                    _ownMacsRead = now;
                }
                if (!_ownMacs.Contains(sourceMac)) return false;
                if (_seen.TryGetValue(remoteIp, out var last) && now - last < RepeatInterval) return false;
                if (_seen.Count >= MaxRemembered) _seen.Clear();
                _seen[remoteIp] = now;
                return true;
            }
        }
    }
}
