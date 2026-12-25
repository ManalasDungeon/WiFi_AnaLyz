using System;

namespace WifiAnalyzerPro
{
    /// <summary>
    /// Pitää yhden ulkoisen palvelun kutsut sen ilmaisrajoissa. Päiväraja nollautuu
    /// keskiyöllä UTC-aikaa, kuten VirusTotalissa ja AbuseIPDB:ssä.
    /// </summary>
    public sealed class ServiceBudget
    {
        private readonly int _perMinute, _perDay;
        private readonly Func<DateTime> _utcNow;
        private readonly object _lock = new();
        private DateTime _minuteStart, _day, _blockedUntil;
        private int _usedInMinute, _usedToday;

        /// <param name="perMinute">0 = ei minuuttirajaa.</param>
        public ServiceBudget(int perMinute, int perDay, Func<DateTime> utcNow = null)
        {
            _perMinute = perMinute;
            _perDay    = perDay;
            _utcNow    = utcNow ?? (() => DateTime.UtcNow);
        }

        /// <summary>Varaa yhden kutsun. Palauttaa false, jos raja on täynnä.</summary>
        public bool TryTake()
        {
            lock (_lock)
            {
                var now = _utcNow();
                if (now < _blockedUntil) return false;
                if (now.Date != _day)                          { _day = now.Date;   _usedToday = 0; }
                if (now - _minuteStart >= TimeSpan.FromMinutes(1)) { _minuteStart = now; _usedInMinute = 0; }
                if (_usedToday >= _perDay) return false;
                if (_perMinute > 0 && _usedInMinute >= _perMinute) return false;
                _usedToday++; _usedInMinute++;
                return true;
            }
        }

        /// <summary>Palvelu vastasi 429: ei uusia kutsuja ennen annettua aikaa (oletus 1 min).</summary>
        public void Block(TimeSpan? retryAfter)
        {
            lock (_lock) _blockedUntil = _utcNow() + (retryAfter ?? TimeSpan.FromMinutes(1));
        }
    }
}
