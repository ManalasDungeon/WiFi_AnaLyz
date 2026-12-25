using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;

namespace WifiAnalyzerPro
{
    // SsidChangeEvent ja SsidChangeAlert määritelty Models.cs:ssä

    /// <summary>
    /// Seuraa SSID-muutoksia per BSSID ja tunnistaa epäilyttävän nopean SSID-kierrätyksen.
    ///
    /// Normaali AP ei koskaan vaihda SSID:tä — verkon nimi on pysyvä konfiguraatio.
    /// Nopea SSID-vaihtelu on vahva merkki joko:
    ///   a) Probe-harvesting -hyökkäyksestä (Evil Twin joka kokeilee eri nimiä)
    ///   b) Testilaitteesta tai bugisesta AP-firmwaresta
    ///
    /// Tunnistuskynnys: ≥ RapidChangeThreshold vaihtoa per minuutti → hälytys.
    ///
    /// Integrointi WifiAnalyzerEngine.Update():ssa: joka skannausiteraaatiossa
    /// syötetään kunkin AP:n BSSID + SSID → Track() → mahdollinen callback.
    /// </summary>
    public sealed class SsidChangeTracker
    {
        private sealed class BssidState
        {
            public string               CurrentSsid  = null;
            // Liukuva 60 s ikkuna SSID-vaihdoista
            public readonly Queue<DateTime> Changes  = new Queue<DateTime>();
            // Koko historia (max 100 merkintää) dashboardille
            public readonly Queue<SsidChangeEvent> History = new Queue<SsidChangeEvent>();
        }

        private readonly ConcurrentDictionary<string, BssidState> _states =
            new(StringComparer.OrdinalIgnoreCase);

        /// <summary>Kuinka monta SSID-vaihtoa/min laukaisee hälytyksen.</summary>
        public int RapidChangeThreshold { get; set; } = 3;

        /// <summary>Laukaistaan kun SSID vaihtuu (jokainen muutos, ei vain nopeat).</summary>
        public event Action<SsidChangeEvent> SsidChanged;

        /// <summary>Laukaistaan kun nopea SSID-vaihtelu ylittää kynnyksen.</summary>
        public event Action<SsidChangeEvent> RapidChangeSuspected;

        // ── Julkinen API ──────────────────────────────────────────

        /// <summary>
        /// Kutsutaan joka skannausiteraatiossa kunkin AP:n BSSID:lle ja SSID:lle.
        /// Palauttaa true jos SSID vaihtui tällä kutsukerralla.
        /// </summary>
        public bool Track(string bssid, string ssid)
        {
            if (string.IsNullOrEmpty(bssid) || string.IsNullOrEmpty(ssid)) return false;

            var state = _states.GetOrAdd(bssid, _ => new BssidState());

            // Ensimmäinen havainto — ei muutos
            if (state.CurrentSsid == null)
            {
                state.CurrentSsid = ssid;
                return false;
            }

            // Sama SSID — ei muutos
            if (string.Equals(state.CurrentSsid, ssid, StringComparison.Ordinal))
                return false;

            // SSID vaihtui
            string oldSsid = state.CurrentSsid;
            state.CurrentSsid = ssid;

            var now = DateTime.Now;

            // Lisää muutos liukuvaan ikkunaan
            lock (state.Changes)
            {
                state.Changes.Enqueue(now);
                // Siivoaa yli 60 s vanhat
                while (state.Changes.Count > 0 &&
                       (now - state.Changes.Peek()).TotalSeconds > 60)
                    state.Changes.Dequeue();
            }

            int changesPerMin;
            lock (state.Changes) changesPerMin = state.Changes.Count;

            var evt = new SsidChangeEvent
            {
                Bssid            = bssid,
                OldSsid          = oldSsid,
                NewSsid          = ssid,
                ChangesPerMinute = changesPerMin,
            };

            // Tallenna historiaan
            lock (state.History)
            {
                state.History.Enqueue(evt);
                while (state.History.Count > 100) state.History.Dequeue();
            }

            SsidChanged?.Invoke(evt);

            AppLogger.Log($"[SsidTracker] {bssid}: '{oldSsid}' → '{ssid}' " +
                          $"({changesPerMin} vaihtoa/min)");

            // Nopea vaihtelu — laukaise lisähälytys
            if (changesPerMin >= RapidChangeThreshold)
            {
                AppLogger.Log($"[SsidTracker] NOPEA VAIHTELU: {bssid} {changesPerMin}/min — " +
                              $"mahdollinen Probe-harvesting / Evil Twin");
                RapidChangeSuspected?.Invoke(evt);
            }

            return true;
        }

        /// <summary>Palauttaa SSID-muutoshistorian kaikille BSSID:ille.</summary>
        public List<SsidChangeEvent> GetAllHistory(int maxPerBssid = 10)
        {
            var result = new List<SsidChangeEvent>();
            foreach (var kv in _states)
            {
                lock (kv.Value.History)
                {
                    var arr = kv.Value.History.ToArray();
                    result.AddRange(arr.Skip(Math.Max(0, arr.Length - maxPerBssid)));
                }
            }
            return result.OrderByDescending(e => e.Time).ToList();
        }

        /// <summary>Palauttaa SSID-muutoshistorian tietylle BSSID:lle.</summary>
        public List<SsidChangeEvent> GetHistory(string bssid)
        {
            if (!_states.TryGetValue(bssid, out var state)) return new List<SsidChangeEvent>();
            lock (state.History) return state.History.ToList();
        }

        /// <summary>Palauttaa BSSID:t joilla on korkea vaihtotahti tällä hetkellä.</summary>
        public List<(string Bssid, string CurrentSsid, int ChangesPerMin)> GetSuspicious()
        {
            var result = new List<(string Bssid, string CurrentSsid, int ChangesPerMin)>();
            var now = DateTime.Now;
            foreach (var kv in _states)
            {
                int count;
                lock (kv.Value.Changes)
                {
                    while (kv.Value.Changes.Count > 0 &&
                           (now - kv.Value.Changes.Peek()).TotalSeconds > 60)
                        kv.Value.Changes.Dequeue();
                    count = kv.Value.Changes.Count;
                }
                if (count >= RapidChangeThreshold)
                    result.Add((kv.Key, kv.Value.CurrentSsid ?? "", count));
            }
            return result.OrderByDescending(x => x.ChangesPerMin).ToList();
        }

        public int TrackedBssidCount => _states.Count;
    }
}
