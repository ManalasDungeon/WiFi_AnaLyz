using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace WifiAnalyzerPro
{
    public enum BlockState { Recommended, Pending, Blocked, Failed, Undone }

    /// <summary>Reitittimien vastaus yhteen pyyntöön.</summary>
    /// <param name="Unknown">Pyyntö lähti, mutta vastausta ei tullut. Esto voi olla voimassa.</param>
    public readonly record struct RouterResult(int Ok, int Failed, int Unknown)
    {
        public static RouterResult operator +(RouterResult a, RouterResult b)
            => new(a.Ok + b.Ok, a.Failed + b.Failed, a.Unknown + b.Unknown);
    }

    /// <summary>Reititin, jossa laitteen voi estää. Rajapinta testejä varten.</summary>
    internal interface IRouterBlocker
    {
        bool HasTargets { get; }
        Task<RouterResult> BlockAsync(string mac, string reason);
        Task<RouterResult> UnblockAsync(string mac);
    }

    public class BlockAuditEntry
    {
        public string    Id         { get; set; } = Guid.NewGuid().ToString("N")[..8];
        public DateTime  Time       { get; set; } = DateTime.Now;
        public string    MacAddress { get; set; }
        public string    Reason     { get; set; }
        public int       Severity   { get; set; }   // 1–3
        /// <summary>Esto lähetettiin reitittimeen. False = pelkkä suositus.</summary>
        public bool      Requested  { get; set; }
        /// <summary>Reititin vahvisti eston tai vastaus jäi saamatta, joten esto voi olla voimassa.</summary>
        public bool      Confirmed  { get; set; }
        public bool      Failed     { get; set; }
        public bool      Rolled     { get; set; }   // esto on peruttu
        public string    RolledBy   { get; set; }   // "manual" tai "auto-expire"
        public DateTime? RolledAt   { get; set; }
        /// <summary>Esto perutaan tällöin. Null = ei vanhene.</summary>
        public DateTime? ExpiresAt  { get; set; }
        /// <summary>Miksi esto jäi suositukseksi: "spoofable", "limit" tai "undone".</summary>
        public string    Note       { get; set; }

        [JsonIgnore] internal bool     Undoing;
        [JsonIgnore] internal DateTime RetryUndoAt;

        [JsonIgnore]
        public BlockState State => Rolled ? BlockState.Undone : Confirmed ? BlockState.Blocked
                                 : Failed ? BlockState.Failed : Requested ? BlockState.Pending : BlockState.Recommended;
    }

    /// <summary>
    /// Automaattiset estot: lähettää ne reitittimeen, kirjaa reitittimen vastauksen,
    /// purkaa vanhentuneet ja rajoittaa määrää. Tallentaa kaiken tiedostoon block_audit.json (JSON Lines).
    /// </summary>
    internal sealed class BlockAuditLog
    {
        private const int MaxEntries = 500, MaxRecommendationsPerHour = 60;
        private static readonly TimeSpan RepeatWindow = TimeSpan.FromHours(1);
        /// <summary>Käyttäjän perumaa estoa ei tehdä heti uudelleen.</summary>
        private static readonly TimeSpan UndoneWindow = TimeSpan.FromHours(24);
        private static readonly TimeSpan UndoRetry    = TimeSpan.FromMinutes(5);

        private readonly IRouterBlocker        _router;
        private readonly string                _path;
        private readonly Func<DateTime>        _now;
        private readonly object                _lock = new();
        private readonly List<BlockAuditEntry> _entries = new();

        public BlockAuditLog(IRouterBlocker router, string path = "block_audit.json", Func<DateTime> now = null)
        {
            _router = router;
            _path   = path;
            _now    = now ?? (() => DateTime.Now);
            Load();
        }

        /// <summary>Kirjaa suosituksen. Sama laite kirjataan enintään kerran tunnissa.</summary>
        public void Recommend(string mac, string reason, int severity, string note = null)
        {
            if (string.IsNullOrEmpty(mac)) return;
            lock (_lock)
            {
                var since = _now() - RepeatWindow;
                if (_entries.Any(e => IsSame(e, mac) && e.Time > since)) return;
                if (_entries.Count(e => !e.Requested && e.Time > since) >= MaxRecommendationsPerHour) return;
                Add(new BlockAuditEntry { Time = _now(), MacAddress = mac, Reason = reason, Severity = severity, Note = note });
            }
        }

        /// <summary>
        /// Estää laitteen reitittimessä. Jos tunnin raja on täynnä tai käyttäjä on juuri perunut
        /// saman eston, kirjataan vain suositus.
        /// </summary>
        /// <param name="minutes">Eston kesto. 0 = ei vanhene.</param>
        public async Task BlockAsync(string mac, string reason, int severity, int maxPerHour, int minutes)
        {
            if (string.IsNullOrEmpty(mac)) return;
            BlockAuditEntry entry = null;
            string note = null;
            lock (_lock)
            {
                var now = _now();
                if (_entries.Any(e => IsSame(e, mac) && !e.Rolled &&
                                      (e.Confirmed || e.Requested && e.Time > now - RepeatWindow))) return;
                if (_entries.Any(e => IsSame(e, mac) && e.RolledBy == "manual" && e.RolledAt > now - UndoneWindow))
                    note = "undone";
                else if (_entries.Count(e => e.Requested && e.Time > now - RepeatWindow) >= maxPerHour)
                    note = "limit";
                else
                    Add(entry = new BlockAuditEntry
                    {
                        Time = now, MacAddress = mac, Reason = reason, Severity = severity, Requested = true,
                        ExpiresAt = minutes > 0 ? now.AddMinutes(minutes) : null
                    });
            }
            if (entry == null) { Recommend(mac, reason, severity, note); return; }

            var result = await _router.BlockAsync(mac, reason).ConfigureAwait(false);
            lock (_lock)
            {
                entry.Confirmed = result.Ok + result.Unknown > 0;
                entry.Failed    = result.Failed + result.Unknown > 0 || !entry.Confirmed;
                Append(entry);
            }
            AppLogger.Log($"[Esto] {mac}: {entry.State}, reitittimiä ok={result.Ok} hylätty={result.Failed} ei vastausta={result.Unknown}");
        }

        /// <summary>Peruu eston. Palauttaa false, jos estoa ei ole tai reititin ei vahvistanut perumista.</summary>
        public async Task<bool> UndoAsync(string id, string by = "manual")
        {
            BlockAuditEntry entry;
            lock (_lock)
            {
                entry = _entries.FirstOrDefault(e => e.Id == id && e.State == BlockState.Blocked && !e.Undoing);
                if (entry == null) return false;
                entry.Undoing = true;
            }
            var result = new RouterResult(0, 1, 0);
            try { result = await _router.UnblockAsync(entry.MacAddress).ConfigureAwait(false); }
            catch (Exception ex) { AppLogger.Log($"[Esto] Peruminen: {ex.Message}"); }

            bool ok = result.Ok > 0 && result.Failed + result.Unknown == 0;
            lock (_lock)
            {
                entry.Undoing = false;
                if (ok)
                {
                    entry.Rolled   = true;
                    entry.RolledBy = by;
                    entry.RolledAt = _now();
                    Append(entry);
                }
                else entry.RetryUndoAt = _now() + UndoRetry;
            }
            AppLogger.Log($"[Esto] {entry.MacAddress}: peruminen ({by}) {(ok ? "onnistui" : "epäonnistui")}");
            return ok;
        }

        /// <summary>Peruu vanhentuneet estot. Epäonnistunutta yritetään myöhemmin uudelleen.</summary>
        public async Task ExpireAsync()
        {
            if (!_router.HasTargets) return;
            List<string> due;
            lock (_lock)
            {
                var now = _now();
                due = _entries.Where(e => e.State == BlockState.Blocked && e.ExpiresAt <= now && e.RetryUndoAt <= now)
                              .Select(e => e.Id).ToList();
            }
            foreach (string id in due) await UndoAsync(id, "auto-expire").ConfigureAwait(false);
        }

        /// <summary>Uusimmat ensin.</summary>
        public List<BlockAuditEntry> GetRecent(int max = 50)
        {
            lock (_lock)
                return _entries.OrderByDescending(e => e.State == BlockState.Blocked).ThenByDescending(e => e.Time)
                               .Take(max).ToList();
        }

        private static bool IsSame(BlockAuditEntry e, string mac)
            => string.Equals(e.MacAddress, mac, StringComparison.OrdinalIgnoreCase);

        private void Add(BlockAuditEntry entry)
        {
            _entries.Add(entry);
            AppLogger.Log($"[Esto] {entry.State} {entry.MacAddress} id={entry.Id} {entry.Note}: {entry.Reason}");
            Append(entry);
            Trim();
        }

        // Voimassa olevaa estoa ei poisteta listalta, muuten sitä ei voisi enää perua
        private void Trim()
        {
            for (int i = 0; _entries.Count > MaxEntries && i < _entries.Count;)
                if (_entries[i].State is BlockState.Blocked or BlockState.Pending) i++;
                else _entries.RemoveAt(i);
        }

        // ── Tiedosto ──────────────────────────────────────────────

        private void Load()
        {
            if (!File.Exists(_path)) return;
            try
            {
                var byId = new Dictionary<string, BlockAuditEntry>();
                int lines = 0;
                foreach (string line in File.ReadLines(_path, Encoding.UTF8))
                {
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    lines++;
                    try
                    {
                        // Samasta estosta on rivi jokaisesta muutoksesta: viimeinen on voimassa
                        var e = JsonSerializer.Deserialize<BlockAuditEntry>(line);
                        if (!string.IsNullOrEmpty(e?.Id)) byId[e.Id] = e;
                    }
                    catch (JsonException) { /* yksi rikkinäinen rivi ei kaada latausta */ }
                }
                _entries.AddRange(byId.Values.OrderBy(e => e.Time));
                foreach (var e in _entries)
                {
                    // Ohjelma sammui kesken eston: esto voi olla voimassa, joten se pitää voida perua
                    if (e.State == BlockState.Pending) e.Confirmed = true;
                    if (e.Confirmed) e.Requested = true;
                }
                Trim();
                if (lines > MaxEntries * 2) Compact();
            }
            catch (Exception ex) { AppLogger.Log($"[Esto] Lokin lataus: {ex.Message}"); }
        }

        private void Compact()
        {
            string tmp = _path + ".tmp";
            File.WriteAllLines(tmp, _entries.Select(e => JsonSerializer.Serialize(e)), Encoding.UTF8);
            File.Move(tmp, _path, overwrite: true);
        }

        private void Append(BlockAuditEntry entry)
        {
            try { File.AppendAllText(_path, JsonSerializer.Serialize(entry) + Environment.NewLine, Encoding.UTF8); }
            catch (Exception ex) { AppLogger.Log($"[Esto] Lokiin kirjoitus: {ex.Message}"); }
        }
    }
}
