using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;

namespace WifiAnalyzerPro
{
    // ═══════════════════════════════════════════════════════════
    // BoundedQueue<T> — Säikeenturvallinen ring buffer
    // ═══════════════════════════════════════════════════════════

    /// <summary>
    /// Säikeenturvallinen, kooltaan rajattu jono joka hylkää
    /// vanhimman alkion kun kapasiteetti ylittyy.
    ///
    /// Korvaa ConcurrentQueue + "while(Count > N) TryDequeue()" -patternin
    /// joka ei ole atomiinen ja voi ylittää rajan samanaikaisessa käytössä.
    ///
    /// Käytetään kaikissa engine:n hälytysjoneissa:
    ///   _arpAlerts, _ja3Results, _dnsTunnelAlerts, _rogueDhcpAlerts, _correlatedAlerts
    /// </summary>
    public sealed class BoundedQueue<T>
    {
        private readonly T[]    _buffer;
        private readonly int    _capacity;
        private          int    _head;   // seuraavan kirjoituksen paikka
        private          int    _count;
        private readonly object _lock = new object();

        public BoundedQueue(int capacity)
        {
            if (capacity <= 0) throw new ArgumentOutOfRangeException(nameof(capacity));
            _capacity = capacity;
            _buffer   = new T[capacity];
        }

        public int Count    { get { lock (_lock) return _count; } }
        public int Capacity => _capacity;

        /// <summary>
        /// Lisää alkio. Jos kapasiteetti täynnä, vanhin ylikirjoitetaan.
        /// Koskaan ei heitä poikkeusta — ei blokaa.
        /// </summary>
        public void Enqueue(T item)
        {
            lock (_lock)
            {
                _buffer[_head] = item;
                _head = (_head + 1) % _capacity;
                if (_count < _capacity) _count++;
                // Jos _count == _capacity → ylikirjoitettiin vanhin (ring buffer)
            }
        }

        /// <summary>Palauttaa jäljellä olevan sisällön vanhimmasta uusimpaan.</summary>
        public T[] ToArray()
        {
            lock (_lock)
            {
                if (_count == 0) return Array.Empty<T>();
                var result = new T[_count];
                int tail   = (_head - _count + _capacity) % _capacity;
                for (int i = 0; i < _count; i++)
                    result[i] = _buffer[(tail + i) % _capacity];
                return result;
            }
        }

        /// <summary>Palauttaa viimeiset N alkiota (uusimmat).</summary>
        public T[] TailOf(int n)
        {
            lock (_lock)
            {
                int take = Math.Min(n, _count);
                if (take == 0) return Array.Empty<T>();
                var result = new T[take];
                int tail   = (_head - take + _capacity) % _capacity;
                for (int i = 0; i < take; i++)
                    result[i] = _buffer[(tail + i) % _capacity];
                return result;
            }
        }

        public void Clear() { lock (_lock) { _count = 0; _head = 0; } }
    }

    // ═══════════════════════════════════════════════════════════
    // BlockAuditLog — Automaattisen eston kirjausketju + rollback
    // ═══════════════════════════════════════════════════════════

    public class BlockAuditEntry
    {
        public DateTime Time       { get; set; } = DateTime.Now;
        public string   MacAddress { get; set; }
        public string   Reason     { get; set; }
        public int      Severity   { get; set; }   // 1–3
        public bool     Confirmed  { get; set; }   // true = esto tehty, false = Recommend-tila
        public bool     Rolled     { get; set; }   // true = peruutettu
        public string   RolledBy   { get; set; }   // "manual" tai "auto-expire"
        public DateTime? RolledAt  { get; set; }
        public string   Id         { get; set; } = Guid.NewGuid().ToString("N")[..8];
    }

    /// <summary>
    /// Kirjaa kaikki automaattiset MAC-estot ja mahdollistaa niiden peruuttamisen.
    ///
    /// Kirjausketjun tarkoitus:
    ///   1) Näkyvyys: mitä on estetty, milloin, miksi
    ///   2) Rollback: yksittäinen esto voidaan peruuttaa ilman koko tilan nollaamista
    ///   3) Audit: tallennetaan JSON-tiedostoon (block_audit.json)
    ///   4) Auto-expire: voidaan konfiguroida automaattinen vanheneminen
    ///
    /// Integrointi:
    ///   WifiAnalyzerEngine.TryBlock() → _blockAudit.Record(mac, reason, sev, confirmed)
    ///   Dashboard → GET /api/blocks → BlockAuditLog.GetRecent()
    ///   Dashboard → POST /api/blocks/{id}/rollback → BlockAuditLog.Rollback(id, routerContainment)
    /// </summary>
    public sealed class BlockAuditLog
    {
        private readonly BoundedQueue<BlockAuditEntry> _log;
        private readonly RouterContainment             _containment;
        private readonly string                        _auditFilePath;
        private readonly object                        _fileLock = new object();

        public BlockAuditLog(RouterContainment containment, string auditFilePath = "block_audit.json")
        {
            _containment   = containment;
            _auditFilePath = auditFilePath;
            _log           = new BoundedQueue<BlockAuditEntry>(500);
            LoadFromFile();
        }

        /// <summary>Kirjaa uusi esto audit-lokiin.</summary>
        public void Record(string mac, string reason, int severity, bool confirmed)
        {
            if (string.IsNullOrEmpty(mac)) return;

            var entry = new BlockAuditEntry
            {
                MacAddress = mac,
                Reason     = reason,
                Severity   = severity,
                Confirmed  = confirmed,
            };
            _log.Enqueue(entry);

            AppLogger.Log($"[Audit] {(confirmed ? "BLOCK" : "RECOMMEND")} " +
                          $"{mac} sev={severity} id={entry.Id}: {reason}");

            AppendToFile(entry);
        }

        /// <summary>
        /// Peruuttaa eston annetulla ID:llä.
        /// Kutsuu RouterContainment.UnblockMac() ja merkitsee merkinnän peruutetuksi.
        /// </summary>
        public bool Rollback(string entryId, string rolledBy = "manual")
        {
            if (string.IsNullOrEmpty(entryId)) return false;

            var entry = _log.ToArray()
                .FirstOrDefault(e => e.Id == entryId && e.Confirmed && !e.Rolled);

            if (entry == null)
            {
                AppLogger.Log($"[Audit] Rollback epäonnistui: id={entryId} ei löydy tai jo peruutettu");
                return false;
            }

            try
            {
                _containment?.UnblockMac(entry.MacAddress, $"Rollback id={entryId} by={rolledBy}");
            }
            catch (Exception ex)
            {
                AppLogger.Log($"[Audit] UnblockMac virhe: {ex.Message}");
            }

            entry.Rolled   = true;
            entry.RolledBy = rolledBy;
            entry.RolledAt = DateTime.Now;

            AppLogger.Log($"[Audit] ROLLBACK {entry.MacAddress} id={entryId} by={rolledBy}");
            AppendToFile(entry); // päivitetty merkintä
            return true;
        }

        public List<BlockAuditEntry> GetRecent(int max = 50)
            => new List<BlockAuditEntry>(_log.TailOf(max));

        public List<BlockAuditEntry> GetActive()
            => _log.ToArray().Where(e => e.Confirmed && !e.Rolled).ToList();

        // ── Tiedostotuki ──────────────────────────────────────────

        private void LoadFromFile()
        {
            if (!File.Exists(_auditFilePath)) return;
            try
            {
                lock (_fileLock)
                {
                    // Tiedosto on JSON Lines -muodossa: yksi BlockAuditEntry per rivi
                    var lines = File.ReadAllLines(_auditFilePath, System.Text.Encoding.UTF8);
                    int loaded = 0;
                    foreach (var line in lines)
                    {
                        if (string.IsNullOrWhiteSpace(line)) continue;
                        try
                        {
                            var entry = JsonSerializer.Deserialize<BlockAuditEntry>(line);
                            if (entry != null) { _log.Enqueue(entry); loaded++; }
                        }
                        catch { /* yksittäinen korruptoitunut rivi ei kaada koko latauksen */ }
                    }
                    AppLogger.Log($"[Audit] Ladattu {loaded} merkintää {_auditFilePath}");
                }
            }
            catch (Exception ex)
            {
                AppLogger.Log($"[Audit] Latausvirhe: {ex.Message}");
            }
        }

        private void AppendToFile(BlockAuditEntry entry)
        {
            try
            {
                lock (_fileLock)
                {
                    // Lisätään JSON Lines -muodossa (yksi rivi per merkintä)
                    string line = JsonSerializer.Serialize(entry) + Environment.NewLine;
                    File.AppendAllText(_auditFilePath, line, System.Text.Encoding.UTF8);
                }
            }
            catch (Exception ex)
            {
                AppLogger.Log($"[Audit] Kirjoitusvirhe: {ex.Message}");
            }
        }
    }
}
