using System;
using System.Collections.Generic;
using System.Data;
using System.Linq;
using Microsoft.Data.Sqlite;

namespace WifiAnalyzerPro
{
    // ── Tietomalli ─────────────────────────────────────────────────

    /// <summary>Tallennettu hälytys/incident tietokantaan.</summary>
    public class IncidentRecord
    {
        public long     Id          { get; set; }
        public DateTime Time        { get; set; }
        public string   Category    { get; set; }   // "EvilTwin", "ArpPoisoning" jne.
        public string   MacAddress  { get; set; }
        public string   Detail      { get; set; }
        public int      Severity    { get; set; }   // 1–3
        public bool     Resolved    { get; set; }
    }

    /// <summary>Tunnettu laite baseline-tietokannassa.</summary>
    public class BaselineDevice
    {
        public long     Id              { get; set; }
        public string   MacAddress      { get; set; }
        public string   Vendor          { get; set; }
        public string   LastIp          { get; set; }
        public string   Hostname        { get; set; }
        public DateTime FirstSeen       { get; set; }
        public DateTime LastSeen        { get; set; }
        public int      SeenCount       { get; set; }
        public bool     Trusted         { get; set; }   // käyttäjän hyväksymä
        public string   OpenPorts       { get; set; }   // JSON: [80,443,22]
        public bool     IsThisComputer  { get; set; }   // täytetään haettaessa, ei tallenneta
        public string   Name            { get; set; }   // käyttäjän antama nimi (sarake notes)
    }

    /// <summary>
    /// SQLite-tietokanta incident-historialle ja baseline-laiterekisterille.
    ///
    /// Tiedosto: wifi_data.db (SaveDirectory:ssa)
    ///
    /// Taulut:
    ///   incidents  — kaikki hälytykset aikaleimoineen (korvaa hälytysloki)
    ///   devices    — tunnetut laitteet + porttiskannaustulokset
    ///
    /// Uusi laite -tunnistus:
    ///   Jos MAC ei löydy devices-taulusta → "Uusi laite" -hälytys
    ///   Jos laite löytyy mutta avautuu uusi portti → "Uusi portti" -hälytys
    ///
    /// NuGet: Microsoft.Data.Sqlite (sisältyy .NET-ekosysteemiin)
    ///   <PackageReference Include="Microsoft.Data.Sqlite" Version="9.*" />
    /// </summary>
    public sealed class WifiDatabase : IDisposable
    {
        private readonly SqliteConnection _conn;
        private readonly object _lock = new object();
        private bool _disposed;

        public WifiDatabase(string dbPath)
        {
            _conn = new SqliteConnection($"Data Source={dbPath};Cache=Shared");
            _conn.Open();
            EnableWal();
            CreateTables();
        }

        // ── Alustus ───────────────────────────────────────────────

        private void EnableWal()
        {
            // WAL-moodi: parempi samanaikaissuorituskyky
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;";
            cmd.ExecuteNonQuery();
        }

        private void CreateTables()
        {
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = @"
                CREATE TABLE IF NOT EXISTS incidents (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    time       TEXT    NOT NULL,
                    category   TEXT    NOT NULL,
                    mac        TEXT,
                    detail     TEXT,
                    severity   INTEGER NOT NULL DEFAULT 2,
                    resolved   INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_incidents_time ON incidents(time);
                CREATE INDEX IF NOT EXISTS idx_incidents_mac  ON incidents(mac);
                CREATE INDEX IF NOT EXISTS idx_incidents_cat  ON incidents(category);

                CREATE TABLE IF NOT EXISTS devices (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    mac         TEXT    NOT NULL UNIQUE,
                    vendor      TEXT,
                    last_ip     TEXT,
                    hostname    TEXT,
                    first_seen  TEXT    NOT NULL,
                    last_seen   TEXT    NOT NULL,
                    seen_count  INTEGER NOT NULL DEFAULT 1,
                    trusted     INTEGER NOT NULL DEFAULT 0,
                    open_ports  TEXT,
                    notes       TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_devices_mac ON devices(mac);
            ";
            cmd.ExecuteNonQuery();
        }

        // ── Incidents ─────────────────────────────────────────────

        /// <summary>Tallentaa hälytyksen. Palauttaa uuden rivin ID:n.</summary>
        public long AddIncident(string category, string mac, string detail, int severity = 2)
        {
            lock (_lock)
            {
                using var cmd = _conn.CreateCommand();
                cmd.CommandText = @"
                    INSERT INTO incidents (time, category, mac, detail, severity)
                    VALUES ($time, $cat, $mac, $detail, $sev);
                    SELECT last_insert_rowid();";
                cmd.Parameters.AddWithValue("$time",   DateTime.Now.ToString("o"));
                cmd.Parameters.AddWithValue("$cat",    category ?? "");
                cmd.Parameters.AddWithValue("$mac",    mac ?? "");
                cmd.Parameters.AddWithValue("$detail", detail ?? "");
                cmd.Parameters.AddWithValue("$sev",    severity);
                return (long)(cmd.ExecuteScalar() ?? 0L);
            }
        }

        /// <summary>Hakee viimeisimmät N incidentiä, uusimmat ensin.</summary>
        public List<IncidentRecord> GetRecentIncidents(int limit = 100,
            string category = null, string mac = null,
            int days = 0, int minSeverity = 0, bool includeResolved = true)
        {
            var result = new List<IncidentRecord>();
            lock (_lock)
            {
                using var cmd = _conn.CreateCommand();
                string where = "WHERE 1=1";
                if (category != null) { where += " AND category=$cat"; cmd.Parameters.AddWithValue("$cat", category); }
                // Skannauksen tulos näkyy laiterekisterissä. Uudesta portista tulee oma hälytys.
                else if (category == null) where += " AND category<>'PortScan'";
                if (mac      != null) { where += " AND mac=$mac";      cmd.Parameters.AddWithValue("$mac", mac); }
                if (days > 0)
                {
                    where += " AND time >= $since";
                    cmd.Parameters.AddWithValue("$since", DateTime.Now.AddDays(-days).ToString("o"));
                }
                if (minSeverity > 1)  { where += " AND severity >= $sev"; cmd.Parameters.AddWithValue("$sev", minSeverity); }
                if (!includeResolved) where += " AND resolved=0";
                cmd.CommandText = $@"
                    SELECT id,time,category,mac,detail,severity,resolved
                    FROM incidents {where}
                    ORDER BY time DESC LIMIT $lim";
                cmd.Parameters.AddWithValue("$lim", limit);

                using var r = cmd.ExecuteReader();
                while (r.Read())
                    result.Add(new IncidentRecord
                    {
                        Id         = r.GetInt64(0),
                        Time       = DateTime.Parse(r.GetString(1)),
                        Category   = r.GetString(2),
                        MacAddress = r.IsDBNull(3) ? null : r.GetString(3),
                        Detail     = r.IsDBNull(4) ? null : r.GetString(4),
                        Severity   = r.GetInt32(5),
                        Resolved   = r.GetInt32(6) != 0,
                    });
            }
            return result;
        }

        /// <summary>Merkitsee incidentin ratkaistuksi.</summary>
        public void ResolveIncident(long id)
        {
            lock (_lock)
            {
                using var cmd = _conn.CreateCommand();
                cmd.CommandText = "UPDATE incidents SET resolved=1 WHERE id=$id";
                cmd.Parameters.AddWithValue("$id", id);
                cmd.ExecuteNonQuery();
            }
        }

        /// <summary>Merkitsee kaikki tähän asti näkyneet kuitatuiksi. Myöhemmin tulleet jäävät avoimiksi.</summary>
        public void ResolveIncidentsUpTo(long lastId)
        {
            lock (_lock)
            {
                using var cmd = _conn.CreateCommand();
                cmd.CommandText = "UPDATE incidents SET resolved=1 WHERE id<=$id AND resolved=0";
                cmd.Parameters.AddWithValue("$id", lastId);
                cmd.ExecuteNonQuery();
            }
        }

        /// <summary>Tilastot: montako incidentiä per kategoria.</summary>
        public Dictionary<string, int> GetIncidentStats(int days = 7)
        {
            var result = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            lock (_lock)
            {
                using var cmd = _conn.CreateCommand();
                cmd.CommandText = @"
                    SELECT category, COUNT(*) FROM incidents
                    WHERE time >= $since AND resolved=0
                    GROUP BY category ORDER BY COUNT(*) DESC";
                cmd.Parameters.AddWithValue("$since",
                    DateTime.Now.AddDays(-days).ToString("o"));
                using var r = cmd.ExecuteReader();
                while (r.Read())
                    result[r.GetString(0)] = r.GetInt32(1);
            }
            return result;
        }

        // ── Baseline-laitteet ─────────────────────────────────────

        /// <summary>
        /// Rekisteröi laite baseline:en. Jos MAC on uusi → palauttaa true (uusi laite!).
        /// Päivittää last_seen ja seen_count jos laite on tuttu.
        /// </summary>
        public bool UpsertDevice(string mac, string vendor = null,
            string ip = null, string hostname = null)
        {
            if (string.IsNullOrEmpty(mac)) return false;
            lock (_lock)
            {
                // Onko laite jo tunnettu?
                using var check = _conn.CreateCommand();
                check.CommandText = "SELECT id FROM devices WHERE mac=$mac";
                check.Parameters.AddWithValue("$mac", mac);
                bool isNew = check.ExecuteScalar() == null;

                if (isNew)
                {
                    MakeRoomForDevice();
                    using var ins = _conn.CreateCommand();
                    ins.CommandText = @"
                        INSERT INTO devices (mac,vendor,last_ip,hostname,first_seen,last_seen)
                        VALUES ($mac,$vendor,$ip,$host,$now,$now)";
                    ins.Parameters.AddWithValue("$mac",    mac);
                    ins.Parameters.AddWithValue("$vendor", vendor ?? "");
                    ins.Parameters.AddWithValue("$ip",     ip ?? "");
                    ins.Parameters.AddWithValue("$host",   hostname ?? "");
                    ins.Parameters.AddWithValue("$now",    DateTime.Now.ToString("o"));
                    ins.ExecuteNonQuery();
                }
                else
                {
                    using var upd = _conn.CreateCommand();
                    upd.CommandText = @"
                        UPDATE devices SET
                            last_seen  = $now,
                            seen_count = seen_count + 1,
                            last_ip    = COALESCE(NULLIF($ip,''), last_ip),
                            vendor     = COALESCE(NULLIF($vendor,''), vendor)
                        WHERE mac=$mac";
                    upd.Parameters.AddWithValue("$now",    DateTime.Now.ToString("o"));
                    upd.Parameters.AddWithValue("$ip",     ip ?? "");
                    upd.Parameters.AddWithValue("$vendor", vendor ?? "");
                    upd.Parameters.AddWithValue("$mac",    mac);
                    upd.ExecuteNonQuery();
                }
                return isNew;
            }
        }

        internal const int MaxDevices = 2000;

        /// <summary>
        /// Pitää rekisterin rajallisena, vaikka verkkoon syötettäisiin keksittyjä osoitteita. Ensin poistuvat
        /// harvimmin nähdyt. Luotettuja ja nimettyjä laitteita ei poisteta.
        /// </summary>
        private void MakeRoomForDevice()
        {
            using var count = _conn.CreateCommand();
            count.CommandText = "SELECT COUNT(*) FROM devices";
            long excess = Convert.ToInt64(count.ExecuteScalar()) - MaxDevices + 1;
            if (excess <= 0) return;
            using var del = _conn.CreateCommand();
            del.CommandText = @"
                DELETE FROM devices WHERE id IN (
                    SELECT id FROM devices WHERE COALESCE(trusted,0)=0 AND COALESCE(notes,'')=''
                    ORDER BY seen_count, last_seen LIMIT $n)";
            del.Parameters.AddWithValue("$n", excess + 100); // useampi kerralla, ettei jokainen uusi laite aiheuta poistoa
            del.ExecuteNonQuery();
        }

        /// <summary>Hakee kaikki tunnetut laitteet.</summary>
        public List<BaselineDevice> GetAllDevices()
        {
            var result = new List<BaselineDevice>();
            lock (_lock)
            {
                using var cmd = _conn.CreateCommand();
                cmd.CommandText = @"
                    SELECT id,mac,vendor,last_ip,hostname,
                           first_seen,last_seen,seen_count,trusted,open_ports,notes
                    FROM devices ORDER BY last_seen DESC";
                using var r = cmd.ExecuteReader();
                while (r.Read())
                    result.Add(ReadDevice(r));
            }
            return result;
        }

        /// <summary>Hakee yksittäisen laitteen MAC-osoitteen perusteella.</summary>
        public BaselineDevice GetDevice(string mac)
        {
            if (string.IsNullOrEmpty(mac)) return null;
            lock (_lock)
            {
                using var cmd = _conn.CreateCommand();
                cmd.CommandText = @"
                    SELECT id,mac,vendor,last_ip,hostname,
                           first_seen,last_seen,seen_count,trusted,open_ports,notes
                    FROM devices WHERE mac=$mac";
                cmd.Parameters.AddWithValue("$mac", mac);
                using var r = cmd.ExecuteReader();
                return r.Read() ? ReadDevice(r) : null;
            }
        }

        /// <summary>Merkitsee laitteen luotetuksi (käyttäjä hyväksyy).</summary>
        public void TrustDevice(string mac, bool trusted = true)
        {
            lock (_lock)
            {
                using var cmd = _conn.CreateCommand();
                cmd.CommandText = "UPDATE devices SET trusted=$t WHERE mac=$mac";
                cmd.Parameters.AddWithValue("$t",   trusted ? 1 : 0);
                cmd.Parameters.AddWithValue("$mac", mac);
                cmd.ExecuteNonQuery();
            }
        }

        /// <summary>Antaa laitteelle oman nimen. Tyhjä nimi poistaa sen.</summary>
        public bool RenameDevice(string mac, string name)
        {
            var clean = new string((name ?? "").Where(c => !char.IsControl(c)).ToArray()).Trim();
            if (clean.Length > 60) clean = clean[..60].TrimEnd();
            lock (_lock)
            {
                using var cmd = _conn.CreateCommand();
                cmd.CommandText = "UPDATE devices SET notes=NULLIF($n,'') WHERE mac=$mac";
                cmd.Parameters.AddWithValue("$n",   clean);
                cmd.Parameters.AddWithValue("$mac", mac ?? "");
                return cmd.ExecuteNonQuery() > 0;
            }
        }

        /// <summary>Päivittää laitteen avoimet portit (JSON-lista).</summary>
        public void UpdatePorts(string mac, string portsJson)
        {
            lock (_lock)
            {
                using var cmd = _conn.CreateCommand();
                cmd.CommandText = "UPDATE devices SET open_ports=$p WHERE mac=$mac";
                cmd.Parameters.AddWithValue("$p",   portsJson ?? "[]");
                cmd.Parameters.AddWithValue("$mac", mac);
                cmd.ExecuteNonQuery();
            }
        }

        /// <summary>Laitteiden määrä tietokannassa.</summary>
        /// <summary>Poistaa vanhat tapahtumat, jotta tietokanta ei kasva rajatta.</summary>
        public void PruneIncidents(int keepDays)
        {
            lock (_lock)
            {
                using var cmd = _conn.CreateCommand();
                cmd.CommandText = "DELETE FROM incidents WHERE time < $cutoff";
                cmd.Parameters.AddWithValue("$cutoff", DateTime.Now.AddDays(-keepDays).ToString("o"));
                cmd.ExecuteNonQuery();
            }
        }

        public int DeviceCount()
        {
            lock (_lock)
            {
                using var cmd = _conn.CreateCommand();
                cmd.CommandText = "SELECT COUNT(*) FROM devices";
                return Convert.ToInt32(cmd.ExecuteScalar());
            }
        }

        /// <summary>Incidentien määrä (ratkaisemattomat).</summary>
        public int OpenIncidentCount()
        {
            lock (_lock)
            {
                using var cmd = _conn.CreateCommand();
                cmd.CommandText = "SELECT COUNT(*) FROM incidents WHERE resolved=0";
                return Convert.ToInt32(cmd.ExecuteScalar());
            }
        }

        // ── Apumetodit ────────────────────────────────────────────

        private static BaselineDevice ReadDevice(SqliteDataReader r) => new BaselineDevice
        {
            Id         = r.GetInt64(0),
            MacAddress = r.GetString(1),
            Vendor     = r.IsDBNull(2) ? null : r.GetString(2),
            LastIp     = r.IsDBNull(3) ? null : r.GetString(3),
            Hostname   = r.IsDBNull(4) ? null : r.GetString(4),
            FirstSeen  = DateTime.Parse(r.GetString(5)),
            LastSeen   = DateTime.Parse(r.GetString(6)),
            SeenCount  = r.GetInt32(7),
            Trusted    = r.GetInt32(8) != 0,
            OpenPorts  = r.IsDBNull(9)  ? null : r.GetString(9),
            Name       = r.IsDBNull(10) ? null : r.GetString(10),
        };

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            try { _conn?.Close(); _conn?.Dispose(); } catch { }
        }
    }
}
