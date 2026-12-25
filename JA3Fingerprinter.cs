using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Linq;

namespace WifiAnalyzerPro
{
    // ── Datatyypit ────────────────────────────────────────────────

    public class JA3Result
    {
        public string  JA3Hash       { get; set; }  // MD5-sormenjälki
        public string  JA3String     { get; set; }  // Raakamuoto ennen hash
        public ushort  TlsVersion    { get; set; }
        public string  ServerName    { get; set; }  // SNI (jos saatavilla)
        public string  SourceMac     { get; set; }
        public string  ThreatLabel   { get; set; }  // null = tuntematon / puhdas
        public bool    IsKnownMalware { get; set; }
        public DateTime Time         { get; set; } = DateTime.Now;
    }

    /// <summary>
    /// JA3 TLS-sormenjälki — tunnistaa haittaohjelmia TLS ClientHello -rakenteesta.
    ///
    /// JA3-algoritmi (John Althouse, Jeff Atkinson, Josh Atkins, 2017):
    ///   Concatenate: SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats
    ///   Hash: MD5(concatenated_string)
    ///
    ///   Grease-arvot (0x0A0A, 0x1A1A, ..., 0xFAFA) jätetään pois laskennasta
    ///   koska ne ovat Chrome/Firefox -laajennuksia eivätkä kuvaa ohjelmistoa.
    ///
    /// Tunnettuja haitallisia JA3-sormenjälkiä:
    ///   Nämä on kerätty julkisista tietokannoista (Salesforce JA3 feeds,
    ///   SANS Internet Storm Center, abuse.ch).
    ///
    /// Käyttö:
    ///   PassiveChannelScanner välittää TCP/443-hyötykuorman TryExtractJA3():lle.
    ///   Tulos tallennetaan välimuistiin ja lähetetään dashboardille.
    /// </summary>
    public sealed class JA3Fingerprinter
    {
        // Tunnettuja haitallisia JA3-sormenjälkiä
        // Lähde: https://github.com/salesforce/ja3 + abuse.ch
        private static readonly Dictionary<string, string> KnownMalicious =
            new(StringComparer.OrdinalIgnoreCase)
        {
            // Vain lähteestä tarkistetut sormenjäljet (abuse.ch SSLBL). Aiemman listan muita
            // arvoja ei löytynyt lähteestä. Lisää omia tiedostoon ja3_blacklist.csv
            // (muoto: md5,...,selite — SSLBL:n oma CSV käy sellaisenaan).
            ["51c64c77e60f3980eea90869b68c58a8"] = "Dridex (SSLBL)",
        };

        static JA3Fingerprinter() => LoadExternal("ja3_blacklist.csv");

        internal static void LoadExternal(string path)
        {
            try
            {
                if (!System.IO.File.Exists(path)) return;
                foreach (var line in System.IO.File.ReadAllLines(path))
                {
                    if (line.StartsWith("#")) continue;
                    var p = line.Split(',');
                    if (p.Length >= 2 && p[0].Trim().Length == 32)
                        KnownMalicious[p[0].Trim()] = p[^1].Trim();
                }
                AppLogger.Log($"[JA3] {KnownMalicious.Count} sormenjälkeä käytössä");
            }
            catch (Exception ex) { AppLogger.Log($"[JA3] {path}: {ex.Message}"); }
        }

        // Grease-arvot jotka ohitetaan
        private static readonly HashSet<ushort> GreaseValues = new()
        {
            0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A,
            0x6A6A, 0x7A7A, 0x8A8A, 0x9A9A, 0xAAAA, 0xBABA,
            0xCACA, 0xDADA, 0xEAEA, 0xFAFA
        };

        // Cache: srcMac|serverName → viimeisin JA3
        private readonly ConcurrentDictionary<string, JA3Result> _cache =
            new(StringComparer.OrdinalIgnoreCase);

        private readonly ConcurrentDictionary<string, DateTime> _lastAlert =
            new(StringComparer.OrdinalIgnoreCase);

        /// <summary>Laukaistaan kun tunnettu haitallinen JA3 havaitaan.</summary>
        public event Action<JA3Result> MaliciousJA3Detected;

        /// <summary>
        /// Staattinen haku tunnetuille haitallisille JA3-hasheille.
        /// Käytetään kun hash on jo laskettu sensorilla ja tarvitaan vain tarkistus.
        /// </summary>
        public static bool IsKnownMalicious(string ja3Hash, out string label)
        {
            label = null;
            if (string.IsNullOrEmpty(ja3Hash)) return false;
            return KnownMalicious.TryGetValue(ja3Hash, out label);
        }

        // ── Julkinen API ──────────────────────────────────────────

        /// <summary>
        /// Yrittää parsia JA3-sormenjäljen TCP-hyötykuormasta.
        /// Palauttaa null jos data ei ole TLS ClientHello tai parsinta epäonnistuu.
        /// </summary>
        public JA3Result TryExtractJA3(byte[] tcpPayload, string srcMac,
                                        int offset = 0)
        {
            if (tcpPayload == null || tcpPayload.Length - offset < 43) return null;

            try
            {
                // TLS Record: ContentType=22 (Handshake), Version, Length
                if (tcpPayload[offset] != 0x16) return null; // ei Handshake

                // Handshake: HandshakeType=1 (ClientHello)
                int hsOff = offset + 5;
                if (hsOff >= tcpPayload.Length || tcpPayload[hsOff] != 0x01) return null;

                return ParseClientHello(tcpPayload, hsOff + 4, srcMac);
            }
            catch { return null; }
        }

        // ── ClientHello -parsinta ─────────────────────────────────

        private JA3Result ParseClientHello(byte[] data, int off, string srcMac)
        {
            if (off + 35 > data.Length) return null;

            // ClientHello version
            ushort version = ReadUInt16(data, off); off += 2;

            // Random (32 bytes)
            off += 32;

            // Session ID
            if (off >= data.Length) return null;
            int sidLen = data[off++];
            off += sidLen;
            if (off + 2 > data.Length) return null;  // tarvitaan 2 tavua cipher suite -pituudelle

            // Cipher Suites
            int csLen = ReadUInt16(data, off); off += 2;
            var ciphers = new List<ushort>();
            for (int i = 0; i < csLen / 2 && off + 2 <= data.Length; i++, off += 2)
            {
                ushort cs = ReadUInt16(data, off);
                if (!GreaseValues.Contains(cs)) ciphers.Add(cs);
            }

            // Compression Methods
            if (off >= data.Length) return null;
            int cmLen = data[off++];
            off += cmLen;

            // Extensions — muuttujat alustetaan ennen goto-haaraa (CS0165)
            var extensions   = new List<ushort>();
            var curves        = new List<ushort>();
            var pointFormats  = new List<byte>();
            string sni        = null;

            if (off + 2 > data.Length) goto Build;

            int extTotal = ReadUInt16(data, off); off += 2;
            int extEnd   = Math.Min(off + extTotal, data.Length);

            while (off + 4 <= extEnd)
            {
                ushort extType = ReadUInt16(data, off); off += 2;
                int    extLen  = ReadUInt16(data, off); off += 2;
                int    extDataEnd = Math.Min(off + extLen, extEnd);

                if (!GreaseValues.Contains(extType))
                    extensions.Add(extType);

                switch (extType)
                {
                    case 0x0000: // SNI
                        if (off + 5 <= extDataEnd)
                        {
                            int listLen = ReadUInt16(data, off);
                            if (data[off + 2] == 0) // host_name
                            {
                                int nameLen = ReadUInt16(data, off + 3);
                                if (off + 5 + nameLen <= extDataEnd)
                                    sni = Encoding.UTF8.GetString(data, off + 5, nameLen);
                            }
                        }
                        break;
                    case 0x000A: // Supported Groups (Elliptic Curves)
                        if (off + 2 <= extDataEnd)
                        {
                            int grpLen = ReadUInt16(data, off);
                            for (int i = off + 2; i + 2 <= Math.Min(off + 2 + grpLen, extDataEnd); i += 2)
                            {
                                ushort grp = ReadUInt16(data, i);
                                if (!GreaseValues.Contains(grp)) curves.Add(grp);
                            }
                        }
                        break;
                    case 0x000B: // EC Point Formats
                        if (off < extDataEnd)
                        {
                            int pfLen = data[off];
                            for (int i = 1; i <= pfLen && off + i < extDataEnd; i++)
                                pointFormats.Add(data[off + i]);
                        }
                        break;
                }

                off = extDataEnd;
            }

        Build:
            // JA3-string: version,ciphers-joined,extensions-joined,curves-joined,pointformats-joined
            string ja3str = string.Join(",", new[]
            {
                version.ToString(),
                string.Join("-", ciphers),
                string.Join("-", extensions),
                string.Join("-", curves),
                string.Join("-", pointFormats)
            });

            string hash = ComputeMd5(ja3str);

            var result = new JA3Result
            {
                JA3Hash     = hash,
                JA3String   = ja3str,
                TlsVersion  = version,
                ServerName  = sni,
                SourceMac   = srcMac,
            };

            if (KnownMalicious.TryGetValue(hash, out string label))
            {
                result.ThreatLabel    = label;
                result.IsKnownMalware = true;
            }

            // Cache
            string cacheKey = $"{srcMac}|{sni ?? hash}";
            _cache[cacheKey] = result;

            // Hälytä jos tunnettu haittaohjelma
            if (result.IsKnownMalware)
            {
                if (!_lastAlert.TryGetValue(cacheKey, out var last) ||
                    (DateTime.Now - last).TotalMinutes > 30)
                {
                    _lastAlert[cacheKey] = DateTime.Now;
                    AppLogger.Log($"[JA3] Tunnettu haittaohjelma: {label} " +
                                  $"(JA3={hash}) {srcMac}→{sni ?? "?"}");
                    MaliciousJA3Detected?.Invoke(result);
                }
            }

            return result;
        }

        // ── Apufunktiot ───────────────────────────────────────────

        private static ushort ReadUInt16(byte[] data, int off)
            => (ushort)((data[off] << 8) | data[off + 1]);

        private static string ComputeMd5(string input)
        {
            using var md5   = MD5.Create();
            byte[]    bytes = md5.ComputeHash(Encoding.ASCII.GetBytes(input));
            return BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
        }

        /// <summary>Siivoa vanha cache — poista yli maxAge vanhat merkinnät.</summary>
        public void Prune(TimeSpan? maxAge = null)
        {
            var cutoff = DateTime.Now - (maxAge ?? TimeSpan.FromHours(1));
            foreach (var kv in _cache)
                if (kv.Value.Time < cutoff) _cache.TryRemove(kv.Key, out _);
            foreach (var kv in _lastAlert)
                if (kv.Value < cutoff) _lastAlert.TryRemove(kv.Key, out _);
        }

                public List<JA3Result> GetRecentResults(int max = 50)
        {
            return _cache.Values
                .OrderByDescending(r => r.Time)
                .Take(max).ToList();
        }

        public List<JA3Result> GetMaliciousResults()
            => _cache.Values.Where(r => r.IsKnownMalware)
                            .OrderByDescending(r => r.Time).ToList();

        public int CacheSize => _cache.Count;
    }
}
