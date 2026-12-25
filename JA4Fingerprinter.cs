using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace WifiAnalyzerPro
{
    // ── Datatyyppi ─────────────────────────────────────────────────

    public class JA4Result
    {
        public string   JA4          { get; set; }  // täysi ja4_a_ja4_b_ja4_c
        public string   JA4_A        { get; set; }  // esim. "t13d1516h2"
        public string   JA4_B        { get; set; }  // cipher-hash (12 hex)
        public string   JA4_C        { get; set; }  // ext+sigalg-hash (12 hex)
        public string   ServerName   { get; set; }
        public string   SourceMac    { get; set; }
        public string   ThreatLabel  { get; set; }
        public bool     IsKnownMalware { get; set; }
        public DateTime Time         { get; set; } = DateTime.Now;
    }

    /// <summary>
    /// JA4 TLS-asiakassormenjälki (FoxIO, 2023) — JA3:n seuraaja.
    ///
    /// Muoto: ja4_a _ ja4_b _ ja4_c
    ///
    ///   ja4_a (protokolla + metadata):
    ///     [q|t]         QUIC (q) tai TCP (t)
    ///     [version]     "13"=TLS1.3, "12"=TLS1.2, "11", "10", "s3"=SSL3
    ///     [d|i]         SNI läsnä (d=domain) tai ei (i)
    ///     [NN]          cipher suite -määrä (2 numeroa, GREASE pois, max 99)
    ///     [NN]          extension-määrä (2 numeroa, GREASE pois, max 99)
    ///     [cc]          ALPN ensimmäisen arvon 1. ja viimeinen merkki, tai "00"
    ///
    ///   ja4_b: SHA256(lajitellut cipherit hex, pilkuilla)[:12]
    ///   ja4_c: SHA256(lajitellut extensionit _ signature_algorithms)[:12]
    ///
    /// Edut JA3:een verrattuna:
    ///   • TLS 1.3 -ystävällinen (JA3 sekoittuu koska cipherit satunnaistetaan)
    ///   • Ihmisluettava a-osa (protokolla, versio, ALPN näkyvät suoraan)
    ///   • Kestävämpi GREASE-satunnaistusta vastaan (lajittelu)
    ///   • Erottaa QUIC:n ja TCP:n
    ///
    /// Ero JA3:een: cipherit ja extensionit LAJITELLAAN ennen hashausta,
    /// joten selainten GREASE-arvojen satunnainen järjestys ei muuta hashia.
    /// </summary>
    public sealed class JA4Fingerprinter
    {
        // Tunnettuja haitallisia JA4-sormenjälkiä
        // Lähde: https://github.com/FoxIO-LLC/ja4 + threat feeds
        private static readonly Dictionary<string, string> KnownMalicious =
            new(StringComparer.OrdinalIgnoreCase)
        {
            // Lähde: FoxIO JA4+ README. Aiempi lista merkitsi haitallisiksi Chromiumin
            // (t13d1516h2_8daaf6152771_02713d6af862) ja Windowsin WinINETin
            // (t12d190800_d83cc789557e_7af1ed941c26) tavalliset sormenjäljet.
            ["t13d201100_2b729b4bf6f3_9e7b989ebec8"] = "IcedID (FoxIO)",
            // Sliverin sormenjälki (t13d190900_9dc949149365_97f8aa674fd9) on sama kuin tavallisilla
            // Go-ohjelmilla, joten se ei yksin kelpaa hälytykseen.
        };

        private static readonly HashSet<ushort> GreaseValues = new()
        {
            0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A,
            0x6A6A, 0x7A7A, 0x8A8A, 0x9A9A, 0xAAAA, 0xBABA,
            0xCACA, 0xDADA, 0xEAEA, 0xFAFA
        };

        private readonly ConcurrentDictionary<string, JA4Result> _cache =
            new(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, DateTime> _lastAlert =
            new(StringComparer.OrdinalIgnoreCase);

        public event Action<JA4Result> MaliciousJA4Detected;

        /// <summary>
        /// Staattinen haku tunnetuille haitallisille JA4-sormenjäljille.
        /// Käytetään kun JA4 on jo laskettu (esim. sensorilla) ja tarvitaan vain tarkistus.
        /// </summary>
        public static bool IsKnownMalicious(string ja4, out string label)
        {
            label = null;
            if (string.IsNullOrEmpty(ja4)) return false;
            return KnownMalicious.TryGetValue(ja4, out label);
        }

        // ── Julkinen API ──────────────────────────────────────────

        /// <summary>
        /// Laskee JA4-sormenjäljen TCP-hyötykuormasta (TLS ClientHello).
        /// Palauttaa null jos data ei ole ClientHello.
        /// </summary>
        public JA4Result TryComputeJA4(byte[] payload, string srcMac, int offset = 0)
        {
            if (payload == null || payload.Length - offset < 43) return null;
            try
            {
                if (payload[offset] != 0x16) return null;       // TLS Handshake
                int hsOff = offset + 5;
                if (hsOff >= payload.Length || payload[hsOff] != 0x01) return null; // ClientHello
                return Parse(payload, hsOff + 4, srcMac);
            }
            catch { return null; }
        }

        // ── ClientHello-parsinta ──────────────────────────────────

        private JA4Result Parse(byte[] data, int off, string srcMac)
        {
            if (off + 35 > data.Length) return null;

            ushort legacyVersion = ReadU16(data, off); off += 2;
            off += 32; // Random

            int sidLen = data[off++]; off += sidLen;
            if (off + 2 > data.Length) return null;

            // Cipher suites
            int csLen = ReadU16(data, off); off += 2;
            var ciphers = new List<ushort>();
            for (int i = 0; i < csLen / 2 && off + 2 <= data.Length; i++, off += 2)
            {
                ushort cs = ReadU16(data, off);
                if (!GreaseValues.Contains(cs)) ciphers.Add(cs);
            }

            int cmLen = data.Length > off ? data[off++] : 0; off += cmLen; // Compression

            // Extensions
            var extensions   = new List<ushort>();
            var sigAlgs      = new List<ushort>();
            ushort highestVer = legacyVersion;
            bool   hasSni     = false;
            string alpnFirst  = null;

            if (off + 2 <= data.Length)
            {
                int extTotal = ReadU16(data, off); off += 2;
                int extEnd   = Math.Min(off + extTotal, data.Length);

                while (off + 4 <= extEnd)
                {
                    ushort extType = ReadU16(data, off); off += 2;
                    int    extLen  = ReadU16(data, off); off += 2;
                    int    dataEnd = Math.Min(off + extLen, extEnd);

                    if (!GreaseValues.Contains(extType))
                        extensions.Add(extType);

                    switch (extType)
                    {
                        case 0x0000: // SNI
                            hasSni = true;
                            break;
                        case 0x002B: // supported_versions
                            highestVer = ParseSupportedVersions(data, off, dataEnd, legacyVersion);
                            break;
                        case 0x000D: // signature_algorithms
                            ParseSigAlgs(data, off, dataEnd, sigAlgs);
                            break;
                        case 0x0010: // ALPN
                            alpnFirst = ParseFirstAlpn(data, off, dataEnd);
                            break;
                    }
                    off = dataEnd;
                }
            }

            return Build(srcMac, highestVer, hasSni, ciphers, extensions, sigAlgs, alpnFirst);
        }

        // ── JA4-string rakentaminen ───────────────────────────────

        private JA4Result Build(
            string srcMac, ushort version, bool hasSni,
            List<ushort> ciphers, List<ushort> extensions,
            List<ushort> sigAlgs, string alpn)
        {
            // ── ja4_a ──
            string proto   = "t"; // TCP (QUIC vaatisi UDP-parsinnan)
            string verStr  = version switch
            {
                0x0304 => "13", 0x0303 => "12", 0x0302 => "11",
                0x0301 => "10", 0x0300 => "s3", _ => "00"
            };
            string sniFlag = hasSni ? "d" : "i";
            string ccount  = Math.Min(ciphers.Count, 99).ToString("D2");
            string ecount  = Math.Min(extensions.Count, 99).ToString("D2");
            string alpnCode = FormatAlpn(alpn);

            string ja4a = $"{proto}{verStr}{sniFlag}{ccount}{ecount}{alpnCode}";

            // ── ja4_b: lajitellut cipherit ──
            var sortedCiphers = ciphers.OrderBy(c => c)
                .Select(c => c.ToString("x4"));
            string ja4b = Sha256Hex(string.Join(",", sortedCiphers))[..12];

            // ── ja4_c: lajitellut extensionit (paitsi SNI+ALPN) _ sigalgs ──
            var filteredExts = extensions
                .Where(e => e != 0x0000 && e != 0x0010) // pois SNI ja ALPN
                .OrderBy(e => e)
                .Select(e => e.ToString("x4"));
            string extStr    = string.Join(",", filteredExts);
            string sigStr    = string.Join(",", sigAlgs.Select(s => s.ToString("x4")));
            string ja4c      = Sha256Hex($"{extStr}_{sigStr}")[..12];

            string ja4 = $"{ja4a}_{ja4b}_{ja4c}";

            var result = new JA4Result
            {
                JA4        = ja4,
                JA4_A      = ja4a,
                JA4_B      = ja4b,
                JA4_C      = ja4c,
                SourceMac  = srcMac,
            };

            if (KnownMalicious.TryGetValue(ja4, out string label))
            {
                result.ThreatLabel    = label;
                result.IsKnownMalware = true;
            }

            string cacheKey = $"{srcMac}|{ja4}";
            _cache[cacheKey] = result;

            if (result.IsKnownMalware)
            {
                if (!_lastAlert.TryGetValue(cacheKey, out var last) ||
                    (DateTime.Now - last).TotalMinutes > 30)
                {
                    _lastAlert[cacheKey] = DateTime.Now;
                    AppLogger.Log($"[JA4] Tunnettu haittaohjelma: {label} (JA4={ja4}) {srcMac}");
                    MaliciousJA4Detected?.Invoke(result);
                }
            }

            return result;
        }

        // ── Apufunktiot ───────────────────────────────────────────

        private static ushort ParseSupportedVersions(byte[] data, int off, int end, ushort fallback)
        {
            // Rakenne: list_len(1) + versions(2 each)
            if (off >= end) return fallback;
            int listLen = data[off];
            ushort highest = 0;
            for (int i = off + 1; i + 2 <= Math.Min(off + 1 + listLen, end); i += 2)
            {
                ushort v = ReadU16(data, i);
                if (GreaseValues.Contains(v)) continue;
                if (v > highest && v <= 0x0304) highest = v;
            }
            return highest != 0 ? highest : fallback;
        }

        private static void ParseSigAlgs(byte[] data, int off, int end, List<ushort> sigAlgs)
        {
            // Rakenne: list_len(2) + algorithms(2 each)
            if (off + 2 > end) return;
            int listLen = ReadU16(data, off);
            for (int i = off + 2; i + 2 <= Math.Min(off + 2 + listLen, end); i += 2)
            {
                ushort sa = ReadU16(data, i);
                if (!GreaseValues.Contains(sa)) sigAlgs.Add(sa);
            }
        }

        private static string ParseFirstAlpn(byte[] data, int off, int end)
        {
            // Rakenne: list_len(2) + [str_len(1) + string]...
            if (off + 3 > end) return null;
            int firstLen = data[off + 2];
            if (off + 3 + firstLen > end) return null;
            return Encoding.ASCII.GetString(data, off + 3, firstLen);
        }

        private static string FormatAlpn(string alpn)
        {
            if (string.IsNullOrEmpty(alpn)) return "00";
            char first = alpn[0];
            char last  = alpn[^1];
            if (char.IsAsciiLetterOrDigit(first) && char.IsAsciiLetterOrDigit(last))
                return $"{first}{last}";
            // Määrittelyn mukaan muuten käytetään heksaesityksen ensimmäistä ja viimeistä merkkiä.
            string hex = Convert.ToHexString(Encoding.ASCII.GetBytes(alpn)).ToLowerInvariant();
            return $"{hex[0]}{hex[^1]}";
        }

        private static ushort ReadU16(byte[] data, int off)
            => (ushort)((data[off] << 8) | data[off + 1]);

        private static string Sha256Hex(string input)
        {
            using var sha = SHA256.Create();
            byte[] hash = sha.ComputeHash(Encoding.ASCII.GetBytes(input));
            var sb = new StringBuilder(hash.Length * 2);
            foreach (byte b in hash) sb.Append(b.ToString("x2"));
            return sb.ToString();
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

                public List<JA4Result> GetRecentResults(int max = 50)
            => _cache.Values.OrderByDescending(r => r.Time).Take(max).ToList();

        public List<JA4Result> GetMaliciousResults()
            => _cache.Values.Where(r => r.IsKnownMalware)
                            .OrderByDescending(r => r.Time).ToList();

        public int CacheSize => _cache.Count;
    }
}
