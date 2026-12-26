using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace WifiAnalyzerPro
{
    /// <summary>
    /// Salaa asetustiedoston salaisuudet Windowsin DPAPI:lla. Tiedostossa arvo on muodossa
    /// "dpapi:BASE64", ja sen voi purkaa vain sama Windows-käyttäjä samalla koneella
    /// (tai kuka tahansa saman koneen käyttäjä, jos SecretScope on LocalMachine).
    /// </summary>
    public static class SecretProtector
    {
        public const string Prefix = "dpapi:";

        /// <summary>Asetukset, jotka salataan. Webhook-osoite on salaisuus: sen tunteva voi lähettää viestejä.</summary>
        public static readonly IReadOnlyList<string> SecretNames = new[]
        {
            nameof(WifiConfig.AlertWebhookUrl), nameof(WifiConfig.DiscordWebhookUrl),
            nameof(WifiConfig.SlackWebhookUrl), nameof(WifiConfig.UnifiPassword),
            nameof(WifiConfig.PfSenseApiKey),   nameof(WifiConfig.PfSensePassword),
            nameof(WifiConfig.OPNsenseKey),     nameof(WifiConfig.OPNsenseSecret),
            nameof(WifiConfig.OtxApiKey),       nameof(WifiConfig.AbuseIpDbApiKey),
            nameof(WifiConfig.IpInfoApiKey),    nameof(WifiConfig.VirusTotalApiKey),
            nameof(WifiConfig.SmtpPassword),    nameof(WifiConfig.DashboardToken)
        };

        private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("WifiAnalyzerPro.config.v1");

        // Vaihdettavissa testejä varten: DPAPI toimii vain Windowsissa
        internal static Func<byte[], SecretScope, byte[]> Encrypt = (data, scope) =>
            ProtectedData.Protect(data, Entropy, scope == SecretScope.LocalMachine
                ? DataProtectionScope.LocalMachine : DataProtectionScope.CurrentUser);
        internal static Func<byte[], byte[]> Decrypt = data =>
            ProtectedData.Unprotect(data, Entropy, DataProtectionScope.CurrentUser);

        /// <summary>
        /// Palvelussa avaimet salataan aina koneelle: palvelun omalle tilille salattuja kukaan muu ei saisi auki.
        /// Tiedoston käyttöoikeudet estävät muita käyttäjiä lukemasta niitä.
        /// </summary>
        public static bool RunningAsService { get; set; }

        public static bool IsProtected(string value)
            => value != null && value.StartsWith(Prefix, StringComparison.Ordinal);

        public static string Protect(string plain, SecretScope scope)
            => string.IsNullOrEmpty(plain) || IsProtected(plain)
                ? plain
                : Prefix + Convert.ToBase64String(Encrypt(Encoding.UTF8.GetBytes(plain),
                    RunningAsService ? SecretScope.LocalMachine : scope));

        public static string Unprotect(string value)
            => IsProtected(value)
                ? Encoding.UTF8.GetString(Decrypt(Convert.FromBase64String(value.Substring(Prefix.Length))))
                : value;

        internal static PropertyInfo Property(string name) => typeof(WifiConfig).GetProperty(name);

        /// <summary>
        /// Purkaa salaisuudet muistiin. Arvo, jota ei voi purkaa (esim. toinen käyttäjätili),
        /// tyhjennetään ja sen salattu muoto säilytetään, jotta tallennus ei hävitä sitä.
        /// </summary>
        public static void UnprotectAll(WifiConfig cfg)
        {
            foreach (string name in SecretNames)
            {
                var prop  = Property(name);
                var value = (string)prop.GetValue(cfg);
                if (!IsProtected(value)) continue;
                try { prop.SetValue(cfg, Unprotect(value)); }
                catch (Exception ex) when (ex is CryptographicException or FormatException or PlatformNotSupportedException)
                {
                    prop.SetValue(cfg, "");
                    cfg.UnreadableSecrets[name] = value;
                }
            }
        }

        /// <summary>
        /// Salaa tiedoston selväkieliset salaisuudet paikallaan. Vain kyseiset arvot muuttuvat,
        /// joten kommentit, järjestys ja muotoilu säilyvät.
        /// </summary>
        /// <returns>Salattujen arvojen nimet.</returns>
        public static List<string> ProtectFile(string path, SecretScope scope)
        {
            byte[] raw  = File.ReadAllBytes(path);
            int    bom  = raw.AsSpan().StartsWith(Encoding.UTF8.Preamble) ? 3 : 0;
            byte[] json = raw.AsSpan(bom).ToArray();

            var edits = new List<(int Start, int End, string Name, string Plain)>();
            var reader = new Utf8JsonReader(json, new JsonReaderOptions
            {
                AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip
            });
            string current = null;
            while (reader.Read())
            {
                if (reader.CurrentDepth != 1) { current = null; continue; }
                if (reader.TokenType == JsonTokenType.PropertyName)
                {
                    string found = reader.GetString();
                    current = SecretNames.FirstOrDefault(n =>
                        string.Equals(n, found, StringComparison.OrdinalIgnoreCase));
                    continue;
                }
                if (current != null && reader.TokenType == JsonTokenType.String)
                {
                    string plain = reader.GetString();
                    if (!string.IsNullOrEmpty(plain) && !IsProtected(plain))
                        edits.Add(((int)reader.TokenStartIndex, (int)reader.BytesConsumed, current, plain));
                }
                current = null;
            }
            if (edits.Count == 0) return new List<string>();

            using var output = new MemoryStream();
            output.Write(raw, 0, bom);
            int pos = 0;
            foreach (var e in edits)
            {
                output.Write(json, pos, e.Start - pos);
                string encoded = JsonSerializer.Serialize(Protect(e.Plain, scope),
                    new JsonSerializerOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
                output.Write(Encoding.UTF8.GetBytes(encoded));
                pos = e.End;
            }
            output.Write(json, pos, json.Length - pos);

            // Väliaikaistiedosto: keskeytynyt kirjoitus ei riko asetuksia
            Replace(path, output.ToArray());
            return edits.Select(e => e.Name).ToList();
        }

        /// <summary>
        /// Asettaa yhden ylätason merkkijonoarvon paikallaan, salattuna. Muu tiedosto säilyy ennallaan.
        /// </summary>
        public static void SetInFile(string path, string name, string plain, SecretScope scope)
        {
            byte[] raw  = File.ReadAllBytes(path);
            int    bom  = raw.AsSpan().StartsWith(Encoding.UTF8.Preamble) ? 3 : 0;
            byte[] json = raw.AsSpan(bom).ToArray();
            string value = JsonSerializer.Serialize(Protect(plain, scope),
                new JsonSerializerOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping });

            var reader = new Utf8JsonReader(json, new JsonReaderOptions
            {
                AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip
            });
            int start = -1, end = -1, insertAt = -1;
            while (reader.Read())
            {
                if (insertAt < 0 && reader.TokenType == JsonTokenType.StartObject) insertAt = (int)reader.BytesConsumed;
                if (reader.CurrentDepth != 1 || reader.TokenType != JsonTokenType.PropertyName ||
                    !string.Equals(reader.GetString(), name, StringComparison.OrdinalIgnoreCase)) continue;
                reader.Read();
                start = (int)reader.TokenStartIndex;   // viimeinen samanniminen arvo on voimassa
                reader.Skip();
                end = (int)reader.BytesConsumed;
            }
            if (insertAt < 0) throw new JsonException("Tiedostossa ei ole JSON-objektia.");
            if (start < 0)
            {
                start = end = insertAt;
                value = $"\n  {JsonSerializer.Serialize(name)}: {value},";
            }

            using var output = new MemoryStream();
            output.Write(raw, 0, bom + start);
            output.Write(Encoding.UTF8.GetBytes(value));
            output.Write(json, end, json.Length - end);
            Replace(path, output.ToArray());
        }

        private static void Replace(string path, byte[] content)
        {
            string tmp = path + ".tmp";
            File.WriteAllBytes(tmp, content);
            PrivateFile.Restrict(tmp, path);
            File.Move(tmp, path, overwrite: true);
        }
    }

    public enum SecretScope
    {
        /// <summary>Vain nykyinen Windows-käyttäjä voi purkaa salaisuudet (oletus).</summary>
        CurrentUser,
        /// <summary>Kaikki tämän koneen käyttäjät voivat purkaa ne. Tarvitaan, kun ohjelma ajetaan palveluna.</summary>
        LocalMachine
    }
}
