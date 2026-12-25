#nullable disable
using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using WifiAnalyzerPro;
using Xunit;

namespace WifiAnalyzerPro.Tests
{
    /// <summary>Windowsissa testataan oikealla DPAPI:lla, muualla korvikkeella.</summary>
    public class SecretProtectorTests : IDisposable
    {
        private readonly string _path = Path.Combine(Directory.CreateTempSubdirectory().FullName, "wifi_config.json");
        private readonly Func<byte[], SecretScope, byte[]> _encrypt = SecretProtector.Encrypt;
        private readonly Func<byte[], byte[]> _decrypt = SecretProtector.Decrypt;

        public SecretProtectorTests()
        {
            if (OperatingSystem.IsWindows()) return;
            SecretProtector.Encrypt = (d, _) => d.Select(b => (byte)(b ^ 0x5A)).ToArray();
            SecretProtector.Decrypt = d => d.Select(b => (byte)(b ^ 0x5A)).ToArray();
        }

        public void Dispose()
        {
            SecretProtector.Encrypt = _encrypt;
            SecretProtector.Decrypt = _decrypt;
            Directory.Delete(Path.GetDirectoryName(_path), recursive: true);
        }

        [Fact]
        public void PlainKeys_AreEncryptedInPlace_AndRestOfFileIsUntouched()
        {
            File.WriteAllText(_path,
                "{\n  // oma kommentti\n  \"OtxApiKey\":   \"avain-äö+1\",\n  \"RssiAlertThreshold\": -71,\n" +
                "  \"smtppassword\": \"s\\\"ala\",\n  \"SmtpHost\": \"mail.example\",\n}", new UTF8Encoding(true));

            Assert.True(WifiConfigLoader.TryLoad(_path, out var cfg, out _));
            Assert.Equal("avain-äö+1", cfg.OtxApiKey);
            Assert.Equal("s\"ala", cfg.SmtpPassword);

            string saved = File.ReadAllText(_path);
            Assert.DoesNotContain("avain", saved);
            Assert.DoesNotContain("ala\"", saved);
            Assert.Contains("  // oma kommentti\n  \"OtxApiKey\":   \"dpapi:", saved);
            Assert.Contains("\"SmtpHost\": \"mail.example\",\n}", saved);

            // Toinen lataus antaa samat arvot eikä muuta tiedostoa
            Assert.True(WifiConfigLoader.TryLoad(_path, out var again, out _));
            Assert.Equal("avain-äö+1", again.OtxApiKey);
            Assert.Equal(saved, File.ReadAllText(_path));
        }

        [Fact]
        public void Save_NeverWritesPlainSecrets()
        {
            var cfg = new WifiConfig { SmtpHost = "mail.example" };
            foreach (string name in SecretProtector.SecretNames)
                SecretProtector.Property(name).SetValue(cfg, "salaisuus-" + name);
            WifiConfigLoader.Save(cfg, _path);

            string saved = File.ReadAllText(_path);
            Assert.DoesNotContain("salaisuus-", saved);
            Assert.Contains("mail.example", saved);
            Assert.True(WifiConfigLoader.TryLoad(_path, out var loaded, out _));
            foreach (string name in SecretProtector.SecretNames)
                Assert.Equal("salaisuus-" + name, (string)SecretProtector.Property(name).GetValue(loaded));
        }

        [Fact]
        public void UnreadableSecret_IsReportedAndSurvivesSaving()
        {
            string foreign = "dpapi:" + Convert.ToBase64String(new byte[64]);
            File.WriteAllText(_path, "{ \"OtxApiKey\": \"" + foreign + "\" }");
            if (!OperatingSystem.IsWindows()) SecretProtector.Decrypt = _ => throw new CryptographicException();

            Assert.True(WifiConfigLoader.TryLoad(_path, out var cfg, out _));
            Assert.Equal("", cfg.OtxApiKey);
            Assert.True(cfg.UnreadableSecrets.ContainsKey("OtxApiKey"));

            WifiConfigLoader.Save(cfg, _path);
            Assert.Contains(foreign, File.ReadAllText(_path));

            cfg.OtxApiKey = "uusi";
            WifiConfigLoader.Save(cfg, _path);
            Assert.DoesNotContain(foreign, File.ReadAllText(_path));
        }

        /// <summary>Uusi salainen asetus ei saa jäädä vahingossa salaamatta.</summary>
        [Fact]
        public void EverySecretLookingSettingIsProtected()
        {
            var suspicious = typeof(WifiConfig).GetProperties()
                .Where(p => p.PropertyType == typeof(string))
                .Select(p => p.Name)
                .Where(n => new[] { "ApiKey", "Password", "Secret", "Token", "WebhookUrl", "OPNsenseKey" }
                    .Any(n.Contains));
            Assert.Empty(suspicious.Except(SecretProtector.SecretNames));
        }
    }
}
