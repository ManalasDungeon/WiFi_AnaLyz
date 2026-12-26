#nullable disable
using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Resources;
using System.Text.RegularExpressions;
using WifiAnalyzerPro;
using Xunit;

namespace WifiAnalyzerPro.Tests
{
    /// <summary>Kieli on koko ohjelman yhteinen, joten näitä testejä ei ajeta muiden rinnalla.</summary>
    [CollectionDefinition("Kieli", DisableParallelization = true)]
    public class LanguageCollection { }

    [Collection("Kieli")]
    public class LocalizationTests : IDisposable
    {
        public void Dispose() => L.SetLanguage(L.Default);

        private static Dictionary<string, string> Texts(string language)
        {
            var rm = new ResourceManager("WifiAnalyzerPro.Resources.Strings", typeof(L).Assembly);
            // tryParents: false, jotta puuttuva käännös ei piiloudu oletuskielen taakse
            var culture = language == L.Default ? CultureInfo.InvariantCulture : CultureInfo.GetCultureInfo(language);
            return rm.GetResourceSet(culture, true, false).Cast<DictionaryEntry>()
                     .ToDictionary(e => (string)e.Key, e => (string)e.Value);
        }

        private static string Page()
            => ReportExporter.BuildLivePage(new DashboardData()) + ReportExporter.GetDashboardJsPublic();

        [Fact]
        public void EveryLanguage_HasSameKeysAndPlaceholders()
        {
            var fi = Texts("fi");
            Assert.True(fi.Count > 300);
            foreach (string lang in L.Supported.Where(l => l != L.Default))
            {
                var other = Texts(lang);
                Assert.Equal("", string.Join(", ", fi.Keys.Except(other.Keys).Concat(other.Keys.Except(fi.Keys))));
                Assert.Equal("", string.Join(", ", fi.Keys.Where(k => Placeholders(fi[k]) != Placeholders(other[k]))));
                Assert.Equal("", string.Join(", ", other.Where(t => string.IsNullOrWhiteSpace(t.Value)).Select(t => t.Key)));
            }
        }

        private static string Placeholders(string text)
            => string.Join("", Regex.Matches(text, @"\{\d+(:[^}]*)?\}").Select(m => m.Value).OrderBy(v => v, StringComparer.Ordinal));

        [Theory]
        [InlineData("fi")]
        [InlineData("en")]
        public void Page_HasNoUnfilledTexts(string lang)
        {
            L.SetLanguage(lang);
            string page = Page();
            Assert.DoesNotContain("{{", page);
            Assert.Contains($"<html lang='{lang}'>", page);

            // Avain, jota ei ole, tulostuisi sivulle sellaisenaan
            var keys = Texts("fi").Keys.ToHashSet();
            string source = System.IO.File.ReadAllText(SourcePath);
            source = source[source.IndexOf("string BuildHtml(")..source.IndexOf("void WriteRecommendationIfNeeded(")]
                + System.IO.File.ReadAllText(System.IO.Path.Combine(System.IO.Path.GetDirectoryName(SourcePath), "Dashboard", "dashboard.js"));
            var used = Regex.Matches(source, @"\{\{(?:\{\{)?(\w+)\}\}").Select(m => m.Groups[1].Value);
            Assert.Equal("", string.Join(", ", used.Where(k => !keys.Contains(k)).Distinct()));
        }

        private static string SourcePath => System.IO.Path.Combine(
            System.IO.Path.GetDirectoryName(ThisFile()), "..", "ReportExporter.cs");
        private static string ThisFile([System.Runtime.CompilerServices.CallerFilePath] string path = "") => path;

        [Fact]
        public void EnglishPage_HasNoFinnish()
        {
            L.SetLanguage("en");
            string page = Regex.Replace(Page(), @"(?m)(^|\s)//.*$|/\*.*?\*/", ""); // kommentit saavat olla suomeksi
            var found = Regex.Matches(page, @"[^\s'""<>]*(?:[äöÄÖ]|&[aoAO]uml;|&#2(?:28|46|14|96);|\\u00(?:e4|f6|c4|d6))[^\s'""<>]*").Select(m => m.Value);
            Assert.Equal("", string.Join(", ", found.Distinct().Take(10)));
        }

        [Fact]
        public void EnglishTexts_HaveNoFinnishLetters()
            => Assert.Equal("", string.Join(", ", Texts("en").Where(t => Regex.IsMatch(t.Value, "[äöÄÖ]")).Select(t => t.Key)));

        [Theory]
        [InlineData("en", "en")]
        [InlineData("EN", "en")]
        [InlineData("sv", "fi")]
        [InlineData("", "fi")]
        [InlineData(null, "fi")]
        public void UnknownLanguage_FallsBackToFinnish(string given, string expected)
        {
            L.SetLanguage(given);
            Assert.Equal(expected, L.Language);
        }

        [Fact]
        public void Texts_AreEscapedForTheirContext()
        {
            Assert.Equal("ei_ole", L.T("ei_ole"));
            Assert.Equal("", string.Join(", ", L.Supported.SelectMany(l => Texts(l).Keys.Where(k =>
            {
                L.SetLanguage(l);
                return Regex.IsMatch(L.FillJs("{{" + k + "}}"), @"(?<!\\)['""]");
            }))));
        }

        // ── Kieli ei saa muuttaa sitä, mitä ohjelma tekee ──────────

        [Theory]
        [InlineData("fi")]
        [InlineData("en")]
        public void DeauthConfidence_DoesNotDependOnLanguage(string lang)
        {
            L.SetLanguage(lang);
            var alerts = new AlertManager(new WifiConfig());
            alerts.Add("DeauthStorm", "02:00:00:00:00:01", L.F("msg_deauth", 60, 10, 60, 0, L.T("deauth_confirmed")),
                       severity: 3, details: new AlertDetails(3));
            Assert.Equal(3, ThreatSummary.AttackLevel(alerts.GetAll(), DateTime.Now).Level);
        }

        [Theory]
        [InlineData("fi", "heikompi salaus")]
        [InlineData("en", "weaker encryption")]
        public void EvilTwinConfidence_DoesNotDependOnLanguage(string lang, string expectedText)
        {
            L.SetLanguage(lang);
            var known = new[] { new EvilTwinEvaluator.KnownAp("D8:CF:61:00:00:01", "WPA3") };
            string why = EvilTwinEvaluator.Evaluate("D8:CF:61:00:00:02", "Open", known, true, out int confidence);
            Assert.Contains(expectedText, why);
            Assert.Equal(2, confidence);
        }

        [Fact]
        public void ApplyConfig_ChangesLanguage()
        {
            using var engine = new WifiAnalyzerEngine(new WifiConfig { SaveDirectory = System.IO.Path.GetTempPath() });
            Assert.Equal("fi", L.Language);
            engine.ApplyConfig(new WifiConfig { SaveDirectory = System.IO.Path.GetTempPath(), Language = "en" });
            Assert.Equal("en", engine.BuildDashboardData(new List<AnalyzedAccessPoint>(), new SpeedSample()).Language);
            Assert.Contains("Scan", engine.BuildDashboardData(new List<AnalyzedAccessPoint>(), new SpeedSample()).ScanStatus);
        }
    }
}
