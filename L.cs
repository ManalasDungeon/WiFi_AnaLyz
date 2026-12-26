using System;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Resources;
using System.Text.RegularExpressions;

[assembly: NeutralResourcesLanguage("fi")]

namespace WifiAnalyzerPro
{
    /// <summary>
    /// Käyttöliittymän kielet. Tekstit ovat tiedostoissa Resources/Strings.resx (suomi)
    /// ja Resources/Strings.en.resx (englanti). Uusi kieli: lisää Strings.xx.resx ja koodi Supported-listaan.
    /// </summary>
    public static class L
    {
        public const string Default = "fi";
        public static readonly string[] Supported = { "fi", "en" };

        private static readonly ResourceManager Texts = new("WifiAnalyzerPro.Resources.Strings", typeof(L).Assembly);
        private static readonly Regex Token = new(@"\{\{(\w+)\}\}", RegexOptions.Compiled);
        private static volatile CultureInfo _culture = CultureInfo.GetCultureInfo(Default);

        public static string Language => _culture.Name;

        public static bool IsSupported(string language)
            => Supported.Contains(language ?? "", StringComparer.OrdinalIgnoreCase);

        /// <summary>Tuntematon kieli vaihtuu oletukseen.</summary>
        public static void SetLanguage(string language)
            => _culture = CultureInfo.GetCultureInfo(IsSupported(language) ? language.ToLowerInvariant() : Default);

        /// <summary>Teksti valitulla kielellä. Puuttuva avain palautetaan sellaisenaan, jotta se huomataan.</summary>
        public static string T(string key) => Get(key, _culture);

        /// <summary>Teksti, johon täytetään arvot. Luvut muotoillaan kielestä riippumatta samalla tavalla.</summary>
        public static string F(string key, params object[] args)
            => string.Format(CultureInfo.InvariantCulture, T(key), args);

        internal static string Get(string key, CultureInfo culture) => Texts.GetString(key, culture) ?? key;

        /// <summary>Korvaa {{avain}}-merkinnät HTML-sivussa.</summary>
        public static string FillHtml(string template)
            => Token.Replace(template, m => WebUtility.HtmlEncode(T(m.Groups[1].Value)));

        /// <summary>Korvaa {{avain}}-merkinnät skriptin merkkijonojen sisällä.</summary>
        public static string FillJs(string template)
            => Token.Replace(template, m => T(m.Groups[1].Value)
                .Replace("\\", "\\\\").Replace("'", "\\'").Replace("\"", "\\\"").Replace("\n", "\\n"));
    }
}
