using System;
using System.IO;

namespace WifiAnalyzerPro
{
    /// <summary>
    /// Windowsin omat komentorivityökalut täydellä polulla. Pelkällä nimellä Windows etsii ohjelmaa ensin
    /// tämän ohjelman kansiosta ja työhakemistosta, joten sinne ujutettu arp.exe saisi järjestelmänvalvojan oikeudet.
    /// </summary>
    internal static class SystemTools
    {
        public static string PathOf(string name)
            => OperatingSystem.IsWindows() ? Path.Combine(Environment.SystemDirectory, name + ".exe") : name;
    }
}
