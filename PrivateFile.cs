using System;
using System.IO;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace WifiAnalyzerPro
{
    /// <summary>
    /// Rajaa tiedoston oikeudet nykyiselle käyttäjälle, tiedoston omistajalle, järjestelmänvalvojille ja
    /// Windowsille. Tarvitaan erityisesti palvelukäytössä, jossa kuka tahansa koneen käyttäjä voisi purkaa avaimet.
    /// </summary>
    internal static class PrivateFile
    {
        /// <param name="original">Tiedosto, jonka <paramref name="path"/> korvaa. Sen jo rajatut oikeudet säilyvät.</param>
        public static void Restrict(string path, string original = null)
        {
            if (!OperatingSystem.IsWindows()) return;
            try { RestrictCore(path, original != null && File.Exists(original) ? original : path); }
            catch (Exception ex) { AppLogger.Log($"[Config] Tiedoston {path} oikeuksia ei voitu rajata: {ex.Message}"); }
        }

        [SupportedOSPlatform("windows")]
        private static void RestrictCore(string path, string original)
        {
            var current = new FileInfo(original).GetAccessControl();
            var result  = new FileSecurity();
            if (current.AreAccessRulesProtected)
            {
                // Käyttäjän tai aiemman ajon asettamat oikeudet
                if (path == original) return;
                result.SetSecurityDescriptorSddlForm(
                    current.GetSecurityDescriptorSddlForm(AccessControlSections.Access), AccessControlSections.Access);
            }
            else
            {
                result.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                using var me = WindowsIdentity.GetCurrent();
                foreach (var who in new[]
                {
                    me.User,
                    current.GetOwner(typeof(SecurityIdentifier)),
                    new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                    new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null)
                })
                    if (who != null)
                        result.AddAccessRule(new FileSystemAccessRule(who, FileSystemRights.FullControl, AccessControlType.Allow));
            }
            new FileInfo(path).SetAccessControl(result);
        }
    }
}
