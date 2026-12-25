namespace WifiAnalyzerPro
{
    /// <summary>Moottorin osien yhteiset palvelut. Asetukset voivat vaihtua ajon aikana.</summary>
    internal sealed class EngineServices
    {
        private volatile WifiConfig _config;
        public WifiConfig Config { get => _config; set => _config = value; }

        public AlertManager            Alerts     { get; init; }
        public SecurityAlertDispatcher Dispatcher { get; init; }
        public OuiDatabase             Oui        { get; init; }
        public ThreatCorrelator        Correlator { get; init; }
        /// <summary>null, jos tietokantaa ei voitu avata.</summary>
        public WifiDatabase            Db         { get; init; }
    }
}
