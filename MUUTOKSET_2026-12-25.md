# Tarkastus ja korjaukset 25.12.2026

## Ennen ensimmäistä käynnistystä
1. Lisää `wifi_config.json`-tiedostoon pilkku rivin `"CaptivePortalDnsThresholdPct": 80` loppuun.
2. Paketit `Microsoft.Data.Sqlite` ja `System.ServiceProcess.ServiceController` vaihdettiin esiversiosta 11 vakaaseen 10.0-versioon. Aja `dotnet restore`.

## Korjattu: kaappaus ja Wi-Fi
- Ethernet-kehykset analysoidaan (DNS, TLS, ARP, DHCP, IPv6). Aiemmin ne tulkittiin 802.11-kehyksiksi ja hylättiin.
- Yhdistetty tukiasema luetaan taas, joten roaming, mesh ja kanavasuositus toimivat.
- WPA3 ja OWE tunnistetaan (aiemmin "?"). 6 GHz päätellään taajuudesta.
- Evil Twin -vertailu käynnistyy uusille tukiasemille. Logiikka: `EvilTwinEvaluator.cs`.
- "Uusi AP" ilmoitetaan vain laitteesta, jota ei ole tietokannassa.
- Kaappaus valitsee oikean WLAN-sovittimen, ei Wi-Fi Direct -virtuaalisovitinta.
- Ohjelma toimii ilman Npcapia (vain skannaus) ja kestää puuttuvan sijaintiluvan.
- Uusi asetus `EnableMonitorMode` (oletus: pois).

## Korjattu: tunnistus
- Liikennemuutos oli aina 0, joten TRAFFIC_SPIKE ja DATA_EXFIL eivät voineet laueta.
- DNS_EXPLOSION, NIGHT_ACTIVITY ja ARP_SWEEP hälyttivät tavallisesta käytöstä.
- ARP: osoitetarkistukset ja DHCP-vaihdot eivät ole hyökkäyksiä, eikä oikea reititin voi enää näyttää hyökkääjältä.
- JA4-lista merkitsi Chromiumin ja Windowsin WinINETin haittaohjelmiksi. JA3/JA4-listoilla on vain lähteestä tarkistetut arvot; omia voi lisätä tiedostoon `ja3_blacklist.csv`.
- Korrelaattori laski samanpainoiset indikaattorit yhdeksi.
- DNS-välimuistin seuranta näytti C2-liikenteeltä 5 minuutin välein ja toimi vain englanninkielisessä Windowsissa.
- Uhkatiedustelu katkaisi IP-osoitteet ja käytti kiintiötä samoihin nimiin.

## Korjattu: torjunta ja tietoturva
- Omaa konetta, reititintä, yhdistettyä tukiasemaa ja luotettuja laitteita ei estetä. Deauth-hälytys ei estä mitään, koska lähettäjä on väärennetty.
- Reitittimen varmenne tarkistetaan. Itse allekirjoitettu varmenne: `RouterCertSha256`.
- Eston peruutus käyttää oikeaa UniFi-komentoa ja OPNsense-muutos aktivoidaan.
- Dashboard: muut sivustot eivät voi lukea tietoja tai muuttaa asetuksia, token suojaa myös etusivun, webhookit on peitetty, skannaus vain lähiverkkoon.

## Korjattu: käyttö
- Dashboardin JavaScript-syntaksivirhe ja puuttuvat tyyliluokat. Näkymä toimii myös ilman Chart.js:ää.
- Viallinen asetustiedosto ilmoitetaan eikä sitä korvata oletuksilla.
- Windows-palvelu käynnistää kaappauksen ja käyttää omaa kansiotaan.
- SSID-suodattimeen voi kirjoittaa kaikkia kirjaimia, eikä suodatin rajaa tallennettua raporttia.
- CSV, Prometheus ja aikaleimat eivät riipu Windowsin kielestä.
- Tietokannasta poistetaan yli 90 päivän ikäiset tapahtumat.

## Uutta
- Avaimet, salasanat ja webhook-osoitteet salataan asetustiedostoon DPAPI:lla (`SecretProtector.cs`). `--protect-config` salaa tiedoston käynnistämättä ohjelmaa.
- GitHub Actions kääntää ohjelman ja ajaa testit Windowsissa.
- Poistettu .NET Framework -ajan `App.config` ja `packages.config`.

## Testit
`Tests/`: viisi GitHubista palautettua testitiedostoa sekä uudet `ReviewFixesTests.cs` ja `SecretProtectorTests.cs`.

## Toinen kierros (ensimmäinen kokeilu oikealla sovittimella)
- Dashboard rakennetaan muistissa. Selain sai aiemmin käynnistyksessä edellisen ajon vanhan sivun.
- Chart.js 4 on upotettu ohjelmaan, joten kaaviot toimivat ilman verkkoyhteyttä.
- DNS, TLS ja sormenjäljet luetaan myös IPv6-liikenteestä. Vajaasta ClientHellosta ei lasketa JA3/JA4:ää.
- Heikosta signaalista hälytetään vain omasta yhteydestä, ei naapureiden verkoista.
- Deauth-, EAPOL- ja honeypot-kortit kertovat, jos niitä ei valvota ilman monitor-tilaa.
- Reitittimen lisäverkkojen valmistaja tunnistetaan. Pisteytys ei mene negatiiviseksi.
- CSV-linkki toimii, ja Metrics kertoo, miten vienti otetaan käyttöön.
- `--protect-config` kertoo selvästi, jos salaus epäonnistuu. Kaatumisen syy kirjataan lokiin.
