# sf-stackwatch

Prüft täglich, ob der Stack von Solid Frames von bekannten Sicherheitslücken betroffen ist, ob genutzte Versionen ihr Lebensende (EOL) erreicht haben und welche neuen Releases es gibt. Läuft als `sf-cve-check.py` auf dem Web-Server (CloudPanel) und auf dem Log-Server, nur lesend.

- **Was es erfasst:** Ubuntu-Pakete, nginx, PHP-FPM, Percona, Redis, Varnish, CrowdSec, CloudPanel, Docker und Container, WordPress Core/Plugins/Themes aller Sites.
- **Wogegen es prüft:** OSV (Ubuntu), nginx.org, endoflife.date, WPVulnerability, optional Wordfence, GitHub Releases und Advisories, CloudPanel-Changelog, CISA KEV, EPSS.
- **Was es ausgibt:** Bericht in `/var/lib/sf-cve-check/`, Zeilen ins syslog (landen in VictoriaLogs), Meldung an einen Kuma-Push-Monitor.
- **Mit welchen Rechten:** Das Inventar sammelt ein root-Lauf ohne Internet, die Prüfung macht ein eigener System-User ohne Rechte. Daten aus dem Internet werden nie als root verarbeitet.

Stand: übernommen aus `sf-server-config` (früher `cloudpanel-wp-vhost`; dort nie ausgerollt), noch auf keinem Server installiert.

## Quellen

Alle Quellen sind öffentlich und ohne Konto nutzbar, außer Wordfence (kostenloser API-Key, optional). Abgefragt wird nur lesend; das Skript schickt keine Daten über den Server an diese Dienste, außer den Paket- bzw. Plugin-Namen und Versionen, die es prüfen will.

### Sicherheitslücken (CVE, GHSA)

| Quelle | Adresse | Wofür | Wie abgeglichen |
|---|---|---|---|
| **OSV** (Open Source Vulnerabilities, Google) mit den Daten von **Ubuntu Security** (UBUNTU-CVE, USN) | `https://api.osv.dev/v1/querybatch`, `/v1/query`, Ökosystem `Ubuntu:24.04:LTS`, für Pakete aus Ubuntu Pro (ESM) zusätzlich `Ubuntu:Pro:24.04:LTS` | alle Pakete aus dem Ubuntu-Archiv: Kernel, OpenSSL, OpenSSH, curl, Redis aus Ubuntu usw. | je Quellpaket mit installierter Debian-Version; betroffen, wenn die Version im Bereich liegt, mit Fix-Version von Ubuntu. CVEs ohne Ubuntu-Fix werden gesammelt, melden aber nur bei KEV |
| **apt** (lokal, kein Netz) | `apt-get -s dist-upgrade` | anstehende Updates aus `*-security` | Sicherheitsupdate liegt bereit, aber nicht installiert |
| **nginx Security Advisories** | `https://nginx.org/en/security_advisories.html` | nginx aus dem CloudPanel-Repo | Bereiche „Vulnerable“ / „Not vulnerable“ je Zweig (z. B. 1.30.x) |
| **WPVulnerability** | `https://www.wpvulnerability.net/{core,plugin,theme,php,mysql,redis}/…` | WordPress Core, Plugins, Themes; PHP, MySQL/Percona, Redis aus Fremd-Repos | Versionsbereich je Eintrag (`min/max_version`, Operator), Fix-Version, „unfixed“ |
| **Wordfence Intelligence** (optional) | `https://www.wordfence.com/api/intelligence/v3/vulnerabilities/scanner` | WordPress Core, Plugins, Themes, als zweite Quelle | `affected_versions`, `patched_versions`; Feed einmal am Tag zwischengespeichert |
| **GitHub Security Advisories** | `https://api.github.com/repos/<repo>/security-advisories` | CrowdSec, Uptime Kuma, VictoriaLogs | `vulnerable_version_range`, `patched_versions` |
| **CloudPanel Changelog** | `https://www.cloudpanel.io/docs/v2/changelog/` | CloudPanel selbst | neuere Release mit Abschnitt „Security“ (ohne CVE-Nummern, als hoch gewertet) |

### Lebensende (EOL) und neue Versionen

| Quelle | Adresse | Wofür |
|---|---|---|
| **endoflife.date** | `https://endoflife.date/api/v1/products/<produkt>/` | EOL-Datum und neueste Patch-Version je Zweig: Ubuntu, nginx, PHP, MySQL (für Percona), Redis, Varnish, Docker |
| **GitHub Releases** | `https://api.github.com/repos/<repo>/releases/latest` | CrowdSec, Uptime Kuma, VictoriaLogs |
| **WordPress.org** | `https://api.wordpress.org/core/version-check/1.7/` | aktuelle WordPress-Version |
| **WordPress selbst** (lokal) | `wp plugin list` / `wp theme list` | verfügbare Updates je Plugin und Theme, auch Premium-Plugins mit Lizenz |
| **apt** (lokal) | `apt-get -s dist-upgrade` | neue Versionen aus Fremd-Repos (CloudPanel, Percona, CrowdSec, Docker) |

### Einordnung (wie dringend)

| Quelle | Adresse | Wofür |
|---|---|---|
| **CISA KEV** (Known Exploited Vulnerabilities) | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | CVE wird nachweislich ausgenutzt: meldet immer, auch ohne Fix |
| **FIRST EPSS** | `https://api.first.org/data/v1/epss?cve=…` | Wahrscheinlichkeit einer Ausnutzung in den nächsten 30 Tagen; ab 10 % meldet der Befund |

Nicht genutzt: die NVD-API (langsam, Rate-Limit, und die obigen Quellen liefern Versionsbereiche bereits passender je Ökosystem) und RSS-Feeds (Freitext, eignet sich nicht für einen sicheren Abgleich).

Aufbau, Quellen und Grenzen: [ARCHITECTURE.md](ARCHITECTURE.md). Installation und Arbeitsregeln: [AGENTS.md](AGENTS.md).

Tests (ohne Netz): `python3 -I test_sf_cve_check.py`
