# sf-stackwatch

Prüft täglich, ob der Stack von Solid Frames von bekannten Sicherheitslücken betroffen ist, ob genutzte Versionen ihr Lebensende (EOL) erreicht haben und welche neuen Releases es gibt. Läuft als `sf-cve-check.py` auf dem Web-Server (CloudPanel) und auf dem Log-Server, nur lesend.

- **Was es erfasst:** Ubuntu-Pakete, nginx, PHP-FPM, Percona, Redis, Varnish, CrowdSec, CloudPanel, Docker und Container, WordPress Core/Plugins/Themes aller Sites.
- **Wogegen es prüft:** OSV (Ubuntu), nginx.org, endoflife.date, WPVulnerability, optional Wordfence, GitHub Releases und Advisories, CloudPanel-Changelog, CISA KEV, EPSS.
- **Was es ausgibt:** Bericht in `/var/lib/sf-cve-check/`, Zeilen ins syslog (landen in VictoriaLogs), Meldung an einen Kuma-Push-Monitor.

Stand: übernommen aus `cloudpanel-wp-vhost` (dort nie ausgerollt), noch auf keinem Server installiert.

Aufbau, Quellen und Grenzen: [ARCHITECTURE.md](ARCHITECTURE.md). Installation und Arbeitsregeln: [AGENTS.md](AGENTS.md).

Tests (ohne Netz): `python3 -I test_sf_cve_check.py`
