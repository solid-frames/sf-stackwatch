# Architektur

Stand: 02.11.2026

`sf-cve-check.py` läuft einmal am Tag als root auf dem Web-Server und auf dem Log-Server. Es liest aus, was installiert ist, gleicht das mit öffentlichen Quellen ab und meldet an einen Push-Monitor in Kuma (je Host einer, `CVE | <host>`). Es installiert und ändert nichts. Wie die Server aufgebaut sind, steht im Repo `cloudpanel-wp-vhost`.

## Was geprüft wird und gegen welche Quelle

| Bestandteil | Version aus | Quelle |
|---|---|---|
| Ubuntu-Pakete (Kernel, OpenSSL, OpenSSH, …) | `dpkg-query`, Herkunft aus `apt-cache policy` | OSV (`Ubuntu:24.04:LTS`, nach Quellpaket), dazu `apt-get -s` für anstehende Sicherheitsupdates |
| nginx (CloudPanel-Build) | `nginx -v` | nginx.org Security Advisories, endoflife.date |
| PHP-FPM, jede installierte Version | `php-fpmX.Y -v`, Pools je Version | endoflife.date, WPVulnerability |
| Percona/MySQL, Redis, Varnish, Docker | Binary bzw. `docker version` | endoflife.date, WPVulnerability (MySQL, Redis) |
| CrowdSec | `cscli version` | GitHub Releases und Security Advisories |
| CloudPanel | Paket `cloudpanel` | Changelog auf cloudpanel.io (Releases mit Abschnitt „Security“) |
| VictoriaLogs, Uptime Kuma (Container) | Image-Tag | GitHub Releases und Security Advisories |
| WordPress Core, Plugins, Themes je Site | `wp-cli` als Site-User mit `--skip-plugins --skip-themes` | WPVulnerability, optional Wordfence Intelligence (kostenloser Key), Updates aus WordPress selbst |
| alle gefundenen CVEs | | CISA KEV (wird ausgenutzt), EPSS (Wahrscheinlichkeit) |

**Ubuntu-Pakete nie gegen Upstream-Nummern prüfen.** Ubuntu portiert Fixes zurück, `openssl 3.0.13-0ubuntu3.6` kann sicherer sein als die Nummer vermuten lässt. Deshalb fragt das Skript für Pakete aus dem Ubuntu-Archiv nur Ubuntus eigene Daten ab (OSV), und für Pakete aus Fremd-Repos (CloudPanel, Percona, CrowdSec, Docker) nur den Hersteller. Die Herkunft kommt aus `apt-cache policy`, ersatzweise aus dem Maintainer-Feld.

## Wann gemeldet wird

Kuma wird rot bei einem neuen Befund mit Schweregrad ab `high`, bei jedem Treffer in CISA KEV (auch ohne Fix), bei EPSS ab 10 % und bei EOL einer genutzten Version. Jeder Befund meldet einmal (DOWN, beim nächsten Lauf UP), der Zustand steht in `/var/lib/sf-cve-check/state.json`. Ubuntu-Pakete und Plugins mit Auto-Update bekommen zwei Tage Schonfrist: Meldet so ein Befund, ist das Auto-Update hängen geblieben. Neue Releases ohne Lücke stehen nur im Bericht (`/var/lib/sf-cve-check/report-latest.txt`, je Lauf eine Datei, 30 werden behalten). Jeder Lauf pusht, das ist zugleich das Lebenszeichen (Heartbeat 26 h).

Fällt eine Quelle aus, bricht nur dieser Teil ab; der Bericht nennt die Quelle. Ist keine Quelle erreichbar, meldet Kuma DOWN und das Skript endet mit Exit 2.

## Bewusste Ausnahmen

In `/etc/sf-cve-check.ignore`, immer mit Ablaufdatum (Vorlage `sf-cve-check.ignore.example`). Beispiel: eine HTTP/3-Lücke in nginx, wenn kein QUIC-Listener aktiv ist.

## Grenzen

- Der nginx-Abgleich vergleicht Versionsnummern. Ob CloudPanel in `1.30.x-N+clp-noble` einen Fix zurückportiert hat, sieht das Skript nicht; es weist darauf hin. Ob ein betroffenes Modul überhaupt genutzt wird (mp4, HTTP/3), muss ein Mensch beurteilen.
- endoflife.date kennt Percona nicht. Für Percona Server zählt das EOL von MySQL bei Oracle (8.0: 30.04.2026), Percona kann länger liefern. Das steht als Hinweis am Befund.
- Premium-Plugins (Bricks, WPvivid Pro) sind in den WordPress-Datenbanken nur teilweise erfasst.
- Container mit unbekanntem Image oder Tag ohne Versionsnummer (`latest`, `2`) werden nur genannt, nicht geprüft.
- Die Wordfence-Anbindung folgt dem dokumentierten Feed-Format (v2/v3) und ist ohne Key nicht getestet.
- Getestet mit Beispielantworten der Quellen und dem Paketbestand eines Ubuntu-24.04-Systems, nicht gegen die echten Quellen vom Server aus.

## Geplant

Linear statt Kuma (Ticket je relevantem Befund, Schließen bei Behebung), Export des Stacks für Claude, eine versionierte Datei für Komponenten, die das Skript nicht selbst sieht (Cloudflare, Hostinger).

## Entscheidungen

- **Kein Dienst mit Datenbank, Mandanten und Dashboard** (02.11.2026): für zwei Server und eine Person zu viel Pflege für den Nutzen. Befreundete Unternehmen mit reinem Managed-Stack sind mit Dependabot besser bedient.
- **Keine eigene API und kein MCP-Server** (02.11.2026): nicht nötig, das Skript läuft lokal auf den Servern.
- **MainWP (`main.gvmnet.de`) nicht angebunden** (02.11.2026): MainWP verwaltet nur Sites auf dem CloudPanel-Server, und die liest das Skript direkt per wp-cli. Die MainWP-API brächte nichts dazu.

## Dateien: Repo und Server

| Repo | Server | Wirkung |
|---|---|---|
| `sf-cve-check.py` | beide Server `/usr/local/sbin/` | Prüfung, nur lesend |
| `sf-cve-check.service`, `.timer` | beide Server `/etc/systemd/system/` | täglich ca. 08:10–08:25 |
| `sf-cve-check.env.example` | beide Server `/etc/sf-cve-check.env` | Vorlage, Kuma-Push-URL nur auf dem Server |
| `sf-cve-check.ignore.example` | beide Server `/etc/sf-cve-check.ignore` | bewusste, befristete Ausnahmen |
| `test_sf_cve_check.py` | nur Repo | Tests ohne Netz |
