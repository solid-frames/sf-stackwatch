# Architektur

Stand: 02.11.2026

`sf-cve-check.py` läuft einmal am Tag auf dem Web-Server und auf dem Log-Server. Es liest aus, was installiert ist, gleicht das mit öffentlichen Quellen ab und meldet an einen Push-Monitor in Kuma (je Host einer, `CVE | <host>`). Es installiert und ändert nichts. Wie die Server aufgebaut sind, steht im Repo `cloudpanel-wp-vhost`.

## Rechte: zwei Läufe

```mermaid
flowchart LR
    T["sf-cve-check.timer<br/>08:10"] --> C
    C -. "startet vorher" .-> I
    I["sf-cve-inventory.service<br/>root, Netz nur localhost"] -->|"inventory.json<br/>root:sf-cve-check 0640"| F[("/var/lib/sf-cve-inventory")]
    F --> C["sf-cve-check.service<br/>User sf-cve-check, ohne /home"]
    C -->|nur lesend| Q["Quellen im Internet"]
    C --> R[("/var/lib/sf-cve-check<br/>Bericht, Zustand")]
    C --> K["Kuma, syslog"]
```

Für das Inventar braucht es root: wp-cli muss als jeweiliger Site-User laufen (`runuser`), die Site-Ordner sind für andere User gesperrt, und `docker ps` braucht den Docker-Socket. Ein Service-User mit sudo für wp-cli oder in der Gruppe `docker` wäre gleichwertig zu root (wp-cli führt beliebigen PHP-Code aus, `docker` ist root-gleich) und brächte nichts.

Die Prüfung dagegen verarbeitet fremde Daten aus dem Internet (HTML von nginx.org, JSON mehrerer APIs). Das soll nie mit root-Rechten passieren. Deshalb:

- **`sf-cve-inventory.service`** läuft als root, darf aber per Netz nur localhost erreichen (`IPAddressDeny=any`, `IPAddressAllow=localhost`; WordPress braucht die Datenbank auf `127.0.0.1`). wp-cli fragt dabei keine Updates im Netz ab (`--skip-update-check`); die Update-Infos stammen aus dem Zwischenspeicher, den WordPress selbst zweimal am Tag auffrischt. Es schreibt das Inventar atomar als `root:sf-cve-check`, Modus 0640.
- **`sf-cve-check.service`** läuft als System-User `sf-cve-check` (angelegt über `sysusers.d`, ohne Login und Home), ohne Zugriff auf `/home`, ohne Capabilities, mit schreibgeschütztem System. Die Kuma-URL in `/etc/sf-cve-check.env` liest systemd vor dem Wechsel zum User; `sf-cve-check` selbst kann die Datei nicht lesen.
- Fällt der Inventar-Lauf aus, prüft der zweite Lauf das letzte Inventar weiter (neue Lücken für den alten Stand) und meldet DOWN, sobald es älter als 36 h ist. Fehlt es ganz, meldet er sofort DOWN.

## Vertrauensgrenze: eine kompromittierte Site

Was wp-cli ausgibt, kommt aus der Site: `wp-config.php` und der Code der Site laufen dabei mit. Bei einer kompromittierten Site ist das fremder, womöglich feindlicher Text. Daraus folgt (Audit vom 03.11.2026 zu Commit `672ccc6`, behoben in 1.2):

- **Nur Zeilen mit erwarteter Form übernehmen**, im Inventar-Lauf und beim Prüfen noch einmal (`clean_wp_rows`): Objekt, Slug `[A-Za-z0-9._-]`, Version ohne Leer- und Sonderzeichen, bekannter Status. Die Kern-Version muss allein in der letzten Zeile stehen. Verworfenes wird gezählt und gemeldet.
- **Eine Site für sich:** Fehler beim Erfassen oder Prüfen einer Site landen als Problem dieser Site, die anderen laufen weiter. Vorher konnte ein Eintrag `[1]` die WordPress-Prüfung aller Sites abbrechen, und Kuma blieb grün.
- **Unvollständig heißt DOWN:** Jeder Teil, der nicht oder nur teilweise geprüft wurde (Site übersprungen, Prüfschritt abgebrochen, Inventar-Teil ausgefallen, Inventar veraltet), steht oben im Bericht unter „Unvollständig geprüft“ und lässt Kuma DOWN melden. Lieber ein Alarm zu viel als eine still abgeschaltete Prüfung.
- **wp-cli begrenzen:** höchstens 16 MB Ausgabe je Aufruf (Dateigrößen-Grenze für den Prozess), 180 s je Aufruf, 30 min für alle Sites zusammen (`WP_TOTAL_TIMEOUT`). Die Grenze gilt nur für wp-cli, nicht für apt oder dpkg.
- **Slugs in URLs** werden vollständig kodiert (auch `/`, `?`, `#`), damit eine Site den angefragten Pfad bei WPVulnerability nicht verändern kann.
- **Tokens bei Weiterleitungen:** Leitet eine Quelle auf einen anderen Host um, wird der `Authorization`-Header (GitHub, Wordfence) nicht mitgeschickt.

## Was geprüft wird und gegen welche Quelle

| Bestandteil | Version aus | Quelle |
|---|---|---|
| Ubuntu-Pakete (Kernel, OpenSSL, OpenSSH, …) | `dpkg-query`, Herkunft aus `apt-cache policy` | OSV (`Ubuntu:24.04:LTS`, nach Quellpaket; Pakete aus Ubuntu Pro/ESM in `Ubuntu:Pro:24.04:LTS`), dazu `apt-get -s` für anstehende Sicherheitsupdates |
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

Kuma wird rot bei einem neuen Befund mit Schweregrad ab `high`, bei jedem Treffer in CISA KEV (auch ohne Fix), bei EPSS ab 10 % und bei EOL einer genutzten Version. Jeder Befund meldet einmal (DOWN, beim nächsten Lauf UP), der Zustand steht in `/var/lib/sf-cve-check/state.json`. Ubuntu-Pakete und Plugins mit Auto-Update bekommen zwei Tage Schonfrist: Meldet so ein Befund, ist das Auto-Update hängen geblieben. Neue Releases ohne Lücke stehen nur im Bericht (`/var/lib/sf-cve-check/report-latest.txt`, je Lauf eine Datei, 30 werden behalten). Jeder Lauf pusht, das ist zugleich das Lebenszeichen (Heartbeat 26 h). Kuma benachrichtigt nur bei einem Wechsel: War der Monitor schon DOWN und kommt ein neuer Befund, schickt das Skript erst UP und dann DOWN. Ein Befund gilt erst als gemeldet, wenn Kuma den Push angenommen hat; sonst meldet er beim nächsten Lauf erneut. Stürzt das Skript ab, meldet ein Auffangblock DOWN mit Exit 2 (Exit 1 gilt in der Unit als Erfolg).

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
| `sf-cve-check.py` | beide Server `/usr/local/sbin/` | Inventar und Prüfung, nur lesend |
| `sf-cve-check.sysusers` | beide Server `/etc/sysusers.d/sf-cve-check.conf` | System-User `sf-cve-check` |
| `sf-cve-inventory.service` | beide Server `/etc/systemd/system/` | Inventar als root, ohne Internet |
| `sf-cve-check.service`, `.timer` | beide Server `/etc/systemd/system/` | Prüfung als `sf-cve-check`, täglich ca. 08:10–08:25 |
| | `/var/lib/sf-cve-inventory/inventory.json` | Inventar (root:sf-cve-check, 0640) |
| | `/var/lib/sf-cve-check/` | Bericht, Zustand, Wordfence-Zwischenspeicher |
| `sf-cve-check.env.example` | beide Server `/etc/sf-cve-check.env` | Vorlage, Kuma-Push-URL nur auf dem Server |
| `sf-cve-check.ignore.example` | beide Server `/etc/sf-cve-check.ignore` | bewusste, befristete Ausnahmen |
| `sf-cve` | beide Server `/usr/local/bin/` | Installation, Update, Start und Status (Shell) |
| `test_sf_cve_check.py`, `tests/` | nur Repo | Tests ohne Netz |
