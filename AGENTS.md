# AGENTS.md

Anleitung für KI-Agenten (und Menschen), die in diesem Repo arbeiten. Wie die Teile zusammenhängen, steht in [ARCHITECTURE.md](ARCHITECTURE.md). Für alles, was den Server selbst betrifft, gelten die Regeln aus `AGENTS.md` im Repo `cloudpanel-wp-vhost`.

## Harte Regeln

**Nie:**

- Das Skript etwas am System ändern lassen (Updates, Konfiguration, Dateien außerhalb von `/var/lib/sf-cve-check/`). Es liest nur.
- Kuma-Push-URLs, API-Keys oder Tokens ins Repo, in Tickets, Logs oder Chats schreiben. Sie stehen nur in `/etc/sf-cve-check.env` (root, chmod 600).
- Ausnahmen ohne Ablaufdatum oder für ganze Komponenten.
- Ubuntu-Pakete gegen Upstream-Versionen prüfen (siehe ARCHITECTURE.md).

**Immer:**

- Vor jedem Commit: `python3 -I test_sf_cve_check.py`.
- Bei einer Änderung am Skript die Version im Kopf hochzählen (`Version: x.y - Stand JJJJ-MM-TT (kurzer Grund)`).
- Neue Quelle oder neues Container-Image: Tabelle `SERVICES` bzw. `IMAGES` ergänzen, Beispielantwort im echten Format in den Tests.
- Nach Änderungen auf dem Server erst `--dry-run`.

## Installieren

Auf **jedem** Server (Web-Server und Log-Server), als root:

```bash
install -m 755 sf-cve-check.py /usr/local/sbin/
install -m 644 sf-cve-check.service sf-cve-check.timer /etc/systemd/system/
install -m 600 -o root -g root sf-cve-check.env.example /etc/sf-cve-check.env   # dann Push-URL aus Kuma eintragen
install -m 644 sf-cve-check.ignore.example /etc/sf-cve-check.ignore
systemctl daemon-reload
/usr/local/sbin/sf-cve-check.py --inventory-only | less    # was das Skript auf diesem Host findet
set -a; . /etc/sf-cve-check.env; set +a; /usr/local/sbin/sf-cve-check.py --dry-run
systemctl enable --now sf-cve-check.timer
journalctl -t sf-cve-check -n 20 --no-pager
cat /var/lib/sf-cve-check/report-latest.txt
```

- Den Kuma-Monitor (`CVE | <host>`, Typ Push, Heartbeat 93600 s) erst aktivieren, wenn der Timer läuft.
- `--dry-run` meldet nichts an Kuma, schreibt keinen Zustand, keinen Bericht und nichts ins syslog.
- Ohne root fehlen die WordPress-Sites der anderen Benutzer. Das Skript warnt dann im Bericht, statt still „nichts gefunden“ zu melden.

## Typische Aufgaben

- **Befund hinnehmen:** Zeile in `/etc/sf-cve-check.ignore` mit Ablaufdatum und Grund.
- **nginx-Befund:** zuerst per `apt changelog nginx` bzw. CloudPanel-Changelog nachsehen, ob der Fix im `+clp`-Paket steckt, und ob das betroffene Modul genutzt wird.
- **Bericht ansehen:** `/var/lib/sf-cve-check/report-latest.txt`, maschinenlesbar `report-latest.json`.

## Stil

- Kommentare und Dokumentation auf Deutsch. Im Skript Umlaute vermeiden (ae, oe, ue), in Markdown sind sie erlaubt.
- Python 3 ohne Zusatzpakete, `--dry-run`, syslog-Tag `sf-cve-check`.
- Commit-Nachrichten auf Deutsch, Betreff kurz, im Text das Warum.
