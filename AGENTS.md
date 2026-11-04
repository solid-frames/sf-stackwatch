# AGENTS.md

Anleitung für KI-Agenten (und Menschen), die in diesem Repo arbeiten. Wie die Teile zusammenhängen, steht in [ARCHITECTURE.md](ARCHITECTURE.md). Für alles, was den Server selbst betrifft, gelten die Regeln aus `AGENTS.md` im Repo `cloudpanel-wp-vhost`.

## Harte Regeln

**Nie:**

- Das Skript etwas am System ändern lassen (Updates, Konfiguration, Dateien außerhalb von `/var/lib/sf-cve-inventory/` und `/var/lib/sf-cve-check/`). Es liest nur.
- Den Inventar-Lauf (root) ins Internet lassen oder den Prüf-Lauf (Netz) als root starten. Die Trennung ist der Grund für zwei Units, siehe ARCHITECTURE.md, „Rechte“.
- Dem User `sf-cve-check` Rechte geben (Gruppen `docker`, `sudo`, Site-Gruppen). Er braucht nur das Inventar.
- Kuma-Push-URLs, API-Keys oder Tokens ins Repo, in Tickets, Logs oder Chats schreiben. Sie stehen nur in `/etc/sf-cve-check.env` (root, chmod 600).
- Ausnahmen ohne Ablaufdatum oder für ganze Komponenten.
- Ubuntu-Pakete gegen Upstream-Versionen prüfen (siehe ARCHITECTURE.md).
- Ausgaben von wp-cli (oder anderen Daten aus den Sites) ungeprüft übernehmen. Sie können von einer kompromittierten Site stammen, siehe ARCHITECTURE.md, „Vertrauensgrenze“. Neue Felder bekommen eine Prüfung in `clean_wp_rows` und einen Test mit feindlicher Eingabe.
- Einen Fehler in einem Teil der Prüfung nur als Hinweis notieren. Was nicht geprüft wurde, gehört nach `problems` und führt zu DOWN.

**Immer:**

- Vor jedem Commit: `python3 -I test_sf_cve_check.py`. Dieselben Tests laufen zusätzlich bei jedem Push und Pull Request auf GitHub (`.github/workflows/ci.yml`, mit pyflakes und Prüfung der systemd-Units).
- Bei einer Änderung am Skript die Version im Kopf hochzählen (`Version: x.y - Stand JJJJ-MM-TT (kurzer Grund)`).
- Neue Quelle oder neues Container-Image: Tabelle `SERVICES` bzw. `IMAGES` ergänzen, Beispielantwort im echten Format in den Tests.
- Nach Änderungen auf dem Server erst `--dry-run`.

## Installieren

Auf **jedem** Server (Web-Server und Log-Server), als root. Die Dateien des Repos liegen vorher in einem Ordner auf dem Server (`scp`, z. B. `/tmp/sf-stackwatch`):

```bash
cd /tmp/sf-stackwatch
bash sf-cve install          # kopiert alles, legt den User an; Env- und Ignore-Datei bleiben, wenn sie existieren
sf-cve settings             # oeffnet /etc/sf-cve-check.env: KUMA_PUSH_URL (interne Adresse, z. B. http://10.10.0.1:3001/api/push/<Token>)
sf-cve run                   # Inventar (als root, ohne Internet) und Pruefung, zeigt den Fortschritt
sf-cve dry-run               # Pruefung als sf-cve-check ohne Meldung und ohne Schreiben
sf-cve enable                # Timer aktivieren (nur mit gesetzter KUMA_PUSH_URL)
sf-cve status                # Version, Timer, Inventar, letzter Lauf, Ausnahmen
sf-cve report                # letzter Bericht
sf-cve whitelist             # oeffnet /etc/sf-cve-check.ignore (Ausnahmen) und prueft die Zeilen danach
sf-cve help                  # alle Befehle, Dateien und das Whitelist-Format
```

- `sf-cve install` prüft die Quelldateien: Sie müssen root oder dem aufrufenden User gehören und dürfen nicht für alle schreibbar sein. Besser einen Ordner unter `/root` oder dem eigenen Home nehmen als `/tmp`.
- `sf-cve install` ist zugleich das Update: Es ersetzt Skript und Units, nie `/etc/sf-cve-check.env` und `/etc/sf-cve-check.ignore`. Es zeigt `Version alt -> neu`.
- Der Timer startet nur `sf-cve-check.service`; der holt `sf-cve-inventory.service` vorher selbst dazu. Das Inventar hat keinen eigenen Timer. `systemctl is-active sf-cve-check` zeigt waehrenddessen `inactive`, solange das Inventar noch laeuft.
- Den Kuma-Monitor (`CVE | <host>`, Typ Push, Heartbeat 93600 s) vor `sf-cve enable` anlegen. Die Push-URL nie in Chats oder ins Repo schreiben.
- `sf-cve dry-run` meldet nichts an Kuma, schreibt keinen Zustand, keinen Bericht und nichts ins syslog. Er ist nicht dasselbe wie der Lauf ueber die Unit (dort zusaetzlich `ProtectHome` usw.), zeigt aber, ob User, Rechte und Quellen passen.
- Von Hand geht dasselbe mit `install -m …` je Datei, siehe `sf-cve` (Funktion `cmd_install`). Dabei nie `install` auf die Env-Datei anwenden, wenn sie schon existiert: Es ueberschreibt die Push-URL.

## Typische Aufgaben

- **Befund hinnehmen:** `sf-cve whitelist`, Zeile mit Ablaufdatum und Grund ergaenzen (`/etc/sf-cve-check.ignore`), danach `sf-cve dry-run`.
- **nginx-Befund:** zuerst per `apt changelog nginx` bzw. CloudPanel-Changelog nachsehen, ob der Fix im `+clp`-Paket steckt, und ob das betroffene Modul genutzt wird.
- **Bericht ansehen:** `/var/lib/sf-cve-check/report-latest.txt`, maschinenlesbar `report-latest.json`.
- **Kuma meldet „unvollständig“:** Im Bericht oben unter „Unvollständig geprüft“ steht, welcher Teil fehlt. Bei „Einträge mit unerwarteter Form“ einer Site: die Site auf Kompromittierung prüfen, nicht die Meldung wegfiltern.
- **Kuma meldet „Inventar … alt“ oder „nicht lesbar“:** Der root-Lauf ist ausgefallen. `systemctl status sf-cve-inventory` und `journalctl -u sf-cve-inventory`. Häufigster Grund: wp-cli einer Site schlägt fehl (steht als Warnung im Inventar) oder die Gruppe `sf-cve-check` fehlt.

## Stil

- Kommentare und Dokumentation auf Deutsch. Im Skript Umlaute vermeiden (ae, oe, ue), in Markdown sind sie erlaubt.
- Python 3 ohne Zusatzpakete, `--dry-run`, syslog-Tag `sf-cve-check`.
- Commit-Nachrichten auf Deutsch, Betreff kurz, im Text das Warum.
