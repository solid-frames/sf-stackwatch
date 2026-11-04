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

Auf **jedem** Server (Web-Server und Log-Server), als root:

```bash
mkdir -p /etc/sysusers.d                                    # fehlt auf manchen Servern (z.B. dem Web-Server)
install -m 644 sf-cve-check.sysusers /etc/sysusers.d/sf-cve-check.conf
systemd-sysusers /etc/sysusers.d/sf-cve-check.conf          # legt den System-User sf-cve-check an
install -m 755 sf-cve-check.py /usr/local/sbin/
install -m 644 sf-cve-inventory.service sf-cve-check.service sf-cve-check.timer /etc/systemd/system/
install -m 600 -o root -g root sf-cve-check.env.example /etc/sf-cve-check.env   # dann Push-URL aus Kuma eintragen
install -m 644 sf-cve-check.ignore.example /etc/sf-cve-check.ignore
systemctl daemon-reload
systemd-analyze security sf-cve-check.service | tail -1     # Bewertung der Haertung, zur Kontrolle

# 1. Inventar als root sammeln (ohne Internet) und ansehen
systemctl start sf-cve-inventory.service
journalctl -u sf-cve-inventory -n 5 --no-pager
python3 -m json.tool /var/lib/sf-cve-inventory/inventory.json | less

# 2. Pruefung als sf-cve-check, erst ohne Meldung
systemd-run --wait --pipe -p User=sf-cve-check -p EnvironmentFile=/etc/sf-cve-check.env \
  /usr/bin/python3 -I /usr/local/sbin/sf-cve-check.py --inventory /var/lib/sf-cve-inventory/inventory.json --dry-run

# 3. Scharf schalten
systemctl enable --now sf-cve-check.timer
systemctl start sf-cve-check.service                        # einmal sofort, startet das Inventar mit
journalctl -t sf-cve-check -n 20 --no-pager
cat /var/lib/sf-cve-check/report-latest.txt
```

- Der Timer startet nur `sf-cve-check.service`; der holt `sf-cve-inventory.service` vorher selbst dazu. Das Inventar hat keinen eigenen Timer.
- Den Kuma-Monitor (`CVE | <host>`, Typ Push, Heartbeat 93600 s) erst aktivieren, wenn der Timer läuft.
- `--dry-run` meldet nichts an Kuma, schreibt keinen Zustand, keinen Bericht und nichts ins syslog.
- Schritt 2 ist nicht dasselbe wie der Lauf über die Unit (dort zusätzlich `ProtectHome` usw.), zeigt aber, ob User, Rechte und Quellen passen.

## Typische Aufgaben

- **Befund hinnehmen:** Zeile in `/etc/sf-cve-check.ignore` mit Ablaufdatum und Grund.
- **nginx-Befund:** zuerst per `apt changelog nginx` bzw. CloudPanel-Changelog nachsehen, ob der Fix im `+clp`-Paket steckt, und ob das betroffene Modul genutzt wird.
- **Bericht ansehen:** `/var/lib/sf-cve-check/report-latest.txt`, maschinenlesbar `report-latest.json`.
- **Kuma meldet „unvollständig“:** Im Bericht oben unter „Unvollständig geprüft“ steht, welcher Teil fehlt. Bei „Einträge mit unerwarteter Form“ einer Site: die Site auf Kompromittierung prüfen, nicht die Meldung wegfiltern.
- **Kuma meldet „Inventar … alt“ oder „nicht lesbar“:** Der root-Lauf ist ausgefallen. `systemctl status sf-cve-inventory` und `journalctl -u sf-cve-inventory`. Häufigster Grund: wp-cli einer Site schlägt fehl (steht als Warnung im Inventar) oder die Gruppe `sf-cve-check` fehlt.

## Stil

- Kommentare und Dokumentation auf Deutsch. Im Skript Umlaute vermeiden (ae, oe, ue), in Markdown sind sie erlaubt.
- Python 3 ohne Zusatzpakete, `--dry-run`, syslog-Tag `sf-cve-check`.
- Commit-Nachrichten auf Deutsch, Betreff kurz, im Text das Warum.
