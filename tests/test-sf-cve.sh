#!/usr/bin/env bash
#
# test-sf-cve.sh - SOLID FRAMES
# Version: 1.0 - Stand 2026-11-04 (Einfuehrung)
#
# Testet "sf-cve install" in einem Wegwerf-Verzeichnis (SF_CVE_PREFIX): kein root, kein systemd,
# nichts auf dem echten System. Wichtigste Zusage: Env-Datei (Kuma-URL) und Ausnahmen werden bei
# einer zweiten Installation nie ueberschrieben und nie ausgegeben.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
export SF_CVE_PREFIX="$T/root"
fail() { echo "FEHLER: $*" >&2; exit 1; }
mode() { stat -c %a "$1"; }

# 1. Erstinstallation
out="$(bash "$REPO/sf-cve" install "$REPO")"
for f in usr/local/sbin/sf-cve-check.py usr/local/bin/sf-cve etc/systemd/system/sf-cve-check.service \
         etc/systemd/system/sf-cve-inventory.service etc/systemd/system/sf-cve-check.timer \
         etc/sysusers.d/sf-cve-check.conf etc/sf-cve-check.env etc/sf-cve-check.ignore; do
    [ -f "$SF_CVE_PREFIX/$f" ] || fail "fehlt nach Installation: $f"
done
[ "$(mode "$SF_CVE_PREFIX/etc/sf-cve-check.env")" = 600 ] || fail "Env-Datei nicht 0600"
[ "$(mode "$SF_CVE_PREFIX/usr/local/sbin/sf-cve-check.py")" = 755 ] || fail "Skript nicht 0755"
grep -q 'angelegt:  .*sf-cve-check.env' <<<"$out" || fail "Env-Datei nicht als angelegt gemeldet"
grep -q 'KUMA_PUSH_URL fehlt noch' <<<"$out" || fail "fehlender Push-URL-Hinweis fehlt"

# 2. Zweite Installation: Geheimnis und Ausnahmen bleiben, nichts wird ausgegeben
echo 'KUMA_PUSH_URL=http://geheim.example/api/push/TOKEN123' > "$SF_CVE_PREFIX/etc/sf-cve-check.env"
echo 'CVE-2000-0001 2099-01-01 test' > "$SF_CVE_PREFIX/etc/sf-cve-check.ignore"
out="$(bash "$REPO/sf-cve" install "$REPO")"
grep -q TOKEN123 "$SF_CVE_PREFIX/etc/sf-cve-check.env" || fail "Env-Datei wurde ueberschrieben"
grep -q CVE-2000-0001 "$SF_CVE_PREFIX/etc/sf-cve-check.ignore" || fail "Ignore-Datei wurde ueberschrieben"
grep -q 'behalten:  .*sf-cve-check.env' <<<"$out" || fail "Env-Datei nicht als behalten gemeldet"
if grep -q -e geheim -e TOKEN123 <<<"$out"; then fail "Push-URL in der Ausgabe"; fi
if grep -q 'KUMA_PUSH_URL fehlt' <<<"$out"; then fail "Hinweis trotz gesetzter URL"; fi

# 3. status zeigt Zustand, nie die URL
out="$(bash "$REPO/sf-cve" status)"
grep -q 'Kuma-URL:       gesetzt' <<<"$out" || fail "status: Kuma-URL nicht gesetzt erkannt"
grep -q 'Ausnahmen:      1 Zeile' <<<"$out" || fail "status: Ausnahmen falsch gezaehlt: $out"
if grep -q -e geheim -e TOKEN123 <<<"$out"; then fail "status gibt die URL aus"; fi

# 4. fehlende Datei: Abbruch ohne etwas zu aendern
mkdir "$T/unvollstaendig"
cp "$REPO/sf-cve" "$REPO/sf-cve-check.py" "$T/unvollstaendig/"
if bash "$REPO/sf-cve" install "$T/unvollstaendig" 2>/dev/null; then fail "unvollstaendiger Ordner akzeptiert"; fi

# 5. Syntaxfehler im Skript: Abbruch vor dem Kopieren
rm -rf "$T/kaputt"; mkdir "$T/kaputt"
cp "$REPO"/sf-cve* "$T/kaputt/"
echo 'def (' >> "$T/kaputt/sf-cve-check.py"
if bash "$REPO/sf-cve" install "$T/kaputt" 2>/dev/null; then fail "Syntaxfehler akzeptiert"; fi
grep -q 'def ($' "$SF_CVE_PREFIX/usr/local/sbin/sf-cve-check.py" && fail "kaputtes Skript installiert"

# 5b. Quelldateien, die fuer alle schreibbar sind, werden nicht installiert
rm -rf "$T/offen"; mkdir "$T/offen"
cp "$REPO"/sf-cve* "$T/offen/"
chmod 666 "$T/offen/sf-cve-check.py"
if bash "$REPO/sf-cve" install "$T/offen" 2>/dev/null; then fail "fuer alle schreibbare Datei akzeptiert"; fi
chmod 644 "$T/offen/sf-cve-check.py"; chmod 777 "$T/offen"
if bash "$REPO/sf-cve" install "$T/offen" 2>/dev/null; then fail "fuer alle schreibbarer Ordner akzeptiert"; fi

# 6. whitelist und settings: Editor wird geoeffnet, danach wird geprueft (hier ein Muster-Editor)
cat > "$T/ed.sh" <<'ED'
#!/usr/bin/env bash
printf '%s\n' "$EDIT_LINES" >> "$1"
ED
chmod 755 "$T/ed.sh"
export EDITOR="$T/ed.sh"
out="$(EDIT_LINES=$'CVE-2000-0002 2099-01-01 ok\nCVE-2000-0003 kein-datum\nCVE-1999-0001 2020-01-01 alt' \
    bash "$REPO/sf-cve" whitelist)"
grep -q 'Whitelist: 4 Eintraege, davon 2 ohne Wirkung' <<<"$out" || fail "whitelist-Pruefung falsch: $out"
grep -q 'ohne gueltiges Ablaufdatum (gilt nicht): CVE-2000-0003' <<<"$out" || fail "fehlendes Datum nicht gemeldet"
grep -q 'abgelaufen am 2020-01-01' <<<"$out" || fail "abgelaufene Zeile nicht gemeldet"
bash "$REPO/sf-cve" ignore </dev/null >/dev/null || fail "Alias ignore"

chmod 644 "$SF_CVE_PREFIX/etc/sf-cve-check.env"
out="$(EDIT_LINES='kaputt' bash "$REPO/sf-cve" settings)"
[ "$(mode "$SF_CVE_PREFIX/etc/sf-cve-check.env")" = 600 ] || fail "settings stellt 0600 nicht her"
grep -q 'korrigiert' <<<"$out" || fail "settings meldet Rechte nicht"
grep -Eq 'Zeile [0-9]+ ohne SCHLUESSEL=Wert' <<<"$out" || fail "settings meldet kaputte Zeile nicht"
if grep -q kaputt <<<"$out"; then fail "settings gibt Zeileninhalt aus"; fi
grep -q 'KUMA_PUSH_URL gesetzt' <<<"$out" || fail "settings: URL nicht erkannt"
if grep -q -e geheim -e TOKEN123 <<<"$out"; then fail "settings gibt die URL aus"; fi

# 7. help und unbekannter Befehl
bash "$REPO/sf-cve" help | grep -q '^WHITELIST' || fail "help ohne Whitelist-Abschnitt"
if bash "$REPO/sf-cve" gibtsnicht >/dev/null 2>&1; then fail "unbekannter Befehl akzeptiert"; fi

echo "ok: sf-cve install/status/whitelist/settings/help"
