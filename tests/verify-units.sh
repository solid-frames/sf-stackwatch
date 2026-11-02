#!/usr/bin/env bash
#
# verify-units.sh - SOLID FRAMES
# Version: 1.0 - Stand 2026-11-03 (Einfuehrung, CI)
#
# Prueft systemd-Units (.service, .timer) mit "systemd-analyze verify" auf
# Tippfehler, unbekannte Schluessel und falsche Werte. Laeuft in einem
# nachgebauten Wurzelverzeichnis: Die Programme aus ExecStart= usw. werden dort
# nur als leere Platzhalter angelegt. Nichts wird installiert oder gestartet,
# kein root noetig. Jede Meldung von systemd zaehlt als Fehler, auch Warnungen
# wie "Unknown key name", denn die ignoriert systemd sonst stillschweigend.
#
# Aufruf:  tests/verify-units.sh                 alle Units im Repo
#          tests/verify-units.sh a.service b.timer
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"
if [ "$#" -gt 0 ]; then
    UNITS=("$@")
else
    mapfile -t UNITS < <(git ls-files '*.service' '*.timer' 2>/dev/null || find . -name '*.service' -o -name '*.timer')
fi
[ "${#UNITS[@]}" -gt 0 ] || { echo "Keine Units gefunden."; exit 0; }

R="$(mktemp -d)"
trap 'rm -rf "$R"' EXIT
mkdir -p "$R/etc/systemd/system" "$R/usr/lib"
# systemds eigene Units (sysinit.target, network-online.target, ...) mitnehmen
cp -r /usr/lib/systemd "$R/usr/lib/"

for u in "${UNITS[@]}"; do
    cp "$u" "$R/etc/systemd/system/"
    # Programme aus Exec*-Zeilen als Platzhalter anlegen (Praefixe wie - @ ! + abschneiden)
    sed -n 's/^\s*Exec[A-Za-z]*=\s*[-@!+:]*\(\/[^ ]*\).*/\1/p' "$u" | while read -r bin; do
        mkdir -p "$R$(dirname "$bin")"
        [ -e "$R$bin" ] || { printf '#!/bin/sh\n' > "$R$bin"; chmod 755 "$R$bin"; }
    done
done

# Hilfsprogramme, die systemds eigene Units aufrufen (z. B. systemd-tmpfiles bei StateDirectory=)
sed -n 's/^\s*Exec[A-Za-z]*=\s*[-@!+:]*\([^ ]*\).*/\1/p' "$R"/usr/lib/systemd/system/*.service 2>/dev/null | sort -u | while read -r bin; do
    case "$bin" in /*) p="$R$bin" ;; *) p="$R/usr/bin/$bin" ;; esac
    mkdir -p "$(dirname "$p")"
    [ -e "$p" ] || { printf '#!/bin/sh\n' > "$p"; chmod 755 "$p"; }
done

# Units, die es nur auf dem Server gibt (docker.service, crowdsec.service, ...), als leere
# Platzhalter anlegen. Ebenso Units, die auf diesem Rechner maskiert sind (Link auf /dev/null).
for u in "${UNITS[@]}"; do
    sed -n 's/^\s*\(Requires\|Wants\|After\|Before\|PartOf\|BindsTo\|Requisite\)=\(.*\)/\2/p' "$u"
done | tr ' ' '\n' | grep -E '\.(service|target|socket|timer|mount)$' | sort -u | while read -r dep; do
    for d in "$R/etc/systemd/system" "$R/usr/lib/systemd/system"; do
        [ -L "$d/$dep" ] && [ "$(readlink "$d/$dep")" = /dev/null ] && rm -f "$d/$dep"
    done
    if [ ! -e "$R/etc/systemd/system/$dep" ] && [ ! -e "$R/usr/lib/systemd/system/$dep" ]; then
        printf '[Unit]\nDescription=Platzhalter fuer %s (nur Test)\n' "$dep" > "$R/usr/lib/systemd/system/$dep"
        case "$dep" in *.service) printf '[Service]\nExecStart=/bin/true\n' >> "$R/usr/lib/systemd/system/$dep" ;; esac
    fi
done
mkdir -p "$R/bin" && printf '#!/bin/sh\n' > "$R/bin/true" && chmod 755 "$R/bin/true"

names=()
for u in "${UNITS[@]}"; do names+=("$(basename "$u")"); done

out="$(cd "$R/etc/systemd/system" && systemd-analyze verify --root="$R" --man=no "${names[@]}" 2>&1)" && rc=0 || rc=$?
# Die Pfade im Wegwerf-Verzeichnis lesbarer machen
out="$(printf '%s' "$out" | sed "s#$R##g")"

echo "Geprueft: ${UNITS[*]}"
if [ "$rc" -ne 0 ] || [ -n "$out" ]; then
    printf '%s\n' "$out"
    echo "FEHLER: systemd-analyze verify hat etwas gemeldet (siehe oben)." >&2
    exit 1
fi
echo "OK: alle Units gueltig."
