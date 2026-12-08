#!/usr/bin/env bash
# Download the free DB-IP Lite GeoIP databases (city + ASN, MMDB format) into
# geoip/ for the attacker profiler (Phase 6, ADR-0017). No account, no sudo.
#
# DB-IP Lite is licensed CC BY 4.0: "IP Geolocation by DB-IP" (https://db-ip.com).
# DB-IP publishes a new file each month; if this month's isn't out yet, the
# previous month's is used.
set -euo pipefail

dest="${1:-geoip}"
base="https://download.db-ip.com/free"
umask 027
mkdir -p "$dest"
chmod 0750 "$dest"

fetch() {  # fetch <kind>: dbip-<kind>-lite-YYYY-MM.mmdb.gz -> $dest/dbip-<kind>-lite.mmdb
    local kind="$1" month tmp
    tmp="$(mktemp "$dest/.dl.XXXXXX")"
    for month in "$(date -u +%Y-%m)" "$(date -u -d "$(date -u +%Y-%m-15) -1 month" +%Y-%m)"; do
        if curl -fsSL --proto '=https' --tlsv1.2 -o "$tmp" "$base/dbip-$kind-lite-$month.mmdb.gz"; then
            gunzip -c "$tmp" > "$tmp.mmdb"
            rm -f "$tmp"
            mv -f "$tmp.mmdb" "$dest/dbip-$kind-lite.mmdb"
            chmod 0640 "$dest/dbip-$kind-lite.mmdb"
            echo "geoip: $dest/dbip-$kind-lite.mmdb ($month)"
            return 0
        fi
    done
    rm -f "$tmp"
    echo "geoip: could not download dbip-$kind-lite" >&2
    return 1
}

fetch city
fetch asn
