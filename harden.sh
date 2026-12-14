#!/usr/bin/env bash
# One-click REALITY dest/SNI hardening.
#
#   scan neighbourhood -> pick a TLS1.3+h2 neighbour domain ->
#   backup config -> swap dest/serverNames -> validate -> restart ->
#   verify fallback certificate -> roll back automatically on failure.
#
# Usage:
#   ./harden.sh                     interactive: scan, then ask which domain
#   ./harden.sh example.com         use the given domain, skip scanning
#   ./harden.sh --dry-run           scan and report only, change nothing
#   ./harden.sh --config PATH       xray config path (default below)
#   ./harden.sh --service NAME      systemd unit name (default: xray)
#
# Environment overrides: XRAY_CONFIG, XRAY_BIN, XRAY_SERVICE, NETWORK.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG="${XRAY_CONFIG:-/usr/local/etc/xray/config.json}"
XRAY_BIN="${XRAY_BIN:-/usr/local/bin/xray}"
SERVICE="${XRAY_SERVICE:-xray}"
NETWORK="${NETWORK:-}"
DRY_RUN=0
DOMAIN=""

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --config) CONFIG="$2"; shift 2 ;;
    --service) SERVICE="$2"; shift 2 ;;
    --network) NETWORK="$2"; shift 2 ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) DOMAIN="$1"; shift ;;
  esac
done

log() { echo "[harden] $*"; }
die() { echo "[harden] ERROR: $*" >&2; exit 1; }

# --- 1. scan (unless a domain was given) -----------------------------------
if [ -z "$DOMAIN" ]; then
  log "scanning neighbourhood for TLS1.3+h2 candidates..."
  SCAN_JSON="$(mktemp)"
  trap 'rm -f "$SCAN_JSON"' EXIT
  if [ -n "$NETWORK" ]; then
    python3 "$SCRIPT_DIR/scan_neighbors.py" "$NETWORK" --json > "$SCAN_JSON"
  else
    python3 "$SCRIPT_DIR/scan_neighbors.py" --json > "$SCAN_JSON"
  fi
  python3 - "$SCAN_JSON" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
print(f"network {data['network']}: {len(data['open_443'])} hosts answer TLS on 443")
for i, c in enumerate(data["candidates"], 1):
    mark = "*" if c.get("recommended") else " "
    print(f" {mark}{i:>2}. {c['domain']}  (dns={','.join(c.get('dns_ips', [])) or '-'} https={c.get('https_status')})")
if not data["candidates"]:
    print("no candidates found")
PY
  if [ "$DRY_RUN" = 1 ]; then
    log "dry-run: nothing changed"
    exit 0
  fi
  printf 'pick a number (or type a domain): '
  read -r PICK
  if printf '%s' "$PICK" | grep -Eq '^[0-9]+$'; then
    DOMAIN="$(python3 - "$SCAN_JSON" "$PICK" <<'PY'
import json, sys
cands = json.load(open(sys.argv[1]))["candidates"]
idx = int(sys.argv[2]) - 1
print(cands[idx]["domain"] if 0 <= idx < len(cands) else "")
PY
)"
  else
    DOMAIN="$PICK"
  fi
  [ -n "$DOMAIN" ] || die "no domain selected"
elif [ "$DRY_RUN" = 1 ]; then
  log "dry-run: would set dest/serverNames to $DOMAIN in $CONFIG; nothing changed"
  exit 0
fi

# --- 2. sanity checks -------------------------------------------------------
[ -f "$CONFIG" ] || die "config not found: $CONFIG"
[ -x "$XRAY_BIN" ] || die "xray binary not found/executable: $XRAY_BIN"
command -v python3 >/dev/null || die "python3 required"
command -v openssl >/dev/null || die "openssl required for fallback verification"

log "target domain: $DOMAIN"
log "config: $CONFIG"

# Current dest, for the report and for rollback sanity.
OLD_DEST="$(python3 - "$CONFIG" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1]))
for inbound in cfg.get("inbounds", []):
    rs = inbound.get("streamSettings", {}).get("realitySettings", {})
    if rs.get("dest"):
        print(rs["dest"])
        break
PY
)"
log "current dest: ${OLD_DEST:-<none found>}"

# --- 3. backup + rewrite ----------------------------------------------------
BACKUP="$CONFIG.bak.$(date +%Y%m%d%H%M%S)"
cp -a "$CONFIG" "$BACKUP"
log "backup written: $BACKUP"

rollback() {
  log "rolling back to $BACKUP"
  cp -a "$BACKUP" "$CONFIG"
  if command -v systemctl >/dev/null; then
    systemctl restart "$SERVICE" || true
  fi
  die "hardening failed, original config restored"
}

python3 - "$CONFIG" "$DOMAIN" <<'PY' || rollback
import json, sys
path, domain = sys.argv[1], sys.argv[2]
cfg = json.load(open(path))
changed = 0
for inbound in cfg.get("inbounds", []):
    rs = inbound.get("streamSettings", {}).get("realitySettings")
    if rs is None:
        continue
    rs["dest"] = f"{domain}:443"
    rs["serverNames"] = [domain]
    changed += 1
if not changed:
    sys.exit("no realitySettings found in config")
with open(path, "w") as fh:
    json.dump(cfg, fh, indent=2)
    fh.write("\n")
print(f"updated {changed} inbound(s)")
PY

# --- 4. validate + restart --------------------------------------------------
log "validating config..."
"$XRAY_BIN" run -test -c "$CONFIG" >/dev/null || rollback
log "config OK, restarting $SERVICE..."
if command -v systemctl >/dev/null; then
  systemctl restart "$SERVICE" || rollback
  sleep 2
  systemctl is-active --quiet "$SERVICE" || rollback
else
  log "no systemctl found; restart xray manually, then re-run verification"
fi

# --- 5. verify fallback certificate -----------------------------------------
# A plain TLS client hitting our own 443 with the new SNI should be
# forwarded to the real site and see its genuine certificate.
PORT="$(python3 - "$CONFIG" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1]))
for inbound in cfg.get("inbounds", []):
    if inbound.get("streamSettings", {}).get("realitySettings") is not None:
        print(inbound.get("port", 443))
        break
PY
)"
log "verifying fallback cert on 127.0.0.1:${PORT:-443} with SNI $DOMAIN..."
CERT_INFO="$(echo | timeout 10 openssl s_client -connect "127.0.0.1:${PORT:-443}" \
  -servername "$DOMAIN" -alpn h2 2>/dev/null | grep -E 'subject=|ALPN protocol|Verify return code' || true)"
echo "$CERT_INFO"
if printf '%s' "$CERT_INFO" | grep -q "Verify return code: 0"; then
  log "fallback verification passed"
else
  rollback
fi

log "done. dest/serverNames now: $DOMAIN"
log "IMPORTANT: update every client config's SNI/servername to $DOMAIN; old SNI will no longer connect."
log "backup kept at $BACKUP (delete it once clients are confirmed working)"
