#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

ROOT=/usr/local/lib/poolbridge
CONFIG=/etc/poolbridge/config.json
SERVICE=/etc/systemd/system/poolbridge.service
REPO=''
REF=main
UPDATE=0
NO_SETUP=0
SOURCE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
TEMP=''
cleanup() { if [[ -n "$TEMP" && -d "$TEMP" ]]; then rm -rf -- "$TEMP"; fi; }
trap cleanup EXIT
while (($#)); do
    case "$1" in
        --repo) REPO="${2:?Repository URL required}"; shift 2 ;;
        --ref) REF="${2:?Git ref required}"; shift 2 ;;
        --update) UPDATE=1; shift ;;
        --no-setup) NO_SETUP=1; shift ;;
        *) echo "Unknown option: $1" >&2; exit 1 ;;
    esac
done
[[ $EUID -eq 0 ]] || { echo 'Run: sudo bash install.sh' >&2; exit 1; }
[[ -f /etc/os-release ]] || { echo 'Ubuntu is required.' >&2; exit 1; }
. /etc/os-release
[[ "$ID" == ubuntu && ( "$VERSION_ID" == 22.04 || "$VERSION_ID" == 24.04 ) ]] || {
    echo 'Supported systems: Ubuntu 22.04 and 24.04.' >&2; exit 1;
}
command -v systemctl >/dev/null || { echo 'systemd is required.' >&2; exit 1; }
packages=()
command -v go >/dev/null || packages+=(golang-go)
command -v python3 >/dev/null || packages+=(python3)
command -v ip >/dev/null || packages+=(iproute2)
command -v ping >/dev/null || packages+=(iputils-ping)
command -v git >/dev/null || packages+=(git)
command -v ssh >/dev/null || packages+=(openssh-client)
[[ -x /usr/sbin/sshd ]] || packages+=(openssh-server)
[[ -s /etc/ssl/certs/ca-certificates.crt ]] || packages+=(ca-certificates)
if ((${#packages[@]})); then
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${packages[@]}"
fi
TEMP="$(mktemp -d /tmp/poolbridge-install.XXXXXXXX)"
if [[ -n "$REPO" ]]; then
    [[ "$REPO" == https://* || "$REPO" =~ ^git@[^:]+:.+ ]] || { echo 'Use HTTPS or an SSH Git URL (git@host:owner/repo.git).' >&2; exit 1; }
    python3 - "$REPO" <<'PY'
import sys, urllib.parse
url = sys.argv[1]
if url.startswith('https://') and urllib.parse.urlsplit(url).username is not None:
    sys.exit('Do not embed credentials in repository URLs. Use a credential helper or SSH deploy key.')
PY
    git clone --depth 1 --branch "$REF" -- "$REPO" "$TEMP/source"
    # Always execute the installer from the new source, including new service/manager logic.
    python3 - "$TEMP/source/.poolbridge-origin.json" "$REPO" "$REF" <<'PY'
import json, sys
with open(sys.argv[1], 'w') as f:
    json.dump({'repo': sys.argv[2], 'ref': sys.argv[3]}, f)
PY
    args=(--no-setup)
    ((UPDATE)) && args+=(--update)
    bash "$TEMP/source/install.sh" "${args[@]}"
    if ((!UPDATE && !NO_SETUP)); then /usr/local/bin/poolbridge setup; fi
    exit 0
fi
[[ -f "$SOURCE/go.mod" && -f "$SOURCE/scripts/manager.py" ]] || {
    echo 'Run this script from a complete project checkout, or pass --repo URL.' >&2; exit 1;
}
mkdir -p "$TEMP/stage/source"
cp -a "$SOURCE/." "$TEMP/stage/source/"
rm -rf -- "$TEMP/stage/source/.git" "$TEMP/stage/source/dist"
if [[ ! -f "$TEMP/stage/source/.poolbridge-origin.json" && -f "$ROOT/source/.poolbridge-origin.json" ]]; then
    cp "$ROOT/source/.poolbridge-origin.json" "$TEMP/stage/source/"
fi
VERSION="$(tr -d '\r\n' < "$SOURCE/VERSION")"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([a-zA-Z0-9.-]*)$ ]] || { echo 'Invalid VERSION'; exit 1; }
(
    cd "$TEMP/stage/source"
    export CGO_ENABLED=0 GOMAXPROCS=2 GOMEMLIMIT=96MiB
    go test -p 1 ./...
    go build -p 1 -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$TEMP/stage/poolbridge-core" ./cmd/poolbridge
    python3 -m unittest discover -s tests -p 'test_*.py'
)
install -m 0755 "$SOURCE/scripts/manager.py" "$TEMP/stage/manager.py"
install -m 0644 "$SOURCE/scripts/ssh_transport.py" "$TEMP/stage/ssh_transport.py"
for module in hedioum_transport backpack_transport reverse_transport ssh_client_engines resource_budget upgrade operations monitor panel panel_tls control credentials terminal_text latency xui; do
    install -m 0644 "$SOURCE/scripts/$module.py" "$TEMP/stage/$module.py"
done
cp -a "$SOURCE/scripts/web" "$TEMP/stage/web"
cp -a "$SOURCE/scripts/vendor" "$TEMP/stage/vendor"
"$TEMP/stage/poolbridge-core" version
# Check compatibility with the live configuration before stopping the running daemon.
if [[ -f "$CONFIG" ]]; then "$TEMP/stage/poolbridge-core" check -config "$CONFIG"; fi
install -d -m 0700 /etc/poolbridge
install -m 0644 "$SOURCE/scripts/poolbridge.service" "$TEMP/service"
cat > "$TEMP/launcher" <<'SH'
#!/bin/sh
exec python3 /usr/local/lib/poolbridge/manager.py "$@"
SH
HAD_ROOT=0
WAS_ACTIVE=0
PANEL_ACTIVE=0
systemctl is-active --quiet poolbridge.service && WAS_ACTIVE=1
systemctl is-active --quiet poolbridge-panel.service && PANEL_ACTIVE=1
[[ ! -e "$ROOT" ]] || HAD_ROOT=1
mkdir -p /usr/local/lib
[[ ! -e "$SERVICE" ]] || cp -a "$SERVICE" "$TEMP/previous.service"
[[ ! -e /usr/local/bin/poolbridge ]] || cp -a /usr/local/bin/poolbridge "$TEMP/previous.launcher"
[[ ! -e /etc/systemd/system/poolbridge-panel.service ]] || cp -a /etc/systemd/system/poolbridge-panel.service "$TEMP/previous.panel.service"
[[ ! -e /etc/poolbridge/panel.json ]] || cp -a /etc/poolbridge/panel.json "$TEMP/previous.panel.json"
[[ ! -e /etc/systemd/system/poolbridge.slice ]] || cp -a /etc/systemd/system/poolbridge.slice "$TEMP/previous.slice"
mkdir -p "$TEMP/previous.units"
[[ ! -f "$CONFIG" ]] || cp -a "$CONFIG" "$TEMP/previous.config"
shopt -s nullglob
owned_units=(/etc/systemd/system/poolbridge-link-*.service /etc/systemd/system/poolbridge-hedioum-*.service /etc/systemd/system/poolbridge-backpack-*.service /etc/systemd/system/poolbridge-rathole-*.service /etc/systemd/system/poolbridge-frp-*.service /etc/systemd/system/poolbridge-chisel-*.service /etc/systemd/system/poolbridge-hysteria*.service /etc/systemd/system/poolbridge-ssh*.service)
for unit_path in "${owned_units[@]}"; do
    [[ -f "$unit_path" ]] || continue
    cp -a "$unit_path" "$TEMP/previous.units/"
    if systemctl is-active --quiet "$(basename "$unit_path")"; then basename "$unit_path" >> "$TEMP/active.units"; fi
    if systemctl is-enabled --quiet "$(basename "$unit_path")"; then basename "$unit_path" >> "$TEMP/enabled.units"; fi
done
rollback() {
    trap - ERR
    echo 'Installation failed; restoring previous version.' >&2
    systemctl stop poolbridge.service || true
    systemctl stop poolbridge-panel.service || true
    for unit_path in /etc/systemd/system/poolbridge-link-*.service /etc/systemd/system/poolbridge-hedioum-*.service /etc/systemd/system/poolbridge-backpack-*.service /etc/systemd/system/poolbridge-rathole-*.service /etc/systemd/system/poolbridge-frp-*.service /etc/systemd/system/poolbridge-chisel-*.service /etc/systemd/system/poolbridge-hysteria*.service /etc/systemd/system/poolbridge-ssh*.service; do
        [[ -f "$unit_path" ]] || continue
        systemctl disable --now "$(basename "$unit_path")" || true
        rm -f -- "$unit_path"
    done
    cp -a "$TEMP/previous.units/." /etc/systemd/system/
    [[ ! -f "$TEMP/previous.config" ]] || cp -a "$TEMP/previous.config" "$CONFIG"
    rm -rf -- "$ROOT"
    if ((HAD_ROOT)); then cp -a "$TEMP/previous" "$ROOT"; fi
    if [[ -f "$TEMP/previous.service" ]]; then cp -a "$TEMP/previous.service" "$SERVICE"; else rm -f -- "$SERVICE"; fi
    if [[ -f "$TEMP/previous.launcher" ]]; then cp -a "$TEMP/previous.launcher" /usr/local/bin/poolbridge; else rm -f -- /usr/local/bin/poolbridge; fi
    if [[ -f "$TEMP/previous.panel.service" ]]; then
        cp -a "$TEMP/previous.panel.service" /etc/systemd/system/poolbridge-panel.service
    else
        systemctl disable poolbridge-panel.service || true
        rm -f /etc/systemd/system/poolbridge-panel.service
    fi
    if [[ -f "$TEMP/previous.panel.json" ]]; then cp -a "$TEMP/previous.panel.json" /etc/poolbridge/panel.json; else rm -f /etc/poolbridge/panel.json; fi
    if [[ -f "$TEMP/previous.slice" ]]; then cp -a "$TEMP/previous.slice" /etc/systemd/system/poolbridge.slice; else rm -f /etc/systemd/system/poolbridge.slice; fi
    systemctl daemon-reload
    if ((WAS_ACTIVE)); then systemctl reset-failed poolbridge.service || true; systemctl start poolbridge.service || true; fi
    if [[ -f "$TEMP/enabled.units" ]]; then
        while IFS= read -r previous_unit; do systemctl enable "$previous_unit" || true; done < "$TEMP/enabled.units"
    fi
    if [[ -f "$TEMP/active.units" ]]; then
        while IFS= read -r previous_unit; do
            systemctl reset-failed "$previous_unit" || true
            systemctl start "$previous_unit" || true
        done < "$TEMP/active.units"
    fi
    if ((PANEL_ACTIVE)); then systemctl start poolbridge-panel.service || true; fi
    exit 1
}
if ((HAD_ROOT)); then cp -a "$ROOT" "$TEMP/previous"; fi
trap rollback ERR
if ((WAS_ACTIVE)); then systemctl stop poolbridge.service; fi
mkdir -p "$ROOT"
cp -a "$TEMP/stage/." "$ROOT/"
install -m 0644 "$TEMP/service" "$SERVICE"
python3 -c 'import sys; sys.path.insert(0, "/usr/local/lib/poolbridge"); import resource_budget; print(resource_budget.slice_text(), end="")' > /etc/systemd/system/poolbridge.slice
chmod 0644 /etc/systemd/system/poolbridge.slice
install -m 0755 "$TEMP/launcher" /usr/local/bin/poolbridge
if [[ ! -e /usr/local/bin/zero-tunnel && ! -L /usr/local/bin/zero-tunnel ]]; then
    ln -s /usr/local/bin/poolbridge /usr/local/bin/zero-tunnel
fi
systemctl daemon-reload
if [[ -f "$CONFIG" ]]; then
    systemctl enable poolbridge.service
    systemctl reset-failed poolbridge.service
    systemctl restart poolbridge.service
    sleep 2
    systemctl is-active --quiet poolbridge.service
    /usr/local/bin/poolbridge restore-transport
fi
python3 "$ROOT/panel.py" install
rm -f -- "$ROOT/hysteria_transport.py" "$ROOT/hysteria"
trap - ERR
echo "Zero Tunnel $VERSION installed. Manage with: sudo zero-tunnel"
if ((!UPDATE && !NO_SETUP)) && [[ ! -f "$CONFIG" ]]; then /usr/local/bin/poolbridge setup; fi
