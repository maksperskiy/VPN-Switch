#!/usr/bin/env bash
# Install vpn-switch-priv + polkit action (requires sudo).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${1:-$ROOT/target/release/vpn-switch-priv}"
DEST_DIR="/usr/local/libexec"
DEST="$DEST_DIR/vpn-switch-priv"
POLICY_SRC="$ROOT/packaging/polkit/org.vpn_switch.priv.policy"
POLICY_DST="/usr/share/polkit-1/actions/org.vpn_switch.priv.policy"

if [[ ! -x "$BIN" ]]; then
  echo "build release helper first: cargo build -p vpn-switch-priv --release" >&2
  echo "missing: $BIN" >&2
  exit 1
fi

sudo install -d "$DEST_DIR"
sudo install -m 0755 "$BIN" "$DEST"
sudo install -m 0644 "$POLICY_SRC" "$POLICY_DST"
echo "Installed $DEST"
echo "Polkit action: $POLICY_DST"
echo "Set VPN_SWITCH_PRIV=$DEST for CLI/GUI if helper is not on PATH."
