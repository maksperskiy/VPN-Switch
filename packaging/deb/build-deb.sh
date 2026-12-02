#!/usr/bin/env bash
# Build vpn-switch_*.deb into dist/
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEB_DIR="$ROOT/packaging/deb"
VERSION="$(grep -m1 '^version' "$ROOT/Cargo.toml" | sed -E 's/.*"([^"]+)".*/\1/')"
ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
PKG_NAME="vpn-switch"
PKG_VER="${VERSION}-1"
OUT_DIR="${OUT_DIR:-$ROOT/dist}"
STAGE="$OUT_DIR/stage-${PKG_NAME}_${PKG_VER}_${ARCH}"
DEB="$OUT_DIR/${PKG_NAME}_${PKG_VER}_${ARCH}.deb"

export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
# Prefer workspace-local toolchain if present.
if [[ -d "$ROOT/.cargo/bin" ]]; then
  export CARGO_HOME="${CARGO_HOME:-$ROOT/.cargo}"
  export PATH="$CARGO_HOME/bin:$PATH"
fi

need() { command -v "$1" >/dev/null 2>&1 || { echo "missing: $1" >&2; exit 1; }; }
need cargo
need dpkg-deb
need fakeroot || true

echo "==> cargo build --release (vpn-switch, vpn-switch-gui, vpn-switch-priv)"
(
  cd "$ROOT"
  unset CARGO_TARGET_DIR
  cargo build --release -p vpn-switch -p vpn-switch-gui -p vpn-switch-priv
)

BIN_DIR="$ROOT/target/release"
for b in vpn-switch vpn-switch-gui vpn-switch-priv; do
  [[ -x "$BIN_DIR/$b" ]] || { echo "missing binary: $BIN_DIR/$b" >&2; exit 1; }
done

echo "==> stage $STAGE"
rm -rf "$STAGE"
mkdir -p \
  "$STAGE/DEBIAN" \
  "$STAGE/usr/bin" \
  "$STAGE/usr/libexec" \
  "$STAGE/usr/share/applications" \
  "$STAGE/usr/share/polkit-1/actions" \
  "$STAGE/usr/share/icons/hicolor/128x128/apps" \
  "$STAGE/usr/share/icons/hicolor/32x32/apps" \
  "$STAGE/usr/share/doc/${PKG_NAME}/examples"

install -m 0755 "$BIN_DIR/vpn-switch" "$STAGE/usr/bin/vpn-switch"
install -m 0755 "$BIN_DIR/vpn-switch-gui" "$STAGE/usr/bin/vpn-switch-gui"
install -m 0755 "$BIN_DIR/vpn-switch-priv" "$STAGE/usr/libexec/vpn-switch-priv"

install -m 0644 "$DEB_DIR/org.vpn_switch.priv.policy" \
  "$STAGE/usr/share/polkit-1/actions/org.vpn_switch.priv.policy"
install -m 0644 "$DEB_DIR/vpn-switch.desktop" \
  "$STAGE/usr/share/applications/vpn-switch.desktop"

ICON128="$ROOT/crates/vpn-switch-gui/assets/icon.png"
ICON32="$ROOT/crates/vpn-switch-gui/assets/tray-32.png"
install -m 0644 "$ICON128" "$STAGE/usr/share/icons/hicolor/128x128/apps/vpn-switch.png"
if [[ -f "$ICON32" ]]; then
  install -m 0644 "$ICON32" "$STAGE/usr/share/icons/hicolor/32x32/apps/vpn-switch.png"
else
  install -m 0644 "$ICON128" "$STAGE/usr/share/icons/hicolor/32x32/apps/vpn-switch.png"
fi

install -m 0644 "$ROOT/examples/config.example.yaml" \
  "$STAGE/usr/share/doc/${PKG_NAME}/examples/config.example.yaml"
if [[ -f "$ROOT/README.md" ]]; then
  install -m 0644 "$ROOT/README.md" "$STAGE/usr/share/doc/${PKG_NAME}/README.md"
fi
if [[ -f "$ROOT/AGENTS.md" ]]; then
  install -m 0644 "$ROOT/AGENTS.md" "$STAGE/usr/share/doc/${PKG_NAME}/AGENTS.md"
fi
printf 'Copyright (c) VPN Switch contributors\nLicense: MIT\n' \
  > "$STAGE/usr/share/doc/${PKG_NAME}/copyright"
gzip -9n -c "$DEB_DIR/changelog" \
  > "$STAGE/usr/share/doc/${PKG_NAME}/changelog.Debian.gz"

# Installed size in KiB
INSTALLED_SIZE="$(du -sk "$STAGE" | awk '{print $1}')"

cat > "$STAGE/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${PKG_VER}
Section: net
Priority: optional
Architecture: ${ARCH}
Maintainer: VPN Switch <vpn-switch@local>
Installed-Size: ${INSTALLED_SIZE}
Depends: libc6, libgcc-s1, libstdc++6, libgtk-3-0 | libgtk-3-0t64, libayatana-appindicator3-1 | libayatana-appindicator3-1t64, libxdo3, policykit-1, iproute2
Recommends: expect, network-manager
Homepage: https://vpn-switch.local
Description: Corporate multi-VPN route manager (CLI + GUI)
 VPN Switch runs several corporate VPNs in parallel and applies selective
 IP/CIDR/domain routes. Includes GUI with tray, CLI for automation, and a
 polkit-backed privileged helper for ip rule/route.
EOF

install -m 0755 "$DEB_DIR/postinst" "$STAGE/DEBIAN/postinst"
install -m 0755 "$DEB_DIR/postrm" "$STAGE/DEBIAN/postrm"

mkdir -p "$OUT_DIR"
echo "==> dpkg-deb → $DEB"
if command -v fakeroot >/dev/null 2>&1; then
  fakeroot dpkg-deb --root-owner-group --build "$STAGE" "$DEB"
else
  dpkg-deb --root-owner-group --build "$STAGE" "$DEB"
fi

echo "==> contents:"
dpkg-deb -c "$DEB" | head -40
echo "…"
echo "OK: $DEB"
echo "Install: sudo apt install ./$(basename "$DEB")"
echo "First config: mkdir -p ~/.config/vpn-switch && cp -n /usr/share/doc/vpn-switch/examples/config.example.yaml ~/.config/vpn-switch/config.yaml"
