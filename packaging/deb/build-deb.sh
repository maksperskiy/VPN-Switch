#!/usr/bin/env bash
# Build vpn-switch_*.deb into dist/
#
# Default (native): links against the host glibc (e.g. Ubuntu 24.04 → GLIBC_2.39).
# That package will NOT run on older desktops.
#
# Compatible build (recommended for sharing):
#   ./packaging/deb/build-deb.sh --docker
# Builds inside ubuntu:20.04 (glibc 2.31) → works on Ubuntu 20.04+ / Debian 11+.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEB_DIR="$ROOT/packaging/deb"
USE_DOCKER=0
INSIDE_DOCKER=0

for arg in "$@"; do
  case "$arg" in
    --docker) USE_DOCKER=1 ;;
    --inside-docker) INSIDE_DOCKER=1 ;;
    -h|--help)
      cat <<'EOF'
Usage: packaging/deb/build-deb.sh [--docker]

  (default)   Native cargo --release + dpkg-deb (host glibc).
  --docker    Build inside Ubuntu 20.04 so the .deb runs on glibc ≥ 2.31.
EOF
      exit 0
      ;;
    *)
      echo "unknown arg: $arg (try --help)" >&2
      exit 1
      ;;
  esac
done

if [[ "$USE_DOCKER" -eq 1 ]]; then
  need_docker() { command -v docker >/dev/null 2>&1 || { echo "missing: docker" >&2; exit 1; }; }
  need_docker
  IMAGE="${VPN_SWITCH_DEB_IMAGE:-vpn-switch-deb:ubuntu20.04}"
  echo "==> docker build $IMAGE (Ubuntu 20.04 / glibc 2.31)"
  docker build -t "$IMAGE" -f "$DEB_DIR/Dockerfile" "$DEB_DIR"
  echo "==> docker run → packaging/deb/build-deb.sh --inside-docker"
  # Separate target dir so host release builds (newer glibc) are not mixed in.
  docker run --rm \
    -v "$ROOT:/src" \
    -w /src \
    -e OUT_DIR=/src/dist \
    -e CARGO_TARGET_DIR=/src/target-glibc231 \
    -e VPN_SWITCH_DEB_MIN_GLIBC=2.31 \
    "$IMAGE" \
    ./packaging/deb/build-deb.sh --inside-docker
  exit 0
fi

VERSION="$(grep -m1 '^version' "$ROOT/Cargo.toml" | sed -E 's/.*"([^"]+)".*/\1/')"
ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
PKG_NAME="vpn-switch"
PKG_VER="${VERSION}-1"
OUT_DIR="${OUT_DIR:-$ROOT/dist}"
STAGE="$OUT_DIR/stage-${PKG_NAME}_${PKG_VER}_${ARCH}"
DEB="$OUT_DIR/${PKG_NAME}_${PKG_VER}_${ARCH}.deb"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
MIN_GLIBC="${VPN_SWITCH_DEB_MIN_GLIBC:-}"

export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
# Prefer workspace-local toolchain if present (skip inside docker image cargo).
if [[ "$INSIDE_DOCKER" -eq 0 && -d "$ROOT/.cargo/bin" ]]; then
  export CARGO_HOME="${CARGO_HOME:-$ROOT/.cargo}"
  export PATH="$CARGO_HOME/bin:$PATH"
fi

need() { command -v "$1" >/dev/null 2>&1 || { echo "missing: $1" >&2; exit 1; }; }
need cargo
need dpkg-deb
need fakeroot || true

if [[ "$INSIDE_DOCKER" -eq 0 && -z "$MIN_GLIBC" ]]; then
  HOST_GLIBC="$(ldd --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+' | head -1 || true)"
  echo "==> WARNING: native build on glibc ${HOST_GLIBC:-unknown}."
  echo "    Shareable packages for older PCs: ./packaging/deb/build-deb.sh --docker"
  MIN_GLIBC="${HOST_GLIBC:-2.31}"
fi
MIN_GLIBC="${MIN_GLIBC:-2.31}"

echo "==> cargo test -p vpn_switch_core (gate before release build)"
echo "    CARGO_TARGET_DIR=$TARGET_DIR"
(
  cd "$ROOT"
  export CARGO_TARGET_DIR="$TARGET_DIR"
  cargo test -p vpn_switch_core
)

echo "==> cargo build --release (vpn-switch, vpn-switch-gui, vpn-switch-priv, vpn-switch-appsd)"
(
  cd "$ROOT"
  export CARGO_TARGET_DIR="$TARGET_DIR"
  cargo build --release -p vpn-switch -p vpn-switch-gui -p vpn-switch-priv -p vpn-switch-appsd
)

BIN_DIR="$TARGET_DIR/release"
for b in vpn-switch vpn-switch-gui vpn-switch-priv vpn-switch-appsd; do
  [[ -x "$BIN_DIR/$b" ]] || { echo "missing binary: $BIN_DIR/$b" >&2; exit 1; }
done

if command -v objdump >/dev/null 2>&1; then
  echo "==> glibc versions required by vpn-switch-gui:"
  objdump -T "$BIN_DIR/vpn-switch-gui" 2>/dev/null \
    | grep -oE 'GLIBC_[0-9.]+' | sort -uV | tail -15 || true
fi

echo "==> stage $STAGE"
rm -rf "$STAGE"
mkdir -p \
  "$STAGE/DEBIAN" \
  "$STAGE/usr/bin" \
  "$STAGE/usr/libexec" \
  "$STAGE/usr/lib/systemd/user" \
  "$STAGE/usr/share/applications" \
  "$STAGE/usr/share/polkit-1/actions" \
  "$STAGE/usr/share/icons/hicolor/128x128/apps" \
  "$STAGE/usr/share/icons/hicolor/32x32/apps" \
  "$STAGE/usr/share/doc/${PKG_NAME}/examples"

install -m 0755 "$BIN_DIR/vpn-switch" "$STAGE/usr/bin/vpn-switch"
install -m 0755 "$BIN_DIR/vpn-switch-gui" "$STAGE/usr/bin/vpn-switch-gui"
install -m 0755 "$BIN_DIR/vpn-switch-appsd" "$STAGE/usr/bin/vpn-switch-appsd"
install -m 0755 "$BIN_DIR/vpn-switch-priv" "$STAGE/usr/libexec/vpn-switch-priv"
install -m 0644 "$ROOT/packaging/systemd/vpn-switch-appsd.service" \
  "$STAGE/usr/lib/systemd/user/vpn-switch-appsd.service"

# Canonical policy lives in packaging/polkit/ (deb copy is not the source of truth).
install -m 0644 "$ROOT/packaging/polkit/org.vpn_switch.priv.policy" \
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
Depends: libc6 (>= ${MIN_GLIBC}), libgcc-s1, libstdc++6, libgtk-3-0 | libgtk-3-0t64, libayatana-appindicator3-1 | libayatana-appindicator3-1t64, libxdo3, policykit-1, iproute2
Recommends: expect, network-manager, nftables
Homepage: https://vpn-switch.local
Description: Corporate multi-VPN route manager (CLI + GUI)
 VPN Switch runs several corporate VPNs in parallel and applies selective
 IP/CIDR/domain/app routes. Includes GUI with tray, CLI for automation,
 app cgroup/fwmark daemon, and a polkit-backed privileged helper.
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
echo "OK: $DEB (libc6 >= ${MIN_GLIBC})"
echo "Install: sudo apt install ./$(basename "$DEB")"
echo "First config: mkdir -p ~/.config/vpn-switch && cp -n /usr/share/doc/vpn-switch/examples/config.example.yaml ~/.config/vpn-switch/config.yaml"
