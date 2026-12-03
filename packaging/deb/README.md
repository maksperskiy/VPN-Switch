# Deb packaging

## Cause of `GLIBC_2.xx not found`

Rust binaries dynamically link against the **build host** glibc. A `.deb` built on Ubuntu 24.04 (glibc 2.39) will fail on Ubuntu 20.04 / older Mint (glibc 2.31) with errors like:

```text
vpn-switch-gui: /lib/x86_64-linux-gnu/libc.so.6: version `GLIBC_2.34' not found
```

**Fix:** build the package with `--docker` (Ubuntu 20.04 base → glibc 2.31). That package runs on Ubuntu 20.04+ / Debian 11+.

## Build (shareable — recommended)

```bash
# Docker required once
./packaging/deb/build-deb.sh --docker
# → dist/vpn-switch_<ver>_amd64.deb  (libc6 >= 2.31)
```

## Build (native — same glibc as this machine only)

```bash
sudo apt install build-essential pkg-config libgtk-3-dev \
  libayatana-appindicator3-dev libxdo-dev dpkg-dev fakeroot

./packaging/deb/build-deb.sh
# Warns if host glibc is new; OK for local use on the same OS generation.
```

## Install

```bash
sudo apt install ./dist/vpn-switch_0.3.4-1_amd64.deb
mkdir -p ~/.config/vpn-switch
cp -n /usr/share/doc/vpn-switch/examples/config.example.yaml \
  ~/.config/vpn-switch/config.yaml
vpn-switch doctor
vpn-switch-gui
```

Check target glibc: `ldd --version`

## Layout

| Staged path | Role |
| --- | --- |
| `usr/bin/vpn-switch` | CLI |
| `usr/bin/vpn-switch-gui` | GUI |
| `usr/bin/vpn-switch-appsd` | App cgroup/fwmark daemon |
| `usr/lib/systemd/user/vpn-switch-appsd.service` | user unit |
| `usr/libexec/vpn-switch-priv` | pkexec helper |
| `usr/share/polkit-1/actions/org.vpn_switch.priv.policy` | polkit |
| `usr/share/applications/vpn-switch.desktop` | launcher |

Dev helper under `/usr/local` remains via `./packaging/install-helper.sh`.

Docker build uses `target-glibc231/` (gitignored via `/target*`) so it does not overwrite a native `target/release`.
