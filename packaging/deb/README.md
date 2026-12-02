# Deb packaging

## Build

```bash
# deps for build host
sudo apt install build-essential pkg-config libgtk-3-dev \
  libayatana-appindicator3-dev dpkg-dev fakeroot

./packaging/deb/build-deb.sh
# → dist/vpn-switch_0.2.0-1_<arch>.deb
```

## Install

```bash
sudo apt install ./dist/vpn-switch_0.2.0-1_amd64.deb
mkdir -p ~/.config/vpn-switch
cp -n /usr/share/doc/vpn-switch/examples/config.example.yaml \
  ~/.config/vpn-switch/config.yaml
vpn-switch doctor
vpn-switch-gui
```

## Layout

See [deb packaging design](../../docs/superpowers/specs/2026-12-02-deb-packaging-design.md).

| Staged path | Role |
| --- | --- |
| `usr/bin/vpn-switch` | CLI |
| `usr/bin/vpn-switch-gui` | GUI |
| `usr/libexec/vpn-switch-priv` | pkexec helper |
| `usr/share/polkit-1/actions/org.vpn_switch.priv.policy` | polkit |
| `usr/share/applications/vpn-switch.desktop` | launcher |

Dev helper under `/usr/local` remains via `./packaging/install-helper.sh`.
