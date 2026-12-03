# VPN Switch — agent playbook

Configure VPNs and selective routing via the `vpn-switch` CLI. Prefer machine-readable output: `--format json`.

For humans, see `README.md`. Config example: `examples/config.example.yaml`.

## Prerequisites

- Config (default): `~/.config/vpn-switch/config.yaml`
- Binaries: `vpn-switch`, optionally `vpn-switch-gui`, `vpn-switch-priv` (pkexec helper), `vpn-switch-appsd` (app cgroup/fwmark daemon)
- App routing daemon (user systemd): `systemctl --user enable --now vpn-switch-appsd`
- First-run (if config missing):

```bash
vpn-switch config init
# optional: vpn-switch config init --from-example examples/config.example.yaml
```

- Health check:

```bash
vpn-switch doctor --format json
vpn-switch config validate --format json
vpn-switch config path
```

Override config: `vpn-switch --config /path/to/config.yaml …`

## Conventions

- Prefer `--format json` for all read commands.
- **Never** put passwords in YAML. Use `vpn secrets set` or `vpn add --password`.
- Secrets live in `~/.config/vpn-switch/secrets/<vpn-id>` (`chmod 600`).
- `enabled` — include VPN in **routing plans** (not “stay connected”).
- `keep_connected` — **GUI-only** auto-reconnect while the tray app runs. CLI cannot run the keep-alive loop.
- Changing `anyconnect.script` requires `--allow-script-change` on `vpn set`.

## Recipe: NetworkManager VPN

```bash
vpn-switch vpn add \
  --id office --name "Office VPN" \
  --source networkmanager \
  --nm-connection "Office VPN"

vpn-switch group add office apps --name "Apps"
vpn-switch entry add office --group apps --cidr 10.20.0.0/16
vpn-switch entry add office --group apps --domain jira.example.com
# Entire app via VPN table (needs appsd + nft + cgroup v2):
vpn-switch entry add office --group apps --app chrome --match binary

vpn-switch routes preview --vpn office --format json
vpn-switch routes apply --vpn office --format json
vpn-switch apps status --format json
vpn-switch vpn up office --format json
vpn-switch vpn status --format json

# Remove a stale profile from config (does not delete the NM connection):
vpn-switch vpn rm office --format json
```

## Recipe: App → uplink (LAN/Wi‑Fi)

Prefer GUI Traffic DnD → drop on Wi‑Fi/LAN → checkbox «Перенаправить всё от этого App».

Or edit `~/.config/vpn-switch/config.yaml` under `uplinks[].groups[].entries`:

```yaml
- type: app
  match: desktop   # or binary | path
  value: Cursor
```

Then:

```bash
systemctl --user enable --now vpn-switch-appsd
vpn-switch apps preview --format json
vpn-switch routes apply --format json
vpn-switch apps status --format json
```

App → VPN uses normal `vpn-switch entry add <vpn> --group … --app … --match …`.

## Recipe: Cisco AnyConnect

```bash
vpn-switch vpn add \
  --id ibs --name "IBS DMZ" \
  --source cisco_anyconnect \
  --host dmzconnect.example.com \
  --group IBSDMZ \
  --user alice \
  --vpn-bin /opt/cisco/anyconnect/bin/vpn \
  --password '…' \
  --keep-connected

# Or set/update secrets later (prefer stdin to avoid argv/ps):
echo '…' | vpn-switch vpn secrets set ibs --host … --group … --user … --password-stdin
vpn-switch vpn secrets show ibs --format json

# Optional legacy import:
vpn-switch vpn secrets import-legacy ibs

vpn-switch group add ibs dmz --name "DMZ"
vpn-switch entry add ibs --group dmz --ip 10.1.2.3

vpn-switch routes preview --vpn ibs --format json
vpn-switch routes apply --vpn ibs --format json
vpn-switch vpn up ibs --format json
```

Empty/omitted `anyconnect.script` uses the built-in expect/printf driver. Non-empty `--script` runs that helper instead.

## Update existing VPN

```bash
vpn-switch vpn set ibs --keep-connected true --underlay lan
vpn-switch vpn set office --enabled false
vpn-switch vpn set ibs --host new.example.com --password '…'
```

Omit a flag to leave that field unchanged (`vpn set` merges into current meta).

## Routing ops

| Command | Purpose |
| --- | --- |
| `routes preview [--vpn ID]` | Show planned `ip` commands |
| `routes apply [--vpn ID]` | Apply policy routes (may need pkexec) |
| `routes show [--vpn ID]` | Live routes |
| `routes refresh [--vpn ID]` | Re-resolve domains + apply |
| `routes clear [--vpn ID]` | Remove policy routes for VPN(s) |

Global `--dry-run` affects `routes apply`.

## Discovery / import

```bash
vpn-switch vpn sync --source all --format json   # draft disabled entries
vpn-switch export -o backup.yaml
vpn-switch import -i backup.yaml --merge
```

## Connect / disconnect

```bash
vpn-switch vpn list --format json
vpn-switch vpn status --format json
vpn-switch vpn status --watch
vpn-switch vpn up <id>
vpn-switch vpn down <id>
```

## Troubleshooting

| Symptom | What to do |
| --- | --- |
| Routes apply fails / needs elevation | Install/configure `vpn-switch-priv`; ensure pkexec policy |
| App routes not steering | `systemctl --user enable --now vpn-switch-appsd`; need nft + cgroup v2; table needs default route |
| AnyConnect hung “Connecting” | GUI with `keep_connected` forces down→up; or `vpn down` then `vpn up` |
| Script path change rejected | Pass `--allow-script-change` on `vpn set` |
| Auth failures | Update secrets; password is never in config.yaml |
| Unknown YAML field on old binary | Rebuild `vpn-switch` against current tree |

## Help

```bash
vpn-switch --help
vpn-switch vpn --help
vpn-switch vpn add --help
vpn-switch vpn set --help
vpn-switch vpn secrets --help
vpn-switch routes --help
vpn-switch apps --help
vpn-switch entry add --help
```
