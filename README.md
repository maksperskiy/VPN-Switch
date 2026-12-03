# VPN Switch

Локальный менеджер корпоративных VPN: несколько туннелей параллельно, трафик по спискам IP/CIDR/доменов, CLI для AI-агентов, десктоп UI с системным треем.

## Статус

**Phase 1–4:** core, CLI, providers/routing, GUI+tray, `vpn-switch-priv` + pkexec.  
**Deb:** каркас готов — `packaging/deb/` (сборка `./packaging/deb/build-deb.sh`).

Спеки: [docs/spec/00-index.md](docs/spec/00-index.md)  
Планы: [docs/superpowers/plans/](docs/superpowers/plans/)

## Сборка

```bash
export CARGO_HOME="$PWD/.cargo" RUSTUP_HOME="$PWD/.rustup"
export PATH="$CARGO_HOME/bin:$PATH"

make test          # cargo test -p vpn_switch_core
make clippy        # -D warnings
cargo build -p vpn-switch -p vpn-switch-gui -p vpn-switch-priv -p vpn-switch-appsd
# CI: .github/workflows/ci.yml (fmt, clippy, test, release build)
```

## Privileged helper (Phase 4)

`routes apply` / sanitizer / app marks вызывают `ip` / `cgroup` / `apps`. При `permission denied` core поднимает:

```text
pkexec vpn-switch-priv -- ip route replace …
pkexec vpn-switch-priv -- apps ensure wifi 51 30259 9051
```

Helper **повторно валидирует** argv по whitelist (`ip`, `cgroup`, `apps`). Не произвольный shell.

Установка:

```bash
cargo build -p vpn-switch-priv --release
./packaging/install-helper.sh
export VPN_SWITCH_PRIV=/usr/local/libexec/vpn-switch-priv
```

Polkit: `packaging/polkit/org.vpn_switch.priv.policy` (по умолчанию `auth_admin_keep`).

## Запуск

```bash
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
# опционально, если используете локальный toolchain репозитория:
# export CARGO_HOME="$PWD/.cargo" RUSTUP_HOME="$PWD/.rustup" PATH="$CARGO_HOME/bin:$PATH"

cargo run -p vpn-switch -- doctor --format json

# First-run: create starter config (empty VPN list + default uplinks)
cargo run -p vpn-switch -- config init
# or copy the full example:
# vpn-switch config init --from-example examples/config.example.yaml

# GUI (иконка в трее). При отсутствии конфига GUI предложит создать стартовый.
cargo run -p vpn-switch-gui
# или готовый бинарник:
# cargo build -p vpn-switch-gui
# ./target/debug/vpn-switch-gui --config ~/.config/vpn-switch/config.yaml
```

**Трей:** закрытие окна (X) или «Скрыть в трей» только прячет GUI — процесс и иконка остаются. Полный выход: пункт **Выход** в меню трея или в ⋯ окна. ЛКМ по иконке снова открывает окно.

**Добавить VPN:** кнопка «+ VPN» в списке (NetworkManager или AnyConnect).

**AnyConnect без `.sh`:** в настройках/добавлении задайте host/group/user/password; connect идёт через встроенный `expect` (fallback `printf`) + `vpn -s`. Пароль пишется в `~/.config/vpn-switch/secrets/<id>` (`chmod 600`), не в yaml. Кнопка «Импорт ~/.config/anyconnect/credentials». Непустой `anyconnect.script` — по-прежнему внешний скрипт.

**Настройки VPN:** кнопка «Настройки» на карточке VPN (в т.ч. underlay LAN/Wi‑Fi).

**LAN / Wi‑Fi:** в конфиге `uplinks` + `settings.default_uplink`. В GUI — блок Uplink (Default / Apply uplink routes). При падении iface — автоfailover default и underlay. Трафик: фильтр Wi‑Fi, hops LAN vs Wi‑Fi.

**Apps (по имени приложения):** entry `type: app` + `match: binary|path|desktop` в группе VPN или uplink. Маркировка через cgroup v2 + nft fwmark + `ip rule` (daemon `vpn-switch-appsd`). Новые IP процесса подхватываются автоматически. В Traffic DnD — галочка «Перенаправить всё от этого App».

```bash
systemctl --user enable --now vpn-switch-appsd
vpn-switch entry add office --group apps --app Cursor --match desktop
vpn-switch apps status --format json
vpn-switch routes apply --format json
```

Конфиг: `~/.config/vpn-switch/config.yaml` (`vpn-switch config init` или `examples/config.example.yaml`).

### Как добавить новый VPN source

1. Вариант в `crates/vpn_switch_core/src/config/model.rs` → `Source`.
2. Реализация `VpnProvider` в `crates/vpn_switch_core/src/providers/`.
3. Регистрация в `providers/registry.rs` → `provider_for`.
4. Валидация / `vpn sync` / CLI `parse_source` / GUI picker (`dialogs.rs`).
5. Строка source в README / AGENTS.md.

**Передача коллеге (.deb):** собирай через Docker (иначе на старых ПК будет `GLIBC_2.xx not found`):

```bash
./packaging/deb/build-deb.sh --docker   # Ubuntu 20.04 / glibc 2.31 → 20.04+
sudo apt install ./dist/vpn-switch_0.3.4-1_amd64.deb
```

Подробности: [packaging/deb/README.md](packaging/deb/README.md).

Агентам / автоматизации: [AGENTS.md](AGENTS.md) (CLI playbook, English).

## Структура

```text
crates/vpn_switch_core    # Service, providers, routing, whitelist
crates/vpn-switch         # CLI
crates/vpn-switch-gui     # egui + tray
crates/vpn-switch-priv    # pkexec whitelist helper
crates/vpn-switch-appsd   # user daemon: app → cgroup/fwmark
packaging/polkit          # polkit (dev /usr/local)
packaging/systemd         # vpn-switch-appsd.service
packaging/deb             # .deb stage + build-deb.sh
AGENTS.md                 # agent CLI playbook
```
