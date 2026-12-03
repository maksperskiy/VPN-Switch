.PHONY: fmt clippy test build deb help

help:
	@echo "Targets: fmt clippy test build deb"

fmt:
	cargo fmt --all

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

test:
	cargo test -p vpn_switch_core

build:
	cargo build --release -p vpn-switch -p vpn-switch-gui -p vpn-switch-priv -p vpn-switch-appsd

deb:
	./packaging/deb/build-deb.sh
