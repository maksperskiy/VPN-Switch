# Build vpn-switch .deb against older glibc so the package runs on Ubuntu 20.04+
# / Debian 11+ (glibc 2.31). Native builds on Ubuntu 24.04 need GLIBC_2.39 and break
# on older desktops.
FROM ubuntu:20.04

ENV DEBIAN_FRONTEND=noninteractive
ENV RUSTUP_HOME=/usr/local/rustup
ENV CARGO_HOME=/usr/local/cargo
ENV PATH=/usr/local/cargo/bin:$PATH

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    curl \
    pkg-config \
    libgtk-3-dev \
    libayatana-appindicator3-dev \
    libxdo-dev \
    dpkg-dev \
    fakeroot \
    gzip \
    && rm -rf /var/lib/apt/lists/*

RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --default-toolchain stable --profile minimal \
    && rustc --version && cargo --version

WORKDIR /src
# Prefer offline-friendly cargo home on the mounted volume via env from host script.
CMD ["./packaging/deb/build-deb.sh"]
