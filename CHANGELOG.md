# Changelog

All notable changes to **Kanso × Xo** will be documented in this file.

## [0.1.2] — Live XoEngine Proxy, XHTTP & Editable Node Sheet

### Highlights
- **Live HTTP/2 XHTTP Client (`xo-proto`)**: Implemented `stream-one`, `stream-up`, and `packet-up` over `h2 0.4.21` (`tokio::io::duplex`), default `["h2", "http/1.1"]` ALPN when TLS ALPN is omitted, duplicate header guards, and wired `XoTransportSpec::XHttp` into `XoVlessOutbound` (with explicit `XoError::FeatureDeferred` for other unwired VLESS transports).
- **Embedded Live `XoEngine` Proxy (`xo-ctl` / `kanso_app`)**: Wired real HTTP (`7890`) + SOCKS5 (`7891`) local listeners, real `HKCU` system proxy synchronization (auto-restored on exit), and 1-second live telemetry polling (speed, cumulative bytes, recent X-Ray events).
- **4-Tab Editable Node Editor (`kanso_app`)**: Added `基础 / 协议与加密 / 安全与传输 / JSON` lossless editor sheet and encryption badges on node cards / Outbound strip.
- **iOS C ABI Header Sync (`xo-ffi`)**: Synced `crates/xo-ffi/include/xo_ffi.h` with `cbindgen 0.29.4` output (`uintptr_t`, constants, doc comments).

## [0.1.1] — Bento Dashboard, Motion & Subscription Import

### Highlights
- **4-Row Bento Overview**: Real exit IP lookup, RSS memory telemetry, Google/GitHub service probes, quick switches, live connection table, and window pin toggle.
- **Motion & Insights Suite**: Spring anchored popup menus, halo empty emblem, radial tick gauge, animated sheets, and upgraded Insights monitor/analytics pages.
- **Subscription Import Fixes**: Added HTTP/HTTPS subscription URL fetching, local file import, and strict rejection of 0-node parses.
- **Window Controls**: Wired minimize/maximize/close caption button handlers and double-tap title bar maximize.

## [0.1.0] — Initial Public Release

### Highlights
- **Pure-Rust `Xo` Kernel (15 crates, zero Go runtime)**: `xo-core`, `xo-sub`, `xo-router`, `xo-dns`, `xo-tls`, `xo-proto`, `xo-engine`, `xo-tun`, `xo-ipc`, `xo-ctl`, `xo-ffi`, `xo-module`, `xo-mitm`, `xo-sync`, `xo-diag`.
- **Compile / Runtime Separation**: Heavy parsing (`serde-saphyr`), rule compilation, and `QuickJS-NG` bytecode precompilation run in host app / CLI; runtime only validates and `mmap`s read-only `XORULE` / `XOMOD1` snapshots (zero App Group SQLite to avoid `0xdead10cc`).
- **Orthogonal Tier 1 + Tier 2 Protocol Stack**: `Protocol × Security × Transport` covering Shadowsocks / SS-2022, Trojan, VLESS (REALITY / Vision / XHTTP), Hysteria2, VMess AEAD, TUIC v5, AnyTLS, and WireGuard (`gotatun 0.11.0`, zero `ring` / zero `boringtun`).
- **TLS & Fingerprinting**: Unified `aws-lc-rs` crypto provider preferring `X25519MLKEM768`, integrated `ja4 0.3.3` (`0BSD OR Apache-2.0`) offline self-check, and REALITY fallback verification.
- **Selective MITM & Sandbox**: Surge / Loon / Quantumult X module normalization, local `Xo Root CA` (`rcgen`), pinning bypass list, static recursion guard for `jaq`, and memory-capped `QuickJS-NG` sandbox (without `rust-alloc`).
- **Self-Hosted E2EE Sync & Redacted Diagnostics**: `Argon2id + AES-256-GCM` sync (WebDAV / S3 / R2 / LAN QR, excluding `DeviceLocalPolicy`), `xo-router::evaluate()` rule simulation, and `.zip` / `.pcapng` redacted diagnostic bundles.
- **Cross-Platform Client (`apps/kanso_app`)**: Flutter `3.50.3` UI with Windows single-window tray popover, `xo-helper` Windows service (`NRPT` / `SMHNR` / `WFP` Kill Switch), and `KansoTunnel` / `KansoWidgets` iOS Swift sources.
- **License**: `AGPL-3.0-only` (see `LICENSE` and `docs/THIRD_PARTY_NOTICES.md`).
