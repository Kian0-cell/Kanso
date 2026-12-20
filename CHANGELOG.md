# Changelog

All notable changes to **Kanso × Xo** will be documented in this file.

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
