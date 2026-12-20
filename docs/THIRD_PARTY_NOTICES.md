# Third-Party Notices — Kanso × Xo

All dependencies are audited to comply with the project's license boundaries:

## Notable Licenses & Obligations
- **`gotatun` (`0.11.0`)** — **MPL-2.0** (file-level copyleft). Used unmodified via `default-features = false, features = ["aws-lc-rs"]` for userspace WireGuard in `xo-proto`. Any modifications made directly to MPL-2.0 source files must remain available under MPL-2.0.
- **`ja4` (`0.3.3`)** — **`0BSD OR Apache-2.0`**. Used strictly for TLS `JA4` / `JA4_r` ClientHello fingerprinting. **Zero** FoxIO License 1.1 `JA4+` code (`JA4S` / `JA4H` / `JA4X`) is included in this repository.
- **`aws-lc-rs` (`1.20.0`)** — **`ISC AND (Apache-2.0 OR ISC)`**. Sole TLS/AEAD crypto provider across the workspace (zero `ring` default provider).
- **`rquickjs` / `rquickjs-sys` (`0.15.0`)** — **MIT** (bundles patched `quickjs-ng` verified to free `ret` in `js_atomics_store()`).
- **`rcgen` (`0.14.12`)** — **`MIT OR Apache-2.0`**.
- **`zip` (`9.10.0`)** — **MIT** (mitigates `RUSTSEC-2026-0548` / `CVE-2026-115905`).
- **`argon2` (`0.6.0`)** — **`MIT OR Apache-2.0`**.
- **`reqwest` (`0.13.5`)** — **`MIT OR Apache-2.0`**.
- **`etherparse` (`0.21.1`)** — **`MIT OR Apache-2.0`** (fixes `RUSTSEC-2026-0596`).
- **`smoltcp` (`0.14.0`)** — **`0BSD`**.
- **`loona-hpack` (`0.4.3`)** — **`MIT`** (fixes `CVE-2024-51502`).
- **`wintun-bindings` (`0.7.41`)** — **`MIT`**. Binary `wintun.dll` is distributed under the WireGuard LLC Wintun license and verified via `verify_binary_signature`.
- **`flutter_rust_bridge` (`2.13.0`)** — **`MIT`**.
- **`liquid_glass_widgets` (`1.31.0`)** — **`MIT`**.
