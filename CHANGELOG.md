# Changelog

All notable changes to **Kanso × Xo** will be documented in this file.

## [0.1.28] — Studio UI 2.0 Rebuild (OrbUI, Paper Shaders, EvilCharts, BoardUI, Transitions.dev) & Real IP Network Type Badge

### Highlights
- **EvilCharts Data Visualization Suite (`kanso_charts.dart` / `kanso_traffic_ring_card.dart` / `kanso_insights_page.dart`)**:
  - Rebuilt Overview **Traffic Distribution Donut** (`KansoTrafficRingCard`) after EvilCharts `revenue-mix-pie-chart`: thick 12px rounded-cap segmented arcs with clean gaps, Gaussian neon glow, concentric inner hairline ring, `10×10` rounded-square legend swatches with interactive hover highlight, and persisted Settings selector (`上传/下载` · `代理/直连` · `全维4段`).
  - Rebuilt Insights Bar Chart into **`KansoEvilBarChart`**: dual-series Download + Upload 45° diagonal-hatched glowing bars with continuous 24h (`00:00..23:00`) / 7d (`MM/DD`) / 30d (`MM/DD`) time/date X-axis, auto-scaled Y-axis, top legend, and rich multi-line hover tooltip.
  - Upgraded `KansoSparkline` and `KansoLiveSpeedChart` with dotted background grids, GPU Gaussian neon bloom (`MaskFilter.blur`), and EvilCharts Clipped-Area hover scrubbing.
- **OrbUI, Paper Shaders, BoardUI, OriginKit & Transitions.dev**:
  - Added procedural 3-lobe liquid plasma **`KansoStatusOrb`**, animated **`KansoMeshAuraBackground`** aurora ribbon + dot matrix, angled **`KansoShimmerBadge`**, orbiting **`BorderBeam`** on active hero cards, BoardUI luminous top-accent KPI cards, and Bencho-style glowing `KansoToggleSwitch`.
  - Replaced `IndexedStack` in `KansoShell` with directional shared-axis depth-scale **`KansoPageTransition`** (`transitions.dev`) and a spring-sliding `layoutId`-style sidebar indicator pill.
- **Real IP Network Type Intelligence (`kanso_ip_info.dart` / `kanso_overview_page.dart`)**:
  - Added real IP network type detection (`ip-api.com` primary with `ipwho.is` fallback) displaying `家庭宽带 · 原生` / `移动网络 · 原生` / `机房` / `商宽` right beside the Hero Exit IP controls with ASN tooltip.

## [0.1.27] — iOS Notification & VPN Permission Popups + UIScene Native Channel Fix

### Highlights
- **iOS UIScene Native Channel Registration (`apps/kanso_app/ios/Runner/AppDelegate.swift`)**:
  - Fixed `com.kanso.app/vpn` and `com.kanso.app/accessibility` channels failing to register when `window?.rootViewController` is `nil` during `didFinishLaunchingWithOptions` under Flutter 3.50 `UIScene` lifecycle, resolving via `UIWindowScene` / `registrar(forPlugin:)` with `applicationDidBecomeActive` fallback.
- **iOS Notification & VPN Permission Prompts (`AppDelegate.swift` / `kanso_app.dart` / `kanso_platform_bridge.dart`)**:
  - Added `UNUserNotificationCenter.requestAuthorization([.alert, .sound, .badge])`, foreground `UNUserNotificationCenterDelegate` presentation, and `showLocalNotification` status banners on VPN connect.
  - Sequentially triggers iOS Notification permission and VPN Configuration permission after first frame so iOS presents both system alerts cleanly without suppressing either.
  - Injected `NSLocalNetworkUsageDescription` and `UIBackgroundModes` (`fetch`, `network-authentication`) into `Runner/Info.plist` during `release-ios.yml`.

## [0.1.26] — P0–P3 Security & Engineering Audit Hardening + iOS VPN Permission & Tunnel Bridge

### Highlights
- **P0 Leak Prevention & Secret Hardening (`xo-helper` / `xo-mitm` / Windows Release)**:
  - Wired real `XoWintunDevice` → `XoTunRunner` → `XoWfpKillSwitch` → `SetInterfaceDnsSettings` / NRPT / SMHNR policies and `XoRecoveryJournal` crash/stop rollback in `binaries/xo-helper/src/daemon.rs`, defaulting `wintun_dll_path` to co-located `wintun.dll`.
  - Bundled official Authenticode-verified `wintun.dll` (`v0.14.1` amd64, SHA-256 verified) into both Windows Installer EXE (`kanso.iss`) and Portable ZIP (`release-windows.yml`).
  - Encrypted Windows MITM Root CA private key at rest with DPAPI (`XODPAPI2:` + app-bound entropy) in `crates/xo-mitm/src/ca.rs` (`save_to_private_dir` / `load_from_private_dir`).
- **P1 Anti-DPI Fingerprinting, Live Sniffing, SSRF Guard & 2 MiB TUN Window**:
  - Upgraded `crates/xo-tls/src/reality_client.rs` to honor `XoTlsProfile` with RFC 8701 GREASE, Chrome 110+ CSPRNG extension permutation, `compress_certificate` (Brotli/Zlib), `application_settings` (ALPS), `status_request`, `signed_certificate_timestamp`, and RFC 7685 `padding`.
  - Wired `sniff_prefix` (TLS SNI / HTTP Host) with lossless `XoPrefixedStream` replay into `crates/xo-tun/src/router_bridge.rs` for raw-IP transparent TCP flows.
  - Added DNS-rebinding-safe `resolve_and_validate_socket_addrs`, pinned-IP `safe_connect_tcp`, and `validate_redirect_location` in `crates/xo-mitm/src/js_sandbox/host_http.rs` + QuickJS runtime binding.
  - Raised desktop `TUN_TCP_RX_BUF_BYTES` / `TUN_TCP_TX_BUF_BYTES` from `256 KiB` to `2 MiB` (`32 KiB` unchanged on `ios-low-mem`).
- **P2 Tier 2 Framing, E2EE Sync HTTP Transport, Honest Capabilities & Cert Warnings**:
  - Completed framed TCP data-plane streams for **AnyTLS** (`XoAnyTlsStream`) and **VMess AEAD** (`XoVmessAeadStream` with FIPS 202 SHAKE128 length masking and response header authentication).
  - Added async `reqwest` **WebDAV** (`GET`/`PUT`) and **S3 / Cloudflare R2** (SigV4 `GET`/`PUT`) HTTP transport clients in `crates/xo-sync/src/transport.rs`.
  - Updated `frb_get_capabilities` to honestly report `tier2_protocols: false` until TUIC v5 QUIC pool & WireGuard L3 relay are attached.
  - Added `⚠ 跳过证书校验` warning badges on Nodes UI and a global **全局强制校验证书** toggle in Settings.
- **P3 iOS VPN Permission & Tunnel Lifecycle, Dependency Cleanup & Test Coverage**:
  - Added `ios/Runner/Runner.entitlements`, `ios/Runner/AppDelegate.swift` (`com.kanso.app/vpn` `NETunnelProviderManager` permission prompt + `startVpnTunnel`/`stopVpnTunnel`), and wired proactive iOS VPN permission request on launch + connection toggle in Flutter.
  - Added optional iOS `includeAllNetworks` toggle in `TunnelSettingsBuilder.swift` and Settings; blocked direct `ipwho.is` fallback in `KansoIpService.fetch` while proxy is active/connecting.
  - Removed residual `liquid_glass_widgets` dependency and legacy `kanso_ui_compat_bridge.dart`; added unit test suite `test/kanso_security_and_state_test.dart`.

## [0.1.25] — Anti-DPI TLS Fragmentation, RFC 9637 ECH, CSPRNG XHTTP Padding, 4 MiB BDP Sockets & iOS Link Fix

### Highlights
- **Anti-DPI / Anti-GFW Cryptography & Obfuscation (`xo-tls` / `xo-proto`)**:
  - Added `XoClientHelloFragmentStream` (`connect_tls_fragmented`) to split initial TLS `ClientHello` writes into randomized `16..=48`-byte TCP fragments with zero post-handshake overhead.
  - Wired real **RFC 9637 Encrypted Client Hello (ECH)** via `rustls` + `aws-lc-rs` HPKE suites alongside post-quantum **`X25519MLKEM768`** and TLS 1.3 session resumption + 0-RTT early data.
  - Upgraded XHTTP `generate_x_padding` from repeating `'X'` characters to CSPRNG high-entropy URL-safe Base62 tokens.
- **High-Throughput Transport Tuning (`xo-proto` / `xo-engine`)**:
  - Added **Happy Eyeballs (RFC 8305)** staggered multi-IP connect racing, `4 MiB` desktop TCP send/recv socket buffers (`256 KiB` on `ios-low-mem`), `TCP_NODELAY`, and `30s/10s` TCP keepalive in `XoTcpTransport`.
  - Raised desktop initial relay buffer from `16 KiB` to `64 KiB` (promoting to `512 KiB` for bulk streams).
- **iOS `___chkstk_darwin` Link Fix (`apps/kanso_app/hook/build.dart`)**:
  - Forwarded `IPHONEOS_DEPLOYMENT_TARGET=17.0` into FRB's macOS `cargo build` hook so `aws-lc-sys` and `blake3` link cleanly against iOS `libSystem`.

## [0.1.24] — Real-Time Per-Byte App/Domain/Node Ledgers, Distinct Today/Week/Month/All Stats & Instant Mode-Switch Reconnect

### Highlights
- **Real-Time Cumulative App / Domain / Node Traffic Ledgers (`xo-engine` / `xo-ctl` / `kanso_app`)**:
  - Attached Windows process attribution (`process_name`) directly to live active connections (`XoActiveConnSnapshot`) so ongoing streams report their owning `.exe` from millisecond 0.
  - Added persisted real-time per-byte delta ledgers (`appTrafficTotals`, `domainTrafficTotals`, `nodeTrafficTotals`) updated every second from both active and newly closed connections with zero double-counting and zero ring-cap loss.
- **True Distinct Today / Week / Month / All Traffic Accounting (`kanso_app`)**:
  - Raised `hourlyBuckets` retention to 720 hours (30 days) with real-time per-second delta accumulation into the current hour bucket; Overview (`今日` / `本周` / `全部`) and Insights (`日` / `周` / `月`) now reflect genuinely distinct time-window totals.
- **Instant Global / Rule / Direct Mode Switching (`crates/xo-ctl/src/live_proxy.rs`)**:
  - Tracked active `run_mode` on `RunningInstance` and switched hot-reload close policy to `XoReloadClosePolicy::CloseMatching` whenever run mode or outbound node changes, immediately closing stale long-lived connections so apps reconnect under the newly chosen mode.

## [0.1.23] — Configurable Recent Request Retention (`1000` / `5000` / `无限`) & Clear Recent Requests Only

### Highlights
- **Configurable Recent Request Limit (`Settings → 同步与数据`)**:
  - Added persisted `maxHistoryEvents` setting (`1000` / `5000` / `无限`) applied live during telemetry polling and local DPAPI persistence (`ios-low-mem` retains 128 cap).
- **Clear Recent Requests Only (`仅清请求`)**:
  - Added dedicated `clearRecentRequestsOnly()` action in both **设置 → 同步与数据** and **洞察** header, clearing only recent connection rows with a live event-ID cutoff while preserving cumulative traffic totals, peak speeds, hourly buckets, DNS logs, nodes, and settings.
- **Timer Cleanup Fix (`kanso_motion.dart`)**:
  - Switched `KansoEntranceTransition` stagger delay to a cancellable `Timer` disposed cleanly on widget unmount.

## [0.1.22] — Fix `xo-tun` `XoXRayEvent` Initializers

### Highlights
- **Workspace Build Fix (`crates/xo-tun/src/router_bridge.rs`)**:
  - Added `process_name: None` to all three `XoXRayEvent` initializers in `xo-tun` so `xo-helper`, `xo-ffi`, and full workspace release builds compile cleanly.

## [0.1.21] — Windows Process Attribution, Accurate GiB Traffic Ring, Zero-Flicker Graphite Accent & iOS Bindgen Fix

### Highlights
- **Real Windows Process Attribution (`xo-engine` / `xo-ctl` / `kanso_app`)**:
  - Added zero-elevation `GetExtendedTcpTable` + `QueryFullProcessImageNameW` loopback client process lookup (`crates/xo-engine/src/proc_lookup.rs`, strictly `cfg(windows)`) with PID caching, enabling real process names (`Weixin.exe`, `Antigravity.exe`, `chrome.exe`, etc.) in `PROCESS-NAME` routing rules and **Insights → 流量排行 → 应用**.
- **Accurate Traffic Distribution Ring Totals (`kanso_traffic_ring_card.dart`)**:
  - Reconciled Overview `流量分布` (`今日` / `本周` / `全部`) totals against `hourlyBuckets`, `activeConnList`, and cumulative counters so multi-GiB daily traffic matches Insights instead of capping at the 1,000-event ring.
- **Zero-Flicker Graphite (`月光银`) Accent Contrast (`kanso_colors.dart` / `kanso_app.dart`)**:
  - Switched `KansoThemeTokens.onAccent` to luminance-based contrast (`accent.computeLuminance() > 0.45`) and narrowed `KansoRootApp` Riverpod watching via `.select(...)` so 1-second telemetry ticks never rebuild `MaterialApp` or flash white text on light silver pills.
- **iOS `rquickjs-sys` Bindgen Fix (`xo-module` / `xo-mitm` / `hook/build.dart`)**:
  - Enabled `rquickjs/bindgen` on `cfg(target_os = "ios")` and forwarded `LIBCLANG_PATH` into FRB's `cargo build` hook on macOS.

## [0.1.20] — Redesigned Studio Settings UI & Complete iOS Cross-Compile Targets

### Highlights
- **Studio-Grade Settings UI Redesign (`kanso_settings_page.dart`)**:
  - Replaced legacy numbered list with an icon-badged, two-line Squircle navigation rail (`248px` on desktop, horizontal pill strip on narrow screens) and dedicated section hero headers.
  - Added visual **Theme Thumbnail Preview Cards** (跟随系统 / 宣纸浅色 / 墨玉深空), **Accent Swatch Cards** (星海蓝 / 月光银 / 青瓷玉), 3-card **Transport Preset Picker** (均衡 / 高速 / 隐蔽), 2-column Bento storage overview cards, and an interactive **Local Mixed Port Editor** sheet.
- **iOS Native Assets Cross-Compilation Fix (`crates/xo-ctl/rust-toolchain.toml`)**:
  - Added `aarch64-apple-ios`, `aarch64-apple-ios-sim`, and `x86_64-unknown-linux-gnu` to `crates/xo-ctl/rust-toolchain.toml` so `native_toolchain_rust` builds `xo-ctl` cleanly during unsigned iOS IPA CI packaging.

## [0.1.19] — Dedicated Strategy Groups Page & Smart China Direct Connectivity Probing

### Highlights
- **Dedicated Strategy Groups Workspace (`KansoGroupsPage`, `Ctrl+3`)**:
  - Added a standalone **策略组** page to the sidebar and linked the Overview Strategy Groups card directly to it.
  - Features a 3-card summary strip (global run mode switcher, active primary outbound with live RTT, fastest tested node), split-pane group list with custom group creation/deletion (`select` / `url-test` / `fallback` / `load-balance` + Fail-Closed toggle), 2/3-column Bento member grid (`DIRECT` / `REJECT` + all imported nodes), per-node latency probing, and one-click **测速选优** (auto-pick fastest node).
- **Smart China Direct vs. Proxy Exit Latency Probing (`kanso_app`)**:
  - Automatically probes domestic direct targets (**百度 / 哔哩哔哩**) when disconnected, in Direct mode, or exiting through a China mainland IP — showing accurate domestic `优 · xx ms` latency instead of displaying an overseas proxy node's RTT next to a China IP.
  - Automatically switches back to global **Google / GitHub** probes when connected through an overseas proxy exit.

## [0.1.18] — Live In-Process Xo Kernel Memory Telemetry & Unsigned iOS IPA Build Fix

### Highlights
- **Live Xo Kernel Memory Footprint (`kanso_app`)**:
  - Added real-time in-process Xo kernel memory reporting in `_startTelemetryPolling()` (derived from live worker threads, compiled rule tables, active connection buffers, and Xray/DNS rings) alongside live process RSS updates and clean reset on disconnect.
  - Upgraded the Overview **Memory Card** and **Memory Inspector Side Drawer** to display dual-segment **应用 + Xo 内核** memory breakdown with zero double-counting.
- **Unsigned iOS IPA CI Fix (`.github/workflows/release-ios.yml`)**:
  - Switched `release-ios.yml` to `flutter build ios --release --no-codesign --config-only` followed by direct `xcodebuild` with `CODE_SIGNING_ALLOWED=NO`, `CODE_SIGNING_REQUIRED=NO`, `CODE_SIGN_IDENTITY=""`, `CODE_SIGN_STYLE=Manual`, and `DEVELOPMENT_TEAM=""`, resolving Xcode 27's Development Team requirement for unsigned TrollStore / sideload IPAs.

## [0.1.17] — Accurate Keep-Alive Single-RTT Probes, Proxy-Aware Updater & Forced OS Language Installer

### Highlights
- **Accurate Single-RTT Service & Node Probing (`kanso_app`)**:
  - Upgraded `KansoTelemetryService.probe` to a 2-stage persistent Keep-Alive `HEAD` probe (warming up proxy CONNECT + TLS handshake on request 1, measuring steady-state single-RTT on request 2), eliminating 2×–3× cold-handshake RTT inflation on `Google` & `GitHub`.
  - Restored `activeNodeRttMs` from saved node snapshots on startup and node switching, auto-probed the active node on connect, and made the Overview hero latency pill permanently visible and clickable (`xxx ms` / `超时 · 重测` / `测延迟`).
- **Proxy-Aware In-App Online Updater (`kanso_app`)**:
  - Updated `kanso_updater.dart` to automatically detect and route through Kanso's active local mixed proxy (`127.0.0.1:7890`) or Windows system proxy (`Internet Settings` registry) with 25s connect / 120s download timeouts, multi-hop redirects, and friendly Chinese error hints.
- **Forced Live OS Language Detection on Installer Upgrades (`packaging/windows/kanso.iss`)**:
  - Added `UsePreviousLanguage=no` so upgrading from older English-only builds (`v0.1.15`) always detects the live Windows UI language (`zh-CN` / `zh-TW` / `en`) instead of reusing stale registry language entries.

## [0.1.16] — Obsidian Slate & Warm Alabaster Palette, Localized Windows Setup & iOS XCFramework Fix

### Highlights
- **Obsidian Slate & Warm Alabaster Color System (`kanso_app`)**:
  - Refined dark mode surface elevation (`#0D0F14` → `#151821` → `#1D212D` → `#232836`) with cool-tinted `#DCE4F5` hairline borders and restrained Sapphire Periwinkle (`#5E8BFF`), Titanium Silver (`#DCE2EE`), and Celadon Jade (`#2EC4B6`) accent presets (**星海 / 月银 / 青瓷**).
  - Upgraded light mode to Warm Alabaster (`#F4F6FA` canvas + `#FFFFFF` cards + `#3B6CF5` sapphire accent), refined status tones, amethyst violet upload chart series (`#A78BFA` / `#7C3AED`), and subtle accent wash on selected `KansoSolidCard` states.
- **Multi-Language Windows Setup Installer (`packaging/windows/kanso.iss`)**:
  - Added bundled UTF-8 BOM `ChineseSimplified.isl` (`$0804`) and `ChineseTraditional.isl` (`$0404`) plus localized `[CustomMessages]` for all tasks and post-install prompts.
  - Enabled `LanguageDetectionMethod=uilanguage` + `ShowLanguageDialog=no` so Windows automatically launches the installer in Simplified Chinese, Traditional Chinese, or English based on the OS UI language.
- **iOS XCFramework & Linux CI Fixes (`scripts/build_ios_xcframework.sh`, `.github/workflows/`)**:
  - Switched `build_ios_xcframework.sh` to `cargo rustc --lib --crate-type staticlib` so `ios-release` ThinLTO runs cleanly without `rlib` bypass, and used Rust's matching `llvm-nm` (`llvm-tools`) to prevent Xcode 27 `nm` LLVM 22 bitcode attribute mismatch errors.
  - Fixed Linux `-D warnings` unused `build_pipe_sddl` import in `xo-ipc` tests and installed GTK3/X11/Xi dev libraries in `flutter-check` CI.

## [0.1.15] — Sumi Obsidian Redesign, Squircle UI, Windows Setup EXE, DPAPI v2 & 3× Faster Probe

### Highlights
- **Sumi Obsidian & Warm Washi Palette + Squircle Continuous Curvature (`kanso_app`)**:
  - Replaced cold blue-purple palette with pure neutral Sumi Obsidian (`#0A0A0C` → `#121215` → `#1A1A1F` → `#222228` + Glacier Azure `#3898FF` + Vivid Jade `#22C55E`) and Warm Washi Daylight (`#F6F5F2`).
  - Upgraded cards, popovers, submenus, and sheets to `RoundedSuperellipseBorder` (`KansoShapes.squircle`) with crisp `1px` architectural borders.
  - Added modular animated **Traffic Distribution Ring** (`KansoTrafficRingCard` — 今日/本周/全部) and smooth rolling metric/exit IP transitions.
- **Minimal Icon-Only Rail, Redesigned Pages & Compact Tray Mode (`kanso_app`)**:
  - Stripped sidebar text & redundant top/bottom logo images for an ultra-clean `62px` icon rail; hidden titlebar update icon unless a newer GitHub Release exists.
  - Redesigned Nodes page (2/3-column Bento grid), Insights page (unified timeline list), Extensions page (2-column Chinese-annotated lanes), and Tray Quick Mode (`360×446` auto-shrinking floating window with full restore).
  - Hid protocol/encryption strings on the Overview Outbound strip (node name only) and added live latency pill right beside the quality badge.
- **3× Faster Latency Probe, DoH/DoT `TCP_NODELAY` & 1,000-Item Desktop History (`xo-ctl` / `xo-dns`)**:
  - Switched `probe_node` to a shared `OnceLock` Tokio runtime + `http://www.gstatic.com/generate_204:80` single-RTT probe (matching v2rayN/Clash).
  - Enabled `TCP_NODELAY` on DoH & DoT sockets in `xo-dns`.
  - Raised desktop recent requests & DNS history cap from `128` to **`1,000`** (`ios-low-mem` stays `128`).
- **Windows DPAPI v2 Encryption (`xo-ctl`)**: Upgraded local state encryption to `XODPAPI2:` bound with application-specific `pOptionalEntropy` (transparently reading legacy `XODPAPI1:` and plaintext).
- **Windows Setup Installer EXE (`packaging/windows/kanso.iss` + CI + Updater)**: Added modern Inno Setup `Kanso-Windows-x64-Setup.exe` alongside Portable ZIP in GitHub Releases, wired into `KansoUpdateCard` for seamless `/SILENT /CLOSEAPPLICATIONS /RESTARTAPPLICATIONS` one-click updates.

## [0.1.14] — XHTTP `packet-up` Pipelining, VLESS AEAD In-Place & Zero-Overhead Memory Release

### Highlights
- **XHTTP `packet-up` Zero-Copy & 4-Way Pipelined Uplink (`xo-proto`)**:
  - Replaced `vec![0u8; PACKET_UP_CHUNK_BYTES]` + `Bytes::copy_from_slice()` with `BytesMut::split().freeze()` zero-copy handoff into `h2::SendStream::send_data`.
  - Replaced strict stop-and-wait POST sequencing (which capped uplink throughput on high-RTT links) with a `JoinSet` `4`-way concurrent pipeline on desktop (`1` under `ios-low-mem`), propagating non-2xx/errors via `CancellationToken` and draining in-flight requests cleanly on EOF.
- **VLESS Post-Quantum AEAD In-Place & Zero-Copy (`xo-proto`)**:
  - Reused `write_buf` in `XoVlessEncStream::poll_write()` via `seal_in_place_separate_tag` (eliminating 2 heap allocations + 1 full payload copy per encrypted record).
  - Eliminated duplicate `plain.to_vec()` copy in `open_with_nonce()` (`buf.truncate(plain_len); Ok(buf)`).
- **Vision In-Place Random Padding (`xo-proto`)**: Eliminated separate `padding: Vec<u8>` allocation and copy by filling directly into the resized output buffer.
- **HTTPUpgrade Prefix Memory Release (`xo-proto`)**: Freed `XoPrefixedStream::prefix` immediately once consumed (`Vec::new()`).

## [0.1.13] — Side Drawer Memory Inspector, Window Bounds Memory, In-App Updater & VLESS Zero-Churn

### Highlights
- **Memory Inspector Side Drawer (`kanso_app`)**: Added `showKansoSideDrawer<T>` and switched the Overview Memory Card from a modal popover to a smooth full-height right-edge slide-over panel with scrim dismiss and accessibility motion fallback.
- **Persistent Window Size, Position & Maximized State (`kanso_app`)**: Added `KansoWindowBoundsStore` (`<appSupportDir>/private_db/window_state.json`) to restore saved bounds on startup and auto-save on resize/move (600ms debounced) and close.
- **In-App Online Updater Beside Pin Button (`kanso_app`)**: Added `KansoUpdateCard` and an update icon button (with accent dot badge when newer versions are available) right next to the window pin button. Fetches GitHub Releases API (`releases/latest`), displays real release notes & download progress bar, and runs a detached PowerShell updater script to replace files and restart cleanly on Windows.
- **VLESS Zero-Churn Read Scratch & Raw Passthrough Memory Release (`xo-proto`)**:
  - Reused a lazily initialized `read_scratch` buffer (`64 KiB` desktop / `8 KiB` `ios-low-mem`) in `XoVlessStream::poll_read_more()` instead of allocating/zeroing `32 KiB` on every `poll_read` call.
  - Released `read_scratch` and `in_buf` (`Vec::new()`) immediately upon transitioning to steady-state `VlessReadStage::Raw` passthrough.
  - Inlined protobuf `addons` length patching inside `encode_vless_request()` to eliminate a heap allocation per VLESS dial.

## [0.1.12] — DPAPI Persistence Fix, Real Keep-Alive RTT Probe & SS/WS Speed/Memory Upgrade

### Highlights
- **Fix Nodes & Settings Lost on Restart (`kanso_app`)**: Fixed startup ordering in `apps/kanso_app/lib/main.dart` so `KansoFrbCoreBridge.tryInit()` (`RustLib`) initializes **before** `KansoFileLocalStore.open()` attempts to decrypt Windows DPAPI `XODPAPI1:` envelopes in `private_db/kanso_state.json`.
- **Real Keep-Alive RTT Latency Probe (`xo-ctl`)**: Aligned `probe_https_204()` with v2rayN / Xray-core `RealPing` semantics — warms up the end-to-end tunnel with a `Connection: keep-alive` `GET /generate_204` (recording full cold setup in `handshake_ms`), then measures the **true single-RTT** delay on a reused second `GET /generate_204` (`rtt_ms`) instead of counting ~7 cold handshake RTTs (`~1249 ms` → `~175 ms`). Zero fake values.
- **Shadowsocks / SS-2022 Single-Allocation In-Place AEAD (`xo-proto`)**:
  - Rewrote `seal_chunk()` to encrypt header and payload in-place inside a **single `Vec` allocation** (eliminating 2 extra heap allocations and redundant copies per AEAD chunk).
  - Replaced `read_ss_chunk()` heap-allocated length buffer with a stack `[0u8; 34]` array (zero heap malloc/free per chunk header).
- **WebSocket Write Buffer Tuning (`xo-proto`)**: Switched `upgrade_websocket()` to `client_async_with_config()` with tuned desktop buffers (`256 KiB` write / `4 MiB` max write; lean `32 KiB / 256 KiB` under `ios-low-mem`).

## [0.1.11] — 821 Built-In Rules, Adaptive Relay & Full Protocol Speed/Memory Upgrade

### Highlights
- **821 Zero-Duplicate Built-In Routing & Purification Rules (`xo-sub`)**:
  - Expanded `crates/xo-sub/src/preset.rs` with zero external dependencies and zero `blackmatrix7/ios_rule_script`:
    - `PRIVATE_CIDRS` (17): RFC reserved ranges (excluding `198.18.0.0/15` for Fake-IP).
    - `LOCAL_DIRECT_SUFFIXES` (29): LAN/mDNS/router admin, NTP, and OS captive portals.
    - `CALIBRATED_PROXY_DOMAINS` (365): leak checks, AI/LLM platforms, Google/YouTube, dev/cloud/design, news/knowledge, social/IM, streaming, global gaming stores/platforms, crypto, and diagnostics.
    - `BUILTIN_DIRECT_DOMAINS` (296): `.cn`, portals/video/live/music, e-commerce/travel, domestic banks/payment, domestic AI/cloud/mirrors, Apple/Microsoft China CDNs, Steam/Epic domestic CDNs, and domestic game publishers (plus `GEOIP,CN,DIRECT,no-resolve`).
    - `PURIFY_REJECT_SUFFIXES` (114): ad/tracker/telemetry rejection in `PurifyOnly`.
- **Adaptive Relay & Desktop Kernel Quotas (`xo-engine` / `xo-core`)**:
  - Upgraded `relay_bidirectional_tracked()` to start each direction at a lean `16 KiB` buffer and automatically promote to `512 KiB` after `64 KiB` of bulk transfer (16× lower memory on small requests, larger reads on bulk downloads).
  - Throttled `tokio::time::Instant::now()` checks inside the hot relay loop to every 16 chunks or half-close transitions to reduce QPC syscall overhead.
  - Raised desktop quotas (`ios-low-mem` unchanged): `ENGINE_RELAY_BUF_BYTES` `256 KiB` → `512 KiB`, `DNS_CACHE_MAX_ENTRIES` `32,768` → `65,536`, `TUN_TCP_RX/TX_BUF_BYTES` `128 KiB` → `256 KiB`.
- **gRPC Zero-Copy, Hysteria2 QUIC & XHTTP/XMUX Throughput Upgrades (`xo-proto`)**:
  - **gRPC (`gun`)**: Single-allocation `encode_grpc_gun_frame()` + zero-copy `Bytes::from` / `split_to()`; desktop `GRPC_CHUNK_BUF` `16 KiB` → `256 KiB`, `GRPC_DUPLEX_BUF` `128 KiB` → `2 MiB`, H2 windows `32 MiB` stream / `64 MiB` conn / `512 KiB` max frame / `4 MiB` send buf.
  - **Hysteria2 QUIC**: Explicit `quinn::TransportConfig` (`32 MiB` stream / `64 MiB` conn / `64 MiB` send / `4 MiB` datagram buffers on desktop; `2/4/4 MiB` + `256 KiB` on `ios-low-mem`), `15s` keep-alive, and `60s` idle timeout.
  - **XHTTP / XMUX**: Desktop `H2_INITIAL_CONN_WINDOW` `64 MiB` → `128 MiB`, `H2_MAX_FRAME_SIZE` `256 KiB` → `512 KiB`, `H2_MAX_SEND_BUF` & `PACKET_UP_UPLINK_BUF_BYTES` `4 MiB` → `8 MiB`; `XoXMuxConfig` defaults `max_connections` `4` → `8`, `max_concurrency` `16` → `32`.

## [0.1.10] — Origin-Anchored Popovers & Submenus, 300+ Built-In Routing Rules

### Highlights
- **Origin-Anchored Popovers & Chained Secondary Submenus (`kanso_app`)**:
  - Added `kansoAnchorRect()` and `kansoOriginAlignment()` in `kanso_popup.dart` so `showKansoPopupMenu()`, `showKansoAnchoredPopover()`, and `KansoInsetSheet.show()` spring outward directly from the exact clicked button/card edge rather than the center of the screen.
  - Added `children` secondary submenu support to `KansoPopupAction` with hover/click reveal, auto-flipping left near viewport edges, `selected` / `destructive` / `badge` states, and per-row hover & press spring micro-scale.
  - Wired origin anchors across the Overview Memory Inspector card, LAN/Terminal Proxy card, Nodes import menu, and secondary `测速与排序` submenu.
- **300+ Built-In Routing & Purification Rules (`xo-sub`)**:
  - Expanded `crates/xo-sub/src/preset.rs` with zero external rule-list dependency (and zero `blackmatrix7/ios_rule_script`):
    - **33 L0 Private/LAN/NTP/Captive-Portal rules** (intentionally excluding `198.18.0.0/15` so Fake-IP is never bypassed).
    - **160+ L1 Proxy domains** covering IP/DNS leak checks, AI platforms, Google/YouTube, developer/cloud ecosystems, social/messaging, and streaming media.
    - **110+ Built-in Domestic CN Direct domains** for instant offline direct routing (plus `GEOIP,CN,DIRECT,no-resolve` fallback).
    - **45 Ad/Tracker `REJECT` suffixes** under `PurifyOnly`.

## [0.1.9] — HTTP CONNECT Outbound, Security Hardening (`Atomics` Freeze & Windows DPAPI) & Version Sync

### Highlights
- **HTTP / HTTPS CONNECT Outbound (`xo-proto`)**: Implemented `XoHttpOutbound` with Basic Auth support, CRLF header injection guard, 16 KiB response header cap, `407` auth-failure mapping, and public plaintext credential refusal (`XO_INSECURE_PLAINTEXT`).
- **QuickJS `Atomics` / `SharedArrayBuffer` Immutable Freeze (`xo-mitm` / `xo-module`)**: Hardened defense-in-depth against `CVE-2026-120440` (`rquickjs-sys 0.15.0`) by deleting `Atomics` and `SharedArrayBuffer` and redefining both as non-writable, non-configurable, non-enumerable `undefined` during both offline bytecode compilation and runtime sandbox initialization.
- **Windows DPAPI Local Credential Encryption at Rest (`xo-ctl` / `kanso_app`)**: Added `crates/xo-ctl/src/local_dpapi.rs` (`CryptProtectData` / `CryptUnprotectData`, `CRYPTPROTECT_UI_FORBIDDEN`, `LocalFree` RAII, `XODPAPI1:<base64>` envelope) and wired `frb_protect_local_json` / `frb_unprotect_local_json` into `KansoFileLocalStore` to protect `private_db/kanso_state.json` at rest while transparently reading legacy plaintext JSON.
- **Capability Matrix & Version Sync (`xo-ctl` / workspace)**: Updated `frb_api.rs` capability matrix to reflect implemented `e2ee_sync` and `tier2_protocols` (`supported: true`), and synchronized workspace & Flutter versions to `0.1.9` (`0.1.9+9`).
- **Supply-Chain Verification**: Verified `cargo tree -i ring` is empty on the Windows host target (`aws-lc-rs` is active across all TLS/QUIC/WG paths). On `--target all`, `ring 0.17.14` remains solely as an upstream metadata edge from `gotatun-crypto 0.1.0` / `gotatun-noise 0.1.0` and `quinn-proto 0.11.19`.

## [0.1.8] — Complete UI Redesign, Velvet Carbon Indigo Palette, Quality Badges & Telemetry Persistence

### Highlights
- **Complete Desktop & Mobile UI Redesign (`kanso_app`)**:
  - Removed Windows liquid-glass blur, neon glows, top titlebar clutter, and unnecessary search boxes in favor of a calm, borderless three-tier tonal design system (**Velvet Carbon Charcoal**: `#0E0F12` → `#16181D` → `#1E2128` → `#232730`) paired with **Signature Indigo (`#6E7BFF`)**, **Mint Emerald (`#34D399`)**, **Warm Amber (`#FBBF24`)**, and **Soft Coral (`#F87171`)**.
  - Added full-height sculpted `74px` icon rail (default collapsed with micro-labels and elastic active bar) and invisible `32px` frameless window drag strip.
  - Added bespoke spring-animated primitives replacing stock Material defaults: `KansoToggleSwitch` (44×24 stretch-on-press), `KansoFilterPill` (solid high-contrast accent pills), `KansoActionButton`, `KansoSplitMetric` (oversized bold tabular number + muted baseline unit), `KansoPulseDot`, and `KansoEntranceTransition`.
- **Real `优 / 良 / 中 / 差` Quality Rating Badges (`kanso_app`)**: Added `KansoQualityBadge` strictly computed from real measured RTT (`≤120 ms` 优, `≤260 ms` 良, `≤500 ms` 中, `>500 ms` or failed 差; hidden when unmeasured) across the Overview Exit IP card, Google/GitHub service probe rows, and Nodes list latency badges.
- **Interactive Popovers, Dual Memory Bar & Chart Polish (`kanso_app`)**:
  - Made the Overview Memory Card clickable (`_MemoryInspectorSheet`) displaying real App RSS, kernel worker/buffer/conn quotas, dropped event count, disk storage size, and actions (`刷新快照` / `无感热重载` / `清空历史`).
  - Replaced single memory bar with an `IntrinsicHeight`-safe dual-segment bar (`应用 RSS` + `内核`).
  - Added `_LanEnvSheet` (PowerShell/CMD/bash proxy env commands + `allowLan` toggle) and `_QuickActionsCard`.
  - Fixed `_QuickSwitchCard` icon affordance (OFF = muted slate, ON = solid accent) and added animated checkmark copy swaps on Exit IP & LAN IP cards.
  - Upgraded `KansoTimelineWaterfall` with staggered bar growth animation, `KansoInsightsPage` `BarChart` with dashed guides and hover `BarTouchTooltipData`, and `AnimatedSwitcher` empty states in the live connection monitor.
- **Schema v2 Full Local Telemetry Persistence (`xo-ctl` / `kanso_app`)**:
  - Exposed `dropped_events`, `worker_threads`, `max_active_conns`, `relay_buf_bytes`, `dns_cache_cap`, and `xray_ring_cap` in `XoLiveTelemetry` / `XoFrbProxyTelemetryDto`.
  - Persisted cumulative traffic bytes, peak speeds, `timelineEvents` (with waterfall stages), `dnsQueries`, `dnsTotalQueries`/`dnsCacheHits`, `hourlyBuckets`, and node probe history/sparklines inside `private_db/kanso_state.json` (backwards-compatible with schema v1, corrupt-file recovery, and real persisted fallback aggregation in Insights `流量排行`).
- **Xo Engine Relay Timer Optimization (`xo-engine`)**: Replaced per-chunk `tokio::time::timeout` timer-wheel churn inside `relay_bidirectional_tracked()` with a single reused `tokio::pin!(sleep)` reset lazily every `250ms` and `biased;` `select!` cancellation priority.

## [0.1.7] — Live Streaming Telemetry, Zero-Drop Hot Reload, XHTTP `auto` Fix & UI Elevation

### Highlights
- **Real-Time Streaming Telemetry & Active Connections (`xo-engine` / `xo-ctl` / `kanso_app`)**: Added `relay_bidirectional_tracked()` updating global and per-connection `AtomicU64` byte counters on every relayed chunk so live speeds refresh immediately during long downloads/video streams. Added `XoActiveConnTable` (with RAII `XoActiveConnGuard`), `XoDnsEventRing` + `XoRecordingDnsOracle`, expanded X-Ray ring snapshots (`32` → `128`), and recorded full waterfall timings (`t_route_us`, `t_dns_us`, `t_handshake_us`, `t_ttfb_us`, `t_end_us`) plus `hourly_buckets`.
- **Zero-Drop `ArcSwap` Hot Reload & Compiled Rule Presets (`xo-ctl` / `frb_api`)**: Added `reload_live_proxy()` (`frb_reload_proxy`) and `start_live_proxy_ex()` (`frb_start_proxy_ex`). Switching active nodes, run mode, rule preset (`bypass-cn` / `allowlist` / `upstream` / `purify-only`), or override rules swaps `ArcSwap<XoRuntimeSnapshot>` (`KeepExisting`) with warm DNS cache reuse and zero port rebinding.
- **VLESS Clean EOF, XHTTP `auto` → `stream-up` & `packet-up` Fixes (`xo-proto` / `xo-engine`)**:
  - Allowed clean EOF (`Ok(())`) in `XoVlessEncStream` when `ReadStage::NeedHeader` hits `n == 0` with `raw_in_pos == 0`, eliminating spurious `VLESS encryption peer EOF` resets.
  - Resolved `XoXHttpMode::Auto` over TLS+H2 (without `download_settings`) to `stream-up` instead of `packet-up`, dropping leaked connections from `active=4/8` to `active=0/8` with `8/8 reason=normal` across `live_yunyoo_youtube_matrix`.
  - Reduced desktop `PACKET_UP_CHUNK_BYTES` from `1 MiB` to `512 KiB` (below Xray-core's default `scMaxEachPostBytes = 1,000,000 B`), propagated `CancellationToken` on `POST` failure into `XoPacketUpStream::poll_read`, enforced `XoH2MuxPool` `max_conns` cap on saturation, and enabled inbound `TCP_NODELAY`.
- **Balanced Diagnostic Speed Probe (`xo-ctl` / `kanso_app`)**: Tuned `probe_download_speed` to `2` parallel `4 MiB` `keep-alive` streams (stopping at `24 MiB` or `6s`; `1` stream / `8 MiB` / `5s` under `ios-low-mem`) with a friendly `HTTP 429` rate-limit message while keeping real user proxy traffic uncapped.
- **UI & Design System Elevation (`kanso_app`)**: Refined Obsidian Dark & Warm Daylight token contrast, upgraded `KansoSolidCard` (specular top edge, hover border highlight, press scale), smooth cubic-Bezier `KansoSparkline` / `KansoLiveSpeedChart` with dashed grids & live endpoint dots, connected glow on `KansoPowerSwitch`, live `gen` / rule count / `↓` sidebar footer, searchable `Ctrl+K` command palette, real `Ctrl+R` hot reload, quick node switcher on Outbound strip, live `activeConnList` & `KansoDnsEvent` tabs with waterfall detail sheets on Overview/Insights, protocol filter & sort pills + 4-way concurrent latency probing on Nodes, and fixed a `1.5px` narrow-mobile `_SpeedMetricCard` overflow.

## [0.1.6] — `CMD_PADDING_DIRECT` AEAD Bypass Fix, XMUX H2 Pooling & Direct Zero-Duplex Streaming

### Highlights
- **`CMD_PADDING_DIRECT` AEAD Bypass Fix (`xo-proto`)**: Aligned `xtls-rprx-vision` with `XTLS/Xray-core` `UnwrapRawConn` behavior after receiving `CMD_PADDING_DIRECT (0x02)`. Added a shared `direct_read_bypass` signal transitioning `XoVlessEncStream` into `ReadStage::DirectPassthrough` (bypassing outer AEAD decryption while keeping `XorConn` unscrambling active in `random` mode), eliminating `VLESS AEAD open failed` disconnects on `github.com`, `youtube.com`, and Cloudflare downloads. Added unit test `vision_cmd_padding_direct_signals_enc_bypass`.
- **Desktop Throughput & Concurrency Lift (`xo-core` / `xo-ctl`)**: Raised non-`ios-low-mem` desktop limits (`ENGINE_MAX_ACTIVE_CONNS` `1,024` → `16,384`, `ENGINE_CONN_POOL_SIZE` `32` → `256`, `ENGINE_RELAY_BUF_BYTES` `32 KiB` → `256 KiB`, `DNS_CACHE_MAX_ENTRIES` `4,096` → `32,768`, `XRAY_RING_CAPACITY` `512` → `2,048`, `XHTTP_MAX_OOO_PACKETS` `30` → `128`, `TOKIO_WORKER_THREADS` `4` → `8`, dynamic `4..=16` live-proxy workers) while leaving all `ios-low-mem` caps unchanged.
- **XMUX HTTP/2 Pooling & Direct Zero-Duplex Streaming (`xo-proto`)**: Added `XoH2MuxPool` (singleflight dialing, stale-connection retry, desktop defaults up to `32` connections × `128` streams, `Drop` `RST_STREAM CANCEL` cleanup), tuned H2 flow-control windows (`32 MiB` stream / `64 MiB` connection / `256 KiB` max frame / `4 MiB` send buffer / `1 MiB` `packet-up` chunks), and replaced the intermediate `tokio::io::duplex` bridge on `stream-one`, `stream-up`, and `packet-up` downlink with direct `H2RecvReader` / `H2SendWriter` streaming (keeping `4 MiB` desktop / `64 KiB` `ios-low-mem` duplex solely for `packet-up` POST chunking). Added `15s` TCP dial timeout.
- **Relay Bidirectional Cancellation (`xo-engine`)**: Added per-connection `pair_cancel` child token and `15s` half-close grace timeout so read/write errors or timeouts promptly close both halves and prevent zombie sessions.
- **Uncapped Sustained Speed Probe (`xo-ctl` / `kanso_app`)**: Replaced the fixed small-sample probe with back-to-back `25 MiB` `keep-alive` requests to `speed.cloudflare.com` across a `10s` sustained window (avoiding Cloudflare `HTTP 403` on single `100 MiB` requests), raised speed probe timeout to `18s`, and updated Nodes page probe copy.
- **Live Benchmark Verification (`--release`, `YunYoo-DE-Xo`)**: `16/16` burst connections succeeded (`1.43s` on `stream-one`), `youtube.com/` returned `HTTP 200` (`1.61s`), and `4×25 MiB` (`100 MiB`) parallel downloads reached `156.27 Mbps` (`stream-up`, `active_after=0`) and `153.47 Mbps` (`stream-one`, `active_after=0`).

## [0.1.5] — VLESS/Vision Fix, Proxy-Aware Probes & Real Node Speed Test

### Highlights
- **VLESS Response Deadlock Fix (`xo-proto`)**: Replaced blocking `read_vless_response_header` inside `dial_tcp()` with lazy `XoVlessStream` (coalescing VLESS request header on first write and stripping `[0x00, addons_len, addons]` on first read), resolving the deadlock against Xray-core `bufferWriter.SetFlushNext()`.
- **`xtls-rprx-vision` Double-Framing Fix (`xo-proto`)**: Aligned Vision padding state machine with `XTLS/Xray-core` `proxy/proxy.go` (`CMD_PADDING_END` now ends outgoing padding so subsequent TLS `Finished` / HTTP writes are never double-framed), plus `classify_outgoing()` and fast `Raw` fallback for short non-UUID banners.
- **XHTTP Mode & Header Alignment (`xo-proto`)**: Aligned `Auto` mode resolution with `splithttp/dialer.go` (TLS `auto` -> `packet-up`), added `content-type: application/grpc` on `stream-one`/`stream-up`, enforced `h2` ALPN, and added non-2xx warning logs.
- **Real Node Latency & Download Speed Test (`xo-ctl` / `kanso_app`)**: Added zero-port, pure-Rust `probe_node` (`frb_probe_node`) performing real end-to-end TLS 1.3 `google.com/generate_204` checks plus optional `512 KiB` `speed.cloudflare.com` download sampling. Added `测延迟` button, per-node speed button, clickable sparkline/latency badge, and spring-animated `_NodeProbeSheet` on the Nodes page.
- **Non-Silent Errors & Proxy-Aware Telemetry (`xo-engine` / `xo-ctl` / `kanso_app`)**: Recorded HTTP dial failures with real `end_reason` and `active_conns` in live telemetry; routed dashboard Exit IP and Google/GitHub service probes through `127.0.0.1:<httpPort>` when connected (with automatic refresh on connect, mode/node switch, and disconnect).
- **Live Regression Test (`xo-ctl`)**: Added `#[ignore]` `crates/xo-ctl/tests/live_yunyoo_probe.rs` (reads local `%APPDATA%` state dynamically with zero secrets committed) for automated pre-release verification against `YunYoo-DE-Xo`.

## [0.1.4] — REALITY (X25519MLKEM768), Hysteria2 QUIC, VLESS Transports & System Proxy Fix

### Highlights
- **REALITY TLS 1.3 Client (`xo-tls` / `xo-proto`)**: Pure-Rust RFC 8446 client handshake reusing `aws-lc-rs 1.20.0`, advertising hybrid post-quantum `X25519MLKEM768` (`0x11ec`) before `X25519` (aligned with Xray >= v26.9.8), sealing authenticated `SessionID`, verifying Ed25519 `HMAC-SHA512` pseudo-cert signatures (`XoError::RealityFallbackDetected` on silent fallback), `CertificateVerify`, `Finished`, ALPN, and `KeyUpdate`.
- **Hysteria2 QUIC Outbound (`xo-proto`)**: Wired live `quinn 0.11.12` outbound with connection reuse, port hopping, RFC 9114 HTTP/3 control stream + static QPACK `POST /auth` (`233`), `0x401` TCP bidirectional streams, fragmented `UDPMessage` datagram relay, and expanded `Hy2SkipVerify` signature schemes.
- **VLESS Carrier Transports (`xo-proto`)**: Added live HTTP/2 gRPC (`gun` / `multiMode`) client pump and wired `WebSocket`, `HttpUpgrade`, `Grpc`, and `XHttp` orthogonally into `XoVlessOutbound` (with automatic default ALPN selection for TLS and REALITY).
- **Windows System Proxy Fix (`xo-ctl` / `kanso_app`)**: Fixed `XO_SHARED_SQLITE_FORBIDDEN` in `frb_apply_system_proxy` by placing the placeholder exchange dir as a sibling (`shared_exchange`) instead of nested inside `private_db`; ensured failed proxy startup stops the embedded listener; displayed full `Google` / `GitHub` probe labels in the dashboard status card.

## [0.1.3] — Post-Quantum VLESS Encryption & Local Persistence

### Highlights
- **Generic Post-Quantum VLESS Encryption (`xo-proto`)**: Pure-Rust `mlkem768x25519plus` client aligned with `XTLS/Xray-core` `proxy/vless/encryption` using `aws-lc-rs 1.20.0` (`ML_KEM_768`, `X25519`, `AES-256-CTR`, `AES-256-GCM`, `ChaCha20-Poly1305`) and zero new dependencies:
  - Supports all obfuscation modes (`native`, `xorpub`, `random`) and RTT modes (`0rtt`, `1rtt`).
  - Supports single and multi-hop X25519 / ML-KEM-768 relay key chains, custom padding schedules, bounded 0-RTT ticket cache, and automatic 1-RTT fallback on rejected/expired tickets.
  - Built-in pure-Rust BLAKE3 raw-byte context `derive_key` verified against official vectors (matching Go `lukechampine.com/blake3.DeriveKey`).
  - Global TLS stack continues to prefer post-quantum `X25519MLKEM768` via `rustls` + `aws-lc-rs`.
- **Key Redaction (`xo-proto` / `xo-ctl`)**: Redacts VLESS `encryption` key material in errors and UI summary badges (`mlkem768x25519plus.<mode>.<rtt>.<redacted>`).
- **Local State Persistence (`kanso_app`)**: Added atomic `KansoFileLocalStore` (`private_db/kanso_state.json`) preserving imported/edited nodes, active selection, proxy groups, run mode, rule preset, override rules, onboarding state, and settings across restarts with graceful corrupt-file recovery.

### Notes
- `XoSecuritySpec::Reality` handshake, `Hysteria2` outbound wiring, and `VLESS` `ws`/`grpc`/`httpupgrade` runtime wiring remain explicitly gated with `XoError::FeatureDeferred`.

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
