<div align="center">

<img src="apps/kanso_app/assets/icons/kanso_logo_dark.png" alt="Kanso Logo" width="112" height="112" />

# Kanso

**简素 · 次世代跨端代理客户端**

<img src="apps/kanso_app/assets/icons/xo_core_badge_dark.png" alt="powered by Xo" width="28" height="28" align="absmiddle" /> &nbsp;<strong>powered by Xo</strong> — 纯 Rust 自研代理内核 · 零 Go 运行时

<p>
  <a href="https://kian0-cell.github.io/Kanso/"><img src="https://img.shields.io/badge/Website-kian0--cell.github.io%2FKanso-2563EB?style=flat-square" alt="Website" /></a>
  <a href="https://github.com/Kian0-cell/Kanso/releases/latest"><img src="https://img.shields.io/github/v/release/Kian0-cell/Kanso?style=flat-square&color=2E9E6B&label=Release" alt="Release" /></a>
  <a href="https://github.com/Kian0-cell/Kanso/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Kian0-cell/Kanso/ci.yml?style=flat-square&label=CI" alt="CI" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-AGPL--3.0--only-D15B5B?style=flat-square" alt="License AGPL-3.0" /></a>
  <img src="https://img.shields.io/badge/Rust-1.96%20%7C%20Edition%202024-1D1D1F?style=flat-square" alt="Rust 1.96" />
  <img src="https://img.shields.io/badge/Flutter-3.50.3-4E8BFF?style=flat-square" alt="Flutter 3.50.3" />
</p>

<p>
  <a href="https://kian0-cell.github.io/Kanso/">官网与下载</a> ·
  <a href="https://github.com/Kian0-cell/Kanso/releases/latest">GitHub Releases</a> ·
  <a href="docs/ARCHITECTURE.md">架构总纲</a> ·
  <a href="docs/THIRD_PARTY_NOTICES.md">第三方许可</a>
</p>

</div>

---

## 核心理念

**Kanso**（简素）是一款面向 **Windows** 与 **iOS** 的现代代理客户端，底层搭载完全自研的纯 Rust 内核 **Xo**。

- **零 Go 运行时**：彻底告别内存膨胀与 GC 抖动，面向 iOS `NEPacketTunnelProvider` ~`50 MiB` 内存硬红线从 Day 1 设计。
- **编译与运行彻底解耦**：YAML/URI 解析、规则压缩、索引构建与 QuickJS 字节码预编译全部在主 App 离线完成；扩展进程仅做只读 `mmap` 与低开销报文转发。
- **零 Mock / 零假数据**：无节点、无实测延迟、无历史流量或未接入平台能力时一律诚实展示 `—` 或明确状态标签。
- **安全与隐私优先**：默认禁用 `ring`（统一 `aws-lc-rs`）、禁用 `serde_yaml`（使用纯安全 `serde-saphyr`）、禁止 App Group 存放 SQLite（彻底规避 iOS `0xdead10cc`）、内置 `Pinning` 绕过与防 SSRF 沙盒。

---

## 功能亮点

| 维度 | 能力概览 |
| :--- | :--- |
| **三层正交协议栈** | `Protocol × Security × Transport` 彻底解耦：Tier 1（`Direct` / `Reject` / `SOCKS5` / `HTTP` / `Shadowsocks & SS-2022` / `Trojan` / `VLESS` / `Hysteria2`）+ Tier 2（`VMess AEAD` / `TUIC v5` / `AnyTLS` / `WireGuard` via `gotatun 0.11.0`） |
| **抗审查与指纹** | `rustls` + `aws-lc-rs`（默认优先 `X25519MLKEM768`）、数据驱动 TLS 指纹配置、`JA4` / `JA4_r` 离线自检、`REALITY` 静默回落识别、`XTLS Vision`、`XHTTP` 与 `Salamander` 混淆 |
| **规则引擎与覆写** | `fst` + `daachorse` + `prefix-trie` + `maxminddb` 只读 `mmap`（`XORULE`）；4 层覆盖、6 条命名泳道、三级稳定锚点、静态环检测与 What-If 草稿模拟（唯一求值器 `xo-router::evaluate()`） |
| **TUN / NAT / DNS** | `etherparse 0.21.1` + `smoltcp 0.14.0` + 跳过 `smoltcp` 的直通 Full-Cone `XoUdpNatTable`；UDP/53 / DoH / DoT、`serveStale`、`Fake-IP`、Windows NRPT/SMHNR/WFP Hard Kill Switch |
| **MITM 与脚本生态** | 归一化 Surge / Loon / Quantumult X 模块为 `XOMOD1`；`rcgen` `Xo Root CA`、`singleflight` 叶证 LRU、解压炸弹防御、`jaq` 熔断（防递归/爆栈 + `XJON` 防火墙）、`QuickJS-NG` 沙盒（禁用 `rust-alloc`、内存/栈/超时硬熔断）、默认关闭且 15 分钟自动关闭的脱敏 Diff |
| **E2EE 同步与诊断** | `Argon2id` + `AES-256-GCM`（AAD 绑定）自托管同步，编译期强制隔离 `DeviceLocalPolicy`；多镜像活跃规则源（含 `>50%` 跌幅拒收与回滚）；`zip 9.10.0` 强脱敏诊断包与零依赖 `.pcapng` 导出 |
| **双端原生质感 UI** | Flutter `3.50.3` 独立 `material_ui` / `cupertino_ui`；`Warm Daylight` / `Obsidian Dark` 90/8/2 色阶、等宽数字 `tabularFigures()`、三态无障碍退化、Windows Mica 侧栏与单窗口 `320×280` 托盘速控 |

---

## 架构概览

```mermaid
flowchart LR
    UI["Kanso App (Flutter 3.50.3)"] -->|"frb v2 Native Assets"| CTL["xo-ctl (私有 SQLite / 热重载)"]
    CTL -->|"xo-ipc (UDS xo.sock / Named Pipe)"| DAEMON["KansoTunnel (iOS) / XoHelperService (Win)"]
    CTL --> SUB["xo-sub / xo-module / xo-sync / xo-diag"]
    SUB -->|"原子双产物 XORULE + XOMOD1"| DAEMON
    DAEMON --> TUN["xo-tun (smoltcp + Full-Cone UDP NAT)"]
    DAEMON --> ENG["xo-engine (ArcSwap 热重载 / X-Ray)"]
    ENG --> ROUTER["xo-router (只读 mmap evaluate)"]
    ENG --> MITM["xo-mitm (Root CA / jaq / QuickJS-NG)"]
    ENG --> PROTO["xo-proto + xo-tls + xo-dns"]
```

---

## 仓库目录结构

```text
Kanso/
├── crates/
│   ├── xo-core/        # 强类型 IR、错误码、三层正交规格与策略枚举
│   ├── xo-sub/         # YAML/URI 解析、规则集校验、多镜像回滚与 XORULE 编译
│   ├── xo-router/      # 只读 mmap 索引与唯一纯函数 evaluate()
│   ├── xo-dns/         # Bootstrap / UDP53 / DoH / DoT / Fake-IP / serveStale
│   ├── xo-tls/         # aws-lc-rs 指纹配置、JA4/JA4_r 与 REALITY
│   ├── xo-proto/       # Tier 1 + Tier 2 全协议正交栈
│   ├── xo-engine/      # ArcSwap 快照、多维体检、StickyFailClosed 与场景切换
│   ├── xo-tun/         # etherparse + smoltcp + 直通 Full-Cone UDP NAT
│   ├── xo-ipc/         # postcard 帧协议、iOS UDS 与 Windows Named Pipe
│   ├── xo-ctl/         # 控制层、私有 SQLite 与 FRB v2 门面
│   ├── xo-ffi/         # iOS C ABI / XoCore.xcframework 导出层
│   ├── xo-module/      # 离线三方模块解析、安全审计与 XOMOD1 字节码编译
│   ├── xo-mitm/        # 选择性 HTTPS MITM、Xo Root CA、jaq 与 QuickJS-NG 沙盒
│   ├── xo-sync/        # Argon2id + AES-256-GCM E2EE 同步（隔离 DeviceLocalPolicy）
│   └── xo-diag/        # 强脱敏诊断包 (.zip) 与零依赖 .pcapng 生成器
├── binaries/
│   ├── xo-cli/         # check / compile / sim / diff / dns-test / ja4-check / run / echo-diag
│   ├── xo-echod/       # 自建轻量 VPS 诊断服务端 (JA4 / H2 / RFC 5780 STUN)
│   └── xo-helper/      # Windows 提权服务 XoHelperService (Wintun / NRPT / SMHNR / WFP)
├── apps/kanso_app/     # Flutter 3.50.3 客户端 + ios/KansoTunnel + ios/KansoWidgets
├── website/            # GitHub Pages 官网与下载页源码
├── packaging/windows/  # Inno Setup 安装脚本与 Azure Artifact Signing 脚本
└── .github/workflows/  # CI / Windows 免安装打包 / iOS IPA 打包 / Pages 自动部署
```

---

## 下载与自动部署

- **官网**：[https://kian0-cell.github.io/Kanso/](https://kian0-cell.github.io/Kanso/)（由 `.github/workflows/deploy-pages.yml` 在每次推送 `main` 时自动构建并部署到 GitHub 分配的 `github.io` 域名）
- **发布包**：前往 [GitHub Releases](https://github.com/Kian0-cell/Kanso/releases/latest)
  - **Windows x64 免安装绿色版**：`Kanso-Windows-x64-Portable.zip`（解压后直接运行 `kanso_app.exe`；需 TUN 模式时配合同目录 `xo-helper.exe --install`）
  - **iOS 安装包**：`Kanso-iOS-unsigned.ipa`（推送 `v*` tag 后由 `xcode-27` 自动打包；可通过 AltStore / Sideloadly / 自签证书侧载，配置 App Store Connect Secrets 后支持 TestFlight）

> 提示：首次在仓库启用 Pages 时，请在 GitHub 仓库 **Settings → Pages → Source** 中选择 **GitHub Actions**，之后推送 `main` 即会自动发布。

---

## 本地构建与验证

### Rust 内核（要求 Rust `>= 1.95.0`，推荐 `1.96.0`）

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo check --workspace --features ios-low-mem
cargo test --workspace
```

### Flutter 客户端（要求 Flutter `3.50.3` / Dart `3.14.3`）

```bash
cd apps/kanso_app
flutter pub get
flutter analyze
flutter test
flutter build windows --release
```

### iOS `XoCore.xcframework`（需 macOS + Xcode）

```bash
./scripts/build_ios_xcframework.sh
```

---

## 许可证与合规

本项目自有代码采用最严格的强传染性开源许可证 —— **[GNU Affero General Public License v3.0 only (`AGPL-3.0-only`)](./LICENSE)**。

任何修改、分发或基于本项目提供网络服务的衍生作品，均须在 `AGPL-3.0-only` 条款下公开完整对应源代码。第三方依赖仍保留其各自原许可证（如 `gotatun` 为 `MPL-2.0`，`ja4` 为 `0BSD OR Apache-2.0`，不包含任何 `FoxIO License 1.1` 的 `JA4+` 代码），完整清单见 [docs/THIRD_PARTY_NOTICES.md](./docs/THIRD_PARTY_NOTICES.md)。

<div align="center">
  <sub>Built with craft · <strong>Kanso × Xo</strong></sub>
</div>
