\# Kanso × Xo 架构总纲（ARCHITECTURE.md）



> \*\*文档状态\*\*：v1.1 定稿基准（2026-12-18）

> \*\*品牌结构\*\*：客户端应用 \*\*`Kanso`\*\*（简素） × 自研纯 Rust 底层内核 \*\*`Xo`\*\*（`Kanso · powered by Xo`）

> \*\*核心定位\*\*：纯 Rust 自研代理内核 + 一套代码双端原生质感 UI（iOS / Windows）+ 全协议支持 + 抗审查与全链路可观测诊断



\---



\## 1. 工程总原则（铁律）



1\. \*\*纯 Rust 数据面，零 Go 运行时\*\*：彻底放弃嵌入 sing-box / mihomo 等 Go 内核，消除 GC 停顿，压低内存占用。

2\. \*\*零 Mock / 零假数据\*\*：严禁用 `todo!()`、`unimplemented!()`、硬编码延迟或占位流量欺骗 UI；未实现的协议或平台能力必须在类型与 UI 上显式声明并降级。

3\. \*\*编译与运行彻底解耦\*\*：YAML/URI 解析、规则解压、索引构建、JS 字节码预编译全部在 `Kanso` 主 App / 主进程完成；iOS `KansoTunnel`（`NEPacketTunnelProvider`）扩展进程只做只读 `mmap` 与报文转发。

4\. \*\*双端平台约束从 Day 1 内建\*\*：

&#x20;  - iOS `NEPacketTunnelProvider` 硬内存上限约 `50 MiB`（考核 `phys\_footprint`）；常驻与峰值需保留安全余量，并严禁将 SQLite 放在 App Group 共享容器内（规避 `RUNNINGBOARD 0xdead10cc`）。

&#x20;  - Darwin `sockaddr\_un.sun\_path` 固定 `104` 字节（含结尾 `\\0`，可用 103 字节），App Group 下的 UDS 文件名必须极短（`xo.sock`）。

&#x20;  - Windows 提权操作收口至独立 `XoHelperService`，避免反复触发 UAC。

5\. \*\*原生环境分别构建\*\*：涉及 `aws-lc-rs` 与平台 API 的产包遵循原生构建（iOS 在 macOS 上编 `XoCore.xcframework`，Windows 在 MSVC 环境编），避免跨平台 CMake/ABI 暗坑。

6\. \*\*唯一求值器原则\*\*：规则模拟器与真实转发流量共用 `xo-router::evaluate()` 纯函数，禁止在 Dart 端重写简化匹配逻辑。

7\. \*\*授权合规边界\*\*：TLS 客户端指纹分析默认仅集成 BSD 3-Clause 许可的 `JA4`（`ja4` crate：`0BSD OR Apache-2.0`）；不引入受商业变现限制的 FoxIO License 1.1 `JA4+`（`JA4S` / `JA4H` / `JA4X` 等），HTTP/2 与 TCP 观测使用自有 JSON 结构字段。



\---



\## 2. 双层品牌命名规范与 Monorepo 结构



\### 2.1 命名映射规则（App 归 `Kanso`，内核归 `Xo`）



| 层级 | 归属 | 命名规则 | 具体示例 |

| :--- | :--- | :--- | :--- |

| \*\*仓库根目录\*\* | 客户端工程 | 小写 `kanso/` | `kanso/` |

| \*\*Rust Crate / 目录\*\* | `Xo` 内核 | 小写 `xo-\*`（源码 `xo\_\*`，统一 `publish = false`） | `xo-core`, `xo-tls`, `xo-router`, `xo-mitm` |

| \*\*Rust 类型 / Trait\*\* | `Xo` 内核 | `Xo` + `UpperCamelCase` | `XoProfileIR`, `XoRuntimeSnapshot`, `XoTcpStack`, `XoUdpNatTable` |

| \*\*C ABI / FFI 符号\*\* | `Xo` 内核 | `xo\_ffi\_\*` | `xo\_ffi\_start`, `xo\_ffi\_stop`, `xo\_ffi\_reload`, `xo\_ffi\_mem\_stats` |

| \*\*Rust 二进制\*\* | `Xo` 内核 / 工具 | 小写 `xo-\*` | `xo-cli`, `xo-helper`（`XoHelperService`）, `xo-echod` |

| \*\*Windows 管道 / 服务\*\* | `Xo` 内核 | `Xo\*` / `xo-\*` | 服务名 `XoHelperService`, 管道 `\\\\.\\pipe\\xo-core-ctl` |

| \*\*iOS Socket / 通知\*\* | `Xo` 内核 | 极短名 | `{AppGroupDir}/xo.sock`, `xo.notify.\*` |

| \*\*环境变量 / 日志 Target\*\* | `Xo` 内核 | `XO\_\*` / `xo::\*` | `XO\_SECRET`, `XO\_LOG`, `XO\_DATA\_DIR`, `xo::tls`, `xo::tun`, `xo::router` |

| \*\*产物文件与魔数\*\* | `Xo` 内核 | `xo-\*` + `{gen}` | `xo-runtime-{gen}.bin` (`XORULE`), `xo-modules-{gen}.bin` (`XOMOD1`), `xo-manifest-{gen}.json`, `xo-stat-{boot}-{seq}.bin`, `xo-meta.db`, `xo-stats.db` |

| \*\*根证书 / 诊断头\*\* | `Xo` 内核 | 统一标识 | `Xo Root CA`（UI 注明由 `Xo` 内核本地生成）, `X-Xo-Token` |

| \*\*Flutter 包 / 文件 / Widget\*\* | `Kanso` 客户端 | `kanso\_\*` 包/文件，`Kanso\*` 类名 | `kanso\_app`, `kanso\_glass\_bar.dart`, `KansoGlassBar`, `KansoTimelineWaterfall` |

| \*\*iOS / Windows 应用壳\*\* | `Kanso` 客户端 | `Kanso\*` | `Kanso`（主 App）, `KansoTunnel`（扩展宿主，链接 `XoCore.xcframework`）, `Kanso.exe`, App Group `group.<your.domain>.kanso` |



\### 2.2 Monorepo 目录结构



```text

kanso/

├── Cargo.toml                  # Workspace（MSRV >= 1.95.0, Edition 2024）

├── rust-toolchain.toml

├── crates/

│   ├── xo-core/                # 强类型模型、XoProfileIR、OverrideOp、错误与策略枚举

│   ├── xo-sub/                 # serde-saphyr YAML/URI 解析、规则集校验与双产物编译器

│   ├── xo-router/              # 只读 mmap 索引、纯函数 evaluate() 与解释树模拟器

│   ├── xo-dns/                 # Bootstrap / UDP53 / DoH / DoT / Fake-IP / serveStale

│   ├── xo-tls/                 # \[P2] 数据驱动指纹配置、rustls+aws-lc-rs、JA4/JA4\_r、REALITY

│   ├── xo-proto/               # \[P2/P8] 三层正交协议栈（Protocol × Security × Transport）

│   ├── xo-engine/              # \[P2] 调度、ArcSwap 快照、X-Ray 环缓冲、统计聚合、Watchdog

│   ├── xo-tun/                 # \[P3] XoTcpStack Trait（smoltcp 0.14）+ 直通 XoUdpNatTable

│   ├── xo-ipc/                 # \[P4] postcard 帧协议、iOS UDS / Windows Named Pipe 抽象

│   ├── xo-ctl/                 # \[P4] 进程内控制层（flutter\_rust\_bridge v2 唯一对接面）

│   ├── xo-ffi/                 # \[P5] C ABI / XoCore.xcframework 导出层

│   ├── xo-module/              # \[P7] Surge/Loon/QX → ModuleIR 与 QuickJS 字节码预编译

│   └── xo-mitm/                # \[P7] rcgen CA/叶证 LRU、jaq jq 重写、rquickjs 沙盒

├── binaries/

│   ├── xo-cli/                 # 内核校验/编译/模拟/JA4 自检/本地运行 CLI

│   ├── xo-echod/               # \[P3] 自建轻量 VPS 诊断服务端（JA4 / H2 / RFC 5780 / 测速）

│   └── xo-helper/              # \[P4] Windows 提权后台服务（Wintun / NRPT / SMHNR / WFP）

├── apps/

│   └── kanso\_app/              # \[P6] Flutter 3.50+ 跨端 UI（总览 / 节点 / 洞察 / 扩展 / 设置）

│       ├── lib/

│       │   ├── app/            # kanso\_shell.dart / kanso\_routes.dart / kanso\_platform\_bridge.dart

│       │   ├── design/         # KansoThemeTokens / KansoMotion / KansoHaptics / widgets/Kanso\*

│       │   ├── features/       # overview / nodes / insights / extensions / settings

│       │   ├── state/          # 订阅 xo-ctl (frb v2)

│       │   └── tray/           # Windows 系统托盘浮窗

│       └── ios/KansoTunnel/    # \[P5] iOS NEPacketTunnelProvider（Swift 宿主 + XoCore）

├── fixtures/                   # 脱敏 YAML / URI / 规则集 / 畸形负例测试夹具

└── docs/

&#x20;   └── ARCHITECTURE.md         # 本总纲（含完整 UI、设置与动效规范）

```



\---



\## 3. 核心依赖选型基线（截至 2026-12 核验）



| 领域 | 选型依赖 | 版本参考 | 关键说明 |

| :--- | :--- | :--- | :--- |

| \*\*异步运行时\*\* | `tokio` | `1.54+` | MSRV `1.85`；iOS `ios-low-mem` 限 1–2 worker；Win 管道 `>= 1.24.0` 防 `GHSA-7rrj-xr53-82p7` |

| \*\*TLS / 密码学\*\* | `rustls` + `aws-lc-rs` | `0.23.48+` / `1.20+` | 禁用 `ring` provider；默认优先 `X25519MLKEM768`（不绑定 BoringSSL） |

| \*\*JA4 指纹\*\* | `ja4` | `0.3.2+` | MSRV `1.95.0`、`#!\[no\_std]`、零分配、`#!\[forbid(unsafe\_code)]`、`0BSD OR Apache-2.0` |

| \*\*QUIC\*\* | `quinn` | `0.11.12+` | MSRV `1.85`；Hysteria2 / TUIC 底座，预留自定义 Brutal 限速拥塞控制与 SNI 分片 |

| \*\*TUN 协议栈\*\* | `smoltcp` + `etherparse` | `0.14.0+` / `0.21.1+` | `etherparse >= 0.21.1` 修复 `RUSTSEC-2026-0596`；UDP 绕过 `smoltcp` 直通 |

| \*\*YAML 解析\*\* | `serde-saphyr` | crates.io 最新稳定版 | 纯安全 Rust，支持锚点/合并键/`Budget`；\*\*严禁\*\* `serde\_yaml` / `serde\_yaml\_ng` / `unsafe-libyaml` |

| \*\*规则索引\*\* | `fst` / `daachorse` / `prefix-trie` / `regex-lite` / `maxminddb` / `memmap2` | `0.4.7` / `5.1.0` / `0.10.2` / `0.1.9` / `0.33.0` / `0.9.12` | 紧凑只读检索与 `mmap`（`maxminddb` 显式开 `mmap`） |

| \*\*元数据 DB\*\* | `rusqlite` | `0.44.0+` | 仅主 App / `xo-cli` 使用；严禁进入 iOS 扩展或 App Group |

| \*\*无锁快照 / IPC\*\* | `arc-swap` / `postcard` | `1.9.5+` / `1.2.0` | `ArcSwap<XoRuntimeSnapshot>`；`postcard 2.0.0` 仍在 RC，使用 `1.2.0` 稳定线 |

| \*\*Dart 桥接\*\* | `flutter\_rust\_bridge` | `2.13.0+` | `xo-ctl` 经 `StreamSink` / `#\[frb(sync)]` 对接 `kanso\_app` |

| \*\*MITM / 脚本 \[P7]\*\* | `rcgen` / `jaq` / `rquickjs` | `0.14.10+` / `3.2.0+` / `0.15.0+` | 锁定底层 QuickJS-NG `>= 0.16.0`（修复 `CVE-2026-120440`） |

| \*\*Flutter UI \[P6]\*\* | Flutter / Dart / `liquid\_glass\_widgets` / `flutter\_acrylic` / `tray\_manager` / `launch\_at\_startup` / `hotkey\_manager` | `3.50+` / `3.14+` / 适配 `>=3.41` / Win11 `22523+` / `0.9.2+` / `0.6+` | `3.47` 起桌面默认 Impeller；`3.50` 迁至独立 `material\_ui` / `cupertino\_ui`；`tray\_manager 0.7+` 基于 `nativeapi` |



\---



\## 4. 三层正交协议栈、传输速度与纵深抗审查



\### 4.1 正交解耦模型（`xo-proto`）



```text

\[ Protocol ]  : VLESS / VMess / Trojan / Shadowsocks / Hysteria2 / TUIC / AnyTLS / WireGuard / SOCKS5 / HTTP / Direct / Reject

&#x20;     │

\[ Security ]  : None / TLS (uTLS-style Profile) / XTLS-REALITY / Noise

&#x20;     │

\[ Transport ] : TCP / UDP / WebSocket / gRPC / HTTPUpgrade / XHTTP (packet-up, stream-up, stream-one, XMUX, downloadSettings) / QUIC

```



\- \*\*Tier 1（Phase 2）\*\*：`Direct`、`Reject`（含 `Drop`）、`SOCKS5`、`HTTP`、`Shadowsocks`（AEAD \& SS-2022）、`Trojan`（TLS/WS）、`VLESS`（TCP/TLS/REALITY/Vision 随机 padding/WS/gRPC/XHTTP 三模式与 `downloadSettings`）、`Hysteria2`（QUIC + Salamander 混淆 + 可配限速 Brutal）。

\- \*\*Tier 2（Phase 8）\*\*：`VMess`（AEAD）、`TUIC v5`、`AnyTLS`、`WireGuard`。

\- \*\*入站\*\*：SOCKS5（TCP `CONNECT` + UDP `ASSOCIATE`）、HTTP（HTTP/1.1 + `CONNECT`）、TUN（Phase 3/4/5）。

\- \*\*扩展钩子\*\*：预留 `XoHttpHook`（供 Phase 7 `xo-mitm` 挂载）与 `XoUdpRelay` 多目标保真接口（供 Full-Cone NAT 使用）。



\### 4.2 `xo-tls` 指纹伪装与 REALITY

\- \*\*数据驱动 `XoTlsProfile`\*\*：Chrome / Safari / Firefox 的 GREASE（RFC 8701）、扩展顺序置换、Padding（RFC 7685）、证书压缩（RFC 8879）、`X25519MLKEM768`、ALPN 顺序均作为数据配置，不硬编码死常量。

\- \*\*REALITY 分支\*\*：与标准 TLS 并列；因 Xray `>= v26.9.8` 默认拒绝缺 `X25519MLKEM768` 的 ClientHello 并静默回落至 `target`，须显式识别并返回 `XoError::RealityFallbackDetected`。

\- \*\*离线自检\*\*：Loopback 直接截取完整原始 ClientHello 字节（含分片重组），经 `ja4` 输出 `JA4`、`JA4\_r` 与 `X25519MLKEM768` 状态，对照基准做字段级 Diff（防范类似 uTLS `CVE-2026-27017` 的 GREASE ECH 错配）。



\### 4.3 传输优化与纵深抗审查（3 档预设）

\*(工程边界：没有任何协议能保证绝对不被识别，以下旨在提高检测成本、降低误伤风险并兼顾速度。)\*

\- \*\*速度面\*\*：TUN 零冗余拷贝与固定缓冲池、XTLS Vision 直通减少二次加解密、可选热连接池与乐观 DNS 缓存（`serveStale`）、QUIC 可配限速 Brutal（礼貌模式防触发运营商/VPS 限速）、小包 ACK/DNS 优先级防 Bufferbloat。

\- \*\*隐蔽面\*\*：外层 TLS/REALITY/HTTP 包络避开全加密首包启发式丢弃；QUIC Initial SNI 跨包分片 + 动态 ECH 预留；可配置 Vision 随机 Padding；完整 XHTTP 随机头填充与 `downloadSettings` 上下行分离（禁误开 `mux.cool`）；严格绕过大陆防“国内流量绕一圈”关联特征；策略组支持非 443 多端口与跨协议容灾回退。



| 传输档位（设置页） | 速度 / 拥塞 | DNS 防泄漏 | 抗审查策略 |

| :--- | :--- | :--- | :--- |

| \*\*`均衡`（默认）\*\* | 适度窗口 + 乐观缓存 + 少量热池 | `matchDomains=\[""]` / NRPT + IPv6 管控 | 现代浏览器 JA4 + 动态 Padding + 精准绕过大陆 |

| \*\*`高速`\*\* | 可配限速 Brutal / XHTTP 流式 | 同上 | QUIC SNI 分片 + 多端口热备（避免无节制猛冲） |

| \*\*`隐蔽`\*\* | 降并发、关激进预连接（礼貌模式） | 开启 Windows WFP 硬封口 / Kill Switch | 优先 XHTTP `packet-up` / 上下行分离 + 非 443 容灾 |



\---



\## 5. `XoProfileIR`、无损 Override 与规则引擎



\### 5.1 双 ID 空间与三级稳定锚点

\- \*\*`XoNodeKey`（业务持久键）\*\*：`explicit\_id`（永久 UUID） → `endpoint\_hash`（协议/host/port/凭证/传输/安全摘要，不含显示名） → `normalized\_name`（剥离 emoji/倍率/剩余流量标签后的弱匹配，多候选标 `Ambiguous`）。

\- \*\*`XoRuleKey`（规范化哈希）\*\*：类型统一大写并归一别名（`HOST\*` → `DOMAIN\*`、`DEST-PORT` → `DST-PORT`、`IP6-CIDR` → `IP-CIDR6`）；域名转小写去尾点 `.`；CIDR 清主机位；端口排序去重。

\- \*\*紧凑运行下标 `u32 rule\_id`\*\*：编译期按最终优先级分配（`0` 最高），仅用于 `xo-router` 与 `compile\_gen` 溯源。



\### 5.2 四层覆盖、六条泳道与 `XoApplyStatus`

\- \*\*覆盖层级（低 → 高）\*\*：`BaseProfile`（只读） → `GlobalOverride`（E2EE 同步） → `ProfileOverride`（E2EE 同步） → `DeviceLocalPolicy`（\*\*永不同步\*\*，Win 游戏旁路 / iOS 蜂窝低功耗 / 本机端口）。

\- \*\*命名泳道（不靠易错数组下标）\*\*：`EmergencyTop` → `GlobalPrepend` → `ProfilePrepend` → `UpstreamBase` → `PreMatchAppend` → `FinalFallback`。

\- \*\*操作状态\*\*：`Applied`、`Shadowed { by\_label, by\_rule\_id }`、`Orphaned { reason }`（锚点被删时不吞掉不崩编译）、`Ambiguous { candidates }`。



\### 5.3 双产物原子编译与 `XORULE` 格式

\- \*\*`xo-runtime-{gen}.bin`\*\*（魔数 `XORULE`，64B Header + `payload\_sha256` + 8B 对齐 Section 目录，零原始规则文本）：

&#x20; - 同目标相邻域名规则合并后按 DNS 标签反转（区分精确/后缀边界，防 `notgoogle.com` 误命中 `google.com`），去重保留最小 `rule\_id`，流式构建 `fst::Map`。

&#x20; - 关键词段用 `daachorse`；IP 段用 `prefix-trie`（`TreeBitMap`，同目标合并段必须修正最小 `rule\_id` 防止 LPM 覆盖高优先级宽前缀！）；GeoIP/ASN 用 `maxminddb`（`mmap`）；通配/正则转 `regex-lite`；复杂 `AND/OR/NOT`/`SUB-RULE`/端口/进程/UA 编为扁平 `u32` 索引 AST（编译期 DFS 环检测 + 运行期深度上限保护）。

\- \*\*`xo-meta.db`\*\*（SQLite，\*\*仅主 App / `xo-cli` 私有沙盒\*\*）：存储 `(compile\_gen, rule\_id)` 元数据反查、`override\_ops`、`lint\_issues`、`target\_labels` 与语义 Diff。

\- \*\*唯一纯函数求值器\*\*：`evaluate<D: XoDnsOracle, T: XoTraceSink>(rules, ctx, dns, trace) -> XoEvalDecision`，严格遵守 `no-resolve` 懒解析（单请求最多解析一次并局部复用）、平台与 HTTP 可见性感知、解释树折叠输出与草稿态 What-If Overlay 试算。



\### 5.4 默认 L0–L8 分流阶梯、四家语法与规则源防护

\- \*\*默认白名单阶梯\*\*：`L0` 节点自身/私有网/NTP·STUN 直连 → `L1` `EmergencyTop` + 校准白名单（泄漏检测站、常用 AI、`xo-echod`） → `L2` 本机游戏旁路 → `L3` 可选去广告（`pre-matching`） → `L4` HTTP/MITM 可见规则（`USER-AGENT`/`URL-REGEX`） → `L5` 敏感专用组（AI/金融可开 `Fail-Closed` 黏性） → `L6` 国内外域名集（全排在 IP 规则之前） → `L7` 按需 IP/Geo/ASN 兜底 → `L8` `FINAL`/`MATCH`。

\- \*\*四家归一\*\*：兼容 Mihomo/Clash、Surge、Loon、Quantumult X；严格区分 `DOMAIN-WILDCARD`（`\*`/`?` 匹配任意字符）与 domain-set（`\*.` 单级、`+.` 多级）；保留 `no-resolve`、`extended-matching`、`pre-matching`、`dns-failed`；`PROCESS-NAME` 仅桌面生效。

\- \*\*URI 兼容\*\*：`vless://`、`vmess://`（容错 Base64 padding 与混型 port）、`ss://`（SIP002 + SS-2022 + SIP003 plugin）、`trojan://`（默认 `security=tls`）、`hysteria2://`/`hy2://`、`tuic://`；单条失败脱敏记警告不中断整体。

\- \*\*活跃规则源与防翻车\*\*：\*\*不默认引用\*\*已归档的 `blackmatrix7/ios\_rule\_script`；热替换源清单优先 `v2fly/domain-list-community` 与 `MetaCubeX/meta-rules-dat`（`.mrs` 仅承载 `domain`/`ipcidr`、`geoip.metadb`/`country-lite.mmdb`/`GeoLite2-ASN.mmdb`）。下载/解包全在主 App 完成，强制校验 \*\*非 0 字节、格式合法性及条目数跌幅阈值（默认 > 50% 拒收）\*\*。



\---



\## 6. `xo-tun`、UDP Full-Cone NAT、DNS 防泄漏与内存预算



\### 6.1 数据面路径（`xo-tun`）

\- `etherparse >= 0.21.1` 预分配缓冲池 L3 解析：

&#x20; - `TCP (6)` → `XoTcpStack` Trait（V1：`smoltcp 0.14`，关闭本机 RX 校验和、队列满老实反压、按端调节接收窗口；V2 可无痛替换自研栈）。

&#x20; - `UDP (17)` → \*\*跳过 `smoltcp`\*\* 直通 `XoUdpNatTable`：映射键仅 `(src\_ip, src\_port)`，下行回包保留真实 `(remote\_ip, remote\_port)` 实现 RFC 4787 Full-Cone（EIM/EIF，需出站协议如 XUDP/Hy2/SS 原生支持及云厂商网络不对称限制）；宽容保底空闲超时（60–120s 起步，可覆写），内存压力下优先 LRU 淘汰低价值短包会话。

&#x20; - `ICMP/v6` → Echo 与端口不可达反馈。

\- \*\*Windows\*\*：`Wintun` 环形缓冲可配（2 的幂次，上限 `0x4000000` / 64 MiB）。

\- \*\*iOS\*\*：保留 Swift `packetFlow.readPackets`（回调内递归重调）+ 批量 `writePackets` + `ENOBUFS` 有界队列重试，不押宝私有 KVC `socket.fileDescriptor`。



\### 6.2 DNS 与防泄漏

\- 节点自身域名走纯 IP \*\*Bootstrap DNS\*\*（类型层面禁止填域名防死循环）；支持 UDP/53、DoH、DoT（`aws-lc-rs`）；有界 LRU + `serveStale` 乐观缓存（`singleflight` 合并刷新）；Fake-IP 默认 `198.18.0.0/15` 可配、O(1) 双向表 + `fake-ip-filter`。

\- \*\*Windows\*\*：`XoHelperService` 写 NRPT 规则 + `SMHNR`（`DisableSmartNameResolution`）体检/禁用开关 + 严格模式 \*\*WFP 硬封口（Kill Switch）\*\*。

\- \*\*iOS\*\*：`NEDNSSettings.matchDomains = \[""]`。

\- \*\*通用\*\*：IPv6 三策略（`接管` / `仅 IPv4 阻断物理 v6` / `跟随网络`，兼容 NAT64/DNS64）；退出自净清 DNS 缓存并还原路由；连接/切网/重连后可选主动 Canary 随机子域泄漏探测。



\### 6.3 iOS `50 MiB` 扩展内存预算目标（估算，真机须用 Xcode / `os\_proc\_available\_memory()` 校准）



| 模块 | 估算脏内存目标 | 约束手段 |

| :--- | :--- | :--- |

| Rust + Tokio + FFI 运行时 | \~2–3 MiB | `ios-low-mem`（1–2 worker 线程） |

| 规则引擎（数万～十万级） | \~1–3 MiB | `fst` + `TreeBitMap` + `maxminddb` 全只读 `mmap`，零原文 |

| DNS / Fake-IP LRU | \~1–2 MiB | 固定条目上限 |

| TUN 栈 + 连接缓冲 | \~10–18 MiB | 限制并发上限与单连接接收窗口 |

| TLS/QUIC + XHTTP + 峰值 | \~6–10 MiB | 逼近 \*\*\~36–40 MiB\*\* 触发 Watchdog 降压与记录标记 |

| \*\*合计（常驻 / 峰值）\*\* | \*\*\~20–36 MiB\*\* | 与 \~50 MiB 硬上限间保留 \*\*≥14 MiB\*\* 余量 |



\---



\## 7. 跨进程 IPC、统计同步与无感原子热重载



\- \*\*三通道拓扑\*\*：Dart 仅通过 `flutter\_rust\_bridge` v2（`StreamSink` + `#\[frb(sync)]`）对接同进程 `xo-ctl`；`xo-ctl` 经 `xo-ipc` 连守护进程（iOS `KansoTunnel` / Win `XoHelperService`）。统一帧：`\[u32 LE len (控制帧 ≤ 256 KiB)]\[u16 type]\[u64 req\_id]\[postcard payload]`，首包带 `protocol\_version` 握手，写端收拢至单写者有界 `mpsc`。

&#x20; - 低频唤醒/控制：iOS Darwin Notify（`xo.notify.\*`）+ `sendProviderMessage` 兜底；Win 复用 Named Pipe RPC。

&#x20; - 双向实时流：iOS App Group \*\*`{AppGroupDir}/xo.sock`\*\*（严守 `sun\_path` 104 字节检查）；Win \*\*`\\\\.\\pipe\\xo-core-ctl`\*\*（限定当前用户/Administrators/SYSTEM DACL，强制 `reject\_remote\_clients(true)`，`tokio >= 1.24.0`）。

&#x20; - 大产物/批文件：共享目录仅存不可变版本文件与原子 `rename` 的 `xo-stat-{boot}-{seq}.bin`；\*\*`xo-meta.db`、`xo-stats.db` 严禁进 App Group\*\*。

\- \*\*流防堵与统计幂等\*\*：`RateTick`（1s，仅前台订阅）与 `TimelineEvent`（固定 256–512 槽位，仅打开时间线页订阅）队列满时丢旧帧并计 `dropped\_count`；历史统计每 15–30s / 切网 / 停机 / 降压写 `tmp → sync\_all → rename` 批文件，主 App 私有 SQLite 按 `(boot\_id, batch\_seq)` 唯一索引幂等入库提交后再删除原批文件。

\- \*\*6 步原子热重载（`ArcSwap<XoRuntimeSnapshot>`）\*\*：

&#x20; 1. 主 App 写出新 `{gen}` 的 `runtime/modules/manifest`（含 SHA-256），绝不原地改写已映射文件（防 `SIGBUS`）。

&#x20; 2. 发送 `ReloadConfig { target\_gen, manifest\_path, close\_policy }`。

&#x20; 3. 守护进程校验版本递增、SHA-256、偏移边界与内存余量；不足则拒收并留旧版。

&#x20; 4. MITM 新域名仅对新 TLS 握手生效；变更脚本失效对应空闲 VM；\*\*严禁模块篡改根 CA\*\*。

&#x20; 5. `store(Arc::new(new\_snapshot))` 原子切换并回 `ReloadAck`；主 App 仅在 `ok` 后推进 `xo-meta.db` 活跃版本。

&#x20; 6. 旧文件 GC：iOS 直接 `unlink`（inode 保活至 `munmap`）；\*\*Windows 必须进 `retired\_files` 队列\*\*，待旧 `Arc` 析构释放映射后再删除。默认 `KeepExisting` 不打断存量长连接。



\---



\## 8. `xo-module` 与 `xo-mitm`（Phase 7 挂载）



\- \*\*统一 `ModuleIR`\*\*：归一化 Surge（`.sgmodule`）、Loon（`.lpx`）、Quantumult X（`.snippet`/`.conf`），记录来源方言注入 `$httpClient/$persistentStore/$notification` 或 `$task.fetch/$prefs/$notify` Shim；不支持的指令显式标黄降级。

\- \*\*纯 Rust 执行栈\*\*：`rcgen` 生成 `Xo Root CA` 与叶证 LRU（iOS 3 步安装/信任向导；Win CryptoAPI 导入 `ROOT` 存储）；`http-request-jq`/`http-response-jq` 走 `jaq`（加时限与体积上限）；JS 脚本走 `rquickjs`（锁定 QuickJS-NG `>= 0.16.0`），预编译字节码、硬内存/栈/中断超时熔断、\*\*按需懒启动/空闲即销毁\*\*。

\- \*\*4 道安全与内存闸门\*\*：① 仅解密 `\[MITM] hostname` 白名单（默认内置 Pinning App 绕过名单，导入 `\*` 通配二次确认并列明外链域名）；② 移动端响应体重写硬顶 `\~1–2 MiB`（超限流式透传）；③ `cron`/面板类非流量脚本移出扩展至主 App；④ 完整抓包 Body 默认 15 分钟自动关闭并支持重写前后 Diff。



\---



\## 9. 自建轻量诊断服务端 `xo-echod`（Phase 3）



\- \*\*无损前置抓包\*\*：`TcpStream` 与 `tokio-rustls` 间插 `PrefixedStream`，完整重组（兼容分片）ClientHello 喂 `ja4` 输出 `JA4`/`JA4\_r`/`X25519MLKEM768` 后原样重放握手；解密流挂只读 H2 帧嗅探器解析 `SETTINGS`、`WINDOW\_UPDATE`、`PRIORITY` 与 HPACK 伪头顺序，输出 Akamai 风格字符串与结构化 Diff。

\- \*\*真 RFC 5780 STUN\*\*：双 IP 单机或两台单 IP VPS（HMAC 鉴权协作通道，禁伪造源 IP）实现 `CHANGE-REQUEST`/`RESPONSE-ORIGIN`/`OTHER-ADDRESS`；单 IP 诚实降级标注 `single\_ip\_partial`；附带静默 `T` 秒 UDP 保活探针。

\- \*\*端点与隐私安全\*\*：`/v1/fp`（禁复用新连接）、`/v1/ping`、`/v1/down`（预生成固定低可压缩非零缓冲零拷贝写出，禁全 `0x00` 与热路径 CSPRNG）、`/v1/up`（`sink` 丢弃仅回字节与耗时）。强制 `X-Xo-Token` 短效 HMAC 与流量硬顶；\*\*零 access.log、零 DB、默认隐藏回显 IP\*\*。与 Nginx 共存仅走 `stream` `ssl\_preread` 原始 TCP 透传，严禁由 Nginx 终止 TLS。



\---



\## 10. `Kanso` 客户端 UI、设计 Token、设置与动效完整规范



\### 10.1 视觉基线、材质分层与无障碍

\- \*\*克制双层结构\*\*：遵循 Apple Liquid Glass 原则——\*\*内容层保持实体微差底色\*\*（卡片、列表、表单、图表均 `GlassSurfaceStyle.solid`），\*\*悬浮操控层才用折射玻璃\*\*（底部 Tab Bar、悬浮工具栏、主开关/透镜滑块、弹出 Sheet）；禁止折射玻璃嵌套折射玻璃。

\- \*\*同心圆角（Concentricity）\*\*：`R\_outer = R\_inner + Padding`（例：外框 `20`、padding `8` → 内元素 `12`）。

\- \*\*渲染与像素对齐\*\*：Flutter `3.50+`（桌面端 Impeller 默认开启，迁移至独立 `material\_ui` / `cupertino\_ui`）；iOS 悬浮控制用 `liquid\_glass\_widgets`（`GlassQuality.premium` + `GlassBackdropGroup.hoisted`），Windows 用轻量着色器（`GlassQuality.standard`）+ Win11 `flutter\_acrylic`（`mica` / `tabbed`）；所有 `1px` 细线、状态点按 `devicePixelRatio` 对齐，兼容非整数缩放（如 `124%` / `125%` / `150%`）。

\- \*\*五态与无障碍覆盖\*\*：浅色 / 深色（目标 WCAG AA：正文 ≥ 4.5:1，大字/粗体 ≥ 3:1）；iOS Clear 玻璃变体在复杂内容上叠 `35%` 暗色遮罩；Swift `MethodChannel` 读 `UIAccessibility.isReduceTransparencyEnabled`（开启时退化为实体高不透明面）；监听 `highContrastOf` 提亮描边与次字；监听 `disableAnimationsOf` 切换静默过渡；触控热区 iOS ≥ `44×44 pt`，Windows ≥ `32×32 px`（主操作 ≥ `36 px`）。



\### 10.2 三层正交命名与 4+1 导航信息架构

\- \*\*模式 / 预设 / 档位彻底分离\*\*：

&#x20; - 首页运行模式胶囊（禁裸词「代理」）：\*\*`分流 (Rule)` | `全局 (Global)` | `直连 (Direct)`\*\*

&#x20; - 规则预设（扩展页）：\*\*`绕过大陆 (Bypass CN)`\*\*（默认）| \*\*`仅限名单 (Allowlist)`\*\* | \*\*`订阅原样 (Upstream)`\*\* | \*\*`仅净化 (Purify Only)`\*\*

&#x20; - 传输档位（设置页）：\*\*`均衡 (Balanced)`\*\*（默认）| \*\*`高速 (Fast)`\*\* | \*\*`隐蔽 (Stealth)`\*\*

&#x20; - 策略标签：`PROXY`（`代理`）/ `DIRECT`（`直连`）/ `REJECT`（`拦截`）。

\- \*\*导航壳\*\*：iOS 为底部居中悬浮胶囊（`GlassTabBar.minimizable` + `adaptiveBrightness`，下滑 > `24px` 收缩、回滑 > `12px` 展开）；Windows 为无边框标题栏 + 左侧 Mica 瘦侧栏（`200px` / 折叠 `64px`）+ 底部固定「设置」。



| 一级入口 | 承载内容与关键布局 | 克制原则 |

| :--- | :--- | :--- |

| \*\*`总览`\*\* (`Overview`) | 顶部 `Kanso` + 状态/计时（iOS 近 \~36 MiB 显内存胶囊）；① 主控连接卡（弹簧开关 + 出口/RTT + `分流/全局/直连` 胶囊）；② 今日流量摘要条（等宽数字 + 15min 波形，轻点跳流量排行）；③ 1–2 个置顶分组快切（Half-Sheet）；按需单行异常提示条 | 实体区块 \*\*≤ 3\*\*；Win ≥ `960px` 2 列 Bento；空订阅显示真实空态，禁假流量 |

| \*\*`节点`\*\* (`Nodes`) | 订阅切换胶囊 + 搜索/测速/刷新；策略组标签（`Fail-Closed` 黏性微锁标）+ 排序；节点实体行（地区/名/协议标签 + `48×18` 24h Sparkline + 等宽 `ms` + `6px` 状态点）；详情 Sheet/右栏展 P50/P95 带与事件菱形打点 + 对比测速 + 单节点覆写 | 禁用粗边框与荧光绿；选中态仅浅 tint + 右小圆勾 |

| \*\*`洞察`\*\* (`Insights`) | 顶部三段胶囊：\*\*`时间线`\*\*（筛选 + 15min 抓包开关 + 阶段瀑布条，自动折叠无 MITM 段，附一键修正与 Diff；Win ≥ `1080px` 双栏 Master-Detail） \\| \*\*`流量排行`\*\*（`日/周/月` + 环比 + 拦截/重写计数 + 域名`eTLD+1`/Win专属应用/节点/分组/规则） \\| \*\*`规则模拟`\*\*（直调 `xo-router::evaluate()`，含关键跳过摘要与草稿 `Before → After`） | iOS 隐藏「应用」排行标签，严禁虚构第三方 App 统计 |

| \*\*`扩展`\*\* (`Extensions`) | 顶部三段切换：\*\*`MITM 模块`\*\*（`Xo Root CA` 3 步向导、Surge/Loon/QX 导入、方言徽章、降级琥珀点、审核弹窗必显域名/`\*`警示/外链） \\| \*\*`覆写规则`\*\*（四档规则预设 + 6 条命名泳道折叠拖拽、`Orphaned`/`Shadowed` 提示） \\| \*\*`诊断实验室`\*\*（JA4 离线与 `xo-echod` 对比、导出脱敏 `.pcap`、多传输串行 A/B 测速、Canary DNS 泄漏与环境体检） | 低频硬核能力集中收纳，不污染首页 |



\### 10.3 设置界面（`Settings`）7 大分组

容器：iOS 为 Inset Grouped 列表；Windows 为左 `200px` 分类锚点 + 右最大宽度 `680px` 表单；每项右侧标生效方式（无标签=即时生效 / \*\*`热重载`\*\*=不断流推进 `compile\_gen` / \*\*`需重连`\*\*）。

1\. \*\*连接与抗审查\*\*：连接预设（`均衡/高速/隐蔽`）、高级传输参数二级页（Brutal 上限/SNI 分片/热池/Padding/iOS 降压阈值/窗口）、默认运行模式与回环豁免。

2\. \*\*网络、DNS 与防泄漏\*\*：Win `系统代理 / TUN`（`XoHelperService` 状态）、DNS 模式（`Fake-IP`/`Real-IP`/`serveStale`/Bootstrap/过滤）、IPv6 三策略、退出自净、Win 专属 `SMHNR` 体检与 `WFP` 硬封口。

3\. \*\*自动化与场景\*\*：按网络（SSID）自动切换、Win 开机自启 `--minimized`（`launch\_at\_startup`）、Win 游戏静默旁路进程名单。

4\. \*\*外观、材质与动效\*\*：主题（跟随系统/浅色/深色）、强调色（钴蓝/石墨/青灰）、玻璃质感（自动/折射/实体）、动效档位（标准/精简/无动画）、iOS 触感开关、语言（简体中文/English，强制等宽数字）。

5\. \*\*MITM 与安全\*\*：`Xo Root CA` 指纹/向导/导出/吊销重签、抓包自动关闭倒计时（默认 `15 分钟`）、Pinning 绕过清单与模块外链/`\*` 确认策略。

6\. \*\*同步与数据\*\*：自托管 E2EE 同步（WebDAV/S3/R2/局域网扫码，明示不同步 `DeviceLocalPolicy`）、活跃规则源镜像与健康徽章（一键回滚）、`xo-stats.db`/`xo-meta.db` 真实体积与清理/加密备份。

7\. \*\*桌面集成与关于\*\*：Win 本地端口/局域网/Bypass、Win 全局快捷键录制（`hotkey\_manager`）、托盘与关窗行为、关于 `Kanso`（内核 `Xo` 版本、`compile\_gen`、iOS 内存余量/回收记录、脱敏诊断包、开源许可）。



\### 10.4 色彩、排版、间距与圆角 Token（90 / 8 / 2 比例）



| Token (`KansoColors.\*`) | 浅色 `Warm Daylight` | 深色 `Obsidian Dark` | 用途 |

| :--- | :--- | :--- | :--- |

| `canvas` / `surface` / `surfaceElevated` / `surfaceSubtle` | `#F5F5F7` / `#FFFFFF` / `#FBFBFD` / `#ECEEF2` | `#0D0E10` / `#16181C` / `#1E2127` / `#23262E` | 画布（禁死黑）/ 实体卡 / 浮层 / 槽底 |

| `borderHairline` / `glassRim` | `rgba(0,0,0,0.06)` / `rgba(255,255,255,0.65)` | `rgba(255,255,255,0.08)` / `rgba(255,255,255,0.12)` | 极细描边 / 玻璃高光 |

| `textPrimary` / `textSecondary` / `textTertiary` | `#1D1D1F` / `#6E6E73` / `#8E8E93` | `#F2F3F5` / `#8E929B` / `#656A73` | 主文字 / 辅助字 / 占位符 |

| `accent` / `accentSoft` | `#2563EB` / `rgba(37,99,235,0.10)` | `#4E8BFF` / `rgba(78,139,255,0.14)` | 连接主色 / 选中浅底 |

| `statusGood` / `statusWarn` / `statusError` | `#2E9E6B` / `#C98A2E` / `#D15B5B` | `#4CC38A` / `#E5A94C` / `#E26D6D` | 低饱和状态点与曲线 |

| `chartUpload` / `chartDownload` | `#64748B` / `#2563EB` | `#8A94A6` / `#4E8BFF` | 上传 / 下载波形与细条 |



\- \*\*字体族\*\*：iOS `SF Pro`（`PingFang SC` 回退）/ `SF Mono`；Win `Segoe UI Variable`（`Microsoft YaHei UI` 回退）/ `Cascadia Mono` 或 `Consolas`。

\- \*\*字阶（`KansoTypography.\*`）\*\*：`metricHero 32/1.1 w600 tabularNums`、`titlePage 24/1.2 w600`、`titleSection 16/1.3 w600`、`bodyPrimary 14/1.45`、`bodySecondary 12/1.4`、`metricInline 13/1.2 w500 tabularNums`、`badgeMicro 11/1.15 w500`、`codeMono 12/1.45`。

\- \*\*间距与圆角（4pt 网格）\*\*：`space 4/8/12/16/20/24`；`radiusOuter 24`、`radiusCard 20`、`radiusInner 12`、`radiusControl 10`、`radiusPill 999`；描边 iOS `0.5` / Win 像素对齐 `1.0`。



\### 10.5 动效编排、触感反馈、边缘状态与桌面/iOS 延伸

\- \*\*物理与转场（`KansoMotion`）\*\*：统一使用 `SpringDescription.withDurationAndBounce`（固定 `mass = 1.0`）：`springSnappy (260ms, bounce 0.12)`、`springResponsive (340ms, bounce 0.18)`、`springSheet (420ms, bounce 0.08)`、`curveEaseOut Cubic(0.22, 1.0, 0.36, 1.0)`、`durationFast 140ms`、`durationTab 200ms`。iOS 二级 Push 走 `CupertinoPageTransitionsBuilder` + `CupertinoSheetRoute`（可打断）；Win 切换走 `160ms` 淡入 + `6px` 落位，详栏 `240ms` 无回弹。

\- \*\*核心编排与性能红线\*\*：`KansoPowerSwitch` 按下 `0.97`（`90ms`）→ `connecting` 细弧进度 → 失败 `4px` 双次衰减轻抖；`RateTick` 低位 `160ms` 交叉淡变（图表查点 `0ms` 零延迟跟手）；所有动态波形与滚动玻璃包 `RepaintBoundary`，不可见 Tab / 最小化托盘冻结 `TickerMode`；单屏高质量折射玻璃 ≤ `3` 处；`精简` 关过冲、`无动画` `0ms`。

\- \*\*触感（`KansoHaptics`，Win 静音）\*\*：切胶囊 `selectionClick`、切节点/Sheet `lightImpact`、主开关 `mediumImpact`、主动操作成功/失败 `successNotification` / `warningNotification`（严禁连震）。

\- \*\*边缘状态与系统延伸\*\*：

&#x20; - 首次引导 ≤ `3` 屏（授权说明 → 导入配置 → 确认默认 `分流·绕过大陆` + `均衡`）。

&#x20; - 三层反馈：`KansoToast`（顶部居中 `2.0s`，不遮底栏）、`KansoInlineBanner`（页内常驻可忽略）、`KansoConfirmDialog`（`\*` 通配解密/吊销 CA/删数据二次确认）；文案统一「发生了什么 + 当前状态 + 下一步建议」。

&#x20; - 局部骨架 `> 120ms` 才显现，禁用全屏转圈遮罩；剪贴板智能识别仅轻胶囊提示不弹窗；无损节点编辑器分 `基础 / 协议 / 安全与传输`。

&#x20; - \*\*Win 托盘浮窗\*\*（`320×280 px`，`tray\_manager` 持有引用防 GC）：开关 + `分流/全局/直连` + 主节点快切 + 今日流量 + `注入终端代理变量`；应用内快捷键 `Ctrl+K` / `Ctrl+1\~4` / `Ctrl+,` / `Ctrl+R` / `Esc`。

&#x20; - \*\*iOS 系统延伸 \[P8]\*\*：`ControlWidget`（`AppIntent` / `SetValueIntent` 对接 `NEVPNManager`）与极简小组件。

\- \*\*核心 `Kanso\*` 组件清单\*\*（`apps/kanso\_app/lib/design/widgets/`）：`KansoGlassBar`、`KansoGlassToolbar`、`KansoSolidCard`、`KansoSegmentedPill<T>`、`KansoPowerSwitch`、`KansoStatusDot`、`KansoLatencyBadge`、`KansoSparkline`、`KansoHealthChart`、`KansoTimelineWaterfall`、`KansoRuleChip`、`KansoInsetSheet`、`KansoEmptyState`、`KansoToast`、`KansoInlineBanner`、`KansoConfirmDialog`、`KansoSettingsGroup` / `KansoSettingsRow`、`KansoSkeletonBlock`、`KansoCaWizardSheet`、`KansoOnboardingFlow`、`KansoHotkeyRecorderTile`。

\- \*\*Code Review 红线\*\*：`features/` 禁硬编码 `Color(0xFF...)` 与裸 `BackdropFilter`；实时数字必加 `tabularFigures()`；无真实数据时显示 `—` 或 `KansoEmptyState`。



\---



\## 11. 八阶段开发路线图与详细验收门禁（零缩水）



| Phase | 阶段名称 | 涉及 Crate / 二进制 | 核心交付详情 | 硬性防坑点与退出门禁 |

| :--- | :--- | :--- | :--- | :--- |

| \*\*Phase 1\*\* | \*\*核心底座、配置编译器、规则引擎与 DNS\*\* | `xo-core`、`xo-sub`、`xo-router`、`xo-dns`、`xo-cli`（前半） | `XoProfileIR`、双 ID 空间、三级锚点、6 泳道、4 层 Override、Lint/环检测；`serde-saphyr` + 6 种 URI；四家规则归一 + 0 字节/骤降校验；双产物编译（`XORULE` + `xo-meta.db`）；只读 `mmap`、`evaluate()`、What-If；Bootstrap/UDP53/DoH/DoT、`serveStale`、Fake-IP | 零 `serde\_yaml`/`todo!()`；`xo-router` 零原文驻留；`no-resolve` 计数、缩水拒收、`DOMAIN-WILDCARD` 与 `+.` 差异、改名/删锚点、CIDR 同目标优先级单测全绿；`ios-low-mem` 编译通过 |

| \*\*Phase 2\*\* | \*\*TLS 指纹、Tier 1 全协议与引擎调度\*\* | `xo-tls`、`xo-proto`、`xo-engine`、`xo-cli`（`ja4-check`/`run`） | `rustls` + `aws-lc-rs` 数据驱动 `XoTlsProfile`、REALITY + 静默回落识别、`ja4` 离线自检 Diff；正交 Trait + SOCKS5/HTTP 入站 + Tier 1 出站（Direct/Reject/SOCKS5/SS \& SS-2022/Trojan/VLESS 全传输含 REALITY·Vision·XHTTP/Hy2 限速 Brutal）；`ArcSwap` 热重载、X-Ray 环缓冲、统计累加器 | 禁 `ring::default\_provider()` 与 `JA4+`；每个协议真实回环 E2E 校验字节一致；热重载 `gen 1→2` 存量不断流且反查无串号 |

| \*\*Phase 3\*\* | \*\*TUN 数据面与自建诊断服务端\*\* | `xo-tun`、`binaries/xo-echod` | `etherparse` 缓冲池解析 + `XoTcpStack`（`smoltcp 0.14` 关 RX 校验和、背压反传）+ 直通 `XoUdpNatTable`（EIM/EIF、宽容超时、LRU 回收）；`xo-echod` `PrefixedStream` + H2 帧嗅探 + RFC 5780（双 IP/双机 HMAC、单 IP 降级 `single\_ip\_partial`）+ 保活探针 + `/v1/fp,ping,down,up` + `X-Xo-Token` + 零日志 | 禁 Nginx 终止 TLS；`smoltcp` 背压压测无重传风暴；双地址验证 Full-Cone 与单 IP 降级；无令牌拒接 |

| \*\*Phase 4\*\* | \*\*跨进程 IPC、控制层与 Windows 服务\*\* | `xo-ipc`、`xo-ctl`、`binaries/xo-helper` | `postcard` 帧协议、`protocol\_version`、单写者有界 `mpsc`、丢旧不反压；`xo-ctl`（`frb v2` `StreamSink` + 私有 SQLite 幂等批消费）；`xo-helper`（DACL + `reject\_remote\_clients` + Wintun ≤ 64 MiB + 进程路径反查 + NRPT/SMHNR/WFP + 退出自净 + `retired\_files` 延迟 GC） | 锁 `tokio >= 1.24.0`；开关 TUN 无重复 UAC；退出恢复 DNS/路由；热重载旧映射零删错 |

| \*\*Phase 5\*\* | \*\*iOS FFI 桥接与 `KansoTunnel` 压测\*\* | `xo-ffi`、`apps/kanso\_app/ios/KansoTunnel` | `xo\_ffi\_\*` C ABI + 原生 `XoCore.xcframework`；Swift `packetFlow` 递归批收发 + 有界 `ENOBUFS` 重试；`{AppGroupDir}/xo.sock`（`sun\_path` 校验）+ `xo.notify.\*` + `sendProviderMessage` 兜底；`matchDomains=\[""]`、降压 Watchdog（\~36–40 MiB）与回收留痕 | App Group 零 SQLite；真机 `phys\_footprint` 压测稳居红线内；拒收超内存热重载留旧版 |

| \*\*Phase 6\*\* | \*\*Flutter `Kanso` UI、统计与可观测性\*\* | `apps/kanso\_app` | §10 全量落地：4 主入口 + 7 组设置 + 3 屏引导 + 三层反馈 + `KansoThemeTokens` + 液态玻璃/Mica + 弹簧动效/无障碍 + 日/周/月排行 + 时间线（Win 双栏）+ 规则模拟 + 托盘/快捷键 | `features/` 零硬编码色值/裸 `BackdropFilter`/占位数据；非整数 DPI 锐利对齐；三态无障碍正常 |

| \*\*Phase 7\*\* | \*\*MITM 模块与 JS 脚本沙盒生态\*\* | `xo-module`、`xo-mitm` | Surge/Loon/QX → `ModuleIR` + 方言 Shim + 降级标记；`rcgen` `Xo Root CA` 与叶证 LRU + 3 步向导；`jaq` 重写（限时长体积）；`rquickjs`（QuickJS-NG ≥ 0.16.0）预编译字节码、按需懒创建/销毁、限内存/栈/超时；响应体硬顶直通、Pinning 绕过、`cron` 移出扩展、抓包 15min Diff | `\*` 通配二次确认 + 显外链域名；死循环/爆内存脚本熔断不拖垮内核；超限大响应直通 |

| \*\*Phase 8\*\* | \*\*Tier 2 全协议、同步与发布打磨\*\* | 全 Workspace + `kanso\_app` + CI | VMess（AEAD）、TUIC v5、AnyTLS、WireGuard；多维节点体检、敏感组 `Fail-Closed`、SSID 场景、Win 游戏旁路/终端注入；自托管 E2EE 同步（隔离 `DeviceLocalPolicy`）；iOS `ControlWidget`；脱敏诊断包/`.pcap`、多镜像规则源与双端打包签名 | 全协议回环回归全绿；同步隔离通过；macOS/Win MSVC 双端正式包签名验证 |

