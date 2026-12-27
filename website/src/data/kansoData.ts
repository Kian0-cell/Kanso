export type PageId = 'overview' | 'workbench' | 'orb' | 'architecture' | 'download';

export interface NavItem {
  id: PageId;
  label: string;
  en: string;
  shortcut: string;
}

export const NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: '概览', en: 'Overview', shortcut: '1' },
  { id: 'workbench', label: '内核工作台', en: 'Workbench', shortcut: '2' },
  { id: 'orb', label: '智能诊断', en: 'Xo Orb', shortcut: '3' },
  { id: 'architecture', label: '协议与架构', en: 'Architecture', shortcut: '4' },
  { id: 'download', label: '下载与许可', en: 'Download', shortcut: '5' },
];

export const HERO_METRICS = [
  { value: 50, prefix: '~', suffix: ' MB', label: 'iOS 扩展内存硬红线', detail: 'ios-low-mem 零 GC 抖动' },
  { value: 15, prefix: '', suffix: ' Crates', label: '纯 Rust 内核工作区', detail: '零 Go 运行时依赖' },
  { value: 0, prefix: '', suffix: ' Ring', label: '密码学统一提供者', detail: '全仓 aws-lc-rs + PQ TLS' },
  { value: 100, prefix: '', suffix: '%', label: '开源透明可复现', detail: 'AGPL-3.0-only · Actions 直出' },
];

export interface ProtocolOption {
  id: string;
  name: string;
  tier: 'Tier 1' | 'Tier 2';
  tag: string;
  desc: string;
  latencyDelta: string;
}

export const PROTOCOL_LAYERS = {
  protocol: [
    { id: 'vless', name: 'VLESS', tier: 'Tier 1' as const, tag: 'Zero Overhead', desc: '无多余加密头，原生配合 XTLS Vision 与 REALITY 实现极低延迟。', latencyDelta: '+0.4 ms' },
    { id: 'ss2022', name: 'Shadowsocks 2022', tier: 'Tier 1' as const, tag: 'AEAD-2022', desc: 'BLAKE3 密钥派生与抗重放滑动窗口，高吞吐低 CPU 占用。', latencyDelta: '+0.6 ms' },
    { id: 'hysteria2', name: 'Hysteria2', tier: 'Tier 1' as const, tag: 'QUIC Brutal', desc: '基于 QUIC 与 Salamander 混淆，弱网高丢包环境下稳健吞吐。', latencyDelta: '+0.9 ms' },
    { id: 'trojan', name: 'Trojan', tier: 'Tier 1' as const, tag: 'TLS Mimic', desc: '标准 TLS 流量伪装，平滑回落至真实 HTTPS 站点。', latencyDelta: '+0.7 ms' },
    { id: 'anytls', name: 'AnyTLS', tier: 'Tier 2' as const, tag: 'Padding Frame', desc: '内置动态帧填充与会话复用，有效对抗长度特征统计分析。', latencyDelta: '+0.8 ms' },
    { id: 'wireguard', name: 'WireGuard', tier: 'Tier 2' as const, tag: 'gotatun 0.11', desc: '禁用 boringtun，采用 gotatun 0.11.0 实现纯 Rust L3 隧道。', latencyDelta: '+0.3 ms' },
  ],
  security: [
    { id: 'reality', name: 'REALITY + PQ', tier: 'Tier 1' as const, tag: 'X25519MLKEM768', desc: '默认优先后量子混合密钥交换，内置静默回落识别与 JA4 自检。', latencyDelta: '0-RTT' },
    { id: 'ech', name: 'TLS 1.3 + ECH', tier: 'Tier 1' as const, tag: 'MLKEM768 · ECH', desc: '默认优先 X25519MLKEM768 (0x11ec) 后量子密钥交换与 RFC 9637 ECH，配合 16–48B 分片抗 DPI，全面支持 XHTTP 等上层传输。', latencyDelta: 'PQ + HPKE' },
    { id: 'salamander', name: 'Salamander', tier: 'Tier 1' as const, tag: 'QUIC Obfs', desc: '针对 UDP/QUIC 报文头的抗探测混淆层，消除明文握手特征。', latencyDelta: 'UDP' },
    { id: 'aead', name: 'AEAD / Noise', tier: 'Tier 2' as const, tag: 'ChaCha20 / AES', desc: 'VMess AEAD (SHAKE128 长度掩码) 或 WireGuard Noise_IKpsk2。', latencyDelta: 'AEAD' },
  ],
  transport: [
    { id: 'xhttp', name: 'XHTTP + Vision', tier: 'Tier 1' as const, tag: 'PQ · CSPRNG Pad', desc: '原生支持 X25519MLKEM768 后量子 TLS 与 REALITY（H2 / HTTP/1.1），结合流控与 CSPRNG 高熵 Base62 填充。', latencyDelta: '4 MB BDP' },
    { id: 'tcp', name: 'TCP Happy Eyeballs', tier: 'Tier 1' as const, tag: 'RFC 8305', desc: '多 IP 交错竞速建连 + 4 MB 桌面端收发缓冲与 TCP_NODELAY。', latencyDelta: '64→512KB' },
    { id: 'quic', name: 'QUIC Multiplex', tier: 'Tier 1' as const, tag: '0-RTT Stream', desc: '无队头阻塞多路复用与连接迁移，适配移动网络切网不断流。', latencyDelta: 'MIGRATE' },
    { id: 'grpc', name: 'gRPC / WebSocket', tier: 'Tier 1' as const, tag: 'CDN Ready', desc: 'HTTP/2 帧多路复用，原生穿越主流 CDN 边缘节点。', latencyDelta: 'H2 MUX' },
  ],
};

export const RUST_CRATES = [
  { name: 'xo-core', role: '强类型 IR · 三层正交规格 · 错误码体系', badge: 'Foundation' },
  { name: 'xo-sub', role: 'serde-saphyr YAML/URI 解析 · 多镜像回滚 · XORULE 离线编译', badge: 'Compiler' },
  { name: 'xo-router', role: 'fst + daachorse + prefix-trie 只读 mmap · 唯一纯函数 evaluate()', badge: 'Zero-Copy' },
  { name: 'xo-dns', role: 'UDP/53 · DoH · DoT · Fake-IP · serveStale 乐观缓存', badge: 'Resolver' },
  { name: 'xo-tls', role: 'aws-lc-rs 后量子 TLS · RFC 9637 ECH · JA4/JA4_r · REALITY', badge: 'Crypto' },
  { name: 'xo-proto', role: 'Tier 1 + Tier 2 全协议正交栈 · Happy Eyeballs · 4 MB BDP', badge: 'Transport' },
  { name: 'xo-engine', role: 'ArcSwap 原子热重载 · StickyFailClosed · 实时进程归因', badge: 'Runtime' },
  { name: 'xo-tun', role: 'etherparse + smoltcp + 直通 Full-Cone UDP NAT + SNI 嗅探', badge: 'L3/L4' },
  { name: 'xo-ipc', role: 'postcard 帧协议 · iOS UDS (xo.sock) · Windows Named Pipe', badge: 'IPC' },
  { name: 'xo-ctl', role: '控制平面 · 私有 SQLite · Flutter Rust Bridge v2 门面', badge: 'Control' },
  { name: 'xo-ffi', role: 'iOS C ABI · XoCore.xcframework 导出层 (ios-low-mem)', badge: 'iOS FFI' },
  { name: 'xo-module', role: 'Surge / Loon / QX 三方模块归一化 · 安全审计 · XOMOD1 编译', badge: 'Modules' },
  { name: 'xo-mitm', role: 'DPAPI 加密 Root CA · jaq 递归熔断 · QuickJS-NG 硬限额沙盒', badge: 'MITM' },
  { name: 'xo-sync', role: 'Argon2id + AES-256-GCM E2EE 同步 · 编译期隔离本机策略', badge: 'E2EE' },
  { name: 'xo-diag', role: '强脱敏 .zip 诊断包 · 零依赖 Wireshark 兼容 .pcapng 导出', badge: 'Forensics' },
];

export const GUARDRAILS = [
  {
    title: '禁用 serde_yaml / unsafe-libyaml',
    detail: '全仓采用纯安全 Rust 解析器 serde-saphyr，从根源消除 C 绑定内存破坏面。',
    tag: 'MEMORY SAFE',
  },
  {
    title: '全仓统一 aws-lc-rs 密码学基座',
    detail: '默认禁用 ring 提供者；统一启用 X25519MLKEM768 后量子密钥交换与 RFC 9637 ECH。',
    tag: 'PQ CRYPTO',
  },
  {
    title: '禁用 boringtun · 采用 gotatun 0.11.0',
    detail: '避免历史遗留分叉，使用 Mullvad 现代维护的纯 Rust WireGuard 实现。',
    tag: 'CLEAN DEPS',
  },
  {
    title: '合规 JA4 · 零 FoxIO 限制性代码',
    detail: '仅引入 0BSD / Apache-2.0 许可的 ja4 crate 进行离线 TLS 指纹自检。',
    tag: 'LICENSE PURE',
  },
  {
    title: '编译与运行彻底解耦 · 规避 0xdead10cc',
    detail: '禁止 App Group 存放 SQLite；规则与脚本预编译为 XORULE + XOMOD1 只读 mmap 加载。',
    tag: 'IOS SAFE',
  },
  {
    title: 'DPAPI 静态密钥保护 & SSRF 沙盒',
    detail: 'Windows MITM CA 私钥经 DPAPI 加密落盘；QuickJS 宿主网络强制 IP 固定与防 DNS 重绑定。',
    tag: 'ZERO LEAK',
  },
];

// EvilCharts + BoardUI interactive datasets (Benchmark Simulation)
export type TimeWindow = '24H' | '7D' | '30D';
export type ProxyMode = 'rule' | 'global' | 'direct';

export const BAR_DATASETS: Record<TimeWindow, { label: string; download: number; upload: number }[]> = {
  '24H': [
    { label: '00:00', download: 180, upload: 42 },
    { label: '03:00', download: 95, upload: 24 },
    { label: '06:00', download: 140, upload: 36 },
    { label: '09:00', download: 480, upload: 120 },
    { label: '12:00', download: 620, upload: 185 },
    { label: '15:00', download: 790, upload: 230 },
    { label: '18:00', download: 940, upload: 275 },
    { label: '21:00', download: 1120, upload: 310 },
  ],
  '7D': [
    { label: 'Mon', download: 4.2, upload: 1.1 },
    { label: 'Tue', download: 5.8, upload: 1.5 },
    { label: 'Wed', download: 4.9, upload: 1.3 },
    { label: 'Thu', download: 7.4, upload: 2.1 },
    { label: 'Fri', download: 8.6, upload: 2.5 },
    { label: 'Sat', download: 11.2, upload: 3.1 },
    { label: 'Sun', download: 9.7, upload: 2.6 },
  ],
  '30D': [
    { label: 'W1', download: 38.4, upload: 9.2 },
    { label: 'W2', download: 44.1, upload: 11.8 },
    { label: 'W3', download: 52.6, upload: 14.3 },
    { label: 'W4', download: 61.8, upload: 16.9 },
  ],
};

export const THROUGHPUT_SERIES: Record<ProxyMode, { t: string; rx: number; tx: number; latency: number }[]> = {
  rule: [
    { t: '00s', rx: 64.2, tx: 22.8, latency: 29 },
    { t: '05s', rx: 108.4, tx: 41.6, latency: 31 },
    { t: '10s', rx: 156.8, tx: 62.4, latency: 28 },
    { t: '15s', rx: 132.5, tx: 49.0, latency: 27 },
    { t: '20s', rx: 184.2, tx: 78.5, latency: 30 },
    { t: '25s', rx: 196.7, tx: 86.2, latency: 29 },
    { t: '30s', rx: 172.0, tx: 71.4, latency: 26 },
    { t: '35s', rx: 212.9, tx: 99.3, latency: 28 },
    { t: '40s', rx: 194.6, tx: 88.1, latency: 27 },
  ],
  global: [
    { t: '00s', rx: 128.0, tx: 44.2, latency: 38 },
    { t: '05s', rx: 192.4, tx: 68.5, latency: 41 },
    { t: '10s', rx: 256.1, tx: 89.0, latency: 39 },
    { t: '15s', rx: 294.8, tx: 104.2, latency: 42 },
    { t: '20s', rx: 268.5, tx: 92.6, latency: 40 },
    { t: '25s', rx: 322.0, tx: 115.8, latency: 38 },
    { t: '30s', rx: 308.4, tx: 109.2, latency: 37 },
    { t: '35s', rx: 348.6, tx: 126.4, latency: 39 },
    { t: '40s', rx: 332.1, tx: 118.9, latency: 38 },
  ],
  direct: [
    { t: '00s', rx: 462.0, tx: 132.4, latency: 6 },
    { t: '05s', rx: 584.5, tx: 174.2, latency: 5 },
    { t: '10s', rx: 718.0, tx: 206.8, latency: 6 },
    { t: '15s', rx: 652.4, tx: 188.5, latency: 5 },
    { t: '20s', rx: 794.2, tx: 232.0, latency: 7 },
    { t: '25s', rx: 856.8, tx: 254.6, latency: 6 },
    { t: '30s', rx: 824.0, tx: 241.2, latency: 5 },
    { t: '35s', rx: 892.5, tx: 268.0, latency: 6 },
    { t: '40s', rx: 860.4, tx: 252.8, latency: 5 },
  ],
};

export const TRAFFIC_RING_DATA: Record<ProxyMode, { id: string; name: string; value: number; color: string; desc: string }[]> = {
  rule: [
    { id: 'proxy-dl', name: '代理下载', value: 46, color: '#7480ff', desc: 'VLESS · REALITY · XHTTP' },
    { id: 'direct-dl', name: '直连下载', value: 31, color: '#34d399', desc: 'GEOIP:CN · LAN 直出' },
    { id: 'proxy-ul', name: '代理上传', value: 14, color: '#38bdf8', desc: 'QUIC / H2 复用上行' },
    { id: 'direct-ul', name: '直连上传', value: 9, color: '#fbbf24', desc: '局域网与国内直连上行' },
  ],
  global: [
    { id: 'proxy-dl', name: '代理下载', value: 74, color: '#7480ff', desc: '全流量经由主出口隧道' },
    { id: 'proxy-ul', name: '代理上传', value: 21, color: '#38bdf8', desc: '全流量加密上行' },
    { id: 'direct-dl', name: '回环/DNS', value: 5, color: '#34d399', desc: '本地 Bootstrap & 控制面' },
  ],
  direct: [
    { id: 'direct-dl', name: '直连下载', value: 76, color: '#34d399', desc: '全流量直连 NIC 出口' },
    { id: 'direct-ul', name: '直连上传', value: 22, color: '#fbbf24', desc: '直连上行数据平面' },
    { id: 'reject', name: '规则拦截', value: 2, color: '#f87171', desc: '广告/追踪器零响应拦截' },
  ],
};

export interface OrbScenario {
  id: string;
  title: string;
  query: string;
  badge: string;
  steps: {
    tool: string;
    status: string;
    detail: string;
    duration: string;
  }[];
  summary: string;
  metrics: { k: string; v: string; tone?: 'good' | 'accent' | 'warn' }[];
}

export const ORB_SCENARIOS: OrbScenario[] = [
  {
    id: 'router-eval',
    title: 'What-If 规则求值',
    query: 'xo-cli sim --domain api.github.com --process chrome.exe --port 443',
    badge: 'xo-router::evaluate()',
    steps: [
      { tool: 'XORULE mmap 挂载', status: '0.02 ms', detail: '只读映射 fst + daachorse + prefix-trie 索引，零堆分配', duration: '20 µs' },
      { tool: '6 泳道覆写链检查', status: 'Lane #2 命中', detail: '静态环检测通过 · 匹配泳道 [Dev-Acceleration] 稳定锚点', duration: '14 µs' },
      { tool: '进程归因校验', status: 'chrome.exe', detail: 'GetExtendedTcpTable PID 缓存命中，PROCESS-NAME 规则生效', duration: '11 µs' },
      { tool: '策略裁决输出', status: 'PROXY · JP-Tokyo-01', detail: '唯一求值器确认：真实流量与 What-If 模拟 100% 一致', duration: '4 µs' },
    ],
    summary: '目标 api.github.com:443（来源 chrome.exe）在 49 µs 内完成只读 mmap 求值，命中开发加速泳道，路由至 JP-Tokyo-01 (VLESS + REALITY + XHTTP)，无需唤醒主 App 进程。',
    metrics: [
      { k: '总耗时', v: '49 µs', tone: 'good' },
      { k: '堆分配', v: '0 Bytes', tone: 'accent' },
      { k: '最终出口', v: 'JP-Tokyo-01', tone: 'good' },
    ],
  },
  {
    id: 'ja4-pq',
    title: '后量子 TLS 与 JA4 自检',
    query: 'xo-cli ja4-check --profile chrome-135 --pq X25519MLKEM768 --ech enabled',
    badge: 'xo-tls · aws-lc-rs',
    steps: [
      { tool: 'ClientHello 构造', status: 'RFC 8701 GREASE', detail: '启用 Chrome 110+ CSPRNG 扩展随机置换、ALPS 与 Brotli 证书压缩', duration: '1.2 ms' },
      { tool: '后量子密钥交换', status: 'X25519MLKEM768', detail: 'aws-lc-rs 优先协商混合后量子曲线 + RFC 9637 ECH HPKE 载荷', duration: '2.4 ms' },
      { tool: 'DPI 抗分片探测', status: '16–48B Split', detail: 'XoClientHelloFragmentStream 首包随机切分，握手后零额外开销', duration: '0.8 ms' },
      { tool: 'JA4 / JA4_r 基准比对', status: 't13d1516h2_8daaf6152771', detail: '与目标浏览器指纹完全一致，未触发 REALITY 静默回落异常', duration: '0.5 ms' },
    ],
    summary: '后量子混合密钥交换与 ECH 均已激活，JA4 哈希 t13d1516h2_8daaf6152771 匹配目标浏览器画像，全链路采用 0BSD/Apache-2.0 纯净 ja4 校验，无 FoxIO 限制性代码。',
    metrics: [
      { k: '密钥交换', v: 'MLKEM768', tone: 'accent' },
      { k: 'ECH 状态', v: 'RFC 9637 ✓', tone: 'good' },
      { k: '指纹一致性', v: '100% Match', tone: 'good' },
    ],
  },
  {
    id: 'ios-mem',
    title: 'iOS 50 MB 红线体检',
    query: 'xo-cli diag --target ios-low-mem --budget 50MB --audit-sqlite',
    badge: 'NEPacketTunnelProvider',
    steps: [
      { tool: '编译/运行边界审计', status: 'Strict Isolation', detail: 'YAML/URI 解析与 QuickJS 字节码编译已全部离线移至主 App', duration: '0.6 ms' },
      { tool: 'App Group 文件锁检测', status: '0xdead10cc Safe', detail: '确认 App Group 内零 SQLite 文件，通信走私有 UDS xo.sock', duration: '0.4 ms' },
      { tool: 'TUN 缓冲区预算检查', status: '32 KB / Stream', detail: 'smoltcp 窗口与直通 Full-Cone UDP NAT 表均严格受控', duration: '0.3 ms' },
      { tool: '常驻 RSS 压测估算', status: '18.4 MB Peak', detail: '远低于 iOS 系统 ~50 MB 硬杀线，零 Go GC 尖峰抖动', duration: '1.1 ms' },
    ],
    summary: 'ios-low-mem 构建在 128 活跃连接与全量 XORULE mmap 装载下峰值仅 18.4 MB，为 iOS PacketTunnel 留出超过 63% 安全裕量。',
    metrics: [
      { k: '峰值 RSS', v: '18.4 MB', tone: 'good' },
      { k: '硬红线裕量', v: '+63.2%', tone: 'good' },
      { k: 'GC 停顿', v: '0 ms (Rust)', tone: 'accent' },
    ],
  },
  {
    id: 'mitm-sandbox',
    title: 'MITM 与 QuickJS 沙盒审计',
    query: 'xo-cli module-audit --bundle adblock.xomod1 --check-ssrf --check-jaq',
    badge: 'xo-mitm · QuickJS-NG',
    steps: [
      { tool: 'Xo Root CA 存储校验', status: 'DPAPI XODPAPI2', detail: 'Windows 私钥经应用熵 DPAPI 静态加密；叶证 LRU 支持 singleflight', duration: '0.7 ms' },
      { tool: 'jaq 过滤器熔断测试', status: 'XJON Firewall ✓', detail: '递归深度上限与爆栈保护已激活，解压炸弹防护阈值生效', duration: '0.9 ms' },
      { tool: 'QuickJS-NG 限额验证', status: 'No rust-alloc', detail: '独立堆/栈/超时硬熔断，脚本超时自动终止不影响主转发面', duration: '1.4 ms' },
      { tool: 'SSRF & DNS 重绑定防护', status: 'Pinned IP ✓', detail: 'safe_connect_tcp 拦截内网/回环/云元数据重定向，15m 自动关闭 Diff', duration: '0.5 ms' },
    ],
    summary: 'XOMOD1 模块包通过全部静态与沙盒边界检查：脚本无法触达内网地址或耗尽内存，脱敏 Diff 默认关闭且支持 15 分钟自动回收。',
    metrics: [
      { k: 'SSRF 防护', v: 'Pinned IP ✓', tone: 'good' },
      { k: '私钥保护', v: 'DPAPI v2', tone: 'accent' },
      { k: '审计评级', v: 'PASS · 优', tone: 'good' },
    ],
  },
];
