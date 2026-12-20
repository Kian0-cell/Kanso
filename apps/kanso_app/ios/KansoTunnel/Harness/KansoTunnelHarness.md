# KansoTunnelHarness — 真机联调与 50 MiB Jetsam 验收指南

> 在 macOS + Xcode 环境下配合 `scripts/build_ios_xcframework.sh` 使用。本阶段不提前引入 Phase 6 Flutter UI，仅使用极简 SwiftUI Harness 验证 `KansoTunnel` 扩展。

## 1. 构建 XCFramework（macOS）

```bash
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
cargo install cbindgen --version 0.29.4
IPHONEOS_DEPLOYMENT_TARGET=17.0 ./scripts/build_ios_xcframework.sh
```

脚本自动校验：
- `cbindgen` 临时生成头文件与 `crates/xo-ffi/include/xo_ffi.h` 逐行一致（`diff -u`）。
- 依赖树不包含 `rusqlite`、`serde-saphyr`、`windows-*`、`hyper`、`loona-hpack`、`ring` 或 `heapless < 0.9.4`。
- `lipo -info` 双切片纯净且 `nm -gU` 不含 `_ring_` 符号。

## 2. Xcode 双 Target 配置核对

- 复制 `Config/KansoTunnel.xcconfig.example` 为 `Config/KansoTunnel.xcconfig`，填入本地签名 Team ID 与 `APP_GROUP_ID`。
- 确认主 Harness App 与 `KansoTunnel` 均启用相同 `App Group` 与 `Packet Tunnel` Entitlement。
- 拖入 `build/XoCore.xcframework`（`Do Not Embed` 静态库）。

## 3. 真机逐项验收打勾表

- [ ] **权限与冷启动**：`Debug → Attach to Process by PID or Name` 选择 `KansoTunnel`（等待启动），验证命中 `startTunnel` 断点且不触发启动超时。
- [ ] **全局 DNS 与防泄漏**：开启后验证 `NEDNSSettings.matchDomains = [""]` 生效，IPv4/IPv6/DNS 无绕行物理网卡泄漏。
- [ ] **50 MiB Jetsam 压测**（Xcode Memory Gauge + Instruments Allocations / VM Tracker）：
  - [ ] 加载 **50,000–100,000 条**规则的 `xo-runtime-1.bin`（`mmap`），记录脏内存增量。
  - [ ] 连续 15 分钟高并发网页 + 4K 视频 + UDP，每 10s 记录 `phys_footprint` 与 `os_proc_available_memory()`，零 Jetsam 静默强杀。
- [ ] **切网 / 休眠 / `0xdead10cc`**：Wi-Fi ↔ 5G 切换 10 次不断死；锁屏唤醒正常；检查设备崩溃日志确认 **0 例 `RUNNINGBOARD 0xdead10cc`**。
- [ ] **热重载与批统计**：运行中经 `xo.sock` 推 `gen 1 → 2` 存量长连接不中断；停机后检查 App Group 目录仅存在原子 `xo-stat-*.bin`，无任何 `.db`/`.sqlite` 文件。
