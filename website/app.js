(function () {
  // 1. Theme toggle
  const root = document.documentElement;
  const toggle = document.getElementById("theme-toggle");
  const saved = localStorage.getItem("kanso-theme");
  if (saved === "light" || saved === "dark") {
    root.setAttribute("data-theme", saved);
  }
  if (toggle) {
    toggle.addEventListener("click", function () {
      const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      localStorage.setItem("kanso-theme", next);
    });
  }

  // 2. Live release tag + direct download URL binding
  const tagEl = document.getElementById("release-tag");
  const winBtn = document.getElementById("dl-windows");
  const iosBtn = document.getElementById("dl-ios");

  fetch("https://api.github.com/repos/Kian0-cell/Kanso/releases/latest")
    .then(function (res) {
      if (!res.ok) return null;
      return res.json();
    })
    .then(function (data) {
      if (!data) return;
      if (tagEl && typeof data.tag_name === "string" && data.tag_name.length > 0) {
        tagEl.textContent = data.tag_name;
      }
      if (Array.isArray(data.assets)) {
        for (const asset of data.assets) {
          if (!asset || typeof asset.name !== "string" || typeof asset.browser_download_url !== "string") {
            continue;
          }
          if (winBtn && asset.name === "Kanso-Windows-x64-Portable.zip") {
            winBtn.href = asset.browser_download_url;
            winBtn.textContent = "直接下载 Windows 免安装包 (" + data.tag_name + ")";
          }
          if (iosBtn && asset.name === "Kanso-iOS-unsigned.ipa") {
            iosBtn.href = asset.browser_download_url;
            iosBtn.textContent = "直接下载 iOS 免签 IPA (" + data.tag_name + ")";
          }
        }
      }
    })
    .catch(function () {});

  // 3. Interactive Client UI Mockup
  const mockupFrame = document.getElementById("mockup-frame");
  const deviceBtns = document.querySelectorAll("[data-device]");
  deviceBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      const dev = btn.getAttribute("data-device");
      deviceBtns.forEach(function (b) { b.classList.toggle("active", b === btn); });
      if (mockupFrame) {
        mockupFrame.classList.toggle("device-desktop", dev === "desktop");
        mockupFrame.classList.toggle("device-mobile", dev === "mobile");
      }
    });
  });

  const modeBtns = document.querySelectorAll(".mode-btn");
  const modeLabel = document.getElementById("mk-mode-label");
  const statusText = document.getElementById("mk-status-text");
  const evalAction = document.getElementById("mk-eval-action");
  const modeCopy = {
    "分流": { pill: "分流 · 绕过大陆", status: "规则分流中", action: "PROXY → HK-01" },
    "全局": { pill: "全局 · 全量转发", status: "全局模式中", action: "GLOBAL → 选中节点" },
    "直连": { pill: "直连 · 不经代理", status: "直连放行中", action: "DIRECT → 本地出口" }
  };
  let activeNodeName = "HK-01 · VLESS REALITY";

  function syncModeText(mode) {
    const info = modeCopy[mode] || modeCopy["分流"];
    if (modeLabel) modeLabel.textContent = info.pill;
    if (statusText) statusText.textContent = info.status;
    if (evalAction) {
      evalAction.textContent = mode === "分流"
        ? "PROXY → " + activeNodeName.split(" · ")[0]
        : info.action;
    }
  }

  modeBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      const mode = btn.getAttribute("data-mode");
      modeBtns.forEach(function (b) { b.classList.toggle("active", b === btn); });
      syncModeText(mode);
    });
  });

  const tabTriggers = document.querySelectorAll("[data-tab]");
  const panels = document.querySelectorAll("[data-panel]");
  tabTriggers.forEach(function (btn) {
    btn.addEventListener("click", function () {
      const tab = btn.getAttribute("data-tab");
      tabTriggers.forEach(function (b) { b.classList.toggle("active", b.getAttribute("data-tab") === tab); });
      panels.forEach(function (p) { p.classList.toggle("active", p.getAttribute("data-panel") === tab); });
    });
  });

  const nodeBtns = document.querySelectorAll(".mk-node");
  const activeNodeEl = document.getElementById("mk-active-node-name");
  nodeBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      activeNodeName = btn.getAttribute("data-node") || activeNodeName;
      nodeBtns.forEach(function (b) {
        const isCurrent = b === btn;
        b.classList.toggle("active", isCurrent);
        const tag = b.querySelector(".mono");
        if (tag) {
          tag.textContent = isCurrent ? "已选中" : "切换";
          tag.className = isCurrent ? "mono good-text" : "mono muted";
        }
      });
      if (activeNodeEl) activeNodeEl.textContent = activeNodeName;
      const currentModeBtn = document.querySelector(".mode-btn.active");
      syncModeText(currentModeBtn ? currentModeBtn.getAttribute("data-mode") : "分流");
    });
  });

  // 4. Interactive Architecture Pipeline
  const archStages = [
    {
      badge: "编译期 · Host App",
      title: "01 · 订阅与模块离线编译",
      crate: "xo-sub / xo-module",
      desc: "使用安全的 serde-saphyr（零 unsafe-libyaml）解析 Clash/Mihomo YAML 与多协议 URI，完成四层 Override 合并、环检测与静态遮蔽 Lint；同时将 Surge / Loon / QX 模块归一化并离线预编译 QuickJS-NG 字节码。",
      bullets: ["Budget 防 YAML 炸弹", "跌幅 > 50% 强拒收", "拦截 ca-p12 与 * 通配风险"]
    },
    {
      badge: "编译期 · 原子双产物",
      title: "02 · 原子产物落盘与世代指针",
      crate: "xo-ctl / xo-core::bin_format",
      desc: "编译完成后先写临时文件再原子重命名产出 xo-runtime-{gen}.bin（XORULE）、xo-modules-{gen}.bin（XOMOD1）与校验清单；元数据严格写入私有目录 xo-meta.db，绝不放进 App Group 共享目录。",
      bullets: ["SHA-256 完整性校验", "6 步原子热重载", "私有 SQLite 防 0xdead10cc"]
    },
    {
      badge: "运行期 · 只读装载",
      title: "03 · 只读 mmap 装载与内存门禁",
      crate: "xo-router / xo-ffi",
      desc: "iOS 扩展与 Windows 守护进程仅校验头部、对齐与重叠边界后执行只读 mmap，不携带 serde-saphyr、rusqlite 或任何原始规则文案；热重载前先检查可用内存余量，不足则拒收保留旧版不断流。",
      bullets: ["iOS 目标 ~50 MiB", "零原始 YAML 驻留", "ArcSwap 无感切换"]
    },
    {
      badge: "运行期 · 唯一求值器",
      title: "04 · 高效规则求值引擎",
      crate: "xo-router::evaluate()",
      desc: "规则分桶编译为 FST 域名表、daachorse 关键词自动机、prefix-trie CIDR 与扁平 AST，UI 的规则模拟与 What-If 草稿试算直接调用同一个求值函数，保证「所见即所走」。",
      bullets: ["零 panic 无界索引防护", "compile_gen 防串号", "Fake-IP 语义对齐"]
    },
    {
      badge: "运行期 · 密码学与指纹",
      title: "05 · 后量子 TLS / REALITY 与 JA4 自检",
      crate: "xo-tls / ja4 0.3.3",
      desc: "全局统一 aws-lc-rs CryptoProvider（零 ring），默认优先 X25519MLKEM768 后量子密钥交换；集成 0BSD/Apache-2.0 的 ja4 自检与 REALITY 伪证回落检测。",
      bullets: ["0 Ring 依赖", "优先 X25519MLKEM768", "零 FoxIO JA4+ 许可风险"]
    },
    {
      badge: "运行期 · 正交出站与 TUN",
      title: "06 · 三层正交协议栈与直通 UDP NAT",
      crate: "xo-proto / xo-tun",
      desc: "Protocol × Security × Transport 自由组合，覆盖 Tier 1 + Tier 2 全部承诺协议；L3 TUN 侧 UDP 完全跳过 smoltcp，直通 RFC 4787 Full-Cone NAT，降低延迟与内存占用。",
      bullets: ["gotatun 0.11.0 WireGuard", "VMess AEAD / TUIC v5 / AnyTLS", "Full-Cone UDP 直通"]
    }
  ];

  const archBtns = document.querySelectorAll(".arch-node");
  const archBadge = document.getElementById("arch-phase-badge");
  const archTitle = document.getElementById("arch-detail-title");
  const archCrate = document.getElementById("arch-detail-crate");
  const archDesc = document.getElementById("arch-detail-desc");
  const archBullets = document.getElementById("arch-detail-bullets");

  archBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      const idx = Number(btn.getAttribute("data-stage"));
      const stage = archStages[idx];
      if (!stage) return;
      archBtns.forEach(function (b) { b.classList.toggle("active", b === btn); });
      if (archBadge) archBadge.textContent = stage.badge;
      if (archTitle) archTitle.textContent = stage.title;
      if (archCrate) archCrate.textContent = stage.crate;
      if (archDesc) archDesc.textContent = stage.desc;
      if (archBullets) {
        archBullets.innerHTML = stage.bullets.map(function (item) {
          return '<span class="rule-pill"><span class="dot good"></span>' + item + "</span>";
        }).join("");
      }
    });
  });

  // 5. Subtle scroll reveal (respects prefers-reduced-motion)
  const prefersReduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const reveals = document.querySelectorAll(".reveal");
  if (!prefersReduced && "IntersectionObserver" in window) {
    const observer = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          entry.target.classList.remove("pending");
          observer.unobserve(entry.target);
        }
      });
    }, { threshold: 0.08 });
    reveals.forEach(function (el) {
      el.classList.add("pending");
      observer.observe(el);
    });
  }
})();
