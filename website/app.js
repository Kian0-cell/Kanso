(function () {
  // 1. Theme toggle (Dark "Obsidian" / Light "Warm Paper")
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

  // 2. Bind latest GitHub Release tag & direct download URLs (Hero + Download cards)
  const tagEl = document.getElementById("release-tag");
  const statusEl = document.getElementById("release-status");
  const winSetupCardBtn = document.getElementById("dl-windows-setup");
  const winCardBtn = document.getElementById("dl-windows");
  const iosCardBtn = document.getElementById("dl-ios");
  const winSetupHeroBtn = document.getElementById("hero-dl-win-setup");
  const winHeroBtn = document.getElementById("hero-dl-win");
  const iosHeroBtn = document.getElementById("hero-dl-ios");

  fetch("https://api.github.com/repos/Kian0-cell/Kanso/releases/latest")
    .then(function (res) {
      if (!res.ok) return null;
      return res.json();
    })
    .then(function (data) {
      if (!data) return;
      const version = typeof data.tag_name === "string" && data.tag_name.length > 0 ? data.tag_name : "";
      if (tagEl && version) {
        tagEl.textContent = version;
      }
      if (statusEl && version) {
        statusEl.textContent = "最新版本 " + version + " · 点击按钮即可从 GitHub Releases 直接下载";
      }
      if (!Array.isArray(data.assets)) return;

      for (const asset of data.assets) {
        if (!asset || typeof asset.name !== "string" || typeof asset.browser_download_url !== "string") {
          continue;
        }
        if (asset.name === "Kanso-Windows-x64-Setup.exe") {
          if (winSetupCardBtn) {
            winSetupCardBtn.href = asset.browser_download_url;
            const label = winSetupCardBtn.querySelector("span");
            if (label) label.textContent = "下载 Windows 安装版" + (version ? " (" + version + ")" : "");
          }
          if (winSetupHeroBtn) winSetupHeroBtn.href = asset.browser_download_url;
        }
        if (asset.name === "Kanso-Windows-x64-Portable.zip") {
          if (winCardBtn) {
            winCardBtn.href = asset.browser_download_url;
            const label = winCardBtn.querySelector("span");
            if (label) label.textContent = "下载免安装绿色版" + (version ? " (" + version + ")" : "");
          }
          if (winHeroBtn) winHeroBtn.href = asset.browser_download_url;
        }
        if (asset.name === "Kanso-iOS-unsigned.ipa") {
          if (iosCardBtn) {
            iosCardBtn.href = asset.browser_download_url;
            const label = iosCardBtn.querySelector("span");
            if (label) label.textContent = "下载 iOS 免签 IPA" + (version ? " (" + version + ")" : "");
          }
          if (iosHeroBtn) iosHeroBtn.href = asset.browser_download_url;
        }
      }
    })
    .catch(function () {});

  // 3. Gentle scroll reveal (respects prefers-reduced-motion)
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
    }, { threshold: 0.08, rootMargin: "0px 0px -24px 0px" });

    reveals.forEach(function (el) {
      el.classList.add("pending");
      observer.observe(el);
    });
  }
})();
