(function () {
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
})();
