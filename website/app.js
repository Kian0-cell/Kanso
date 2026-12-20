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
  if (tagEl) {
    fetch("https://api.github.com/repos/Kian0-cell/Kanso/releases/latest")
      .then(function (res) {
        if (!res.ok) return null;
        return res.json();
      })
      .then(function (data) {
        if (data && typeof data.tag_name === "string" && data.tag_name.length > 0) {
          tagEl.textContent = data.tag_name;
        }
      })
      .catch(function () {});
  }
})();
