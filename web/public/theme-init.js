(function () {
  try {
    var pref = localStorage.getItem("lockbox-theme") || "system";
    var isDark =
      pref === "dark" ||
      (pref === "system" &&
        window.matchMedia &&
        window.matchMedia("(prefers-color-scheme: dark)").matches);
    document.documentElement.classList.toggle("dark", isDark);
  } catch (_) {}
})();
