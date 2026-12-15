(function () {
  var allowed = {
    "sigaint-dark": true,
    "sigaint-light": true,
    "sigaint-dark-hc": true,
    "sigaint-light-hc": true
  };
  try {
    var saved = localStorage.getItem("corvus-theme");
    if (saved === "auto") {
      var prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
      document.documentElement.setAttribute("data-theme", prefersDark ? "sigaint-dark" : "sigaint-light");
    } else if (saved && allowed[saved]) {
      document.documentElement.setAttribute("data-theme", saved);
    }
    if (localStorage.getItem("corvus-nav-collapsed") === "1") {
      document.documentElement.setAttribute("data-nav-collapsed", "1");
    }
  } catch (_) {}
})();
