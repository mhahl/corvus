/**
 * Corvus Web Console — Pre-Paint Theme & Layout Bootstrap
 *
 * Loaded synchronously in <head> (before app.css renders) to apply the user's
 * persisted DaisyUI theme and navigation rail state without a flash of
 * unstyled/wrong-theme content (FOUC). Kept dependency-free and CSP-safe.
 */
(function initCorvusPrePaint() {
  "use strict";

  const ALLOWED_THEMES = {
    "sigaint-dark": true,
    "sigaint-light": true,
    "sigaint-dark-hc": true,
    "sigaint-light-hc": true,
  };

  function isDebugActive() {
    try {
      const stored = window.localStorage.getItem("corvus-debug");
      if (stored === "1" || stored === "true") return true;
      if (stored === "0" || stored === "false") return false;
      if (window.location && window.location.search) {
        const params = new URLSearchParams(window.location.search);
        const q = (params.get("corvus_debug") || "").toLowerCase();
        if (q === "1" || q === "true") return true;
        if (q === "0" || q === "false") return false;
      }
      const meta = document.querySelector('meta[name="corvus-debug"]');
      return Boolean(meta && (meta.content === "1" || meta.content === "true"));
    } catch (_) {
      return false;
    }
  }

  try {
    const savedTheme = window.localStorage.getItem("corvus-theme");
    let appliedTheme = document.documentElement.getAttribute("data-theme") || "sigaint-dark";

    if (savedTheme === "auto") {
      const prefersDark =
        typeof window.matchMedia === "function" &&
        window.matchMedia("(prefers-color-scheme: dark)").matches;
      appliedTheme = prefersDark ? "sigaint-dark" : "sigaint-light";
      document.documentElement.setAttribute("data-theme", appliedTheme);
    } else if (savedTheme && ALLOWED_THEMES[savedTheme]) {
      appliedTheme = savedTheme;
      document.documentElement.setAttribute("data-theme", appliedTheme);
    }

    const navCollapsed = window.localStorage.getItem("corvus-nav-collapsed") === "1";
    if (navCollapsed) {
      document.documentElement.setAttribute("data-nav-collapsed", "1");
    }

    if (isDebugActive() && typeof console !== "undefined" && console.debug) {
      console.debug("[corvus:theme-init] Applied pre-paint preferences", {
        savedTheme: savedTheme || "(default)",
        appliedTheme,
        navCollapsed,
      });
    }
  } catch (err) {
    if (isDebugActive() && typeof console !== "undefined" && console.warn) {
      console.warn("[corvus:theme-init] Unable to read localStorage preferences", err);
    }
  }
})();
