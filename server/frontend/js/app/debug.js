/**
 * Corvus Web Console — CSP-Safe Structured Debug Logger
 *
 * Provides opt-in, zero-overhead diagnostic logging across all frontend
 * modules (Alpine.js components, HTMX lifecycle hooks, and CodeMirror 6).
 *
 * Security invariant:
 *   Callers MUST NEVER pass plaintext secrets, revealed field values, API
 *   tokens, CSRF tokens, or raw HTML response bodies to this logger. Only log
 *   structural metadata (component names, element IDs, routes, status codes,
 *   timings, and counts).
 *
 * Activation precedence (evaluated dynamically so DevTools toggles work live):
 *   1. localStorage "corvus-debug" ("1"/"true" => ON, "0"/"false" => OFF)
 *   2. URL query parameter ?corvus_debug=1 (or ?corvus_debug=true)
 *   3. Server-rendered <meta name="corvus-debug" content="1"> (set when
 *      CORVUS_LOG_LEVEL=DEBUG or Flask app.debug is enabled)
 *
 * Runtime DevTools helper (attached to window.CorvusDebug):
 *   CorvusDebug.enable()    // persist debug ON in localStorage
 *   CorvusDebug.disable()   // persist debug OFF in localStorage
 *   CorvusDebug.reset()     // remove localStorage override
 *   CorvusDebug.isEnabled() // boolean
 *   CorvusDebug.status()    // { enabled, source }
 */

const DEBUG_STORAGE_KEY = "corvus-debug";
const DEBUG_QUERY_PARAM = "corvus_debug";
const DEBUG_META_NAME = "corvus-debug";

/**
 * Determine whether frontend debug logging is currently enabled and why.
 *
 * @returns {{ enabled: boolean, source: "localStorage" | "url" | "meta" | "default" }}
 */
export function getDebugState() {
  try {
    const stored = window.localStorage && window.localStorage.getItem(DEBUG_STORAGE_KEY);
    if (stored === "1" || stored === "true") {
      return { enabled: true, source: "localStorage" };
    }
    if (stored === "0" || stored === "false") {
      return { enabled: false, source: "localStorage" };
    }
  } catch (_) {
    // Ignore storage access errors in private/restricted browser contexts.
  }

  try {
    if (typeof window !== "undefined" && window.location && window.location.search) {
      const params = new URLSearchParams(window.location.search);
      const q = (params.get(DEBUG_QUERY_PARAM) || "").toLowerCase();
      if (q === "1" || q === "true") {
        return { enabled: true, source: "url" };
      }
      if (q === "0" || q === "false") {
        return { enabled: false, source: "url" };
      }
    }
  } catch (_) {
    // Ignore malformed query strings.
  }

  try {
    if (typeof document !== "undefined") {
      const meta = document.querySelector(`meta[name="${DEBUG_META_NAME}"]`);
      if (meta && (meta.content === "1" || meta.content === "true")) {
        return { enabled: true, source: "meta" };
      }
    }
  } catch (_) {
    // Ignore DOM lookup errors during early bootstrap.
  }

  return { enabled: false, source: "default" };
}

/**
 * Fast check for whether debug logging is active.
 *
 * @returns {boolean}
 */
export function isDebugEnabled() {
  return getDebugState().enabled;
}

/**
 * Produce a compact, non-sensitive descriptor for a DOM element (e.g. "div#detail-pane").
 *
 * @param {Element | EventTarget | null | undefined} el
 * @returns {string}
 */
export function describeElement(el) {
  if (!el) return "(none)";
  if (el === window) return "window";
  if (el === document) return "document";
  if (el === document.body) return "body";
  const tag = typeof el.tagName === "string" ? el.tagName.toLowerCase() : "node";
  if (el.id) return `${tag}#${el.id}`;
  const xData = typeof el.getAttribute === "function" ? el.getAttribute("x-data") : null;
  if (xData) return `${tag}[x-data=${xData}]`;
  return tag;
}

/**
 * Strip query values and fragments from a URL before logging so search terms or
 * opaque parameters are not emitted to the browser console.
 *
 * @param {string | null | undefined} rawUrl
 * @returns {string}
 */
export function sanitizeUrlPath(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return "";
  try {
    const parsed = new URL(rawUrl, window.location.origin);
    const paramKeys = Array.from(parsed.searchParams.keys());
    return paramKeys.length > 0 ? `${parsed.pathname}?[${paramKeys.join(",")}]` : parsed.pathname;
  } catch (_) {
    return rawUrl.split("?")[0].split("#")[0];
  }
}

/**
 * Create a namespaced logger that emits only when debug mode is enabled.
 *
 * @param {string} namespace Logical subsystem name (e.g. "htmx", "tree", "yaml").
 */
export function createLogger(namespace) {
  const prefix = `[corvus:${namespace}]`;

  function emit(level, message, details) {
    if (!isDebugEnabled()) return;
    const fn =
      typeof console !== "undefined" && typeof console[level] === "function"
        ? console[level]
        : console.log;
    if (details !== undefined) {
      fn.call(console, prefix, message, details);
    } else {
      fn.call(console, prefix, message);
    }
  }

  return {
    debug(message, details) {
      emit("debug", message, details);
    },
    info(message, details) {
      emit("info", message, details);
    },
    warn(message, details) {
      emit("warn", message, details);
    },
    error(message, details) {
      emit("error", message, details);
    },
  };
}

/**
 * Register the global `window.CorvusDebug` console helper once so operators and
 * developers can inspect or toggle frontend debugging interactively.
 */
export function installDebugConsoleApi() {
  if (typeof window === "undefined" || window.CorvusDebug) return;

  window.CorvusDebug = {
    enable() {
      try {
        window.localStorage.setItem(DEBUG_STORAGE_KEY, "1");
      } catch (_) {
        // Ignore storage restrictions.
      }
      const state = getDebugState();
      console.info("[corvus:debug] Frontend debug logging enabled", state);
      return state;
    },
    disable() {
      try {
        window.localStorage.setItem(DEBUG_STORAGE_KEY, "0");
      } catch (_) {
        // Ignore storage restrictions.
      }
      const state = getDebugState();
      console.info("[corvus:debug] Frontend debug logging disabled", state);
      return state;
    },
    reset() {
      try {
        window.localStorage.removeItem(DEBUG_STORAGE_KEY);
      } catch (_) {
        // Ignore storage restrictions.
      }
      const state = getDebugState();
      console.info("[corvus:debug] Frontend debug override cleared", state);
      return state;
    },
    isEnabled: isDebugEnabled,
    status() {
      return getDebugState();
    },
  };
}

installDebugConsoleApi();
