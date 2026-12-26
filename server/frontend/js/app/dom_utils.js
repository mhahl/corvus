/**
 * Corvus Web Console — Global DOM Utilities, HTMX Lifecycle Hooks & Vault Tree Resizer
 *
 * Centralizes cross-cutting browser behavior that spans HTMX swaps and Alpine
 * component boundaries:
 *   - CSRF header injection for HTMX requests
 *   - Sanitized HTMX lifecycle & error debug telemetry
 *   - Pre-submit validation blocking for invalid metadata/KV editors
 *   - Revealed secret auto-masking & unredacted YAML auto-redaction timers
 *   - Vault tree active selection sync & drag/keyboard sidebar resizer
 *   - Global keyboard shortcuts (Cmd/Ctrl+K command palette, Escape dismissal)
 */

import { createLogger, describeElement, sanitizeUrlPath } from "./debug.js";

const log = createLogger("dom");
const htmxLog = createLogger("htmx");

const COLLAPSED_STORAGE_KEY = "corvus-tree-collapsed";
const TREE_WIDTH_STORAGE_KEY = "corvus-tree-width";
const TREE_MIN_WIDTH_PX = 220;
const TREE_MAX_WIDTH_PX = 480;
const DESKTOP_BREAKPOINT_PX = 1024;
const MASK_PLACEHOLDER = "••••••••••••";

/** Tracks an optional target tab when navigating to a node via an Edit link. */
let pendingNavTab = null;

/** Stores start timestamps for in-flight HTMX XHR instances to report latency. */
const htmxRequestStartTimes = new WeakMap();

/**
 * Safely escape a value for use inside a CSS attribute selector.
 *
 * @param {string} value
 * @returns {string}
 */
export function escapeSelectorValue(value) {
  const str = String(value || "");
  if (typeof CSS !== "undefined" && typeof CSS.escape === "function") {
    return CSS.escape(str);
  }
  return str.replace(/["'\\\]\[]/g, "\\$&");
}

/**
 * Peek at the pending detail tab requested by the last tree navigation click.
 *
 * @returns {string | null}
 */
export function getPendingNavTab() {
  return pendingNavTab;
}

/**
 * Read and clear the pending detail tab requested by the last tree navigation click.
 *
 * @returns {string | null}
 */
export function consumePendingNavTab() {
  const val = pendingNavTab;
  pendingNavTab = null;
  return val;
}

/**
 * Load the set of collapsed directory paths from sessionStorage.
 *
 * @returns {Set<string>}
 */
export function loadCollapsedSet() {
  const set = new Set();
  try {
    const raw = sessionStorage.getItem(COLLAPSED_STORAGE_KEY);
    if (raw) {
      const arr = JSON.parse(raw);
      if (Array.isArray(arr)) {
        arr.forEach((p) => {
          if (typeof p === "string" && p) set.add(p);
        });
      }
    }
  } catch (err) {
    log.warn("Failed to read collapsed tree state from sessionStorage", err);
  }
  return set;
}

/**
 * Persist the set of collapsed directory paths into sessionStorage.
 *
 * @param {Set<string>} set
 */
export function saveCollapsedSet(set) {
  try {
    sessionStorage.setItem(COLLAPSED_STORAGE_KEY, JSON.stringify(Array.from(set)));
  } catch (err) {
    log.warn("Failed to save collapsed tree state to sessionStorage", err);
  }
}

/**
 * Update keyboard shortcut `<kbd>` badges to match Apple vs non-Apple platforms.
 *
 * @param {ParentNode} [root]
 */
export function updateShortcutBadges(root) {
  let isApple = false;
  try {
    const plat = navigator.platform || navigator.userAgent || "";
    isApple = /Mac|iPhone|iPad|iPod/i.test(plat);
  } catch (_) {
    // Default to Ctrl+K when navigator metadata is unavailable.
  }
  const label = isApple ? "⌘K" : "Ctrl+K";
  (root || document).querySelectorAll("[data-shortcut-kbd]").forEach((el) => {
    el.textContent = label;
  });
}

/**
 * Upgrade any visible `<textarea data-yaml-editor>` elements within `root`
 * using the CodeMirror 6 bundle (`window.CorvusYamlEditor`).
 *
 * @param {ParentNode} [root]
 */
export function enhanceYamlEditors(root) {
  if (window.CorvusYamlEditor && typeof window.CorvusYamlEditor.enhanceAll === "function") {
    window.CorvusYamlEditor.enhanceAll(root || document);
  }
}

/**
 * Close the nearest enclosing `<dialog>` element, if any.
 *
 * @param {Element | null | undefined} el
 */
export function closeClosestDialog(el) {
  const dlg = el && el.closest ? el.closest("dialog") : null;
  if (dlg && typeof dlg.close === "function") {
    log.debug("Closing dialog", { dialogId: dlg.id || "(anonymous)" });
    dlg.close();
  }
}

/**
 * Update a shared modal form's `action` and `hx-post` endpoint dynamically,
 * then re-process the form with HTMX so the new URL is active on submit.
 *
 * @param {HTMLFormElement | null | undefined} form
 * @param {string | null | undefined} url
 */
export function bindDynamicHtmxForm(form, url) {
  if (!form || !url) return;
  form.setAttribute("action", url);
  if (form.hasAttribute("data-htmx-dynamic") || form.hasAttribute("hx-post")) {
    form.setAttribute("hx-post", url);
    if (window.htmx && typeof window.htmx.process === "function") {
      window.htmx.process(form);
    }
    htmxLog.debug("Bound dynamic HTMX form target", {
      form: describeElement(form),
      url: sanitizeUrlPath(url),
    });
  }
}

/**
 * Block standard or HTMX form submission if a metadata or KV editor within the
 * form reports a client-side validation error (`data-metadata-invalid="1"`).
 *
 * @param {EventTarget | null} form
 * @param {Event} evt
 * @returns {boolean} True when valid; false when submission was cancelled.
 */
function checkFormMetadataValid(form, evt) {
  if (!form || !form.querySelector) return true;
  const invalidMeta = form.querySelector('[data-metadata-invalid="1"]');
  if (!invalidMeta) return true;

  evt.preventDefault();
  evt.stopPropagation();

  // Expand collapsed <details> wrapper (e.g. optional metadata section) so error is visible.
  const detailsWrap = invalidMeta.closest("details");
  if (detailsWrap) detailsWrap.setAttribute("open", "");

  const badInput = invalidMeta.querySelector(".input-error") || invalidMeta.querySelector("input");
  if (badInput && typeof badInput.focus === "function") {
    badInput.focus();
  }
  log.debug("Blocked form submit due to client-side editor validation error", {
    form: describeElement(form),
  });
  return false;
}

/**
 * Read the user's optional stricter client-side auto-mask ceiling (seconds)
 * from localStorage. Returns `null` when set to "server" or unset.
 *
 * @returns {number | null}
 */
function readClientAutomaskMax() {
  try {
    const rawPref = localStorage.getItem("corvus-automask-seconds");
    if (rawPref && rawPref !== "server") {
      const parsed = parseInt(rawPref, 10);
      if (Number.isFinite(parsed) && parsed > 0) return parsed;
    }
  } catch (_) {
    // Ignore storage access errors.
  }
  return null;
}

/**
 * Schedule automatic re-masking timers for any newly revealed secret field
 * elements (`[data-automask-seconds]`) inside `root`.
 *
 * @param {ParentNode} [root]
 */
function scheduleAutoMask(root) {
  const clientMax = readClientAutomaskMax();
  const els = (root || document).querySelectorAll("[data-automask-seconds]");
  els.forEach((el) => {
    if (el.dataset.automaskScheduled === "1") return;
    el.dataset.automaskScheduled = "1";

    const parsedServer = parseInt(el.dataset.automaskSeconds || "60", 10);
    const serverSeconds = Number.isFinite(parsedServer) && parsedServer > 0 ? parsedServer : 60;
    const seconds = clientMax !== null ? Math.min(clientMax, serverSeconds) : serverSeconds;

    log.debug("Scheduled revealed field auto-mask", {
      target: describeElement(el),
      seconds,
    });

    setTimeout(() => {
      const mask = el.dataset.maskedHtml;
      if (el.isConnected && mask) {
        el.textContent = MASK_PLACEHOLDER;
        el.classList.add("tracking-[0.14em]", "[user-select:none]");
        log.debug("Auto-masked revealed field", { target: describeElement(el) });
      }
    }, seconds * 1000);
  });
}

/**
 * Schedule automatic server-side re-redaction for unredacted Secret CRD YAML
 * panels (`[data-yaml-autoredact-seconds]`).
 *
 * @param {ParentNode} [root]
 */
function scheduleYamlAutoRedact(root) {
  const clientMax = readClientAutomaskMax();
  let panels = Array.from((root || document).querySelectorAll("[data-yaml-autoredact-seconds]"));
  if (root && root.hasAttribute && root.hasAttribute("data-yaml-autoredact-seconds")) {
    panels = [root];
  }

  panels.forEach((panel) => {
    if (panel.dataset.yamlAutoredactScheduled === "1") return;
    panel.dataset.yamlAutoredactScheduled = "1";

    const parsedServer = parseInt(panel.dataset.yamlAutoredactSeconds || "60", 10);
    const serverSeconds = Number.isFinite(parsedServer) && parsedServer > 0 ? parsedServer : 60;
    const seconds = clientMax !== null ? Math.min(clientMax, serverSeconds) : serverSeconds;
    const redactUrl = panel.dataset.yamlRedactUrl;
    if (!redactUrl) return;

    log.debug("Scheduled Secret YAML auto-redaction", {
      panel: describeElement(panel),
      seconds,
      url: sanitizeUrlPath(redactUrl),
    });

    setTimeout(() => {
      if (panel.isConnected && window.htmx) {
        const slot = document.getElementById("secret-yaml-slot");
        if (slot) {
          log.debug("Triggering Secret YAML auto-redaction", {
            url: sanitizeUrlPath(redactUrl),
          });
          window.htmx.ajax("POST", redactUrl, { target: slot, swap: "innerHTML" });
        }
      }
    }, seconds * 1000);
  });
}

/**
 * Check whether an HTMX swap target is designed to display inline 4xx HTML
 * feedback partials (instead of letting HTMX swallow the 4xx response).
 *
 * @param {Element | null | undefined} target
 * @returns {boolean}
 */
function isSwappableErrorTarget(target) {
  if (!target) return false;
  if (
    target.id === "secret-yaml-feedback" ||
    target.id === "secret-edit-fields" ||
    target.id === "version-inspect-pane" ||
    target.id === "inspect-drawer-body" ||
    (target.id && target.id.startsWith("field-val-"))
  ) {
    return true;
  }
  if (typeof target.getAttribute === "function") {
    if (
      target.getAttribute("data-yaml-feedback") === "1" ||
      target.getAttribute("data-form-feedback") === "1"
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Highlight the currently active node in `#tree-sidebar` and sync parent
 * directory metadata on the vault tree header's "New secret / New directory"
 * triggers so created items default to the active directory.
 */
export function syncTreeSelectionAndHeader() {
  const detailPane = document.getElementById("detail-pane");
  const activeMarker = detailPane ? detailPane.querySelector("[data-active-node-id]") : null;
  let activeNodeId = activeMarker ? activeMarker.getAttribute("data-active-node-id") || "" : "";
  if (!activeNodeId) {
    const match = window.location.pathname.match(/^\/nodes\/([0-9a-fA-F-]+)$/);
    if (match) activeNodeId = match[1];
  }

  const sidebar = document.getElementById("tree-sidebar");
  if (sidebar) {
    sidebar.querySelectorAll('[data-tree-row][data-active="true"]').forEach((el) => {
      el.setAttribute("data-active", "false");
    });
    if (activeNodeId) {
      const escapedId = escapeSelectorValue(activeNodeId);
      const match = sidebar.querySelector(`[data-tree-select-id="${escapedId}"]`);
      if (match) {
        const row = match.closest("[data-tree-row]");
        if (row) {
          row.setAttribute("data-active", "true");
          if (typeof row.scrollIntoView === "function") {
            row.scrollIntoView({ block: "nearest" });
          }
        }
      }
    }
  }

  const activeDirId = activeMarker ? activeMarker.getAttribute("data-active-dir-id") || "" : "";
  const activeDirPath = activeMarker ? activeMarker.getAttribute("data-active-dir-path") || "" : "";
  document.querySelectorAll('[data-tree-header-create="1"]').forEach((btn) => {
    btn.setAttribute("data-parent-id", activeDirId);
    if (btn.hasAttribute("data-parent-path")) {
      btn.setAttribute("data-parent-path", activeDirPath);
    }
  });

  log.debug("Synced tree selection and header create targets", {
    activeNodeId: activeNodeId || "(root)",
    activeDirId: activeDirId || "(root)",
  });
}

/**
 * Initialize pointer-drag and keyboard (Left/Right/Home) resizing for the
 * desktop Vault Tree pane, persisting width in localStorage.
 */
export function initVaultTreeResizer() {
  const pane = document.getElementById("vault-tree-pane");
  const handle = pane ? pane.querySelector('[data-tree-resizer="1"]') : null;
  if (!pane || !handle || handle.dataset.resizerBound === "1") return;
  handle.dataset.resizerBound = "1";

  function applySavedWidth() {
    // Self-clean the window resize listener if the pane was detached by an HTMX body swap.
    if (!pane.isConnected) {
      window.removeEventListener("resize", applySavedWidth);
      return;
    }
    if (window.innerWidth < DESKTOP_BREAKPOINT_PX) {
      pane.style.width = "";
      return;
    }
    try {
      const raw = localStorage.getItem(TREE_WIDTH_STORAGE_KEY);
      if (raw) {
        const width = parseInt(raw, 10);
        if (Number.isFinite(width) && width >= TREE_MIN_WIDTH_PX && width <= TREE_MAX_WIDTH_PX) {
          pane.style.width = `${width}px`;
        }
      }
    } catch (_) {
      // Ignore storage access errors.
    }
  }

  function persistWidth(widthPx) {
    try {
      localStorage.setItem(TREE_WIDTH_STORAGE_KEY, String(widthPx));
    } catch (_) {
      // Ignore storage access errors.
    }
    log.debug("Updated vault tree width", { widthPx });
  }

  function resetWidth() {
    pane.style.width = "";
    try {
      localStorage.removeItem(TREE_WIDTH_STORAGE_KEY);
    } catch (_) {
      // Ignore storage access errors.
    }
    log.debug("Reset vault tree width to default");
  }

  applySavedWidth();
  window.addEventListener("resize", applySavedWidth);

  handle.addEventListener("dblclick", resetWidth);

  handle.addEventListener("keydown", (evt) => {
    if (window.innerWidth < DESKTOP_BREAKPOINT_PX) return;
    if (evt.key === "ArrowLeft" || evt.key === "ArrowRight") {
      evt.preventDefault();
      const cur = pane.getBoundingClientRect().width;
      const delta = evt.key === "ArrowRight" ? 16 : -16;
      const next = Math.round(Math.min(TREE_MAX_WIDTH_PX, Math.max(TREE_MIN_WIDTH_PX, cur + delta)));
      pane.style.width = `${next}px`;
      persistWidth(next);
    } else if (evt.key === "Home") {
      evt.preventDefault();
      resetWidth();
    }
  });

  handle.addEventListener("mousedown", (evt) => {
    if (window.innerWidth < DESKTOP_BREAKPOINT_PX || evt.button !== 0) return;
    evt.preventDefault();
    const startX = evt.clientX;
    const startWidth = pane.getBoundingClientRect().width;
    const prevSelect = document.body.style.userSelect;
    const prevCursor = document.body.style.cursor;
    document.body.style.userSelect = "none";
    document.body.style.cursor = "col-resize";

    function onMove(moveEvt) {
      const next = Math.round(
        Math.min(TREE_MAX_WIDTH_PX, Math.max(TREE_MIN_WIDTH_PX, startWidth + (moveEvt.clientX - startX)))
      );
      pane.style.width = `${next}px`;
    }

    function onUp() {
      document.removeEventListener("mousemove", onMove);
      document.removeEventListener("mouseup", onUp);
      document.body.style.userSelect = prevSelect;
      document.body.style.cursor = prevCursor;
      const finalWidth = Math.round(pane.getBoundingClientRect().width);
      if (finalWidth >= TREE_MIN_WIDTH_PX && finalWidth <= TREE_MAX_WIDTH_PX) {
        persistWidth(finalWidth);
      }
    }

    document.addEventListener("mousemove", onMove);
    document.addEventListener("mouseup", onUp);
  });

  log.debug("Bound vault tree resizer");
}

/**
 * Determine whether an HTMX swap targeted `#detail-pane` (covering both
 * `innerHTML` swaps and `outerHTML` swaps where the old target is detached).
 *
 * @param {CustomEvent} evt
 * @returns {boolean}
 */
function isDetailPaneSwap(evt) {
  if (evt.target && evt.target.id === "detail-pane") return true;
  const detailTarget = evt.detail && evt.detail.target;
  if (detailTarget && detailTarget.id === "detail-pane") return true;
  const elt = evt.detail && evt.detail.elt;
  if (elt && typeof elt.getAttribute === "function" && elt.getAttribute("hx-target") === "#detail-pane") {
    return true;
  }
  return false;
}

/**
 * Wire all global DOM, HTMX, history, click-delegation, and keyboard listeners.
 * Invoked once during module bootstrap in `index.js`.
 */
export function initGlobalDomAndHtmxListeners() {
  // 1. Attach CSRF header to every HTMX request (token value is never logged).
  document.addEventListener("htmx:configRequest", (evt) => {
    const meta = document.querySelector('meta[name="csrf-token"]');
    if (meta && meta.content) {
      evt.detail.headers["X-CSRFToken"] = meta.content;
    }
    htmxLog.debug("htmx:configRequest", {
      method: (evt.detail && evt.detail.verb ? evt.detail.verb : "").toUpperCase(),
      path: sanitizeUrlPath(evt.detail && evt.detail.path),
      trigger: describeElement(evt.detail && evt.detail.elt),
      target: describeElement(evt.detail && evt.detail.target),
    });
  });

  // 2. Track HTMX request start time for latency diagnostics.
  document.addEventListener("htmx:beforeRequest", (evt) => {
    const xhr = evt.detail && evt.detail.xhr;
    if (xhr) {
      htmxRequestStartTimes.set(xhr, performance.now());
    }
  });

  // 3. Enforce client-side metadata/KV editor validation before both native and HTMX submits.
  document.addEventListener(
    "submit",
    (evt) => {
      checkFormMetadataValid(evt.target, evt);
    },
    true
  );

  document.addEventListener("htmx:confirm", (evt) => {
    const elt = evt.detail && evt.detail.elt ? evt.detail.elt : evt.target;
    const form = elt && elt.tagName === "FORM" ? elt : elt && elt.closest ? elt.closest("form") : null;
    if (form) {
      checkFormMetadataValid(form, evt);
    }
  });

  // 4. Allow inline 4xx error partials to swap into feedback targets & tear down CodeMirror editors before swap.
  document.addEventListener("htmx:beforeSwap", (evt) => {
    const xhr = evt.detail && evt.detail.xhr;
    const status = xhr ? xhr.status : 0;
    const target = evt.detail && evt.detail.target;
    const startMs = xhr ? htmxRequestStartTimes.get(xhr) : undefined;
    const elapsedMs = typeof startMs === "number" ? Math.round(performance.now() - startMs) : undefined;

    let allowErrorSwap = false;
    if (status >= 400 && status < 500 && isSwappableErrorTarget(target)) {
      evt.detail.shouldSwap = true;
      evt.detail.isError = false;
      allowErrorSwap = true;
    }

    htmxLog.debug("htmx:beforeSwap", {
      status,
      elapsedMs,
      target: describeElement(target),
      allowInlineErrorSwap: allowErrorSwap,
      shouldSwap: Boolean(evt.detail && evt.detail.shouldSwap),
    });

    if (
      target &&
      (target === document.body ||
        target.id === "secret-yaml-slot" ||
        target.id === "detail-pane" ||
        target.id === "inspect-drawer-body") &&
      window.CorvusYamlEditor &&
      typeof window.CorvusYamlEditor.destroyAll === "function"
    ) {
      window.CorvusYamlEditor.destroyAll(target);
    }
  });

  // 5. Log HTMX HTTP / network / swap errors in debug mode (never logging response bodies).
  document.addEventListener("htmx:responseError", (evt) => {
    const xhr = evt.detail && evt.detail.xhr;
    htmxLog.warn("htmx:responseError", {
      status: xhr ? xhr.status : 0,
      path: sanitizeUrlPath(evt.detail && evt.detail.pathInfo && evt.detail.pathInfo.requestPath),
      target: describeElement(evt.detail && evt.detail.target),
    });
  });

  document.addEventListener("htmx:sendError", (evt) => {
    htmxLog.error("htmx:sendError (network failure)", {
      path: sanitizeUrlPath(evt.detail && evt.detail.pathInfo && evt.detail.pathInfo.requestPath),
      target: describeElement(evt.detail && evt.detail.target),
    });
  });

  document.addEventListener("htmx:swapError", (evt) => {
    htmxLog.error("htmx:swapError", {
      target: describeElement(evt.detail && evt.detail.target),
    });
  });

  // 6. Initial page hydration on DOMContentLoaded.
  document.addEventListener("DOMContentLoaded", () => {
    log.debug("DOMContentLoaded — hydrating UI helpers");
    updateShortcutBadges(document);
    enhanceYamlEditors(document);
    syncTreeSelectionAndHeader();
    initVaultTreeResizer();
  });

  // 7. Post-swap re-hydration for dynamic HTMX fragments.
  document.addEventListener("htmx:afterSwap", (evt) => {
    const root = evt.target && evt.target.isConnected ? evt.target : document;
    const detailSwap = isDetailPaneSwap(evt);

    htmxLog.debug("htmx:afterSwap", {
      target: describeElement(evt.target),
      detailPaneSwap: detailSwap,
    });

    updateShortcutBadges(root);
    scheduleAutoMask(root);
    scheduleYamlAutoRedact(root);
    enhanceYamlEditors(root);

    if (evt.target === document.body) {
      window.scrollTo(0, 0);
      initVaultTreeResizer();
    }

    if (evt.target && evt.target.id === "inspect-drawer-body") {
      const toggle = document.getElementById("global-inspect-drawer");
      if (toggle) toggle.checked = true;
    }

    if (detailSwap) {
      syncTreeSelectionAndHeader();
      const pane = document.getElementById("detail-pane");
      const hash = window.location.hash;
      if (pane && hash && hash.length > 1) {
        const tabName = escapeSelectorValue(hash.slice(1));
        const tabBtn = pane.querySelector(`[data-tab-trigger="${tabName}"]`);
        if (tabBtn) tabBtn.click();
      }
    }
  });

  // 8. Re-hydrate editors, selection, and resizer after HTMX history back/forward navigation.
  document.addEventListener("htmx:historyRestore", () => {
    htmxLog.debug("htmx:historyRestore — re-hydrating page");
    updateShortcutBadges(document);
    syncTreeSelectionAndHeader();
    enhanceYamlEditors(document);
    initVaultTreeResizer();
  });

  window.addEventListener("popstate", () => {
    log.debug("popstate — syncing tree selection");
    syncTreeSelectionAndHeader();
  });

  // 9. Delegated click handlers: action-menu auto-close, command palette triggers, label chips, tree links.
  document.addEventListener("click", (evt) => {
    document.querySelectorAll("details[data-action-menu][open]").forEach((menu) => {
      if (!menu.contains(evt.target)) {
        menu.removeAttribute("open");
      }
    });

    if (evt.target.closest('[data-open-command-palette="1"]')) {
      log.debug("Command palette button clicked");
      window.dispatchEvent(new CustomEvent("corvus:open-command-palette"));
    }

    const labelTrigger = evt.target.closest("[data-label-search]");
    if (labelTrigger) {
      evt.preventDefault();
      evt.stopPropagation();
      const labelQuery = labelTrigger.getAttribute("data-label-search") || "";
      log.debug("Metadata label chip clicked — opening command palette");
      window.dispatchEvent(new CustomEvent("corvus:open-command-palette", { detail: { query: labelQuery } }));
    }

    const link = evt.target.closest("[data-tree-select-id]");
    if (!link) return;

    pendingNavTab = link.getAttribute("data-open-tab") || "overview";
    const targetId = link.getAttribute("data-tree-select-id") || "";
    log.debug("Tree node link clicked", { targetId: targetId || "(root)", openTab: pendingNavTab });
    window.dispatchEvent(new CustomEvent("corvus:tree-node-selected", { detail: { id: targetId } }));

    const sidebar = document.getElementById("tree-sidebar");
    if (!sidebar) return;
    sidebar.querySelectorAll('[data-tree-row][data-active="true"]').forEach((el) => {
      el.setAttribute("data-active", "false");
    });
    if (targetId) {
      const escapedId = escapeSelectorValue(targetId);
      const match = sidebar.querySelector(`[data-tree-select-id="${escapedId}"]`);
      if (match) {
        const row = match.closest("[data-tree-row]");
        if (row) row.setAttribute("data-active", "true");
      }
    }
  });

  // 10. Global keyboard shortcuts: Cmd/Ctrl+K for quick search, Escape to close menus/drawer.
  document.addEventListener("keydown", (evt) => {
    if ((evt.metaKey || evt.ctrlKey) && evt.key.toLowerCase() === "k") {
      evt.preventDefault();
      log.debug("Shortcut Cmd/Ctrl+K triggered");
      window.dispatchEvent(new CustomEvent("corvus:open-command-palette"));
      return;
    }
    if (evt.key === "Escape") {
      document.querySelectorAll("details[data-action-menu][open]").forEach((menu) => {
        menu.removeAttribute("open");
      });
      const inspectToggle = document.getElementById("global-inspect-drawer");
      if (inspectToggle && inspectToggle.checked) {
        inspectToggle.checked = false;
        log.debug("Closed inspect drawer via Escape");
      }
      window.dispatchEvent(new CustomEvent("corvus:escape"));
    }
  });
}
