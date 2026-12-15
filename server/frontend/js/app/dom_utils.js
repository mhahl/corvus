/**
 * Corvus Web Console — Global DOM utilities, HTMX hooks, and Vault Tree resizer
 */

const COLLAPSED_STORAGE_KEY = "corvus-tree-collapsed";
let pendingNavTab = null;

export function getPendingNavTab() {
  return pendingNavTab;
}

export function consumePendingNavTab() {
  const val = pendingNavTab;
  pendingNavTab = null;
  return val;
}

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
  } catch (_) {}
  return set;
}

export function saveCollapsedSet(set) {
  try {
    sessionStorage.setItem(COLLAPSED_STORAGE_KEY, JSON.stringify(Array.from(set)));
  } catch (_) {}
}

export function updateShortcutBadges(root) {
  let isApple = false;
  try {
    const plat = navigator.platform || navigator.userAgent || "";
    isApple = /Mac|iPhone|iPad|iPod/i.test(plat);
  } catch (_) {}
  const label = isApple ? "⌘K" : "Ctrl+K";
  (root || document).querySelectorAll("[data-shortcut-kbd]").forEach((el) => {
    el.textContent = label;
  });
}

export function enhanceYamlEditors(root) {
  if (window.CorvusYamlEditor && typeof window.CorvusYamlEditor.enhanceAll === "function") {
    window.CorvusYamlEditor.enhanceAll(root || document);
  }
}

export function closeClosestDialog(el) {
  const dlg = el && el.closest ? el.closest("dialog") : null;
  if (dlg && typeof dlg.close === "function") {
    dlg.close();
  }
}

export function bindDynamicHtmxForm(form, url) {
  if (!form || !url) return;
  form.setAttribute("action", url);
  if (form.hasAttribute("data-htmx-dynamic") || form.hasAttribute("hx-post")) {
    form.setAttribute("hx-post", url);
    if (window.htmx && typeof window.htmx.process === "function") {
      window.htmx.process(form);
    }
  }
}

function checkFormMetadataValid(form, evt) {
  if (!form || !form.querySelector) return true;
  const invalidMeta = form.querySelector('[data-metadata-invalid="1"]');
  if (invalidMeta) {
    evt.preventDefault();
    evt.stopPropagation();
    const detailsWrap = invalidMeta.closest("details");
    if (detailsWrap) detailsWrap.setAttribute("open", "");
    const badInput = invalidMeta.querySelector(".input-error") || invalidMeta.querySelector("input");
    if (badInput && typeof badInput.focus === "function") {
      badInput.focus();
    }
    return false;
  }
  return true;
}

function readClientAutomaskMax() {
  try {
    const rawPref = localStorage.getItem("corvus-automask-seconds");
    if (rawPref && rawPref !== "server") {
      const parsed = parseInt(rawPref, 10);
      if (parsed > 0) return parsed;
    }
  } catch (_) {}
  return null;
}

function scheduleAutoMask(root) {
  const clientMax = readClientAutomaskMax();
  const els = (root || document).querySelectorAll("[data-automask-seconds]");
  els.forEach((el) => {
    if (el.dataset.automaskScheduled === "1") return;
    el.dataset.automaskScheduled = "1";
    const serverSeconds = parseInt(el.dataset.automaskSeconds || "60", 10);
    const seconds = clientMax !== null ? Math.min(clientMax, serverSeconds) : serverSeconds;
    setTimeout(() => {
      const mask = el.dataset.maskedHtml;
      if (el.isConnected && mask) {
        el.textContent = "••••••••••••";
        el.classList.add("tracking-[0.14em]", "[user-select:none]");
      }
    }, seconds * 1000);
  });
}

function scheduleYamlAutoRedact(root) {
  const clientMax = readClientAutomaskMax();
  let panels = (root || document).querySelectorAll("[data-yaml-autoredact-seconds]");
  if (root && root.hasAttribute && root.hasAttribute("data-yaml-autoredact-seconds")) {
    panels = [root];
  }
  panels.forEach((panel) => {
    if (panel.dataset.yamlAutoredactScheduled === "1") return;
    panel.dataset.yamlAutoredactScheduled = "1";
    const serverSeconds = parseInt(panel.dataset.yamlAutoredactSeconds || "60", 10);
    const seconds = clientMax !== null ? Math.min(clientMax, serverSeconds) : serverSeconds;
    const redactUrl = panel.dataset.yamlRedactUrl;
    if (!redactUrl) return;
    setTimeout(() => {
      if (panel.isConnected && window.htmx) {
        const slot = document.getElementById("secret-yaml-slot");
        if (slot) {
          window.htmx.ajax("POST", redactUrl, { target: slot, swap: "innerHTML" });
        }
      }
    }, seconds * 1000);
  });
}

function isSwappableErrorTarget(target) {
  if (!target) return false;
  if (
    target.id === "secret-yaml-feedback" ||
    target.id === "secret-edit-fields" ||
    target.id === "version-inspect-pane" ||
    target.id === "inspect-drawer-body" ||
    (target.id && target.id.indexOf("field-val-") === 0)
  ) {
    return true;
  }
  if (target.getAttribute) {
    if (
      target.getAttribute("data-yaml-feedback") === "1" ||
      target.getAttribute("data-form-feedback") === "1"
    ) {
      return true;
    }
  }
  return false;
}

export function syncTreeSelectionAndHeader() {
  const detailPane = document.getElementById("detail-pane");
  const activeMarker = detailPane ? detailPane.querySelector("[data-active-node-id]") : null;
  let activeNodeId = activeMarker ? activeMarker.getAttribute("data-active-node-id") : "";
  if (!activeNodeId) {
    const m = window.location.pathname.match(/^\/nodes\/([0-9a-fA-F-]+)$/);
    if (m) activeNodeId = m[1];
  }

  const sidebar = document.getElementById("tree-sidebar");
  if (sidebar) {
    sidebar.querySelectorAll('[data-tree-row][data-active="true"]').forEach((el) => {
      el.setAttribute("data-active", "false");
    });
    if (activeNodeId) {
      const match = sidebar.querySelector('[data-tree-select-id="' + activeNodeId + '"]');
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
}

export function initVaultTreeResizer() {
  const pane = document.getElementById("vault-tree-pane");
  const handle = pane ? pane.querySelector('[data-tree-resizer="1"]') : null;
  if (!pane || !handle || handle.dataset.resizerBound === "1") return;
  handle.dataset.resizerBound = "1";

  const STORAGE_KEY = "corvus-tree-width";
  const MIN_W = 220;
  const MAX_W = 480;

  function applySavedWidth() {
    if (window.innerWidth < 1024) {
      pane.style.width = "";
      return;
    }
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const w = parseInt(raw, 10);
        if (!isNaN(w) && w >= MIN_W && w <= MAX_W) {
          pane.style.width = w + "px";
        }
      }
    } catch (_) {}
  }

  applySavedWidth();
  window.addEventListener("resize", applySavedWidth);

  handle.addEventListener("dblclick", () => {
    pane.style.width = "";
    try {
      localStorage.removeItem(STORAGE_KEY);
    } catch (_) {}
  });

  handle.addEventListener("keydown", (evt) => {
    if (window.innerWidth < 1024) return;
    if (evt.key === "ArrowLeft" || evt.key === "ArrowRight") {
      evt.preventDefault();
      const cur = pane.getBoundingClientRect().width;
      const delta = evt.key === "ArrowRight" ? 16 : -16;
      const next = Math.round(Math.min(MAX_W, Math.max(MIN_W, cur + delta)));
      pane.style.width = next + "px";
      try {
        localStorage.setItem(STORAGE_KEY, String(next));
      } catch (_) {}
    } else if (evt.key === "Home") {
      evt.preventDefault();
      pane.style.width = "";
      try {
        localStorage.removeItem(STORAGE_KEY);
      } catch (_) {}
    }
  });

  handle.addEventListener("mousedown", (evt) => {
    if (window.innerWidth < 1024 || evt.button !== 0) return;
    evt.preventDefault();
    const startX = evt.clientX;
    const startWidth = pane.getBoundingClientRect().width;
    const prevSelect = document.body.style.userSelect;
    const prevCursor = document.body.style.cursor;
    document.body.style.userSelect = "none";
    document.body.style.cursor = "col-resize";

    function onMove(moveEvt) {
      const next = Math.round(Math.min(MAX_W, Math.max(MIN_W, startWidth + (moveEvt.clientX - startX))));
      pane.style.width = next + "px";
    }

    function onUp() {
      document.removeEventListener("mousemove", onMove);
      document.removeEventListener("mouseup", onUp);
      document.body.style.userSelect = prevSelect;
      document.body.style.cursor = prevCursor;
      const finalW = Math.round(pane.getBoundingClientRect().width);
      if (finalW >= MIN_W && finalW <= MAX_W) {
        try {
          localStorage.setItem(STORAGE_KEY, String(finalW));
        } catch (_) {}
      }
    }

    document.addEventListener("mousemove", onMove);
    document.addEventListener("mouseup", onUp);
  });
}

export function initGlobalDomAndHtmxListeners() {
  document.addEventListener("htmx:configRequest", (evt) => {
    const meta = document.querySelector('meta[name="csrf-token"]');
    if (meta && meta.content) {
      evt.detail.headers["X-CSRFToken"] = meta.content;
    }
  });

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

  document.addEventListener("htmx:beforeSwap", (evt) => {
    const status = evt.detail.xhr ? evt.detail.xhr.status : 0;
    const target = evt.detail.target;
    if (status >= 400 && status < 500 && isSwappableErrorTarget(target)) {
      evt.detail.shouldSwap = true;
      evt.detail.isError = false;
    }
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

  document.addEventListener("DOMContentLoaded", () => {
    updateShortcutBadges(document);
    enhanceYamlEditors(document);
    syncTreeSelectionAndHeader();
    initVaultTreeResizer();
  });

  document.addEventListener("htmx:afterSwap", (evt) => {
    const root = evt.target && evt.target.isConnected ? evt.target : document;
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
    if (evt.target && evt.target.id === "detail-pane") {
      syncTreeSelectionAndHeader();
      const hash = window.location.hash;
      if (hash && hash.length > 1) {
        const tabName = hash.slice(1);
        const tabBtn = evt.target.querySelector("[data-tab-trigger='" + tabName + "']");
        if (tabBtn) tabBtn.click();
      }
    }
  });

  document.addEventListener("htmx:historyRestore", () => {
    updateShortcutBadges(document);
    syncTreeSelectionAndHeader();
    enhanceYamlEditors(document);
    initVaultTreeResizer();
  });

  window.addEventListener("popstate", () => {
    syncTreeSelectionAndHeader();
  });

  document.addEventListener("click", (evt) => {
    document.querySelectorAll("details[data-action-menu][open]").forEach((menu) => {
      if (!menu.contains(evt.target)) {
        menu.removeAttribute("open");
      }
    });
    if (evt.target.closest('[data-open-command-palette="1"]')) {
      window.dispatchEvent(new CustomEvent("corvus:open-command-palette"));
    }
    const labelTrigger = evt.target.closest("[data-label-search]");
    if (labelTrigger) {
      evt.preventDefault();
      evt.stopPropagation();
      const labelQuery = labelTrigger.getAttribute("data-label-search") || "";
      window.dispatchEvent(new CustomEvent("corvus:open-command-palette", { detail: { query: labelQuery } }));
    }

    const link = evt.target.closest("[data-tree-select-id]");
    if (!link) return;
    pendingNavTab = link.getAttribute("data-open-tab") || "overview";
    const targetId = link.getAttribute("data-tree-select-id");
    window.dispatchEvent(new CustomEvent("corvus:tree-node-selected", { detail: { id: targetId } }));
    const sidebar = document.getElementById("tree-sidebar");
    if (!sidebar) return;
    sidebar.querySelectorAll('[data-tree-row][data-active="true"]').forEach((el) => {
      el.setAttribute("data-active", "false");
    });
    if (targetId) {
      const match = sidebar.querySelector('[data-tree-select-id="' + targetId + '"]');
      if (match) {
        const row = match.closest("[data-tree-row]");
        if (row) row.setAttribute("data-active", "true");
      }
    }
  });

  document.addEventListener("keydown", (evt) => {
    if ((evt.metaKey || evt.ctrlKey) && evt.key.toLowerCase() === "k") {
      evt.preventDefault();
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
      }
      window.dispatchEvent(new CustomEvent("corvus:escape"));
    }
  });
}
