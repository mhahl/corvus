/**
 * Corvus Web Console — App Shell, Theme Control, Page Tabs, Workspace Prefs & Copy Widget
 *
 * All components use zero-argument Alpine.data methods for strict compatibility
 * with `@alpinejs/csp` (`script-src 'self'`).
 */

import { createLogger } from "./debug.js";
import { closeClosestDialog, enhanceYamlEditors } from "./dom_utils.js";

const log = createLogger("shell");

/**
 * Sync the `data-nav-collapsed` attribute on `<html>` with the persisted
 * navigation rail state so pre-paint CSS and runtime Alpine state stay aligned.
 *
 * @param {boolean} isCollapsed
 */
function syncNavCollapsedAttr(isCollapsed) {
  if (isCollapsed) {
    document.documentElement.setAttribute("data-nav-collapsed", "1");
  } else {
    document.documentElement.removeAttribute("data-nav-collapsed");
  }
}

/**
 * Flash alert or toast notification banner with optional auto-dismiss timer
 * configured via `data-auto-dismiss-ms`.
 */
export function dismissibleBanner() {
  return {
    visible: true,
    _dismissTimer: null,
    init() {
      const autoMs = parseInt(this.$el.getAttribute("data-auto-dismiss-ms") || "0", 10);
      if (Number.isFinite(autoMs) && autoMs > 0) {
        this._dismissTimer = setTimeout(() => {
          this.visible = false;
        }, autoMs);
      }
    },
    destroy() {
      if (this._dismissTimer) {
        clearTimeout(this._dismissTimer);
        this._dismissTimer = null;
      }
    },
    dismiss() {
      if (this._dismissTimer) {
        clearTimeout(this._dismissTimer);
        this._dismissTimer = null;
      }
      this.visible = false;
    },
  };
}

/**
 * Global application shell controller mounted on `<body>`.
 * Manages desktop collapsible navigation rail (64px <-> 256px) and mobile drawer.
 */
export function appShell() {
  let savedCollapsed = false;
  try {
    savedCollapsed = localStorage.getItem("corvus-nav-collapsed") === "1";
  } catch (_) {
    // Default to expanded rail if storage is unavailable.
  }

  return {
    collapsed: savedCollapsed,
    mobileOpen: false,
    init() {
      syncNavCollapsedAttr(this.collapsed);
      this._onSetNav = (evt) => {
        if (evt && evt.detail && typeof evt.detail.collapsed === "boolean") {
          this.collapsed = evt.detail.collapsed;
          syncNavCollapsedAttr(this.collapsed);
        }
      };
      this._onEscape = () => {
        if (this.mobileOpen) {
          this.mobileOpen = false;
          log.debug("Closed mobile navigation via Escape");
        }
      };
      window.addEventListener("corvus:nav-set-collapsed", this._onSetNav);
      window.addEventListener("corvus:escape", this._onEscape);
    },
    destroy() {
      window.removeEventListener("corvus:nav-set-collapsed", this._onSetNav);
      window.removeEventListener("corvus:escape", this._onEscape);
    },
    toggleCollapse() {
      this.collapsed = !this.collapsed;
      syncNavCollapsedAttr(this.collapsed);
      try {
        localStorage.setItem("corvus-nav-collapsed", this.collapsed ? "1" : "0");
      } catch (_) {
        // Ignore storage write errors.
      }
      log.debug("Toggled navigation rail", { collapsed: this.collapsed });
      window.dispatchEvent(new CustomEvent("corvus:nav-changed", { detail: { collapsed: this.collapsed } }));
    },
    toggleMobile() {
      this.mobileOpen = !this.mobileOpen;
      log.debug("Toggled mobile navigation", { mobileOpen: this.mobileOpen });
    },
    closeMobile() {
      this.mobileOpen = false;
    },
    isCollapsed() {
      return this.collapsed;
    },
    isExpanded() {
      return !this.collapsed;
    },
    navClasses() {
      const classes = [this.collapsed ? "w-16" : "w-64"];
      if (this.mobileOpen) {
        classes.push("translate-x-0");
      } else {
        classes.push("-translate-x-full", "lg:translate-x-0");
      }
      return classes.join(" ");
    },
    navContainerClasses() {
      return this.collapsed ? "overflow-visible" : "overflow-y-auto";
    },
    navLinkClasses() {
      return this.collapsed ? "tooltip tooltip-right justify-center px-2" : "";
    },
  };
}

/**
 * Multi-instance synchronized DaisyUI theme switcher.
 * Supports `auto` (tracks OS prefers-color-scheme), `sigaint-dark`,
 * `sigaint-light`, `sigaint-dark-hc`, and `sigaint-light-hc`.
 */
export function themeControl() {
  function resolveSystemTheme() {
    const prefersDark =
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-color-scheme: dark)").matches;
    return prefersDark ? "sigaint-dark" : "sigaint-light";
  }

  function readSavedMode() {
    try {
      return (
        localStorage.getItem("corvus-theme") ||
        document.documentElement.getAttribute("data-theme") ||
        "sigaint-dark"
      );
    } catch (_) {
      return document.documentElement.getAttribute("data-theme") || "sigaint-dark";
    }
  }

  const savedMode = readSavedMode();

  return {
    mode: savedMode,
    theme: document.documentElement.getAttribute("data-theme") || "sigaint-dark",
    init() {
      if (typeof window.matchMedia === "function") {
        this._mq = window.matchMedia("(prefers-color-scheme: dark)");
        this._onMqChange = () => {
          if (this.mode === "auto") {
            this.theme = resolveSystemTheme();
            document.documentElement.setAttribute("data-theme", this.theme);
            log.debug("System color scheme changed; updated auto theme", { theme: this.theme });
            window.dispatchEvent(
              new CustomEvent("corvus:theme-changed", { detail: { mode: this.mode, theme: this.theme } })
            );
          }
        };
        this._mq.addEventListener("change", this._onMqChange);
      }

      // Keep multiple themeControl instances (mobile header, sidebar footer, Settings) in sync.
      this._onThemeChanged = (evt) => {
        const detail = evt && evt.detail ? evt.detail : null;
        this.mode = detail && detail.mode ? detail.mode : readSavedMode();
        this.theme =
          detail && detail.theme
            ? detail.theme
            : document.documentElement.getAttribute("data-theme") || "sigaint-dark";
      };
      window.addEventListener("corvus:theme-changed", this._onThemeChanged);
    },
    destroy() {
      if (this._mq && this._onMqChange) {
        this._mq.removeEventListener("change", this._onMqChange);
      }
      if (this._onThemeChanged) {
        window.removeEventListener("corvus:theme-changed", this._onThemeChanged);
      }
    },
    isDark() {
      return this.theme === "sigaint-dark" || this.theme === "sigaint-dark-hc";
    },
    isLight() {
      return !this.isDark();
    },
    toggleLightDark() {
      const next = this.isDark() ? "sigaint-light" : "sigaint-dark";
      this.setTheme(next);
    },
    setTheme(name) {
      this.mode = name;
      this.theme = name === "auto" ? resolveSystemTheme() : name;
      document.documentElement.setAttribute("data-theme", this.theme);
      try {
        localStorage.setItem("corvus-theme", name);
      } catch (_) {
        // Ignore storage write errors.
      }
      log.debug("Theme updated", { mode: this.mode, theme: this.theme });
      window.dispatchEvent(
        new CustomEvent("corvus:theme-changed", { detail: { mode: this.mode, theme: this.theme } })
      );
    },
    setAuto() {
      this.setTheme("auto");
    },
    setSigaintDark() {
      this.setTheme("sigaint-dark");
    },
    setSigaintLight() {
      this.setTheme("sigaint-light");
    },
    setSigaintDarkHc() {
      this.setTheme("sigaint-dark-hc");
    },
    setSigaintLightHc() {
      this.setTheme("sigaint-light-hc");
    },
    isAuto() {
      return this.mode === "auto";
    },
    isSigaintDark() {
      return this.mode === "sigaint-dark";
    },
    isSigaintLight() {
      return this.mode === "sigaint-light";
    },
    isSigaintDarkHc() {
      return this.mode === "sigaint-dark-hc";
    },
    isSigaintLightHc() {
      return this.mode === "sigaint-light-hc";
    },
    autoBtnClass() {
      return this.mode === "auto" ? "border-primary bg-primary/10" : "";
    },
    sigaintDarkBtnClass() {
      return this.mode === "sigaint-dark" ? "border-primary bg-primary/10" : "";
    },
    sigaintLightBtnClass() {
      return this.mode === "sigaint-light" ? "border-primary bg-primary/10" : "";
    },
    sigaintDarkHcBtnClass() {
      return this.mode === "sigaint-dark-hc" ? "border-primary bg-primary/10" : "";
    },
    sigaintLightHcBtnClass() {
      return this.mode === "sigaint-light-hc" ? "border-primary bg-primary/10" : "";
    },
  };
}

/**
 * Tab controller for `/settings` (`appearance` | `platform`).
 */
export function settingsTabs() {
  const initial = window.location.hash === "#platform" ? "platform" : "appearance";
  return {
    active: initial,
    init() {
      const serverInit = this.$el.getAttribute("data-initial-tab");
      this.active =
        window.location.hash === "#platform" || serverInit === "platform"
          ? "platform"
          : "appearance";
      log.debug("Initialized settingsTabs", { active: this.active });
    },
    setTab(tabName) {
      this.active = tabName;
      if (window.history && window.history.replaceState) {
        window.history.replaceState(null, "", `#${tabName}`);
      }
      log.debug("Switched settings tab", { active: tabName });
    },
    showAppearance() {
      this.setTab("appearance");
    },
    showPlatform() {
      this.setTab("platform");
    },
    isAppearance() {
      return this.active === "appearance";
    },
    isPlatform() {
      return this.active === "platform";
    },
    appearanceSelected() {
      return this.active === "appearance" ? "true" : "false";
    },
    platformSelected() {
      return this.active === "platform" ? "true" : "false";
    },
    appearanceTabClass() {
      return this.active === "appearance" ? "tab-active" : "";
    },
    platformTabClass() {
      return this.active === "platform" ? "tab-active" : "";
    },
  };
}

/**
 * Tab controller for `/rbac` (`bindings` | `roles` | `yaml`).
 * Enhances CodeMirror 6 editors lazily when the YAML tab becomes visible.
 */
export function rbacTabs() {
  let initial = "bindings";
  if (window.location.hash === "#roles") initial = "roles";
  else if (window.location.hash === "#yaml") initial = "yaml";

  return {
    active: initial,
    init() {
      const serverInit = this.$el.getAttribute("data-initial-tab");
      if (window.location.hash === "#roles" || serverInit === "roles") {
        this.active = "roles";
      } else if (window.location.hash === "#yaml" || serverInit === "yaml") {
        this.active = "yaml";
        this.$nextTick(() => {
          enhanceYamlEditors(document);
        });
      } else {
        this.active = "bindings";
      }
      log.debug("Initialized rbacTabs", { active: this.active });
    },
    setTab(tabName) {
      this.active = tabName;
      if (window.history && window.history.replaceState) {
        if (tabName === "bindings") {
          window.history.replaceState(null, "", window.location.pathname + window.location.search);
        } else {
          window.history.replaceState(null, "", `#${tabName}`);
        }
      }
      log.debug("Switched RBAC tab", { active: tabName });
      if (tabName === "yaml") {
        this.$nextTick(() => {
          enhanceYamlEditors(document);
        });
      }
    },
    showBindings() {
      this.setTab("bindings");
    },
    showRoles() {
      this.setTab("roles");
    },
    showYaml() {
      this.setTab("yaml");
    },
    isBindings() {
      return this.active === "bindings";
    },
    isRoles() {
      return this.active === "roles";
    },
    isYaml() {
      return this.active === "yaml";
    },
    bindingsSelected() {
      return this.active === "bindings" ? "true" : "false";
    },
    rolesSelected() {
      return this.active === "roles" ? "true" : "false";
    },
    yamlSelected() {
      return this.active === "yaml" ? "true" : "false";
    },
    bindingsTabClass() {
      return this.active === "bindings" ? "tab-active" : "";
    },
    rolesTabClass() {
      return this.active === "roles" ? "tab-active" : "";
    },
    yamlTabClass() {
      return this.active === "yaml" ? "tab-active" : "";
    },
  };
}

/**
 * Tab controller for `/profile` (`overview` | `tokens` | `activity`).
 */
export function profileTabs() {
  let initial = "overview";
  if (window.location.hash === "#tokens") initial = "tokens";
  else if (window.location.hash === "#activity") initial = "activity";

  return {
    active: initial,
    init() {
      const serverInit = this.$el.getAttribute("data-initial-tab");
      if (serverInit === "tokens" || window.location.hash === "#tokens") {
        this.active = "tokens";
      } else if (serverInit === "activity" || window.location.hash === "#activity") {
        this.active = "activity";
      } else {
        this.active = "overview";
      }
      log.debug("Initialized profileTabs", { active: this.active });
    },
    setTab(tabName) {
      this.active = tabName;
      if (window.history && window.history.replaceState) {
        window.history.replaceState(null, "", `#${tabName}`);
      }
      log.debug("Switched profile tab", { active: tabName });
    },
    showOverview() {
      this.setTab("overview");
    },
    showTokens() {
      this.setTab("tokens");
    },
    showActivity() {
      this.setTab("activity");
    },
    isOverview() {
      return this.active === "overview";
    },
    isTokens() {
      return this.active === "tokens";
    },
    isActivity() {
      return this.active === "activity";
    },
    overviewSelected() {
      return this.active === "overview" ? "true" : "false";
    },
    tokensSelected() {
      return this.active === "tokens" ? "true" : "false";
    },
    activitySelected() {
      return this.active === "activity" ? "true" : "false";
    },
    overviewTabClass() {
      return this.active === "overview" ? "tab-active" : "";
    },
    tokensTabClass() {
      return this.active === "tokens" ? "tab-active" : "";
    },
    activityTabClass() {
      return this.active === "activity" ? "tab-active" : "";
    },
  };
}

/**
 * Browser-local security and workspace preference controls on `/settings`:
 * auto-mask timeout ceiling, sensitive clipboard auto-clear, and nav rail mode.
 */
export function workspacePrefs() {
  let automask = "server";
  let clipClear = "30";
  let navCollapsed = false;
  try {
    automask = localStorage.getItem("corvus-automask-seconds") || "server";
    const savedClip = localStorage.getItem("corvus-clipboard-clear-seconds");
    if (savedClip !== null) clipClear = savedClip;
    navCollapsed = localStorage.getItem("corvus-nav-collapsed") === "1";
  } catch (_) {
    // Use defaults when storage is restricted.
  }

  return {
    automask,
    clipClear,
    navDefault: navCollapsed ? "collapsed" : "expanded",
    savedFlag: false,
    _savedTimer: null,
    init() {
      this._onNavChanged = (evt) => {
        if (evt && evt.detail && typeof evt.detail.collapsed === "boolean") {
          this.navDefault = evt.detail.collapsed ? "collapsed" : "expanded";
        }
      };
      window.addEventListener("corvus:nav-changed", this._onNavChanged);
    },
    destroy() {
      window.removeEventListener("corvus:nav-changed", this._onNavChanged);
      if (this._savedTimer) {
        clearTimeout(this._savedTimer);
        this._savedTimer = null;
      }
    },
    flashSaved() {
      this.savedFlag = true;
      clearTimeout(this._savedTimer);
      this._savedTimer = setTimeout(() => {
        this.savedFlag = false;
      }, 1600);
    },
    setAutomask(val) {
      this.automask = val;
      try {
        localStorage.setItem("corvus-automask-seconds", val);
      } catch (_) {
        // Ignore storage errors.
      }
      log.debug("Updated auto-mask preference", { automask: val });
      this.flashSaved();
    },
    setAutomask15() {
      this.setAutomask("15");
    },
    setAutomask30() {
      this.setAutomask("30");
    },
    setAutomaskServer() {
      this.setAutomask("server");
    },
    automask15Class() {
      return this.automask === "15" ? "tab-active" : "";
    },
    automask30Class() {
      return this.automask === "30" ? "tab-active" : "";
    },
    automaskServerClass() {
      return this.automask === "server" ? "tab-active" : "";
    },
    automask15Selected() {
      return this.automask === "15" ? "true" : "false";
    },
    automask30Selected() {
      return this.automask === "30" ? "true" : "false";
    },
    automaskServerSelected() {
      return this.automask === "server" ? "true" : "false";
    },
    setClipClear(val) {
      this.clipClear = val;
      try {
        localStorage.setItem("corvus-clipboard-clear-seconds", val);
      } catch (_) {
        // Ignore storage errors.
      }
      log.debug("Updated clipboard auto-clear preference", { seconds: val });
      this.flashSaved();
    },
    setClipOff() {
      this.setClipClear("0");
    },
    setClip15() {
      this.setClipClear("15");
    },
    setClip30() {
      this.setClipClear("30");
    },
    setClip60() {
      this.setClipClear("60");
    },
    clipOffClass() {
      return this.clipClear === "0" ? "tab-active" : "";
    },
    clip15Class() {
      return this.clipClear === "15" ? "tab-active" : "";
    },
    clip30Class() {
      return this.clipClear === "30" ? "tab-active" : "";
    },
    clip60Class() {
      return this.clipClear === "60" ? "tab-active" : "";
    },
    clipOffSelected() {
      return this.clipClear === "0" ? "true" : "false";
    },
    clip15Selected() {
      return this.clipClear === "15" ? "true" : "false";
    },
    clip30Selected() {
      return this.clipClear === "30" ? "true" : "false";
    },
    clip60Selected() {
      return this.clipClear === "60" ? "true" : "false";
    },
    setNav(val) {
      this.navDefault = val;
      const isCollapsed = val === "collapsed";
      syncNavCollapsedAttr(isCollapsed);
      try {
        localStorage.setItem("corvus-nav-collapsed", isCollapsed ? "1" : "0");
      } catch (_) {
        // Ignore storage errors.
      }
      log.debug("Updated default nav layout", { navDefault: val });
      window.dispatchEvent(new CustomEvent("corvus:nav-set-collapsed", { detail: { collapsed: isCollapsed } }));
      this.flashSaved();
    },
    setNavExpanded() {
      this.setNav("expanded");
    },
    setNavCollapsed() {
      this.setNav("collapsed");
    },
    navExpandedClass() {
      return this.navDefault === "expanded" ? "tab-active" : "";
    },
    navCollapsedClass() {
      return this.navDefault === "collapsed" ? "tab-active" : "";
    },
    navExpandedSelected() {
      return this.navDefault === "expanded" ? "true" : "false";
    },
    navCollapsedSelected() {
      return this.navDefault === "collapsed" ? "true" : "false";
    },
    isSaved() {
      return this.savedFlag;
    },
  };
}

/**
 * Reusable clipboard copy and YAML file download helper widget.
 * Supports sensitive clipboard auto-clearing (`data-copy-sensitive="1"`).
 */
export function copyWidget() {
  return {
    copied: false,
    _copiedTimer: null,
    _clipClearTimer: null,
    destroy() {
      if (this._copiedTimer) clearTimeout(this._copiedTimer);
      if (this._clipClearTimer) clearTimeout(this._clipClearTimer);
    },
    copyFromTarget() {
      const targetId = this.$el.getAttribute("data-copy-target");
      const target = targetId ? document.getElementById(targetId) : null;
      let text = "";
      if (target) {
        text =
          target.tagName === "TEXTAREA" || target.tagName === "INPUT"
            ? target.value
            : target.textContent;
      } else {
        text = this.$el.getAttribute("data-copy-value") || "";
      }
      if (!text) return;

      if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
        log.warn("Clipboard API is unavailable in this browser context", {
          targetId: targetId || "(inline-attr)",
        });
        return;
      }

      const isSensitive = this.$el.getAttribute("data-copy-sensitive") === "1";
      navigator.clipboard
        .writeText(text)
        .then(() => {
          this.copied = true;
          clearTimeout(this._copiedTimer);
          this._copiedTimer = setTimeout(() => {
            this.copied = false;
          }, 1800);

          log.debug("Copied content to clipboard", {
            targetId: targetId || "(inline-attr)",
            sensitive: isSensitive,
          });

          if (isSensitive) {
            let clearSecs = 30;
            try {
              const savedClear = localStorage.getItem("corvus-clipboard-clear-seconds");
              if (savedClear !== null) {
                const parsed = parseInt(savedClear, 10);
                if (Number.isFinite(parsed) && parsed >= 0) clearSecs = parsed;
              }
            } catch (_) {
              // Fall back to 30s default.
            }
            if (clearSecs > 0) {
              clearTimeout(this._clipClearTimer);
              log.debug("Scheduled sensitive clipboard auto-clear", { seconds: clearSecs });
              this._clipClearTimer = setTimeout(() => {
                if (document.hasFocus && document.hasFocus()) {
                  navigator.clipboard
                    .writeText("")
                    .then(() => {
                      log.debug("Cleared sensitive clipboard content");
                    })
                    .catch((err) => {
                      log.warn("Failed to clear clipboard content", err);
                    });
                }
              }, clearSecs * 1000);
            }
          }
        })
        .catch((err) => {
          log.warn("Clipboard write rejected", {
            targetId: targetId || "(inline-attr)",
            reason: err && err.message ? err.message : "unknown",
          });
        });
    },
    downloadFromTarget() {
      const targetId = this.$el.getAttribute("data-download-target");
      const filename = this.$el.getAttribute("data-download-filename") || "corvus-config.yaml";
      const target = targetId ? document.getElementById(targetId) : null;
      if (!target) {
        log.warn("Download target element not found", { targetId });
        return;
      }
      const text = target.tagName === "TEXTAREA" ? target.value : target.textContent;
      const blob = new Blob([text], { type: "application/yaml;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      log.debug("Triggered YAML file download", { targetId, filename });
    },
    notCopied() {
      return !this.copied;
    },
    closeDialog() {
      closeClosestDialog(this.$el);
    },
  };
}
