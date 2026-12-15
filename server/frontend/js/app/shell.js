/**
 * Corvus Web Console — App Shell, Theme Control, Settings/Profile Tabs & Copy Widget
 */

import { closeClosestDialog, enhanceYamlEditors } from "./dom_utils.js";

export function dismissibleBanner() {
  return {
    visible: true,
    init() {
      const autoMs = parseInt(this.$el.getAttribute("data-auto-dismiss-ms") || "0", 10);
      if (autoMs > 0) {
        this._dismissTimer = setTimeout(() => {
          this.visible = false;
        }, autoMs);
      }
    },
    destroy() {
      if (this._dismissTimer) clearTimeout(this._dismissTimer);
    },
    dismiss() {
      if (this._dismissTimer) clearTimeout(this._dismissTimer);
      this.visible = false;
    },
  };
}

export function appShell() {
  let savedCollapsed = false;
  try {
    savedCollapsed = localStorage.getItem("corvus-nav-collapsed") === "1";
  } catch (_) {}
  return {
    collapsed: savedCollapsed,
    mobileOpen: false,
    init() {
      this._onSetNav = (evt) => {
        if (evt && evt.detail && typeof evt.detail.collapsed === "boolean") {
          this.collapsed = evt.detail.collapsed;
        }
      };
      this._onEscape = () => {
        if (this.mobileOpen) this.mobileOpen = false;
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
      try {
        localStorage.setItem("corvus-nav-collapsed", this.collapsed ? "1" : "0");
      } catch (_) {}
      window.dispatchEvent(new CustomEvent("corvus:nav-changed", { detail: { collapsed: this.collapsed } }));
    },
    toggleMobile() {
      this.mobileOpen = !this.mobileOpen;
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

export function themeControl() {
  function resolveSystemTheme() {
    const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
    return prefersDark ? "sigaint-dark" : "sigaint-light";
  }
  let savedMode = "sigaint-dark";
  try {
    savedMode =
      localStorage.getItem("corvus-theme") ||
      document.documentElement.getAttribute("data-theme") ||
      "sigaint-dark";
  } catch (_) {}
  return {
    mode: savedMode,
    theme: document.documentElement.getAttribute("data-theme") || "sigaint-dark",
    init() {
      if (window.matchMedia) {
        this._mq = window.matchMedia("(prefers-color-scheme: dark)");
        this._onMqChange = () => {
          if (this.mode === "auto") {
            this.theme = resolveSystemTheme();
            document.documentElement.setAttribute("data-theme", this.theme);
            window.dispatchEvent(new CustomEvent("corvus:theme-changed"));
          }
        };
        this._mq.addEventListener("change", this._onMqChange);
      }
    },
    destroy() {
      if (this._mq && this._onMqChange) {
        this._mq.removeEventListener("change", this._onMqChange);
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
      } catch (_) {}
      window.dispatchEvent(new CustomEvent("corvus:theme-changed"));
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

export function settingsTabs() {
  let initial = "appearance";
  if (window.location.hash === "#platform") initial = "platform";
  return {
    active: initial,
    init() {
      const serverInit = this.$el.getAttribute("data-initial-tab");
      if (window.location.hash === "#platform" || serverInit === "platform") {
        this.active = "platform";
      } else {
        this.active = "appearance";
      }
    },
    setTab(tabName) {
      this.active = tabName;
      if (window.history && window.history.replaceState) {
        window.history.replaceState(null, "", "#" + tabName);
      }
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
    },
    setTab(tabName) {
      this.active = tabName;
      if (window.history && window.history.replaceState) {
        if (tabName === "bindings") {
          window.history.replaceState(null, "", window.location.pathname + window.location.search);
        } else {
          window.history.replaceState(null, "", "#" + tabName);
        }
      }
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
    },
    setTab(tabName) {
      this.active = tabName;
      if (window.history && window.history.replaceState) {
        window.history.replaceState(null, "", "#" + tabName);
      }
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

export function workspacePrefs() {
  let automask = "server";
  let clipClear = "30";
  let navCollapsed = false;
  try {
    automask = localStorage.getItem("corvus-automask-seconds") || "server";
    const savedClip = localStorage.getItem("corvus-clipboard-clear-seconds");
    if (savedClip !== null) clipClear = savedClip;
    navCollapsed = localStorage.getItem("corvus-nav-collapsed") === "1";
  } catch (_) {}
  return {
    automask,
    clipClear,
    navDefault: navCollapsed ? "collapsed" : "expanded",
    savedFlag: false,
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
      } catch (_) {}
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
      } catch (_) {}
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
      try {
        localStorage.setItem("corvus-nav-collapsed", isCollapsed ? "1" : "0");
      } catch (_) {}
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

export function copyWidget() {
  return {
    copied: false,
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
      const isSensitive = this.$el.getAttribute("data-copy-sensitive") === "1";
      navigator.clipboard.writeText(text).then(() => {
        this.copied = true;
        setTimeout(() => {
          this.copied = false;
        }, 1800);
        if (isSensitive) {
          let clearSecs = 30;
          try {
            const savedClear = localStorage.getItem("corvus-clipboard-clear-seconds");
            if (savedClear !== null) clearSecs = parseInt(savedClear, 10);
          } catch (_) {}
          if (clearSecs > 0) {
            clearTimeout(this._clipClearTimer);
            this._clipClearTimer = setTimeout(() => {
              if (document.hasFocus && document.hasFocus()) {
                navigator.clipboard.writeText("").catch(() => {});
              }
            }, clearSecs * 1000);
          }
        }
      });
    },
    downloadFromTarget() {
      const targetId = this.$el.getAttribute("data-download-target");
      const filename = this.$el.getAttribute("data-download-filename") || "corvus-config.yaml";
      const target = targetId ? document.getElementById(targetId) : null;
      if (!target) return;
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
    },
    notCopied() {
      return !this.copied;
    },
    closeDialog() {
      closeClosestDialog(this.$el);
    },
  };
}
