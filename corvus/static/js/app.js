/* Corvus CSP-safe Alpine.js components & HTMX CSRF wiring (zero unsafe-eval / zero inline scripts) */
(function () {
  "use strict";

  // Attach CSRF token to all HTMX requests automatically
  document.addEventListener("htmx:configRequest", function (evt) {
    var meta = document.querySelector('meta[name="csrf-token"]');
    if (meta && meta.content) {
      evt.detail.headers["X-CSRFToken"] = meta.content;
    }
  });

  // Auto-re-mask revealed secret fields after configured timeout (respecting stricter client preference)
  function scheduleAutoMask(root) {
    var clientMax = null;
    try {
      var rawPref = localStorage.getItem("corvus-automask-seconds");
      if (rawPref && rawPref !== "server") {
        var parsedPref = parseInt(rawPref, 10);
        if (parsedPref > 0) clientMax = parsedPref;
      }
    } catch (_) {}

    var els = (root || document).querySelectorAll("[data-automask-seconds]");
    els.forEach(function (el) {
      if (el.dataset.automaskScheduled === "1") return;
      el.dataset.automaskScheduled = "1";
      var serverSeconds = parseInt(el.dataset.automaskSeconds || "60", 10);
      var seconds = clientMax !== null ? Math.min(clientMax, serverSeconds) : serverSeconds;
      setTimeout(function () {
        var mask = el.dataset.maskedHtml;
        if (el.isConnected && mask) {
          el.textContent = "••••••••••••";
          el.classList.add("tracking-[0.14em]", "[user-select:none]");
        }
      }, seconds * 1000);
    });
  }

  // Auto-re-redact unredacted Secret YAML editor after configured reveal timeout
  function scheduleYamlAutoRedact(root) {
    var clientMax = null;
    try {
      var rawPref = localStorage.getItem("corvus-automask-seconds");
      if (rawPref && rawPref !== "server") {
        var parsedPref = parseInt(rawPref, 10);
        if (parsedPref > 0) clientMax = parsedPref;
      }
    } catch (_) {}

    var panels = (root || document).querySelectorAll("[data-yaml-autoredact-seconds]");
    if (root && root.hasAttribute && root.hasAttribute("data-yaml-autoredact-seconds")) {
      panels = [root];
    }
    panels.forEach(function (panel) {
      if (panel.dataset.yamlAutoredactScheduled === "1") return;
      panel.dataset.yamlAutoredactScheduled = "1";
      var serverSeconds = parseInt(panel.dataset.yamlAutoredactSeconds || "60", 10);
      var seconds = clientMax !== null ? Math.min(clientMax, serverSeconds) : serverSeconds;
      var redactUrl = panel.dataset.yamlRedactUrl;
      if (!redactUrl) return;
      setTimeout(function () {
        if (panel.isConnected && window.htmx) {
          var slot = document.getElementById("secret-yaml-slot");
          if (slot) {
            window.htmx.ajax("POST", redactUrl, { target: slot, swap: "innerHTML" });
          }
        }
      }, seconds * 1000);
    });
  }

  // Allow HTMX to render inline 4xx validation/permission alerts into feedback containers
  // and cleanly destroy CodeMirror views before their host container is swapped.
  document.addEventListener("htmx:beforeSwap", function (evt) {
    var status = evt.detail.xhr ? evt.detail.xhr.status : 0;
    var target = evt.detail.target;
    if (status === 400 || status === 403 || status === 404 || status === 409) {
      if (
        target &&
        (target.id === "secret-yaml-feedback" ||
          target.id === "eso-wizard-result" ||
          target.id === "eso-test-result" ||
          target.getAttribute("data-yaml-feedback") === "1")
      ) {
        evt.detail.shouldSwap = true;
        evt.detail.isError = false;
      }
    }
    if (
      target &&
      (target.id === "secret-yaml-slot" || target.id === "detail-pane" || target.id === "eso-wizard-result") &&
      window.CorvusYamlEditor &&
      typeof window.CorvusYamlEditor.destroyAll === "function"
    ) {
      window.CorvusYamlEditor.destroyAll(target);
    }
  });

  function enhanceYamlEditors(root) {
    if (window.CorvusYamlEditor && typeof window.CorvusYamlEditor.enhanceAll === "function") {
      window.CorvusYamlEditor.enhanceAll(root || document);
    }
  }

  function syncTreeSelectionAndHeader() {
    var detailPane = document.getElementById("detail-pane");
    var activeMarker = detailPane ? detailPane.querySelector("[data-active-node-id]") : null;
    var activeNodeId = activeMarker ? activeMarker.getAttribute("data-active-node-id") : "";
    if (!activeNodeId) {
      var m = window.location.pathname.match(/^\/nodes\/([0-9a-fA-F-]+)$/);
      if (m) activeNodeId = m[1];
    }

    var sidebar = document.getElementById("tree-sidebar");
    if (sidebar) {
      sidebar.querySelectorAll('[data-tree-row][data-active="true"]').forEach(function (el) {
        el.setAttribute("data-active", "false");
      });
      if (activeNodeId) {
        var match = sidebar.querySelector('[data-tree-select-id="' + activeNodeId + '"]');
        if (match) {
          var row = match.closest("[data-tree-row]");
          if (row) row.setAttribute("data-active", "true");
        }
      }
    }

    var activeDirId = activeMarker ? (activeMarker.getAttribute("data-active-dir-id") || "") : "";
    document.querySelectorAll('[data-tree-header-create="1"]').forEach(function (btn) {
      btn.setAttribute("data-parent-id", activeDirId);
    });
  }

  function initVaultTreeResizer() {
    var pane = document.getElementById("vault-tree-pane");
    var handle = pane ? pane.querySelector('[data-tree-resizer="1"]') : null;
    if (!pane || !handle) return;

    var STORAGE_KEY = "corvus-tree-width";
    var MIN_W = 220;
    var MAX_W = 480;

    function applySavedWidth() {
      if (window.innerWidth < 1024) {
        pane.style.width = "";
        return;
      }
      try {
        var raw = localStorage.getItem(STORAGE_KEY);
        if (raw) {
          var w = parseInt(raw, 10);
          if (!isNaN(w) && w >= MIN_W && w <= MAX_W) {
            pane.style.width = w + "px";
          }
        }
      } catch (_) {}
    }

    applySavedWidth();
    window.addEventListener("resize", applySavedWidth);

    handle.addEventListener("dblclick", function () {
      pane.style.width = "";
      try { localStorage.removeItem(STORAGE_KEY); } catch (_) {}
    });

    handle.addEventListener("mousedown", function (evt) {
      if (window.innerWidth < 1024 || evt.button !== 0) return;
      evt.preventDefault();
      var startX = evt.clientX;
      var startWidth = pane.getBoundingClientRect().width;
      var prevSelect = document.body.style.userSelect;
      var prevCursor = document.body.style.cursor;
      document.body.style.userSelect = "none";
      document.body.style.cursor = "col-resize";

      function onMove(moveEvt) {
        var next = Math.round(Math.min(MAX_W, Math.max(MIN_W, startWidth + (moveEvt.clientX - startX))));
        pane.style.width = next + "px";
      }

      function onUp() {
        document.removeEventListener("mousemove", onMove);
        document.removeEventListener("mouseup", onUp);
        document.body.style.userSelect = prevSelect;
        document.body.style.cursor = prevCursor;
        var finalW = Math.round(pane.getBoundingClientRect().width);
        if (finalW >= MIN_W && finalW <= MAX_W) {
          try { localStorage.setItem(STORAGE_KEY, String(finalW)); } catch (_) {}
        }
      }

      document.addEventListener("mousemove", onMove);
      document.addEventListener("mouseup", onUp);
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    enhanceYamlEditors(document);
    syncTreeSelectionAndHeader();
    initVaultTreeResizer();
  });

  document.addEventListener("htmx:afterSwap", function (evt) {
    var root = evt.target && evt.target.isConnected ? evt.target : document;
    scheduleAutoMask(root);
    scheduleYamlAutoRedact(root);
    enhanceYamlEditors(root);
    if (evt.target && evt.target.id === "detail-pane") {
      syncTreeSelectionAndHeader();
    }
  });

  document.addEventListener("htmx:historyRestore", function () {
    syncTreeSelectionAndHeader();
    enhanceYamlEditors(document);
  });

  window.addEventListener("popstate", function () {
    syncTreeSelectionAndHeader();
  });

  // Close any open Primer ActionMenu (<details data-action-menu>) on click outside or Escape
  document.addEventListener("click", function (evt) {
    document.querySelectorAll("details[data-action-menu][open]").forEach(function (menu) {
      if (!menu.contains(evt.target)) {
        menu.removeAttribute("open");
      }
    });
    if (evt.target.closest('[data-open-command-palette="1"]')) {
      window.dispatchEvent(new CustomEvent("corvus:open-command-palette"));
    }
    var labelTrigger = evt.target.closest("[data-label-search]");
    if (labelTrigger) {
      evt.preventDefault();
      evt.stopPropagation();
      var labelQuery = labelTrigger.getAttribute("data-label-search") || "";
      window.dispatchEvent(new CustomEvent("corvus:open-command-palette", { detail: { query: labelQuery } }));
    }
    var esoWizTrigger = evt.target.closest("[data-eso-wizard-ma]");
    if (esoWizTrigger) {
      evt.preventDefault();
      window.dispatchEvent(
        new CustomEvent("corvus:eso-select-ma", {
          detail: {
            maId: esoWizTrigger.getAttribute("data-eso-wizard-ma") || "",
            maName: esoWizTrigger.getAttribute("data-eso-wizard-ma-name") || ""
          }
        })
      );
    }
    var esoTestTrigger = evt.target.closest("[data-eso-test-ma]");
    if (esoTestTrigger) {
      evt.preventDefault();
      window.dispatchEvent(
        new CustomEvent("corvus:eso-test-ma", {
          detail: {
            maId: esoTestTrigger.getAttribute("data-eso-test-ma") || ""
          }
        })
      );
    }
  });

  document.addEventListener("keydown", function (evt) {
    if ((evt.metaKey || evt.ctrlKey) && evt.key.toLowerCase() === "k") {
      evt.preventDefault();
      window.dispatchEvent(new CustomEvent("corvus:open-command-palette"));
      return;
    }
    if (evt.key === "Escape") {
      document.querySelectorAll("details[data-action-menu][open]").forEach(function (menu) {
        menu.removeAttribute("open");
      });
    }
  });

  var pendingNavTab = null;

  // Sync active row highlight in CyberArk Vault Tree when navigating via HTMX
  document.addEventListener("click", function (evt) {
    var link = evt.target.closest("[data-tree-select-id]");
    if (!link) return;
    pendingNavTab = link.getAttribute("data-open-tab") || "overview";
    var sidebar = document.getElementById("tree-sidebar");
    if (!sidebar) return;
    var targetId = link.getAttribute("data-tree-select-id");
    sidebar.querySelectorAll('[data-tree-row][data-active="true"]').forEach(function (el) {
      el.setAttribute("data-active", "false");
    });
    var match = sidebar.querySelector('[data-tree-select-id="' + targetId + '"]');
    if (match) {
      var row = match.closest("[data-tree-row]");
      if (row) row.setAttribute("data-active", "true");
    }
  });

  // Support deep-linking tabs (#edit, #yaml, #versions) on HTMX swaps into #detail-pane
  document.addEventListener("htmx:afterSwap", function (evt) {
    if (evt.target && evt.target.id === "detail-pane") {
      var hash = window.location.hash;
      if (hash === "#edit") {
        var editBtn = evt.target.querySelector("[data-tab-trigger='edit']");
        if (editBtn) editBtn.click();
      }
    }
  });

  document.addEventListener("alpine:init", function () {
    Alpine.data("appShell", function () {
      var savedCollapsed = false;
      try {
        savedCollapsed = localStorage.getItem("corvus-nav-collapsed") === "1";
      } catch (_) {}
      return {
        collapsed: savedCollapsed,
        mobileOpen: false,
        init() {
          var self = this;
          this._onSetNav = function (evt) {
            if (evt && evt.detail && typeof evt.detail.collapsed === "boolean") {
              self.collapsed = evt.detail.collapsed;
            }
          };
          window.addEventListener("corvus:nav-set-collapsed", this._onSetNav);
        },
        destroy() {
          window.removeEventListener("corvus:nav-set-collapsed", this._onSetNav);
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
          var classes = [this.collapsed ? "w-[3.75rem]" : "w-56"];
          if (this.mobileOpen) {
            classes.push("translate-x-0");
          } else {
            classes.push("-translate-x-full", "lg:translate-x-0");
          }
          return classes.join(" ");
        },
        navLinkClasses() {
          return this.collapsed ? "justify-center px-2" : "";
        }
      };
    });

    Alpine.data("themeControl", function () {
      function resolveSystemTheme() {
        var prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
        return prefersDark ? "sigaint-dark" : "sigaint-light";
      }
      var savedMode = "sigaint-dark";
      try {
        savedMode = localStorage.getItem("corvus-theme") || document.documentElement.getAttribute("data-theme") || "sigaint-dark";
      } catch (_) {}
      return {
        mode: savedMode,
        theme: document.documentElement.getAttribute("data-theme") || "sigaint-dark",
        init() {
          var self = this;
          if (window.matchMedia) {
            this._mq = window.matchMedia("(prefers-color-scheme: dark)");
            this._onMqChange = function () {
              if (self.mode === "auto") {
                self.theme = resolveSystemTheme();
                document.documentElement.setAttribute("data-theme", self.theme);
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
          var next = this.isDark() ? "sigaint-light" : "sigaint-dark";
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
        setAuto() { this.setTheme("auto"); },
        setSigaintDark() { this.setTheme("sigaint-dark"); },
        setSigaintLight() { this.setTheme("sigaint-light"); },
        setSigaintDarkHc() { this.setTheme("sigaint-dark-hc"); },
        setSigaintLightHc() { this.setTheme("sigaint-light-hc"); },
        isAuto() { return this.mode === "auto"; },
        isSigaintDark() { return this.mode === "sigaint-dark"; },
        isSigaintLight() { return this.mode === "sigaint-light"; },
        isSigaintDarkHc() { return this.mode === "sigaint-dark-hc"; },
        isSigaintLightHc() { return this.mode === "sigaint-light-hc"; },
        autoBtnClass() { return this.mode === "auto" ? "border-primary bg-primary/10" : ""; },
        sigaintDarkBtnClass() { return this.mode === "sigaint-dark" ? "border-primary bg-primary/10" : ""; },
        sigaintLightBtnClass() { return this.mode === "sigaint-light" ? "border-primary bg-primary/10" : ""; },
        sigaintDarkHcBtnClass() { return this.mode === "sigaint-dark-hc" ? "border-primary bg-primary/10" : ""; },
        sigaintLightHcBtnClass() { return this.mode === "sigaint-light-hc" ? "border-primary bg-primary/10" : ""; }
      };
    });

    Alpine.data("settingsTabs", function () {
      var initial = "appearance";
      if (window.location.hash === "#platform") initial = "platform";
      return {
        active: initial,
        init() {
          var serverInit = this.$el.getAttribute("data-initial-tab");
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
        showAppearance() { this.setTab("appearance"); },
        showPlatform() { this.setTab("platform"); },
        isAppearance() { return this.active === "appearance"; },
        isPlatform() { return this.active === "platform"; },
        appearanceTabClass() { return this.active === "appearance" ? "tab-active" : ""; },
        platformTabClass() { return this.active === "platform" ? "tab-active" : ""; }
      };
    });

    Alpine.data("profileTabs", function () {
      var initial = "overview";
      if (window.location.hash === "#tokens") initial = "tokens";
      else if (window.location.hash === "#activity") initial = "activity";
      return {
        active: initial,
        init() {
          var serverInit = this.$el.getAttribute("data-initial-tab");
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
        showOverview() { this.setTab("overview"); },
        showTokens() { this.setTab("tokens"); },
        showActivity() { this.setTab("activity"); },
        isOverview() { return this.active === "overview"; },
        isTokens() { return this.active === "tokens"; },
        isActivity() { return this.active === "activity"; },
        overviewTabClass() { return this.active === "overview" ? "tab-active" : ""; },
        tokensTabClass() { return this.active === "tokens" ? "tab-active" : ""; },
        activityTabClass() { return this.active === "activity" ? "tab-active" : ""; }
      };
    });

    Alpine.data("externalAccessTabs", function () {
      return {
        active: "eso",
        init() {
          var serverInit = this.$el.getAttribute("data-initial-tab") || "eso";
          var canViewMa = this.$el.getAttribute("data-can-view-ma") === "1";
          if (serverInit === "eso" || window.location.hash === "#eso" || !canViewMa) {
            this.active = "eso";
          } else if (window.location.hash === "#machine-accounts" || serverInit === "machine-accounts") {
            this.active = "machine-accounts";
          } else {
            this.active = canViewMa ? "machine-accounts" : "eso";
          }
          this.$nextTick(function () {
            enhanceYamlEditors(document);
          });
        },
        setTab(tabName) {
          this.active = tabName;
          if (window.history && window.history.replaceState) {
            window.history.replaceState(null, "", "#" + tabName);
          }
          this.$nextTick(function () {
            enhanceYamlEditors(document);
          });
        },
        showMachineAccounts() { this.setTab("machine-accounts"); },
        showEso() { this.setTab("eso"); },
        isMachineAccounts() { return this.active === "machine-accounts"; },
        isEso() { return this.active === "eso"; },
        machineAccountsTabClass() { return this.active === "machine-accounts" ? "tab-active" : ""; },
        esoTabClass() { return this.active === "eso" ? "tab-active" : ""; }
      };
    });

    Alpine.data("workspacePrefs", function () {
      var automask = "server";
      var clipClear = "30";
      var navCollapsed = false;
      try {
        automask = localStorage.getItem("corvus-automask-seconds") || "server";
        var savedClip = localStorage.getItem("corvus-clipboard-clear-seconds");
        if (savedClip !== null) clipClear = savedClip;
        navCollapsed = localStorage.getItem("corvus-nav-collapsed") === "1";
      } catch (_) {}
      return {
        automask: automask,
        clipClear: clipClear,
        navDefault: navCollapsed ? "collapsed" : "expanded",
        savedFlag: false,
        init() {
          var self = this;
          this._onNavChanged = function (evt) {
            if (evt && evt.detail && typeof evt.detail.collapsed === "boolean") {
              self.navDefault = evt.detail.collapsed ? "collapsed" : "expanded";
            }
          };
          window.addEventListener("corvus:nav-changed", this._onNavChanged);
        },
        destroy() {
          window.removeEventListener("corvus:nav-changed", this._onNavChanged);
        },
        flashSaved() {
          var self = this;
          self.savedFlag = true;
          clearTimeout(self._savedTimer);
          self._savedTimer = setTimeout(function () { self.savedFlag = false; }, 1600);
        },
        setAutomask(val) {
          this.automask = val;
          try { localStorage.setItem("corvus-automask-seconds", val); } catch (_) {}
          this.flashSaved();
        },
        setAutomask15() { this.setAutomask("15"); },
        setAutomask30() { this.setAutomask("30"); },
        setAutomaskServer() { this.setAutomask("server"); },
        automask15Class() { return this.automask === "15" ? "tab-active" : ""; },
        automask30Class() { return this.automask === "30" ? "tab-active" : ""; },
        automaskServerClass() { return this.automask === "server" ? "tab-active" : ""; },

        setClipClear(val) {
          this.clipClear = val;
          try { localStorage.setItem("corvus-clipboard-clear-seconds", val); } catch (_) {}
          this.flashSaved();
        },
        setClipOff() { this.setClipClear("0"); },
        setClip15() { this.setClipClear("15"); },
        setClip30() { this.setClipClear("30"); },
        setClip60() { this.setClipClear("60"); },
        clipOffClass() { return this.clipClear === "0" ? "tab-active" : ""; },
        clip15Class() { return this.clipClear === "15" ? "tab-active" : ""; },
        clip30Class() { return this.clipClear === "30" ? "tab-active" : ""; },
        clip60Class() { return this.clipClear === "60" ? "tab-active" : ""; },

        setNav(val) {
          this.navDefault = val;
          var isCollapsed = val === "collapsed";
          try { localStorage.setItem("corvus-nav-collapsed", isCollapsed ? "1" : "0"); } catch (_) {}
          window.dispatchEvent(new CustomEvent("corvus:nav-set-collapsed", { detail: { collapsed: isCollapsed } }));
          this.flashSaved();
        },
        setNavExpanded() { this.setNav("expanded"); },
        setNavCollapsed() { this.setNav("collapsed"); },
        navExpandedClass() { return this.navDefault === "expanded" ? "tab-active" : ""; },
        navCollapsedClass() { return this.navDefault === "collapsed" ? "tab-active" : ""; },
        isSaved() { return this.savedFlag; }
      };
    });

    // Fairway-style GUI | YAML segmented view switcher
    Alpine.data("viewMode", function () {
      return {
        mode: "gui",
        init() {
          var initial = this.$el.getAttribute("data-initial-mode");
          if (initial === "yaml") this.mode = "yaml";
        },
        showGui() { this.mode = "gui"; },
        showYaml() {
          this.mode = "yaml";
          this.$nextTick(function () {
            enhanceYamlEditors(document);
          });
        },
        isGui() { return this.mode === "gui"; },
        isYaml() { return this.mode === "yaml"; },
        guiTabClass() { return this.mode === "gui" ? "tab-active" : ""; },
        yamlTabClass() { return this.mode === "yaml" ? "tab-active" : ""; }
      };
    });

    Alpine.data("treeFilter", function () {
      return {
        query: "",
        applyFilter() {
          var root = this.$root || this.$el;
          var q = this.query.trim().toLowerCase();
          var items = Array.prototype.slice.call(root.querySelectorAll("li[data-tree-path]"));
          if (!q) {
            items.forEach(function (item) {
              item.classList.remove("hidden");
            });
            return;
          }
          // Auto-expand collapsed branches so nested matches are visible
          window.dispatchEvent(new CustomEvent("corvus:tree-expand-all"));
          var tokens = q.split(/\s+/).filter(Boolean);
          var keep = new Set();
          items.forEach(function (item) {
            var p = (item.getAttribute("data-tree-path") || "").toLowerCase();
            var lbl = (item.getAttribute("data-tree-labels") || "").toLowerCase();
            var haystack = lbl ? (p + " " + lbl) : p;
            var matched = tokens.every(function (tok) {
              return haystack.indexOf(tok) !== -1;
            });
            if (matched) {
              keep.add(item);
              // Keep all ancestor <li> nodes visible
              var parent = item.parentElement ? item.parentElement.closest("li[data-tree-path]") : null;
              while (parent) {
                keep.add(parent);
                parent = parent.parentElement ? parent.parentElement.closest("li[data-tree-path]") : null;
              }
            }
          });
          items.forEach(function (item) {
            if (keep.has(item)) {
              item.classList.remove("hidden");
            } else {
              item.classList.add("hidden");
            }
          });
        },
        expandAll() {
          window.dispatchEvent(new CustomEvent("corvus:tree-expand-all"));
        },
        collapseAll() {
          window.dispatchEvent(new CustomEvent("corvus:tree-collapse-all"));
        }
      };
    });

    Alpine.data("treeBranch", function () {
      return {
        open: true,
        init() {
          var self = this;
          this._onExpand = function () { self.open = true; };
          this._onCollapse = function () { self.open = false; };
          window.addEventListener("corvus:tree-expand-all", this._onExpand);
          window.addEventListener("corvus:tree-collapse-all", this._onCollapse);
        },
        destroy() {
          window.removeEventListener("corvus:tree-expand-all", this._onExpand);
          window.removeEventListener("corvus:tree-collapse-all", this._onCollapse);
        },
        toggle() {
          this.open = !this.open;
        },
        isClosed() {
          return !this.open;
        }
      };
    });

    Alpine.data("tableFilter", function () {
      return {
        query: "",
        applyFilter() {
          var root = this.$root || this.$el;
          var q = this.query.trim().toLowerCase();
          var tokens = q ? q.split(/\s+/).filter(Boolean) : [];
          var rows = root.querySelectorAll("[data-filter-row]");
          rows.forEach(function (row) {
            var haystack = (row.getAttribute("data-filter-row") || "").toLowerCase();
            var matched = tokens.length === 0 || tokens.every(function (tok) {
              return haystack.indexOf(tok) !== -1;
            });
            if (matched) {
              row.classList.remove("hidden");
            } else {
              row.classList.add("hidden");
            }
          });
        }
      };
    });

    Alpine.data("copyWidget", function () {
      return {
        copied: false,
        copyFromTarget() {
          var targetId = this.$el.getAttribute("data-copy-target");
          var target = targetId ? document.getElementById(targetId) : null;
          var text = "";
          if (target) {
            text = target.tagName === "TEXTAREA" || target.tagName === "INPUT"
              ? target.value
              : target.textContent;
          } else {
            text = this.$el.getAttribute("data-copy-value") || "";
          }
          if (!text) return;
          var self = this;
          var isSensitive = this.$el.getAttribute("data-copy-sensitive") === "1";
          navigator.clipboard.writeText(text).then(function () {
            self.copied = true;
            setTimeout(function () {
              self.copied = false;
            }, 1800);
            if (isSensitive) {
              var clearSecs = 30;
              try {
                var savedClear = localStorage.getItem("corvus-clipboard-clear-seconds");
                if (savedClear !== null) clearSecs = parseInt(savedClear, 10);
              } catch (_) {}
              if (clearSecs > 0) {
                clearTimeout(self._clipClearTimer);
                self._clipClearTimer = setTimeout(function () {
                  if (document.hasFocus && document.hasFocus()) {
                    navigator.clipboard.writeText("").catch(function () {});
                  }
                }, clearSecs * 1000);
              }
            }
          });
        },
        downloadFromTarget() {
          var targetId = this.$el.getAttribute("data-download-target");
          var filename = this.$el.getAttribute("data-download-filename") || "corvus-config.yaml";
          var target = targetId ? document.getElementById(targetId) : null;
          if (!target) return;
          var text = target.tagName === "TEXTAREA" ? target.value : target.textContent;
          var blob = new Blob([text], { type: "application/yaml;charset=utf-8" });
          var url = URL.createObjectURL(blob);
          var a = document.createElement("a");
          a.href = url;
          a.download = filename;
          document.body.appendChild(a);
          a.click();
          document.body.removeChild(a);
          URL.revokeObjectURL(url);
        },
        notCopied() {
          return !this.copied;
        }
      };
    });

    Alpine.data("dialogOpener", function () {
      return {
        openById() {
          var parentMenu = this.$el.closest("details[data-action-menu]");
          if (parentMenu) parentMenu.removeAttribute("open");

          var id = this.$el.getAttribute("data-dialog-id");
          var dlg = id ? document.getElementById(id) : null;
          if (!dlg || typeof dlg.showModal !== "function") return;

          var confirmUrl = this.$el.getAttribute("data-confirm-url");
          if (confirmUrl) {
            var confirmForm = dlg.querySelector("form");
            if (confirmForm) {
              confirmForm.setAttribute("action", confirmUrl);
              var rn = confirmForm.querySelector("input[name='redirect_node_id']");
              if (rn) rn.value = this.$el.getAttribute("data-confirm-redirect-node") || "";
              var rt = confirmForm.querySelector("input[name='redirect_to']");
              if (rt) rt.value = this.$el.getAttribute("data-confirm-redirect-to") || "";
            }
            var titleEl = dlg.querySelector("[data-confirm-title-label]");
            var titleText = this.$el.getAttribute("data-confirm-title") || "Confirm action";
            var style = this.$el.getAttribute("data-confirm-style") || "error";
            if (titleEl) {
              titleEl.textContent = titleText;
              titleEl.classList.toggle("text-error", style === "error");
            }
            var msgEl = dlg.querySelector("[data-confirm-message-label]");
            if (msgEl) msgEl.textContent = this.$el.getAttribute("data-confirm-message") || "";
            var submitBtn = dlg.querySelector("[data-confirm-submit-btn]");
            if (submitBtn) {
              submitBtn.textContent = this.$el.getAttribute("data-confirm-label") || "Confirm";
              submitBtn.classList.remove("btn-error", "btn-primary");
              submitBtn.classList.add(style === "primary" ? "btn-primary" : "btn-error");
            }
          }

          var parentId = this.$el.getAttribute("data-parent-id");
          if (parentId !== null) {
            var sel = dlg.querySelector("select[name='parent_id']");
            if (sel) sel.value = parentId;
          }

          var groupName = this.$el.getAttribute("data-group-name");
          if (groupName !== null) {
            var subjInput = dlg.querySelector("input[name='subject_names']");
            if (subjInput) subjInput.value = groupName;
            var nameInput = dlg.querySelector("input[name='name']");
            if (nameInput && !nameInput.value) {
              nameInput.value = groupName.toLowerCase().replace(/[^a-z0-9-]+/g, "-") + "-binding";
            }
          }

          var deleteUrl = this.$el.getAttribute("data-delete-url");
          if (deleteUrl) {
            var form = dlg.querySelector("form");
            if (form) form.setAttribute("action", deleteUrl);
            var pathEl = dlg.querySelector("[data-delete-path-label]");
            if (pathEl) pathEl.textContent = this.$el.getAttribute("data-delete-path") || "";
            var recBox = dlg.querySelector("[data-delete-recursive-wrap]");
            var recInput = dlg.querySelector("input[name='recursive']");
            var isDir = this.$el.getAttribute("data-delete-is-dir") === "true";
            if (recBox) {
              if (isDir) {
                recBox.classList.remove("hidden");
              } else {
                recBox.classList.add("hidden");
              }
            }
            if (recInput) recInput.checked = false;
          }

          var editRoleRaw = this.$el.getAttribute("data-edit-role");
          if (editRoleRaw) {
            try {
              window.dispatchEvent(new CustomEvent("corvus:edit-role", { detail: JSON.parse(editRoleRaw) }));
            } catch (_) {}
          }

          var editBindingRaw = this.$el.getAttribute("data-edit-binding");
          if (editBindingRaw) {
            try {
              window.dispatchEvent(new CustomEvent("corvus:edit-binding", { detail: JSON.parse(editBindingRaw) }));
            } catch (_) {}
          }

          var editSecretTypeRaw = this.$el.getAttribute("data-edit-secret-type");
          if (editSecretTypeRaw) {
            try {
              window.dispatchEvent(new CustomEvent("corvus:edit-secret-type", { detail: JSON.parse(editSecretTypeRaw) }));
            } catch (_) {}
          }

          dlg.showModal();
          enhanceYamlEditors(dlg);
        },
        closeParent() {
          var dlg = this.$el.closest("dialog");
          if (dlg && typeof dlg.close === "function") {
            dlg.close();
          }
        }
      };
    });

    Alpine.data("tabSwitcher", function () {
      return {
        active: "overview",
        init() {
          if (pendingNavTab !== null) {
            var nextTab = pendingNavTab;
            pendingNavTab = null;
            this.active = nextTab;
            if (nextTab === "yaml") {
              this.$nextTick(function () {
                enhanceYamlEditors(document);
              });
            }
            return;
          }
          var h = window.location.hash;
          if (h === "#edit") {
            this.active = "edit";
          } else if (h === "#yaml") {
            this.active = "yaml";
            this.$nextTick(function () {
              enhanceYamlEditors(document);
            });
          } else if (h === "#versions") {
            this.active = "versions";
          } else if (h === "#permissions") {
            this.active = "permissions";
          }
        },
        showOverview() { this.active = "overview"; },
        showEdit() { this.active = "edit"; },
        showPermissions() { this.active = "permissions"; },
        showYaml() {
          this.active = "yaml";
          this.$nextTick(function () {
            enhanceYamlEditors(document);
          });
        },
        showVersions() { this.active = "versions"; },
        isOverview() { return this.active === "overview"; },
        isEdit() { return this.active === "edit"; },
        isPermissions() { return this.active === "permissions"; },
        isYaml() { return this.active === "yaml"; },
        isVersions() { return this.active === "versions"; },
        overviewTabClass() { return this.active === "overview" ? "tab-active" : ""; },
        editTabClass() { return this.active === "edit" ? "tab-active" : ""; },
        permissionsTabClass() { return this.active === "permissions" ? "tab-active" : ""; },
        yamlTabClass() { return this.active === "yaml" ? "tab-active" : ""; },
        versionsTabClass() { return this.active === "versions" ? "tab-active" : ""; }
      };
    });

    // CSP-safe cryptographic secret generator & password eye toggle
    Alpine.data("secretFieldControl", function () {
      function randomFromCharset(len, charset) {
        var out = "";
        var max = Math.floor(256 / charset.length) * charset.length;
        var buf = new Uint8Array(len * 2);
        while (out.length < len) {
          window.crypto.getRandomValues(buf);
          for (var i = 0; i < buf.length && out.length < len; i++) {
            if (buf[i] < max) {
              out += charset.charAt(buf[i] % charset.length);
            }
          }
        }
        return out;
      }
      function randomHex(byteLen) {
        var buf = new Uint8Array(byteLen);
        window.crypto.getRandomValues(buf);
        var hex = "";
        for (var i = 0; i < buf.length; i++) {
          hex += ("0" + buf[i].toString(16)).slice(-2);
        }
        return hex;
      }
      function randomBase64Url(byteLen) {
        var buf = new Uint8Array(byteLen);
        window.crypto.getRandomValues(buf);
        var bin = "";
        for (var i = 0; i < buf.length; i++) {
          bin += String.fromCharCode(buf[i]);
        }
        return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
      }
      return {
        visible: false,
        init() {
          this.visible = this.$el.getAttribute("data-initial-visible") === "1";
        },
        inputType() {
          return this.visible ? "text" : "password";
        },
        isVisible() {
          return this.visible;
        },
        isHidden() {
          return !this.visible;
        },
        toggleVisibility() {
          this.visible = !this.visible;
        },
        applyGenerated(val) {
          var root = this.$root || this.$el;
          var input = root.querySelector('[data-secret-input="1"]');
          if (input) {
            input.value = val;
            input.dispatchEvent(new Event("input", { bubbles: true }));
          }
          this.visible = true;
          var menu = root.querySelector("details[data-action-menu][open]");
          if (menu) menu.removeAttribute("open");
        },
        genStrong32() {
          this.applyGenerated(
            randomFromCharset(32, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+[]{}?")
          );
        },
        genAlnum48() {
          this.applyGenerated(
            randomFromCharset(48, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
          );
        },
        genHex32() {
          this.applyGenerated(randomHex(32));
        },
        genBase64Url32() {
          this.applyGenerated(randomBase64Url(32));
        }
      };
    });

    // CSP-safe client-side file loader for PEM certificates & SSH keys (max 256 KB)
    Alpine.data("fileLoaderControl", function () {
      return {
        loadedName: "",
        errorMsg: "",
        triggerPicker() {
          var root = this.$root || this.$el;
          var input = root.querySelector('input[type="file"]');
          if (input) input.click();
        },
        handleFile() {
          var root = this.$root || this.$el;
          var input = root.querySelector('input[type="file"]');
          if (!input || !input.files || !input.files.length) return;
          var file = input.files[0];
          this.errorMsg = "";
          this.loadedName = "";
          if (file.size > 262144) {
            this.errorMsg = "File exceeds 256 KB limit";
            input.value = "";
            return;
          }
          var targetId = input.getAttribute("data-file-target");
          var textarea = targetId ? document.getElementById(targetId) : null;
          if (!textarea) return;
          var self = this;
          var reader = new FileReader();
          reader.onload = function () {
            textarea.value = typeof reader.result === "string" ? reader.result : "";
            textarea.dispatchEvent(new Event("input", { bubbles: true }));
            self.loadedName = file.name;
            input.value = "";
          };
          reader.onerror = function () {
            self.errorMsg = "Failed to read file";
            input.value = "";
          };
          reader.readAsText(file);
        }
      };
    });

    // CSP-safe Global Quick Search / Command Palette (Cmd+K / Ctrl+K)
    Alpine.data("commandPalette", function () {
      return {
        query: "",
        items: [],
        selectedIndex: 0,
        loading: false,
        hasSearched: false,
        _debounceTimer: null,
        init() {
          var self = this;
          this._onOpen = function (evt) {
            var initialQuery = evt && evt.detail && typeof evt.detail.query === "string"
              ? evt.detail.query
              : null;
            self.open(initialQuery);
          };
          window.addEventListener("corvus:open-command-palette", this._onOpen);
        },
        destroy() {
          window.removeEventListener("corvus:open-command-palette", this._onOpen);
        },
        open(initialQuery) {
          var dlg = this.$root || this.$el;
          if (typeof dlg.showModal === "function" && !dlg.open) {
            dlg.showModal();
          }
          if (typeof initialQuery === "string") {
            this.query = initialQuery;
            this.onInput();
          }
          var self = this;
          this.$nextTick(function () {
            if (self.$refs.input) {
              self.$refs.input.focus();
              if (typeof initialQuery === "string") {
                var len = self.$refs.input.value.length;
                self.$refs.input.setSelectionRange(len, len);
              } else {
                self.$refs.input.select();
              }
            }
          });
        },
        close() {
          var dlg = this.$root || this.$el;
          if (typeof dlg.close === "function" && dlg.open) {
            dlg.close();
          }
        },
        isLoading() { return this.loading; },
        showEmptyHint() { return !this.loading && !this.query.trim(); },
        showNoResults() { return !this.loading && this.hasSearched && this.query.trim().length > 0 && this.items.length === 0; },
        refreshActiveClasses() {
          var sel = this.selectedIndex;
          this.items.forEach(function (item, idx) {
            item.idx = idx;
            item.activeClass = idx === sel ? "bg-base-200 text-primary" : "";
          });
        },
        onInput() {
          var self = this;
          clearTimeout(this._debounceTimer);
          var q = this.query.trim();
          if (!q) {
            this.items = [];
            this.hasSearched = false;
            this.loading = false;
            return;
          }
          this.loading = true;
          this._debounceTimer = setTimeout(function () {
            fetch("/api/search?q=" + encodeURIComponent(q), { headers: { Accept: "application/json" } })
              .then(function (resp) { return resp.ok ? resp.json() : null; })
              .then(function (data) {
                self.loading = false;
                self.hasSearched = true;
                if (!data) {
                  self.items = [];
                  return;
                }
                var flat = [];
                (data.secrets || []).forEach(function (s) {
                  flat.push({
                    key: "sec-" + s.id,
                    title: s.path,
                    subtitle: s.hint ? (s.secret_type + " · " + s.hint) : s.secret_type,
                    kind: "Secret",
                    url: s.url
                  });
                });
                (data.directories || []).forEach(function (d) {
                  flat.push({
                    key: "dir-" + d.id,
                    title: d.path,
                    subtitle: "Directory",
                    kind: "Directory",
                    url: d.url
                  });
                });
                (data.groups || []).forEach(function (g) {
                  flat.push({
                    key: "grp-" + g.name,
                    title: g.name,
                    subtitle: "OIDC Group",
                    kind: "Group",
                    url: g.url
                  });
                });
                (data.roles || []).forEach(function (r) {
                  flat.push({
                    key: "role-" + r.id,
                    title: r.name,
                    subtitle: r.description || r.scope,
                    kind: r.scope === "cluster" ? "ClusterRole" : "Role",
                    url: r.url
                  });
                });
                self.items = flat;
                self.selectedIndex = 0;
                self.refreshActiveClasses();
              })
              .catch(function () {
                self.loading = false;
              });
          }, 160);
        },
        selectHover() {
          var idx = parseInt(this.$el.getAttribute("data-palette-idx") || "0", 10);
          if (!isNaN(idx)) {
            this.selectedIndex = idx;
            this.refreshActiveClasses();
          }
        },
        onKeydown(evt) {
          if (evt.key === "ArrowDown") {
            evt.preventDefault();
            if (this.items.length > 0) {
              this.selectedIndex = (this.selectedIndex + 1) % this.items.length;
              this.refreshActiveClasses();
            }
          } else if (evt.key === "ArrowUp") {
            evt.preventDefault();
            if (this.items.length > 0) {
              this.selectedIndex = (this.selectedIndex - 1 + this.items.length) % this.items.length;
              this.refreshActiveClasses();
            }
          } else if (evt.key === "Enter") {
            if (this.items.length > 0 && this.items[this.selectedIndex]) {
              evt.preventDefault();
              var url = this.items[this.selectedIndex].url;
              this.close();
              window.location.href = url;
            }
          }
        }
      };
    });

    // CSP-safe Multi-Rule RBAC Builder (Create & Edit Role modals)
    Alpine.data("roleRulesBuilder", function () {
      var ALL_RES = ["directories", "secrets", "secretTypes", "roles", "roleBindings", "machineAccounts", "auditLogs"];
      var ALL_VERBS = ["get", "list", "create", "update", "delete", "restore", "purge", "read_secret_value", "bind", "escalate", "view_audit"];
      var seq = 1;
      function makeRule(resList, verbList) {
        var resMap = {};
        var verbMap = {};
        var hasWildcardRes = resList.indexOf("*") !== -1;
        var hasWildcardVerb = verbList.indexOf("*") !== -1;
        ALL_RES.forEach(function (r) { resMap[r] = hasWildcardRes || resList.indexOf(r) !== -1; });
        ALL_VERBS.forEach(function (v) { verbMap[v] = hasWildcardVerb || verbList.indexOf(v) !== -1; });
        return { _key: "rule_" + (seq++), title: "", resMap: resMap, verbMap: verbMap };
      }
      return {
        roleName: "",
        roleScope: "directory",
        roleDescription: "",
        updateUrl: "#",
        rules: [makeRule(["secrets", "directories"], ["get", "list"])],
        serialized: "",
        init() {
          this.sync();
          if (this.$el.getAttribute("data-builder-mode") === "edit") {
            var self = this;
            this._onEdit = function (evt) {
              var d = evt.detail || {};
              self.roleName = d.name || "";
              self.roleScope = d.scope || "directory";
              self.roleDescription = d.description || "";
              self.updateUrl = d.update_url || "#";
              var incoming = Array.isArray(d.rules) && d.rules.length ? d.rules : [{ resources: [], verbs: [] }];
              self.rules = incoming.map(function (r) {
                return makeRule(r.resources || [], r.verbs || []);
              });
              self.sync();
            };
            window.addEventListener("corvus:edit-role", this._onEdit);
          }
        },
        destroy() {
          if (this._onEdit) window.removeEventListener("corvus:edit-role", this._onEdit);
        },
        addRule() {
          this.rules.push(makeRule([], []));
          this.sync();
        },
        removeRule() {
          if (this.rules.length <= 1) return;
          var key = this.$el.getAttribute("data-rule-key");
          this.rules = this.rules.filter(function (r) { return r._key !== key; });
          this.sync();
        },
        sync() {
          var out = [];
          this.rules.forEach(function (r, idx) {
            r.title = "Rule #" + (idx + 1);
            var res = ALL_RES.filter(function (k) { return !!r.resMap[k]; });
            var verbs = ALL_VERBS.filter(function (k) { return !!r.verbMap[k]; });
            out.push({ apiGroups: ["corvus.io"], resources: res, verbs: verbs });
          });
          this.serialized = JSON.stringify(out);
        }
      };
    });

    // CSP-safe RoleBinding Edit Modal
    Alpine.data("bindingEditor", function () {
      var seq = 1;
      return {
        bindingName: "",
        roleName: "",
        scopeNodeId: "",
        updateUrl: "#",
        subjects: [],
        serialized: "[]",
        init() {
          var self = this;
          this._onEdit = function (evt) {
            var d = evt.detail || {};
            self.bindingName = d.name || "";
            self.roleName = d.role_name || "";
            self.scopeNodeId = d.scope_node_id || "";
            self.updateUrl = d.update_url || "#";
            var incoming = Array.isArray(d.subjects) && d.subjects.length ? d.subjects : [{ kind: "Group", name: "" }];
            self.subjects = incoming.map(function (s) {
              return { _key: "subj_" + (seq++), kind: s.kind || "Group", name: s.name || "" };
            });
            self.sync();
          };
          window.addEventListener("corvus:edit-binding", this._onEdit);
        },
        destroy() {
          if (this._onEdit) window.removeEventListener("corvus:edit-binding", this._onEdit);
        },
        addSubject() {
          this.subjects.push({ _key: "subj_" + (seq++), kind: "Group", name: "" });
          this.sync();
        },
        removeSubject() {
          if (this.subjects.length <= 1) return;
          var key = this.$el.getAttribute("data-subj-key");
          this.subjects = this.subjects.filter(function (s) { return s._key !== key; });
          this.sync();
        },
        sync() {
          var out = this.subjects.map(function (s) {
            return { kind: s.kind, name: s.name };
          });
          this.serialized = JSON.stringify(out);
        }
      };
    });

    Alpine.data("secretTypeBuilder", function () {
      var seq = 1;
      function makeField(f) {
        return {
          _key: "stf_" + (seq++),
          id: f.id || "",
          label: f.label || "",
          type: f.type || "string",
          secret: !!f.secret,
          multiline: !!f.multiline,
          required: !!f.required,
          choices_csv: f.choices_csv || "",
          help_text: f.help_text || ""
        };
      }
      return {
        typeName: "",
        displayName: "",
        description: "",
        updateUrl: "#",
        fields: [
          makeField({ id: "api_key", label: "API key", type: "string", secret: true, multiline: false, required: true, choices_csv: "", help_text: "" })
        ],
        serialized: "",
        init() {
          this.sync();
          if (this.$el.getAttribute("data-builder-mode") === "edit") {
            var self = this;
            this._onEdit = function (evt) {
              var d = evt.detail || {};
              self.typeName = d.name || "";
              self.displayName = d.display_name || "";
              self.description = d.description || "";
              self.updateUrl = d.update_url || "#";
              var incoming = Array.isArray(d.fields) && d.fields.length ? d.fields : [{ id: "value", label: "Value", type: "string", secret: true, required: true }];
              self.fields = incoming.map(makeField);
              self.sync();
            };
            window.addEventListener("corvus:edit-secret-type", this._onEdit);
          }
        },
        destroy() {
          if (this._onEdit) window.removeEventListener("corvus:edit-secret-type", this._onEdit);
        },
        addField() {
          this.fields.push(makeField({
            id: "field_" + (this.fields.length + 1),
            label: "New field",
            type: "string",
            secret: false,
            multiline: false,
            required: false,
            choices_csv: "",
            help_text: ""
          }));
          this.sync();
        },
        removeField() {
          if (this.fields.length <= 1) return;
          var key = this.$el.getAttribute("data-field-key");
          this.fields = this.fields.filter(function (f) { return f._key !== key; });
          this.sync();
        },
        moveFieldUp() {
          var key = this.$el.getAttribute("data-field-key");
          var idx = this.fields.findIndex(function (f) { return f._key === key; });
          if (idx > 0) {
            var copy = this.fields.slice();
            var tmp = copy[idx - 1];
            copy[idx - 1] = copy[idx];
            copy[idx] = tmp;
            this.fields = copy;
            this.sync();
          }
        },
        moveFieldDown() {
          var key = this.$el.getAttribute("data-field-key");
          var idx = this.fields.findIndex(function (f) { return f._key === key; });
          if (idx !== -1 && idx < this.fields.length - 1) {
            var copy = this.fields.slice();
            var tmp = copy[idx + 1];
            copy[idx + 1] = copy[idx];
            copy[idx] = tmp;
            this.fields = copy;
            this.sync();
          }
        },
        sync() {
          var clean = this.fields.map(function (f) {
            return {
              id: f.id,
              label: f.label,
              type: f.type,
              secret: !!f.secret,
              multiline: !!f.multiline,
              required: !!f.required,
              choices_csv: f.choices_csv,
              help_text: f.help_text
            };
          });
          this.serialized = JSON.stringify(clean);
        }
      };
    });

    // CSP-safe UTC expiry preset picker for datetime-local inputs
    Alpine.data("expiryPicker", function () {
      function formatUtc(dt) {
        var pad = function (n) { return n < 10 ? "0" + n : String(n); };
        return (
          dt.getUTCFullYear() + "-" +
          pad(dt.getUTCMonth() + 1) + "-" +
          pad(dt.getUTCDate()) + "T" +
          pad(dt.getUTCHours()) + ":" +
          pad(dt.getUTCMinutes())
        );
      }
      function applyOffsetDays(rootEl, days) {
        var input = rootEl.querySelector("input[name='expires_at']");
        if (!input) return;
        var dt = new Date(Date.now() + days * 86400 * 1000);
        input.value = formatUtc(dt);
        var clearChk = rootEl.querySelector("input[name='clear_expiry']");
        if (clearChk) clearChk.checked = false;
      }
      return {
        set30d() { applyOffsetDays(this.$root || this.$el, 30); },
        set90d() { applyOffsetDays(this.$root || this.$el, 90); },
        set365d() { applyOffsetDays(this.$root || this.$el, 365); },
        clearExpiry() {
          var root = this.$root || this.$el;
          var input = root.querySelector("input[name='expires_at']");
          if (input) input.value = "";
        }
      };
    });

    // CSP-safe Kubernetes-label KV Metadata Editor (Create / Edit / In-place Modal)
    Alpine.data("metadataEditor", function () {
      var seq = 1;
      var DNS_LABEL_RE = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/;
      var SEGMENT_RE = /^[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$/;
      var MAX_ENTRIES = 64;

      function validateKey(key) {
        if (!key) return "Key is required";
        var parts = key.split("/");
        if (parts.length > 2) return "At most one '/' prefix separator allowed";
        var name = parts[0];
        if (parts.length === 2) {
          var prefix = parts[0];
          name = parts[1];
          if (!prefix || prefix.length > 253) return "DNS prefix must be 1-253 chars";
          var dnsParts = prefix.split(".");
          for (var i = 0; i < dnsParts.length; i++) {
            if (!dnsParts[i] || dnsParts[i].length > 63 || !DNS_LABEL_RE.test(dnsParts[i])) {
              return "Prefix must be a lowercase DNS subdomain (e.g. corvus.io)";
            }
          }
        }
        if (!name || name.length > 63 || !SEGMENT_RE.test(name)) {
          return "Key name must be 1-63 chars [A-Za-z0-9._-], starting/ending alphanumeric";
        }
        return "";
      }

      function validateValue(val) {
        if (val === "") return "";
        if (val.length > 63 || !SEGMENT_RE.test(val)) {
          return "Value must be empty or 1-63 chars [A-Za-z0-9._-], starting/ending alphanumeric";
        }
        return "";
      }

      function makeRow(k, v) {
        return {
          _key: "meta_" + (seq++),
          key: k || "",
          value: v || "",
          keyInputClass: "",
          valueInputClass: "",
          hasError: false,
          errorText: ""
        };
      }

      return {
        rows: [],
        serialized: "[]",
        hasValidationError: false,
        validCount: 0,
        init() {
          var raw = this.$el.getAttribute("data-initial-metadata") || "{}";
          var initial = {};
          try {
            var parsed = JSON.parse(raw);
            if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
              initial = parsed;
            }
          } catch (_) {}
          var keys = Object.keys(initial).sort();
          this.rows = keys.map(function (k) {
            return makeRow(k, initial[k] === null || initial[k] === undefined ? "" : String(initial[k]));
          });
          this.sync();
        },
        addRow() {
          if (this.rows.length >= MAX_ENTRIES) return;
          this.rows.push(makeRow("", ""));
          this.sync();
        },
        removeRow() {
          var key = this.$el.getAttribute("data-meta-key");
          this.rows = this.rows.filter(function (r) { return r._key !== key; });
          this.sync();
        },
        isEmpty() { return this.rows.length === 0; },
        hasRows() { return this.rows.length > 0; },
        hasErrors() { return this.hasValidationError; },
        canAddMore() { return this.rows.length < MAX_ENTRIES; },
        countText() { return String(this.validCount); },
        sync() {
          var seen = {};
          var anyErr = false;
          var count = 0;
          var out = [];
          this.rows.forEach(function (r) {
            var k = (r.key || "").trim();
            var v = (r.value || "").trim();
            var kErr = "";
            var vErr = "";
            if (!k && !v) {
              r.keyInputClass = "";
              r.valueInputClass = "";
              r.hasError = false;
              r.errorText = "";
              return;
            }
            if (!k && v) {
              kErr = "Key is required when value is set";
            } else {
              kErr = validateKey(k);
              if (!kErr) {
                if (seen[k]) {
                  kErr = "Duplicate key '" + k + "'";
                } else {
                  seen[k] = true;
                }
              }
            }
            vErr = validateValue(v);
            r.keyInputClass = kErr ? "input-error" : "";
            r.valueInputClass = vErr ? "input-error" : "";
            var combined = kErr && vErr ? (kErr + "; " + vErr) : (kErr || vErr);
            r.hasError = !!combined;
            r.errorText = combined;
            if (combined) {
              anyErr = true;
            } else {
              count += 1;
            }
            out.push({ key: k, value: v });
          });
          this.hasValidationError = anyErr;
          this.validCount = count;
          this.serialized = JSON.stringify(out);
        }
      };
    });

    // CSP-safe 4-Step External Secrets Operator (ESO) Setup Wizard
    Alpine.data("esoWizard", function () {
      return {
        step: 1,
        identityMode: "create",
        existingMaId: "",
        storeKind: "SecretStore",
        apiVersion: "external-secrets.io/v1",
        syncMode: "single_data",
        caProviderType: "none",
        authSecretNamespace: "default",
        init() {
          var el = this.$el;
          this.identityMode = el.getAttribute("data-init-identity-mode") || "manifest_only";
          this.existingMaId = el.getAttribute("data-init-ma-id") || "";
          this.syncMode = el.getAttribute("data-init-sync-mode") || "single_data";
          var self = this;
          this._onSelectMa = function (evt) {
            var d = (evt && evt.detail) || {};
            if (d.maId) {
              self.identityMode = "existing";
              self.existingMaId = d.maId;
              self.step = 2;
              var wizEl = document.getElementById("eso-setup-wizard-card");
              if (wizEl && typeof wizEl.scrollIntoView === "function") {
                wizEl.scrollIntoView({ behavior: "smooth", block: "start" });
              }
            }
          };
          window.addEventListener("corvus:eso-select-ma", this._onSelectMa);
        },
        destroy() {
          if (this._onSelectMa) window.removeEventListener("corvus:eso-select-ma", this._onSelectMa);
        },
        goStep1() { this.step = 1; },
        goStep2() { this.step = 2; },
        goStep3() { this.step = 3; },
        goStep4() { this.step = 4; },
        prevStep() {
          if (this.step > 1) {
            this.step -= 1;
            if (this.step === 2 && this.identityMode === "manifest_only") {
              this.step = 1;
            }
          }
        },
        nextStep() {
          if (this.step < 4) {
            this.step += 1;
            if (this.step === 2 && this.identityMode === "manifest_only") {
              this.step = 3;
            }
          }
        },
        onStoreKindChange() {
          if (this.storeKind === "ClusterSecretStore" && (!this.authSecretNamespace || this.authSecretNamespace === "default")) {
            this.authSecretNamespace = "external-secrets";
          }
        },
        isStep1() { return this.step === 1; },
        isStep2() { return this.step === 2; },
        isStep3() { return this.step === 3; },
        isStep4() { return this.step === 4; },
        canGoPrev() { return this.step > 1; },
        canGoNext() { return this.step < 4; },
        step1Class() { return this.step >= 1 ? "step-primary" : ""; },
        step2Class() { return this.step >= 2 ? "step-primary" : ""; },
        step3Class() { return this.step >= 3 ? "step-primary" : ""; },
        step4Class() { return this.step >= 4 ? "step-primary" : ""; },
        isCreateMa() { return this.identityMode === "create"; },
        isExistingMa() { return this.identityMode === "existing"; },
        isManifestOnly() { return this.identityMode === "manifest_only"; },
        isNotManifestOnly() { return this.identityMode !== "manifest_only"; },
        isClusterStore() { return this.storeKind === "ClusterSecretStore"; },
        isNamespacedStore() { return this.storeKind === "SecretStore"; },
        isSingleMode() { return this.syncMode === "single_data" || this.syncMode === "single_extract"; },
        isPrefixMode() { return this.syncMode === "prefix_extract"; },
        hasCaProvider() { return this.caProviderType !== "none"; },
        submitButtonLabel() {
          if (this.identityMode === "create") return "Provision account, bind & generate manifests";
          if (this.identityMode === "existing") return "Apply bindings & generate manifests";
          return "Generate manifests";
        }
      };
    });

    // CSP-safe ESO Wizard Step 4 Output Panel (4 segmented tabs + live token redaction toggle)
    Alpine.data("esoOutputPanel", function () {
      function copyElementText(elId, isSensitive, self) {
        var el = elId ? document.getElementById(elId) : null;
        if (!el) return;
        var text = el.tagName === "TEXTAREA" || el.tagName === "INPUT" ? el.value : el.textContent;
        if (!text) return;
        navigator.clipboard.writeText(text).then(function () {
          self.copiedId = elId;
          clearTimeout(self._copyTimer);
          self._copyTimer = setTimeout(function () { self.copiedId = ""; }, 1800);
          if (isSensitive) {
            var clearSecs = 30;
            try {
              var saved = localStorage.getItem("corvus-clipboard-clear-seconds");
              if (saved !== null) clearSecs = parseInt(saved, 10);
            } catch (_) {}
            if (clearSecs > 0) {
              clearTimeout(self._clipClearTimer);
              self._clipClearTimer = setTimeout(function () {
                if (document.hasFocus && document.hasFocus()) {
                  navigator.clipboard.writeText("").catch(function () {});
                }
              }, clearSecs * 1000);
            }
          }
        });
      }
      function downloadElementText(elId, filename) {
        var el = elId ? document.getElementById(elId) : null;
        if (!el) return;
        var text = el.tagName === "TEXTAREA" || el.tagName === "INPUT" ? el.value : el.textContent;
        var blob = new Blob([text], { type: "application/yaml;charset=utf-8" });
        var url = URL.createObjectURL(blob);
        var a = document.createElement("a");
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
      }
      return {
        tab: "bundle",
        includeLiveToken: false,
        copiedId: "",
        storeSlug: "corvus-webhook",
        esSlug: "corvus-secret",
        init() {
          this.storeSlug = this.$el.getAttribute("data-store-slug") || "corvus-webhook";
          this.esSlug = this.$el.getAttribute("data-es-slug") || "corvus-secret";
        },
        showBundle() { this.tab = "bundle"; this.$nextTick(function () { enhanceYamlEditors(document); }); },
        showStore() { this.tab = "store"; this.$nextTick(function () { enhanceYamlEditors(document); }); },
        showExternalSecret() { this.tab = "externalsecret"; this.$nextTick(function () { enhanceYamlEditors(document); }); },
        showCli() { this.tab = "cli"; },
        onToggleLiveToken() {
          this.$nextTick(function () { enhanceYamlEditors(document); });
        },
        isBundle() { return this.tab === "bundle"; },
        isStore() { return this.tab === "store"; },
        isExternalSecret() { return this.tab === "externalsecret"; },
        isCli() { return this.tab === "cli"; },
        bundleTabClass() { return this.tab === "bundle" ? "tab-active" : ""; },
        storeTabClass() { return this.tab === "store" ? "tab-active" : ""; },
        esTabClass() { return this.tab === "externalsecret" ? "tab-active" : ""; },
        cliTabClass() { return this.tab === "cli" ? "tab-active" : ""; },
        isRedacted() { return !this.includeLiveToken; },
        isLive() { return !!this.includeLiveToken; },
        copyBundle() {
          var id = this.includeLiveToken ? "eso-out-bundle-live" : "eso-out-bundle-redacted";
          copyElementText(id, this.includeLiveToken, this);
        },
        downloadBundle() {
          var id = this.includeLiveToken ? "eso-out-bundle-live" : "eso-out-bundle-redacted";
          var suffix = this.includeLiveToken ? "-eso-bundle-LIVE.yaml" : "-eso-bundle.yaml";
          downloadElementText(id, this.storeSlug + suffix);
        },
        copyStore() {
          var id = this.includeLiveToken ? "eso-out-store-live" : "eso-out-store-redacted";
          copyElementText(id, this.includeLiveToken, this);
        },
        downloadStore() {
          var id = this.includeLiveToken ? "eso-out-store-live" : "eso-out-store-redacted";
          var suffix = this.includeLiveToken ? "-secretstore-LIVE.yaml" : "-secretstore.yaml";
          downloadElementText(id, this.storeSlug + suffix);
        },
        copyExternalSecret() {
          copyElementText("eso-out-externalsecret", false, this);
        },
        downloadExternalSecret() {
          downloadElementText("eso-out-externalsecret", this.esSlug + "-externalsecret.yaml");
        },
        copyKubectlSecret() {
          var id = this.includeLiveToken ? "eso-out-kubectl-secret-live" : "eso-out-kubectl-secret-redacted";
          copyElementText(id, this.includeLiveToken, this);
        },
        copyKubectlApply() {
          copyElementText("eso-out-kubectl-apply", false, this);
        },
        copyCurl() {
          var id = this.includeLiveToken ? "eso-out-curl-live" : "eso-out-curl-redacted";
          copyElementText(id, this.includeLiveToken, this);
        },
        isBundleCopied() { return this.copiedId === "eso-out-bundle-live" || this.copiedId === "eso-out-bundle-redacted"; },
        isBundleNotCopied() { return !this.isBundleCopied(); },
        isStoreCopied() { return this.copiedId === "eso-out-store-live" || this.copiedId === "eso-out-store-redacted"; },
        isStoreNotCopied() { return !this.isStoreCopied(); },
        isEsCopied() { return this.copiedId === "eso-out-externalsecret"; },
        isEsNotCopied() { return !this.isEsCopied(); },
        isKubectlSecretCopied() { return this.copiedId === "eso-out-kubectl-secret-live" || this.copiedId === "eso-out-kubectl-secret-redacted"; },
        isKubectlSecretNotCopied() { return !this.isKubectlSecretCopied(); },
        isKubectlApplyCopied() { return this.copiedId === "eso-out-kubectl-apply"; },
        isKubectlApplyNotCopied() { return !this.isKubectlApplyCopied(); },
        isCurlCopied() { return this.copiedId === "eso-out-curl-live" || this.copiedId === "eso-out-curl-redacted"; },
        isCurlNotCopied() { return !this.isCurlCopied(); }
      };
    });

    // CSP-safe Live ESO RLS Access Tester
    Alpine.data("esoAccessTester", function () {
      return {
        mode: "path",
        maId: "",
        init() {
          this.maId = this.$el.getAttribute("data-init-ma-id") || "";
          var self = this;
          this._onTestMa = function (evt) {
            var d = (evt && evt.detail) || {};
            if (d.maId) {
              self.maId = d.maId;
              var el = document.getElementById("eso-access-tester-card");
              if (el && typeof el.scrollIntoView === "function") {
                el.scrollIntoView({ behavior: "smooth", block: "start" });
              }
            }
          };
          window.addEventListener("corvus:eso-test-ma", this._onTestMa);
        },
        destroy() {
          if (this._onTestMa) window.removeEventListener("corvus:eso-test-ma", this._onTestMa);
        },
        setPathMode() { this.mode = "path"; },
        setPrefixMode() { this.mode = "prefix"; },
        isPathMode() { return this.mode === "path"; },
        isPrefixMode() { return this.mode === "prefix"; },
        pathTabClass() { return this.mode === "path" ? "tab-active" : ""; },
        prefixTabClass() { return this.mode === "prefix" ? "tab-active" : ""; }
      };
    });
  });
})();
