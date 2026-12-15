/**
 * Corvus Web Console — Vault Tree Shell, Tree Filter, Collapsible Branches & Table Filter
 */

import { loadCollapsedSet, saveCollapsedSet } from "./dom_utils.js";

export function vaultTreeShell() {
  return {
    mobileTreeOpen: true,
    init() {
      const hasSel = this.$el.getAttribute("data-has-selection") === "1";
      this.mobileTreeOpen = !hasSel;
      this._onNodeSelected = (evt) => {
        const hasId = Boolean(evt && evt.detail && evt.detail.id);
        if (window.innerWidth < 1024) {
          this.mobileTreeOpen = !hasId;
        }
      };
      window.addEventListener("corvus:tree-node-selected", this._onNodeSelected);
    },
    destroy() {
      if (this._onNodeSelected) {
        window.removeEventListener("corvus:tree-node-selected", this._onNodeSelected);
      }
    },
    toggleMobileTree() {
      this.mobileTreeOpen = !this.mobileTreeOpen;
    },
    isMobileTreeOpen() {
      return this.mobileTreeOpen;
    },
    isMobileTreeClosed() {
      return !this.mobileTreeOpen;
    },
    treeBodyClasses() {
      return this.mobileTreeOpen ? "flex" : "hidden lg:flex";
    },
  };
}

export function treeFilter() {
  return {
    query: "",
    applyFilter() {
      const root = this.$root || this.$el;
      const q = this.query.trim().toLowerCase();
      const items = Array.prototype.slice.call(root.querySelectorAll("li[data-tree-path]"));
      if (!q) {
        items.forEach((item) => {
          item.classList.remove("hidden");
        });
        return;
      }
      window.dispatchEvent(new CustomEvent("corvus:tree-expand-all"));
      const tokens = q.split(/\s+/).filter(Boolean);
      const keep = new Set();
      items.forEach((item) => {
        const p = (item.getAttribute("data-tree-path") || "").toLowerCase();
        const lbl = (item.getAttribute("data-tree-labels") || "").toLowerCase();
        const haystack = lbl ? p + " " + lbl : p;
        const matched = tokens.every((tok) => haystack.indexOf(tok) !== -1);
        if (matched) {
          keep.add(item);
          let parent = item.parentElement ? item.parentElement.closest("li[data-tree-path]") : null;
          while (parent) {
            keep.add(parent);
            parent = parent.parentElement ? parent.parentElement.closest("li[data-tree-path]") : null;
          }
        }
      });
      items.forEach((item) => {
        if (keep.has(item)) {
          item.classList.remove("hidden");
        } else {
          item.classList.add("hidden");
        }
      });
    },
    expandAll() {
      saveCollapsedSet(new Set());
      window.dispatchEvent(new CustomEvent("corvus:tree-expand-all"));
    },
    collapseAll() {
      const allPaths = new Set();
      document.querySelectorAll("[data-branch-path]").forEach((el) => {
        const p = el.getAttribute("data-branch-path");
        if (p) allPaths.add(p);
      });
      saveCollapsedSet(allPaths);
      window.dispatchEvent(new CustomEvent("corvus:tree-collapse-all"));
    },
  };
}

export function treeBranch() {
  return {
    open: true,
    branchPath: "",
    init() {
      this.branchPath = this.$el.getAttribute("data-branch-path") || "";
      if (this.branchPath) {
        const collapsed = loadCollapsedSet();
        this.open = !collapsed.has(this.branchPath);
      }
      this._onExpand = () => {
        this.open = true;
      };
      this._onCollapse = () => {
        this.open = false;
      };
      window.addEventListener("corvus:tree-expand-all", this._onExpand);
      window.addEventListener("corvus:tree-collapse-all", this._onCollapse);
    },
    destroy() {
      window.removeEventListener("corvus:tree-expand-all", this._onExpand);
      window.removeEventListener("corvus:tree-collapse-all", this._onCollapse);
    },
    toggle() {
      this.open = !this.open;
      if (this.branchPath) {
        const collapsed = loadCollapsedSet();
        if (this.open) {
          collapsed.delete(this.branchPath);
        } else {
          collapsed.add(this.branchPath);
        }
        saveCollapsedSet(collapsed);
      }
    },
    isClosed() {
      return !this.open;
    },
  };
}

export function tableFilter() {
  return {
    query: "",
    noMatches: false,
    init() {
      const initial = this.$el.getAttribute("data-initial-query") || "";
      if (initial) {
        this.query = initial;
      }
      this.$nextTick(() => {
        this.applyFilter();
      });
    },
    hasNoMatches() {
      return this.noMatches;
    },
    applyFilter() {
      const root = this.$root || this.$el;
      const q = this.query.trim().toLowerCase();
      const tokens = q ? q.split(/\s+/).filter(Boolean) : [];
      const rows = root.querySelectorAll("[data-filter-row]");
      let visible = 0;
      rows.forEach((row) => {
        const haystack = (row.getAttribute("data-filter-row") || "").toLowerCase();
        const matched = tokens.length === 0 || tokens.every((tok) => haystack.indexOf(tok) !== -1);
        if (matched) {
          row.classList.remove("hidden");
          visible += 1;
        } else {
          row.classList.add("hidden");
        }
      });
      this.noMatches = rows.length > 0 && visible === 0;
    },
  };
}
