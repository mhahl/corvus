/**
 * Corvus Web Console — Vault Tree Shell, Tree Filter, Collapsible Branches & Table Filter
 *
 * Manages client-side vault navigation state, session-persisted directory
 * expand/collapse state, instant path/label filtering, and reusable table
 * filtering across Secrets, RBAC, Machine Accounts, Groups, Trash, and Expiring.
 */

import { createLogger } from "./debug.js";
import { loadCollapsedSet, saveCollapsedSet } from "./dom_utils.js";

const log = createLogger("tree");

const DESKTOP_BREAKPOINT_PX = 1024;

/**
 * Controls the responsive mobile collapse wrapper around `#vault-tree-pane`.
 * Automatically collapses the tree on mobile after selecting a node.
 */
export function vaultTreeShell() {
  return {
    mobileTreeOpen: true,
    init() {
      const hasSel = this.$el.getAttribute("data-has-selection") === "1";
      this.mobileTreeOpen = !hasSel;
      this._onNodeSelected = (evt) => {
        const hasId = Boolean(evt && evt.detail && evt.detail.id);
        if (window.innerWidth < DESKTOP_BREAKPOINT_PX) {
          this.mobileTreeOpen = !hasId;
          log.debug("Updated mobile tree visibility after node selection", {
            mobileTreeOpen: this.mobileTreeOpen,
          });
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
      log.debug("Toggled mobile vault tree", { mobileTreeOpen: this.mobileTreeOpen });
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

/**
 * Instant multi-token filter and Expand All / Collapse All controls for `#tree-sidebar`.
 * Keeps ancestor directories visible whenever any nested descendant matches.
 */
export function treeFilter() {
  return {
    query: "",
    applyFilter() {
      const root = this.$root || this.$el;
      const q = this.query.trim().toLowerCase();
      const items = Array.from(root.querySelectorAll("li[data-tree-path]"));
      if (!q) {
        items.forEach((item) => {
          item.classList.remove("hidden");
        });
        log.debug("Cleared tree filter", { totalItems: items.length });
        return;
      }

      // Expand branches so matched descendants inside collapsed folders are revealed.
      window.dispatchEvent(new CustomEvent("corvus:tree-expand-all"));
      const tokens = q.split(/\s+/).filter(Boolean);
      const keep = new Set();

      items.forEach((item) => {
        const path = (item.getAttribute("data-tree-path") || "").toLowerCase();
        const labels = (item.getAttribute("data-tree-labels") || "").toLowerCase();
        const haystack = labels ? `${path} ${labels}` : path;
        const matched = tokens.every((tok) => haystack.includes(tok));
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
        item.classList.toggle("hidden", !keep.has(item));
      });
      log.debug("Applied tree filter", {
        tokenCount: tokens.length,
        matchedItems: keep.size,
        totalItems: items.length,
      });
    },
    expandAll() {
      saveCollapsedSet(new Set());
      log.debug("Expanding all vault tree branches");
      window.dispatchEvent(new CustomEvent("corvus:tree-expand-all"));
    },
    collapseAll() {
      const allPaths = new Set();
      document.querySelectorAll("[data-branch-path]").forEach((el) => {
        const p = el.getAttribute("data-branch-path");
        if (p) allPaths.add(p);
      });
      saveCollapsedSet(allPaths);
      log.debug("Collapsing all vault tree branches", { branchCount: allPaths.size });
      window.dispatchEvent(new CustomEvent("corvus:tree-collapse-all"));
    },
  };
}

/**
 * Individual collapsible directory node in `#tree-sidebar`, persisted per browser
 * session via `sessionStorage` and synchronized with Expand/Collapse All events.
 */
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
      log.debug("Toggled tree branch", { path: this.branchPath, open: this.open });
    },
    isClosed() {
      return !this.open;
    },
  };
}

/**
 * Reusable client-side multi-token filter for tables and card grids marked with
 * `[data-filter-row]`. Supports optional pre-seeding via `data-initial-query`.
 */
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
        const matched = tokens.length === 0 || tokens.every((tok) => haystack.includes(tok));
        row.classList.toggle("hidden", !matched);
        if (matched) visible += 1;
      });

      this.noMatches = rows.length > 0 && visible === 0;
      if (tokens.length > 0) {
        log.debug("Applied table filter", {
          tokenCount: tokens.length,
          visibleRows: visible,
          totalRows: rows.length,
        });
      }
    },
  };
}
