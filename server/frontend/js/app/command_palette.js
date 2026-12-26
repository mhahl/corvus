/**
 * Corvus Web Console — Global Quick Search / Command Palette (Cmd+K / Ctrl+K)
 *
 * Queries `/api/search` (permission-scoped via PostgreSQL RLS), supports
 * keyboard arrow navigation, and cancels stale in-flight requests using
 * `AbortController` + a monotonic sequence ID so out-of-order responses never
 * overwrite newer results.
 */

import { createLogger } from "./debug.js";

const log = createLogger("palette");

/**
 * Flatten the structured `/api/search` JSON response into a unified list of
 * selectable palette items.
 *
 * @param {Record<string, Array<Record<string, any>>>} data
 * @returns {Array<{ key: string, title: string, subtitle: string, kind: string, url: string }>}
 */
function flattenSearchResults(data) {
  const flat = [];

  (data.secrets || []).forEach((s) => {
    flat.push({
      key: `sec-${s.id}`,
      title: s.path,
      subtitle: s.hint ? `${s.secret_type} · ${s.hint}` : s.secret_type,
      kind: "Secret",
      url: s.url,
    });
  });

  (data.directories || []).forEach((d) => {
    flat.push({
      key: `dir-${d.id}`,
      title: d.path,
      subtitle: "Directory",
      kind: "Directory",
      url: d.url,
    });
  });

  (data.machine_accounts || []).forEach((ma) => {
    flat.push({
      key: `ma-${ma.id}`,
      title: ma.name,
      subtitle:
        ma.description || (ma.enabled ? "MachineAccount (Active)" : "MachineAccount (Disabled)"),
      kind: "MachineAccount",
      url: ma.url,
    });
  });

  (data.secret_types || []).forEach((st) => {
    flat.push({
      key: `st-${st.id}`,
      title: st.display_name,
      subtitle: st.name,
      kind: "SecretType",
      url: st.url,
    });
  });

  (data.groups || []).forEach((g) => {
    flat.push({
      key: `grp-${g.name}`,
      title: g.name,
      subtitle: "OIDC Group",
      kind: "Group",
      url: g.url,
    });
  });

  (data.roles || []).forEach((r) => {
    flat.push({
      key: `role-${r.id}`,
      title: r.name,
      subtitle: r.description || r.scope,
      kind: r.scope === "cluster" ? "ClusterRole" : "Role",
      url: r.url,
    });
  });

  (data.pages || []).forEach((p, idx) => {
    flat.push({
      key: `page-${idx}-${p.title}`,
      title: p.title,
      subtitle: p.subtitle,
      kind: "Page",
      url: p.url,
    });
  });

  return flat;
}

/**
 * Alpine.js component backing `#modal-command-palette`.
 */
export function commandPalette() {
  return {
    query: "",
    items: [],
    selectedIndex: 0,
    loading: false,
    hasSearched: false,
    _debounceTimer: null,
    _abortController: null,
    _requestSeq: 0,
    init() {
      this._onOpen = (evt) => {
        const initialQuery =
          evt && evt.detail && typeof evt.detail.query === "string" ? evt.detail.query : null;
        this.open(initialQuery);
      };
      window.addEventListener("corvus:open-command-palette", this._onOpen);
    },
    destroy() {
      window.removeEventListener("corvus:open-command-palette", this._onOpen);
      this._cancelPending();
    },
    _cancelPending() {
      if (this._debounceTimer) {
        clearTimeout(this._debounceTimer);
        this._debounceTimer = null;
      }
      if (this._abortController) {
        this._abortController.abort();
        this._abortController = null;
      }
    },
    open(initialQuery) {
      const dlg = this.$root || this.$el;
      if (typeof dlg.showModal === "function" && !dlg.open) {
        dlg.showModal();
      }
      log.debug("Opened command palette", { hasInitialQuery: typeof initialQuery === "string" });
      if (typeof initialQuery === "string") {
        this.query = initialQuery;
        this.fetchResults(this.query.trim());
      } else if (this.items.length === 0) {
        this.fetchResults(this.query.trim());
      }
      this.$nextTick(() => {
        if (this.$refs.input) {
          this.$refs.input.focus();
          if (typeof initialQuery === "string") {
            const len = this.$refs.input.value.length;
            this.$refs.input.setSelectionRange(len, len);
          } else {
            this.$refs.input.select();
          }
        }
      });
    },
    close() {
      this._cancelPending();
      const dlg = this.$root || this.$el;
      if (typeof dlg.close === "function" && dlg.open) {
        dlg.close();
        log.debug("Closed command palette");
      }
    },
    isLoading() {
      return this.loading;
    },
    showEmptyHint() {
      return !this.loading && !this.query.trim() && this.items.length === 0;
    },
    showNoResults() {
      return (
        !this.loading &&
        this.hasSearched &&
        this.query.trim().length > 0 &&
        this.items.length === 0
      );
    },
    refreshActiveClasses() {
      const sel = this.selectedIndex;
      this.items.forEach((item, idx) => {
        item.idx = idx;
        item.activeClass = idx === sel ? "bg-base-200 text-primary" : "";
      });
      this.$nextTick(() => {
        const root = this.$root || this.$el;
        const activeEl = root ? root.querySelector(`[data-palette-idx="${sel}"]`) : null;
        if (activeEl && typeof activeEl.scrollIntoView === "function") {
          activeEl.scrollIntoView({ block: "nearest" });
        }
      });
    },
    fetchResults(q) {
      if (this._abortController) {
        this._abortController.abort();
      }
      const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
      this._abortController = controller;
      const seq = ++this._requestSeq;
      const startedAt = performance.now();

      this.loading = true;
      log.debug("Fetching search results", { seq, queryLength: q.length });

      fetch(`/api/search?q=${encodeURIComponent(q)}`, {
        headers: { Accept: "application/json" },
        signal: controller ? controller.signal : undefined,
      })
        .then((resp) => {
          if (!resp.ok) {
            log.warn("Search request returned non-OK status", { seq, status: resp.status });
            return null;
          }
          return resp.json();
        })
        .then((data) => {
          if (seq !== this._requestSeq) {
            log.debug("Discarded stale search response", { seq, latestSeq: this._requestSeq });
            return;
          }
          this.loading = false;
          this.hasSearched = true;
          if (!data) {
            this.items = [];
            return;
          }
          const flat = flattenSearchResults(data);
          this.items = flat;
          this.selectedIndex = 0;
          this.refreshActiveClasses();
          log.debug("Search results rendered", {
            seq,
            count: flat.length,
            elapsedMs: Math.round(performance.now() - startedAt),
          });
        })
        .catch((err) => {
          if (err && err.name === "AbortError") {
            log.debug("Aborted superseded search request", { seq });
            return;
          }
          if (seq === this._requestSeq) {
            this.loading = false;
            log.warn("Search fetch failed", {
              seq,
              reason: err && err.message ? err.message : "unknown",
            });
          }
        });
    },
    onInput() {
      clearTimeout(this._debounceTimer);
      const q = this.query.trim();
      this._debounceTimer = setTimeout(
        () => {
          this.fetchResults(q);
        },
        q ? 140 : 40
      );
    },
    selectHover() {
      const idx = parseInt(this.$el.getAttribute("data-palette-idx") || "0", 10);
      if (Number.isFinite(idx)) {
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
          const url = this.items[this.selectedIndex].url;
          this.close();
          window.location.href = url;
        }
      }
    },
  };
}
