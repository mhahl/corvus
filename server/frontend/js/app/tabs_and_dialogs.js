/**
 * Corvus Web Console — View Mode Switcher, Detail Tab Switcher & Modal/Drawer Opener
 *
 * Coordinates:
 *   - `viewMode`: GUI vs YAML segmented mode on Groups, Machine Accounts, and Secret Types
 *   - `tabSwitcher`: Detail pane tabs on Directories and Secrets with URL hash persistence
 *   - `dialogOpener`: Shared modal hydration (delete, confirm, rotate, restore, edit)
 *     and non-blocking inspection drawer rendering without any `innerHTML` sinks
 */

import { createLogger, sanitizeUrlPath } from "./debug.js";
import {
  bindDynamicHtmxForm,
  closeClosestDialog,
  consumePendingNavTab,
  enhanceYamlEditors,
  getPendingNavTab,
} from "./dom_utils.js";

const log = createLogger("dialogs");

/**
 * Generate a starter `kind: Secret` manifest template anchored to `parentPath`.
 *
 * @param {string} parentPath
 * @returns {string}
 */
function buildNewSecretYamlTemplate(parentPath) {
  const prefix = (parentPath || "").replace(/\/+$/, "");
  const fullPath = `${prefix || ""}/my-secret`;
  return [
    "apiVersion: corvus.io/v1alpha1",
    "kind: Secret",
    "metadata:",
    "  name: my-secret",
    `  path: ${fullPath}`,
    "  labels: {}",
    "spec:",
    "  secretType: text",
    "  expiresAt: null",
    "  data:",
    '    content: ""',
    '    notes: ""',
  ].join("\n");
}

/**
 * Build an accessible DaisyUI loading skeleton DOM tree without using `innerHTML`.
 *
 * @returns {HTMLDivElement}
 */
function buildLoadingSkeleton() {
  const wrap = document.createElement("div");
  wrap.className = "space-y-3";
  wrap.setAttribute("aria-busy", "true");
  wrap.setAttribute("aria-label", "Loading details");

  const widths = ["h-5 w-48", "h-10 w-full", "h-10 w-full", "h-10 w-full"];
  widths.forEach((cls) => {
    const bar = document.createElement("div");
    bar.className = `skeleton ${cls}`;
    wrap.appendChild(bar);
  });
  return wrap;
}

/**
 * Build a read-only YAML inspector panel inside `#inspect-drawer-body` using
 * safe DOM APIs (zero `innerHTML`) and clipboard/download buttons.
 *
 * @param {string} title
 * @param {string} yamlText
 * @param {string} filename
 * @returns {HTMLDivElement}
 */
function buildReadOnlyYamlDrawerContent(title, yamlText, filename) {
  const wrap = document.createElement("div");
  wrap.className = "space-y-3";

  const bar = document.createElement("div");
  bar.className = "flex flex-wrap items-center justify-between gap-2";

  const ver = document.createElement("span");
  ver.className = "badge badge-ghost badge-sm font-mono";
  ver.textContent = "corvus.io/v1alpha1";

  const btns = document.createElement("div");
  btns.className = "flex items-center gap-1.5";

  const copyBtn = document.createElement("button");
  copyBtn.type = "button";
  copyBtn.className = "btn btn-sm";
  copyBtn.textContent = "Copy YAML";
  copyBtn.addEventListener("click", () => {
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
      log.warn("Clipboard API unavailable in read-only YAML drawer");
      return;
    }
    navigator.clipboard
      .writeText(yamlText)
      .then(() => {
        copyBtn.textContent = "Copied";
        log.debug("Copied read-only YAML from drawer", { filename });
        setTimeout(() => {
          copyBtn.textContent = "Copy YAML";
        }, 1800);
      })
      .catch((err) => {
        log.warn("Drawer clipboard write rejected", {
          filename,
          reason: err && err.message ? err.message : "unknown",
        });
      });
  });

  const dlBtn = document.createElement("button");
  dlBtn.type = "button";
  dlBtn.className = "btn btn-sm";
  dlBtn.textContent = "Download .yaml";
  dlBtn.addEventListener("click", () => {
    const blob = new Blob([yamlText], { type: "application/yaml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    log.debug("Downloaded read-only YAML from drawer", { filename });
  });

  btns.appendChild(copyBtn);
  btns.appendChild(dlBtn);
  bar.appendChild(ver);
  bar.appendChild(btns);

  const ta = document.createElement("textarea");
  ta.id = "drawer-ro-yaml-editor";
  ta.setAttribute("aria-label", title);
  ta.setAttribute("data-yaml-editor", "");
  ta.setAttribute("data-yaml-height", "tall");
  ta.readOnly = true;
  ta.rows = 24;
  ta.spellcheck = false;
  ta.className = "textarea w-full min-h-[24rem] font-mono text-xs leading-5";
  ta.value = yamlText;

  wrap.appendChild(bar);
  wrap.appendChild(ta);
  return wrap;
}

/**
 * GUI vs YAML view switcher shared across Groups, Machine Accounts, and Secret Types.
 */
export function viewMode() {
  return {
    mode: "gui",
    init() {
      const initial = this.$el.getAttribute("data-initial-mode");
      if (initial === "yaml" || window.location.hash === "#yaml") {
        this.mode = "yaml";
        this.$nextTick(() => {
          enhanceYamlEditors(document);
        });
      }
      log.debug("Initialized viewMode", { mode: this.mode });
    },
    showGui() {
      this.mode = "gui";
      if (window.history && window.history.replaceState && window.location.hash === "#yaml") {
        window.history.replaceState(null, "", window.location.pathname + window.location.search);
      }
      log.debug("Switched viewMode", { mode: "gui" });
    },
    showYaml() {
      this.mode = "yaml";
      if (window.history && window.history.replaceState) {
        window.history.replaceState(null, "", "#yaml");
      }
      log.debug("Switched viewMode", { mode: "yaml" });
      this.$nextTick(() => {
        enhanceYamlEditors(document);
      });
    },
    isGui() {
      return this.mode === "gui";
    },
    isYaml() {
      return this.mode === "yaml";
    },
    guiSelected() {
      return this.mode === "gui" ? "true" : "false";
    },
    yamlSelected() {
      return this.mode === "yaml" ? "true" : "false";
    },
    guiTabClass() {
      return this.mode === "gui" ? "tab-active" : "";
    },
    yamlTabClass() {
      return this.mode === "yaml" ? "tab-active" : "";
    },
  };
}

/**
 * Tab controller for Directory (`overview` | `permissions` | `yaml`) and
 * Secret (`overview` | `edit` | `versions` | `yaml`) detail views.
 */
export function tabSwitcher() {
  const VALID_HASH_TABS = new Set(["edit", "yaml", "versions", "permissions"]);

  return {
    active: "overview",
    init() {
      if (getPendingNavTab() !== null) {
        this.setTab(consumePendingNavTab(), false);
        return;
      }
      const hashTab = window.location.hash ? window.location.hash.slice(1) : "";
      if (VALID_HASH_TABS.has(hashTab)) {
        this.setTab(hashTab, false);
      }
      log.debug("Initialized detail tabSwitcher", { active: this.active });
    },
    setTab(tabName, updateHash) {
      this.active = tabName;
      if (updateHash !== false && window.history && window.history.replaceState) {
        const nextUrl =
          tabName === "overview"
            ? window.location.pathname + window.location.search
            : `#${tabName}`;
        window.history.replaceState(null, "", nextUrl);
      }
      log.debug("Switched detail tab", { active: tabName });
      if (tabName === "yaml") {
        this.$nextTick(() => {
          enhanceYamlEditors(document);
        });
      }
    },
    showOverview() {
      this.setTab("overview", true);
    },
    showEdit() {
      this.setTab("edit", true);
    },
    showPermissions() {
      this.setTab("permissions", true);
    },
    showYaml() {
      this.setTab("yaml", true);
    },
    showVersions() {
      this.setTab("versions", true);
    },
    isOverview() {
      return this.active === "overview";
    },
    isEdit() {
      return this.active === "edit";
    },
    isPermissions() {
      return this.active === "permissions";
    },
    isYaml() {
      return this.active === "yaml";
    },
    isVersions() {
      return this.active === "versions";
    },
    overviewSelected() {
      return this.active === "overview" ? "true" : "false";
    },
    editSelected() {
      return this.active === "edit" ? "true" : "false";
    },
    permissionsSelected() {
      return this.active === "permissions" ? "true" : "false";
    },
    yamlSelected() {
      return this.active === "yaml" ? "true" : "false";
    },
    versionsSelected() {
      return this.active === "versions" ? "true" : "false";
    },
    overviewTabClass() {
      return this.active === "overview" ? "tab-active" : "";
    },
    editTabClass() {
      return this.active === "edit" ? "tab-active" : "";
    },
    permissionsTabClass() {
      return this.active === "permissions" ? "tab-active" : "";
    },
    yamlTabClass() {
      return this.active === "yaml" ? "tab-active" : "";
    },
    versionsTabClass() {
      return this.active === "versions" ? "tab-active" : "";
    },
  };
}

/**
 * Dispatch a JSON-encoded `data-edit-*` payload as a window custom event so the
 * target edit modal component can hydrate its form state cleanly.
 *
 * @param {Element} triggerEl
 * @param {string} attrName
 * @param {string} eventName
 */
function dispatchJsonEditEvent(triggerEl, attrName, eventName) {
  const raw = triggerEl.getAttribute(attrName);
  if (!raw) return;
  try {
    window.dispatchEvent(new CustomEvent(eventName, { detail: JSON.parse(raw) }));
  } catch (err) {
    log.warn(`Failed to parse ${attrName} JSON payload`, {
      eventName,
      reason: err && err.message ? err.message : "unknown",
    });
  }
}

/**
 * Stateless dialog & inspection drawer opener bound to action triggers and
 * modal close buttons across the console.
 */
export function dialogOpener() {
  return {
    openById() {
      const parentMenu = this.$el.closest("details[data-action-menu]");
      if (parentMenu) parentMenu.removeAttribute("open");

      const id = this.$el.getAttribute("data-dialog-id");
      const dlg = id ? document.getElementById(id) : null;
      if (!dlg || typeof dlg.showModal !== "function") {
        log.warn("Target dialog not found or does not support showModal()", { dialogId: id });
        return;
      }

      // Clear any stale inline validation feedback from prior attempts.
      dlg.querySelectorAll('[data-form-feedback="1"], [data-yaml-feedback="1"]').forEach((fb) => {
        fb.replaceChildren();
      });

      // 1. Shared confirmation modal (#modal-confirm-action)
      const confirmUrl = this.$el.getAttribute("data-confirm-url");
      if (confirmUrl) {
        const confirmForm = dlg.querySelector("form:not(.modal-backdrop)");
        if (confirmForm) {
          confirmForm.setAttribute("action", confirmUrl);
          const rn = confirmForm.querySelector("input[name='redirect_node_id']");
          if (rn) rn.value = this.$el.getAttribute("data-confirm-redirect-node") || "";
          const rt = confirmForm.querySelector("input[name='redirect_to']");
          if (rt) rt.value = this.$el.getAttribute("data-confirm-redirect-to") || "";
        }
        const titleEl = dlg.querySelector("[data-confirm-title-label]");
        const titleText = this.$el.getAttribute("data-confirm-title") || "Confirm action";
        const style = this.$el.getAttribute("data-confirm-style") || "error";
        if (titleEl) {
          titleEl.textContent = titleText;
          titleEl.classList.toggle("text-error", style === "error");
        }
        const msgEl = dlg.querySelector("[data-confirm-message-label]");
        if (msgEl) msgEl.textContent = this.$el.getAttribute("data-confirm-message") || "";
        const submitBtn = dlg.querySelector("[data-confirm-submit-btn]");
        if (submitBtn) {
          submitBtn.textContent = this.$el.getAttribute("data-confirm-label") || "Confirm";
          submitBtn.classList.remove("btn-error", "btn-primary");
          submitBtn.classList.add(style === "primary" ? "btn-primary" : "btn-error");
        }
      }

      // 2. Pre-select parent directory for Create Directory / Create Secret modals
      const parentId = this.$el.getAttribute("data-parent-id");
      if (parentId !== null) {
        const sel = dlg.querySelector("select[name='parent_id']");
        if (sel) sel.value = parentId;
      }

      // 3. Seed Secret YAML starter template anchored to active directory path
      if (id === "modal-global-new-secret-yaml") {
        const parentPath = this.$el.getAttribute("data-parent-path") || "";
        const yamlTa = dlg.querySelector("#new-secret-yaml-editor");
        if (yamlTa) {
          yamlTa.value = buildNewSecretYamlTemplate(parentPath);
        }
      }

      // 4. Pre-fill group name for Group RoleBinding modal
      const groupName = this.$el.getAttribute("data-group-name");
      if (groupName !== null) {
        const subjInput = dlg.querySelector("input[name='subject_names']");
        if (subjInput) subjInput.value = groupName;
        const nameInput = dlg.querySelector("input[name='name']");
        if (nameInput && !nameInput.value && groupName) {
          nameInput.value = `${groupName.toLowerCase().replace(/[^a-z0-9-]+/g, "-")}-binding`;
        }
      }

      // 5. Dynamic soft-delete modal (#modal-global-delete)
      const deleteUrl = this.$el.getAttribute("data-delete-url");
      if (deleteUrl) {
        const delForm = dlg.querySelector("form:not(.modal-backdrop)");
        bindDynamicHtmxForm(delForm, deleteUrl);
        const pathEl = dlg.querySelector("[data-delete-path-label]");
        if (pathEl) pathEl.textContent = this.$el.getAttribute("data-delete-path") || "";
        const recBox = dlg.querySelector("[data-delete-recursive-wrap]");
        const recInput = dlg.querySelector("input[name='recursive']");
        const isDir = this.$el.getAttribute("data-delete-is-dir") === "true";
        const hasChildren = this.$el.getAttribute("data-delete-has-children") === "true";
        if (recBox) {
          recBox.classList.toggle("hidden", !isDir);
        }
        if (recInput) {
          recInput.checked = isDir && hasChildren;
          recInput.required = isDir && hasChildren;
        }
      }

      // 6. Dynamic MachineAccount token rotate/issue modal (#modal-rotate-ma)
      const rotateUrl = this.$el.getAttribute("data-rotate-url");
      if (rotateUrl) {
        const rotForm = dlg.querySelector("form:not(.modal-backdrop)");
        bindDynamicHtmxForm(rotForm, rotateUrl);
        const maName = this.$el.getAttribute("data-rotate-name") || "";
        const isIssue = this.$el.getAttribute("data-rotate-is-issue") === "true";
        const rotDays = this.$el.getAttribute("data-rotate-expires-days") || "";
        const rotTitle = dlg.querySelector("[data-rotate-title-label]");
        if (rotTitle) rotTitle.textContent = isIssue ? "Issue machine token" : "Rotate machine token";
        const rotNameEl = dlg.querySelector("[data-rotate-name-label]");
        if (rotNameEl) rotNameEl.textContent = maName;
        const rotLabel =
          dlg.querySelector("[data-rotate-submit-label]") ||
          dlg.querySelector("[data-rotate-submit-btn]");
        if (rotLabel) rotLabel.textContent = isIssue ? "Issue token" : "Rotate token";
        const rotExpInput = dlg.querySelector("input[name='expires_days']");
        if (rotExpInput) rotExpInput.value = rotDays;
      }

      // 7. Dynamic secret version restore modal (#modal-restore-version)
      const restoreUrl = this.$el.getAttribute("data-restore-url");
      if (restoreUrl) {
        const resForm = dlg.querySelector("form:not(.modal-backdrop)");
        bindDynamicHtmxForm(resForm, restoreUrl);
        const srcVer = this.$el.getAttribute("data-restore-version") || "";
        const nextVer = this.$el.getAttribute("data-restore-next-version") || "";
        const srcEl = dlg.querySelector("[data-restore-src-label]");
        if (srcEl) srcEl.textContent = `v${srcVer}`;
        const nextEl = dlg.querySelector("[data-restore-next-label]");
        if (nextEl) nextEl.textContent = `v${nextVer}`;
        const noteInput = dlg.querySelector("input[name='change_note']");
        if (noteInput) {
          noteInput.value = "";
          noteInput.placeholder = `Restored from v${srcVer}`;
        }
      }

      // 8. Structured edit modal payloads (Roles, RoleBindings, SecretTypes)
      dispatchJsonEditEvent(this.$el, "data-edit-role", "corvus:edit-role");
      dispatchJsonEditEvent(this.$el, "data-edit-binding", "corvus:edit-binding");
      dispatchJsonEditEvent(this.$el, "data-edit-secret-type", "corvus:edit-secret-type");

      dlg.showModal();
      log.debug("Opened modal dialog", {
        dialogId: id,
        actionUrl: sanitizeUrlPath(confirmUrl || deleteUrl || rotateUrl || restoreUrl || ""),
      });

      enhanceYamlEditors(dlg);
      if (
        id === "modal-global-new-secret-yaml" &&
        window.CorvusYamlEditor &&
        typeof window.CorvusYamlEditor.syncFromTextarea === "function"
      ) {
        window.CorvusYamlEditor.syncFromTextarea("#new-secret-yaml-editor");
      }
    },
    openInspectDrawer() {
      const title = this.$el.getAttribute("data-drawer-title") || "Inspector";
      const badge = this.$el.getAttribute("data-drawer-badge") || "";
      const titleEl = document.querySelector("[data-inspect-drawer-title]");
      if (titleEl) titleEl.textContent = title;
      const badgeEl = document.querySelector("[data-inspect-drawer-badge]");
      if (badgeEl) {
        badgeEl.textContent = badge;
        badgeEl.classList.toggle("hidden", !badge);
      }

      const bodyEl = document.getElementById("inspect-drawer-body");
      const toggle = document.getElementById("global-inspect-drawer");
      const yamlSrcId = this.$el.getAttribute("data-drawer-yaml-src");

      if (yamlSrcId && bodyEl) {
        const srcEl = document.getElementById(yamlSrcId);
        const yamlText = srcEl ? srcEl.textContent : "";
        const filename = this.$el.getAttribute("data-drawer-filename") || "corvus-resource.yaml";
        if (window.CorvusYamlEditor && typeof window.CorvusYamlEditor.destroyAll === "function") {
          window.CorvusYamlEditor.destroyAll(bodyEl);
        }
        bodyEl.replaceChildren(buildReadOnlyYamlDrawerContent(title, yamlText, filename));
        if (toggle) toggle.checked = true;
        enhanceYamlEditors(bodyEl);
        log.debug("Opened read-only YAML inspect drawer", { title, yamlSrcId, filename });
        return;
      }

      if (bodyEl) {
        if (window.CorvusYamlEditor && typeof window.CorvusYamlEditor.destroyAll === "function") {
          window.CorvusYamlEditor.destroyAll(bodyEl);
        }
        bodyEl.replaceChildren(buildLoadingSkeleton());
      }
      if (toggle) toggle.checked = true;
      log.debug("Opened async HTMX inspect drawer", { title });
    },
    closeParent() {
      closeClosestDialog(this.$el);
    },
    closeDialog() {
      closeClosestDialog(this.$el);
    },
  };
}
