/**
 * Corvus Web Console — View Mode Switcher, Detail Tab Switcher & Modal Dialog Opener
 */

import {
  bindDynamicHtmxForm,
  closeClosestDialog,
  consumePendingNavTab,
  enhanceYamlEditors,
  getPendingNavTab,
} from "./dom_utils.js";

function buildNewSecretYamlTemplate(parentPath) {
  const prefix = (parentPath || "").replace(/\/+$/, "");
  const fullPath = (prefix ? prefix : "") + "/my-secret";
  return [
    "apiVersion: corvus.io/v1alpha1",
    "kind: Secret",
    "metadata:",
    "  name: my-secret",
    "  path: " + fullPath,
    "  labels: {}",
    "spec:",
    "  secretType: text",
    "  expiresAt: null",
    "  data:",
    '    content: ""',
    '    notes: ""',
  ].join("\n");
}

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
    },
    showGui() {
      this.mode = "gui";
      if (window.history && window.history.replaceState && window.location.hash === "#yaml") {
        window.history.replaceState(null, "", window.location.pathname + window.location.search);
      }
    },
    showYaml() {
      this.mode = "yaml";
      if (window.history && window.history.replaceState) {
        window.history.replaceState(null, "", "#yaml");
      }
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

export function tabSwitcher() {
  return {
    active: "overview",
    init() {
      if (getPendingNavTab() !== null) {
        this.setTab(consumePendingNavTab(), false);
        return;
      }
      const h = window.location.hash;
      if (h === "#edit") {
        this.setTab("edit", false);
      } else if (h === "#yaml") {
        this.setTab("yaml", false);
      } else if (h === "#versions") {
        this.setTab("versions", false);
      } else if (h === "#permissions") {
        this.setTab("permissions", false);
      }
    },
    setTab(tabName, updateHash) {
      this.active = tabName;
      if (updateHash !== false && window.history && window.history.replaceState) {
        const nextUrl =
          tabName === "overview"
            ? window.location.pathname + window.location.search
            : "#" + tabName;
        window.history.replaceState(null, "", nextUrl);
      }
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

export function dialogOpener() {
  return {
    openById() {
      const parentMenu = this.$el.closest("details[data-action-menu]");
      if (parentMenu) parentMenu.removeAttribute("open");

      const id = this.$el.getAttribute("data-dialog-id");
      const dlg = id ? document.getElementById(id) : null;
      if (!dlg || typeof dlg.showModal !== "function") return;

      dlg.querySelectorAll('[data-form-feedback="1"], [data-yaml-feedback="1"]').forEach((fb) => {
        fb.innerHTML = "";
      });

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

      const parentId = this.$el.getAttribute("data-parent-id");
      if (parentId !== null) {
        const sel = dlg.querySelector("select[name='parent_id']");
        if (sel) sel.value = parentId;
      }

      if (id === "modal-global-new-secret-yaml") {
        const parentPath = this.$el.getAttribute("data-parent-path") || "";
        const yamlTa = dlg.querySelector("#new-secret-yaml-editor");
        if (yamlTa) {
          yamlTa.value = buildNewSecretYamlTemplate(parentPath);
        }
      }

      const groupName = this.$el.getAttribute("data-group-name");
      if (groupName !== null) {
        const subjInput = dlg.querySelector("input[name='subject_names']");
        if (subjInput) subjInput.value = groupName;
        const nameInput = dlg.querySelector("input[name='name']");
        if (nameInput && !nameInput.value && groupName) {
          nameInput.value = groupName.toLowerCase().replace(/[^a-z0-9-]+/g, "-") + "-binding";
        }
      }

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
          if (isDir) {
            recBox.classList.remove("hidden");
          } else {
            recBox.classList.add("hidden");
          }
        }
        if (recInput) {
          recInput.checked = isDir && hasChildren;
          recInput.required = isDir && hasChildren;
        }
      }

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
        const rotBtn = dlg.querySelector("[data-rotate-submit-btn]");
        if (rotBtn) rotBtn.textContent = isIssue ? "Issue token" : "Rotate token";
        const rotExpInput = dlg.querySelector("input[name='expires_days']");
        if (rotExpInput) rotExpInput.value = rotDays;
      }

      const restoreUrl = this.$el.getAttribute("data-restore-url");
      if (restoreUrl) {
        const resForm = dlg.querySelector("form:not(.modal-backdrop)");
        bindDynamicHtmxForm(resForm, restoreUrl);
        const srcVer = this.$el.getAttribute("data-restore-version") || "";
        const nextVer = this.$el.getAttribute("data-restore-next-version") || "";
        const srcEl = dlg.querySelector("[data-restore-src-label]");
        if (srcEl) srcEl.textContent = "v" + srcVer;
        const nextEl = dlg.querySelector("[data-restore-next-label]");
        if (nextEl) nextEl.textContent = "v" + nextVer;
        const noteInput = dlg.querySelector("input[name='change_note']");
        if (noteInput) {
          noteInput.value = "";
          noteInput.placeholder = "Restored from v" + srcVer;
        }
      }

      const editRoleRaw = this.$el.getAttribute("data-edit-role");
      if (editRoleRaw) {
        try {
          window.dispatchEvent(new CustomEvent("corvus:edit-role", { detail: JSON.parse(editRoleRaw) }));
        } catch (_) {}
      }

      const editBindingRaw = this.$el.getAttribute("data-edit-binding");
      if (editBindingRaw) {
        try {
          window.dispatchEvent(new CustomEvent("corvus:edit-binding", { detail: JSON.parse(editBindingRaw) }));
        } catch (_) {}
      }

      const editSecretTypeRaw = this.$el.getAttribute("data-edit-secret-type");
      if (editSecretTypeRaw) {
        try {
          window.dispatchEvent(
            new CustomEvent("corvus:edit-secret-type", { detail: JSON.parse(editSecretTypeRaw) })
          );
        } catch (_) {}
      }

      dlg.showModal();
      enhanceYamlEditors(dlg);
      if (
        id === "modal-global-new-secret-yaml" &&
        window.CorvusYamlEditor &&
        typeof window.CorvusYamlEditor.syncFromTextarea === "function"
      ) {
        window.CorvusYamlEditor.syncFromTextarea("#new-secret-yaml-editor");
      }
    },
    closeParent() {
      closeClosestDialog(this.$el);
    },
    closeDialog() {
      closeClosestDialog(this.$el);
    },
  };
}
