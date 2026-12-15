/**
 * Corvus Web Console — Multi-Rule RBAC Builder, RoleBinding Editor & Custom SecretType Builder
 */

import { bindDynamicHtmxForm } from "./dom_utils.js";

export function roleRulesBuilder() {
  const ALL_RES = [
    "directories",
    "secrets",
    "secretTypes",
    "roles",
    "roleBindings",
    "machineAccounts",
    "auditLogs",
  ];
  const ALL_VERBS = [
    "get",
    "list",
    "create",
    "update",
    "delete",
    "restore",
    "purge",
    "read_secret_value",
    "bind",
    "escalate",
    "view_audit",
  ];
  let seq = 1;

  function makeRule(resList, verbList) {
    const resMap = {};
    const verbMap = {};
    const hasWildcardRes = resList.indexOf("*") !== -1;
    const hasWildcardVerb = verbList.indexOf("*") !== -1;
    ALL_RES.forEach((r) => {
      resMap[r] = hasWildcardRes || resList.indexOf(r) !== -1;
    });
    ALL_VERBS.forEach((v) => {
      verbMap[v] = hasWildcardVerb || verbList.indexOf(v) !== -1;
    });
    return { _key: "rule_" + seq++, title: "", resMap, verbMap };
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
        this._onEdit = (evt) => {
          const d = evt.detail || {};
          this.roleName = d.name || "";
          this.roleScope = d.scope || "directory";
          this.roleDescription = d.description || "";
          this.updateUrl = d.update_url || "#";
          const incoming =
            Array.isArray(d.rules) && d.rules.length ? d.rules : [{ resources: [], verbs: [] }];
          this.rules = incoming.map((r) => makeRule(r.resources || [], r.verbs || []));
          this.sync();
          this.$nextTick(() => {
            const form = (this.$root || this.$el).querySelector("form:not(.modal-backdrop)");
            if (form && this.updateUrl && this.updateUrl !== "#") {
              bindDynamicHtmxForm(form, this.updateUrl);
            }
          });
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
      const key = this.$el.getAttribute("data-rule-key");
      this.rules = this.rules.filter((r) => r._key !== key);
      this.sync();
    },
    sync() {
      const out = [];
      this.rules.forEach((r, idx) => {
        r.title = "Rule #" + (idx + 1);
        const res = ALL_RES.filter((k) => !!r.resMap[k]);
        const verbs = ALL_VERBS.filter((k) => !!r.verbMap[k]);
        out.push({ apiGroups: ["corvus.io"], resources: res, verbs });
      });
      this.serialized = JSON.stringify(out);
    },
  };
}

export function bindingEditor() {
  let seq = 1;
  return {
    bindingName: "",
    roleName: "",
    scopeNodeId: "",
    updateUrl: "#",
    subjects: [],
    serialized: "[]",
    init() {
      this._onEdit = (evt) => {
        const d = evt.detail || {};
        this.bindingName = d.name || "";
        this.roleName = d.role_name || "";
        this.scopeNodeId = d.scope_node_id || "";
        this.updateUrl = d.update_url || "#";
        const incoming =
          Array.isArray(d.subjects) && d.subjects.length
            ? d.subjects
            : [{ kind: "Group", name: "" }];
        this.subjects = incoming.map((s) => ({
          _key: "subj_" + seq++,
          kind: s.kind || "Group",
          name: s.name || "",
        }));
        this.sync();
        this.$nextTick(() => {
          const form = (this.$root || this.$el).querySelector("form:not(.modal-backdrop)");
          if (form && this.updateUrl && this.updateUrl !== "#") {
            bindDynamicHtmxForm(form, this.updateUrl);
          }
        });
      };
      window.addEventListener("corvus:edit-binding", this._onEdit);
    },
    destroy() {
      if (this._onEdit) window.removeEventListener("corvus:edit-binding", this._onEdit);
    },
    addSubject() {
      this.subjects.push({ _key: "subj_" + seq++, kind: "Group", name: "" });
      this.sync();
    },
    removeSubject() {
      if (this.subjects.length <= 1) return;
      const key = this.$el.getAttribute("data-subj-key");
      this.subjects = this.subjects.filter((s) => s._key !== key);
      this.sync();
    },
    sync() {
      const out = this.subjects.map((s) => ({ kind: s.kind, name: s.name }));
      this.serialized = JSON.stringify(out);
    },
  };
}

export function secretTypeBuilder() {
  let seq = 1;
  function makeField(f) {
    return {
      _key: "stf_" + seq++,
      id: f.id || "",
      label: f.label || "",
      type: f.type || "string",
      secret: !!f.secret,
      multiline: !!f.multiline,
      required: !!f.required,
      choices_csv: f.choices_csv || "",
      help_text: f.help_text || "",
    };
  }
  return {
    typeName: "",
    displayName: "",
    description: "",
    updateUrl: "#",
    fields: [
      makeField({
        id: "api_key",
        label: "API key",
        type: "string",
        secret: true,
        multiline: false,
        required: true,
        choices_csv: "",
        help_text: "",
      }),
    ],
    serialized: "",
    init() {
      this.sync();
      if (this.$el.getAttribute("data-builder-mode") === "edit") {
        this._onEdit = (evt) => {
          const d = evt.detail || {};
          this.typeName = d.name || "";
          this.displayName = d.display_name || "";
          this.description = d.description || "";
          this.updateUrl = d.update_url || "#";
          const incoming =
            Array.isArray(d.fields) && d.fields.length
              ? d.fields
              : [{ id: "value", label: "Value", type: "string", secret: true, required: true }];
          this.fields = incoming.map(makeField);
          this.sync();
          this.$nextTick(() => {
            const form = (this.$root || this.$el).querySelector("form:not(.modal-backdrop)");
            if (form && this.updateUrl && this.updateUrl !== "#") {
              bindDynamicHtmxForm(form, this.updateUrl);
            }
          });
        };
        window.addEventListener("corvus:edit-secret-type", this._onEdit);
      }
    },
    destroy() {
      if (this._onEdit) window.removeEventListener("corvus:edit-secret-type", this._onEdit);
    },
    addField() {
      this.fields.push(
        makeField({
          id: "field_" + (this.fields.length + 1),
          label: "New field",
          type: "string",
          secret: false,
          multiline: false,
          required: false,
          choices_csv: "",
          help_text: "",
        })
      );
      this.sync();
    },
    removeField() {
      if (this.fields.length <= 1) return;
      const key = this.$el.getAttribute("data-field-key");
      this.fields = this.fields.filter((f) => f._key !== key);
      this.sync();
    },
    moveFieldUp() {
      const key = this.$el.getAttribute("data-field-key");
      const idx = this.fields.findIndex((f) => f._key === key);
      if (idx > 0) {
        const copy = this.fields.slice();
        const tmp = copy[idx - 1];
        copy[idx - 1] = copy[idx];
        copy[idx] = tmp;
        this.fields = copy;
        this.sync();
      }
    },
    moveFieldDown() {
      const key = this.$el.getAttribute("data-field-key");
      const idx = this.fields.findIndex((f) => f._key === key);
      if (idx !== -1 && idx < this.fields.length - 1) {
        const copy = this.fields.slice();
        const tmp = copy[idx + 1];
        copy[idx + 1] = copy[idx];
        copy[idx] = tmp;
        this.fields = copy;
        this.sync();
      }
    },
    sync() {
      const clean = this.fields.map((f) => ({
        id: f.id,
        label: f.label,
        type: f.type,
        secret: !!f.secret,
        multiline: !!f.multiline,
        required: !!f.required,
        choices_csv: f.choices_csv,
        help_text: f.help_text,
      }));
      this.serialized = JSON.stringify(clean);
    },
  };
}
