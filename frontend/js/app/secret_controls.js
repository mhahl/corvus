/**
 * Corvus Web Console — Secret Field Generator, File Loader, Expiry Picker & Metadata Editor
 */

export function secretFieldControl() {
  function randomFromCharset(len, charset) {
    let out = "";
    const max = Math.floor(256 / charset.length) * charset.length;
    const buf = new Uint8Array(len * 2);
    while (out.length < len) {
      window.crypto.getRandomValues(buf);
      for (let i = 0; i < buf.length && out.length < len; i++) {
        if (buf[i] < max) {
          out += charset.charAt(buf[i] % charset.length);
        }
      }
    }
    return out;
  }
  function randomHex(byteLen) {
    const buf = new Uint8Array(byteLen);
    window.crypto.getRandomValues(buf);
    let hex = "";
    for (let i = 0; i < buf.length; i++) {
      hex += ("0" + buf[i].toString(16)).slice(-2);
    }
    return hex;
  }
  function randomBase64Url(byteLen) {
    const buf = new Uint8Array(byteLen);
    window.crypto.getRandomValues(buf);
    let bin = "";
    for (let i = 0; i < buf.length; i++) {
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
      const root = this.$root || this.$el;
      const input = root.querySelector('[data-secret-input="1"]');
      if (input) {
        input.value = val;
        input.dispatchEvent(new Event("input", { bubbles: true }));
      }
      this.visible = true;
      const menu = root.querySelector("details[data-action-menu][open]");
      if (menu) menu.removeAttribute("open");
    },
    genStrong32() {
      this.applyGenerated(
        randomFromCharset(
          32,
          "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+[]{}?"
        )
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
    },
  };
}

export function fileLoaderControl() {
  return {
    loadedName: "",
    errorMsg: "",
    triggerPicker() {
      const root = this.$root || this.$el;
      const input = root.querySelector('input[type="file"]');
      if (input) input.click();
    },
    handleFile() {
      const root = this.$root || this.$el;
      const input = root.querySelector('input[type="file"]');
      if (!input || !input.files || !input.files.length) return;
      const file = input.files[0];
      this.errorMsg = "";
      this.loadedName = "";
      if (file.size > 262144) {
        this.errorMsg = "File exceeds 256 KB limit";
        input.value = "";
        return;
      }
      const targetId = input.getAttribute("data-file-target");
      const textarea = targetId ? document.getElementById(targetId) : null;
      if (!textarea) return;
      const reader = new FileReader();
      reader.onload = () => {
        textarea.value = typeof reader.result === "string" ? reader.result : "";
        textarea.dispatchEvent(new Event("input", { bubbles: true }));
        this.loadedName = file.name;
        input.value = "";
      };
      reader.onerror = () => {
        this.errorMsg = "Failed to read file";
        input.value = "";
      };
      reader.readAsText(file);
    },
  };
}

export function expiryPicker() {
  function formatUtc(dt) {
    const pad = (n) => (n < 10 ? "0" + n : String(n));
    return (
      dt.getUTCFullYear() +
      "-" +
      pad(dt.getUTCMonth() + 1) +
      "-" +
      pad(dt.getUTCDate()) +
      "T" +
      pad(dt.getUTCHours()) +
      ":" +
      pad(dt.getUTCMinutes())
    );
  }
  function applyOffsetDays(rootEl, days) {
    const input = rootEl.querySelector("input[name='expires_at']");
    if (!input) return;
    const dt = new Date(Date.now() + days * 86400 * 1000);
    input.value = formatUtc(dt);
    const clearChk = rootEl.querySelector("input[name='clear_expiry']");
    if (clearChk) clearChk.checked = false;
  }
  return {
    set30d() {
      applyOffsetDays(this.$root || this.$el, 30);
    },
    set90d() {
      applyOffsetDays(this.$root || this.$el, 90);
    },
    set365d() {
      applyOffsetDays(this.$root || this.$el, 365);
    },
    clearExpiry() {
      const root = this.$root || this.$el;
      const input = root.querySelector("input[name='expires_at']");
      if (input) input.value = "";
    },
  };
}

export function metadataEditor() {
  let seq = 1;
  const DNS_LABEL_RE = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/;
  const SEGMENT_RE = /^[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$/;
  const MAX_ENTRIES = 64;

  function validateKey(key) {
    if (!key) return "Key is required";
    const parts = key.split("/");
    if (parts.length > 2) return "At most one '/' prefix separator allowed";
    let name = parts[0];
    if (parts.length === 2) {
      const prefix = parts[0];
      name = parts[1];
      if (!prefix || prefix.length > 253) return "DNS prefix must be 1-253 chars";
      const dnsParts = prefix.split(".");
      for (let i = 0; i < dnsParts.length; i++) {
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
      _key: "meta_" + seq++,
      key: k || "",
      value: v || "",
      keyInputClass: "",
      valueInputClass: "",
      hasError: false,
      errorText: "",
    };
  }

  return {
    rows: [],
    serialized: "[]",
    hasValidationError: false,
    validCount: 0,
    init() {
      const raw = this.$el.getAttribute("data-initial-metadata") || "{}";
      let initial = {};
      try {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          initial = parsed;
        }
      } catch (_) {}
      const keys = Object.keys(initial).sort();
      this.rows = keys.map((k) =>
        makeRow(k, initial[k] === null || initial[k] === undefined ? "" : String(initial[k]))
      );
      this.sync();
    },
    addRow() {
      if (this.rows.length >= MAX_ENTRIES) return;
      this.rows.push(makeRow("", ""));
      this.sync();
    },
    removeRow() {
      const key = this.$el.getAttribute("data-meta-key");
      this.rows = this.rows.filter((r) => r._key !== key);
      this.sync();
    },
    isEmpty() {
      return this.rows.length === 0;
    },
    hasRows() {
      return this.rows.length > 0;
    },
    hasErrors() {
      return this.hasValidationError;
    },
    invalidAttr() {
      return this.hasValidationError ? "1" : "";
    },
    canAddMore() {
      return this.rows.length < MAX_ENTRIES;
    },
    countText() {
      return String(this.validCount);
    },
    sync() {
      const seen = {};
      let anyErr = false;
      let count = 0;
      const out = [];
      this.rows.forEach((r) => {
        const k = (r.key || "").trim();
        const v = (r.value || "").trim();
        let kErr = "";
        let vErr = "";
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
        const combined = kErr && vErr ? kErr + "; " + vErr : kErr || vErr;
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
    },
  };
}

export function kvSecretEditor() {
  let seq = 1;
  const KV_KEY_RE = /^[A-Za-z0-9._-]{1,253}$/;
  const MAX_KEYS = 256;

  function makeRow(k, v, visible) {
    const isVis = Boolean(visible);
    return {
      _key: "kv_" + seq++,
      key: k || "",
      value: v === null || v === undefined ? "" : String(v),
      visible: isVis,
      inputType: isVis ? "text" : "password",
      isVisible: isVis,
      isHidden: !isVis,
      keyInputClass: "",
      hasError: false,
      errorText: "",
    };
  }

  return {
    rows: [],
    serialized: "{}",
    hasValidationError: false,
    isEditMode: false,
    defaultVisible: false,
    init() {
      this.isEditMode = this.$el.getAttribute("data-is-edit") === "1";
      this.defaultVisible = this.$el.getAttribute("data-initial-visible") === "1";
      const raw = this.$el.getAttribute("data-initial-kv") || "[]";
      let initial = [];
      try {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) {
          initial = parsed;
        }
      } catch (_) {}
      if (initial.length > 0) {
        this.rows = initial.map((entry) => makeRow(entry.key, entry.value, this.defaultVisible));
      } else {
        this.rows = [makeRow("", "", true)];
      }
      this.sync();
    },
    addRow() {
      if (this.rows.length >= MAX_KEYS) return;
      this.rows.push(makeRow("", "", true));
      this.sync();
    },
    removeRow() {
      const key = this.$el.getAttribute("data-kv-key");
      this.rows = this.rows.filter((r) => r._key !== key);
      if (this.rows.length === 0) {
        this.rows.push(makeRow("", "", true));
      }
      this.sync();
    },
    toggleRowVisibility() {
      const key = this.$el.getAttribute("data-kv-key");
      const row = this.rows.find((r) => r._key === key);
      if (!row) return;
      row.visible = !row.visible;
      row.inputType = row.visible ? "text" : "password";
      row.isVisible = row.visible;
      row.isHidden = !row.visible;
    },
    hasRows() {
      return this.rows.length > 0;
    },
    canAddMore() {
      return this.rows.length < MAX_KEYS;
    },
    invalidAttr() {
      return this.hasValidationError ? "1" : "";
    },
    sync() {
      const seen = {};
      let anyErr = false;
      const out = {};
      this.rows.forEach((r) => {
        const k = (r.key || "").trim();
        const v = r.value === null || r.value === undefined ? "" : String(r.value);
        let kErr = "";
        if (!k && !v) {
          r.keyInputClass = "";
          r.hasError = false;
          r.errorText = "";
          return;
        }
        if (!k) {
          kErr = "Key is required";
        } else if (!KV_KEY_RE.test(k) || k === "." || k === "..") {
          kErr = "Key must be 1-253 chars [A-Za-z0-9._-] (not '.' or '..')";
        } else if (seen[k]) {
          kErr = "Duplicate key '" + k + "'";
        } else {
          seen[k] = true;
        }
        r.keyInputClass = kErr ? "input-error" : "";
        r.hasError = !!kErr;
        r.errorText = kErr;
        if (kErr) {
          anyErr = true;
        } else if (k) {
          out[k] = v;
        }
      });
      this.hasValidationError = anyErr;
      this.serialized = JSON.stringify(out);
    },
  };
}
