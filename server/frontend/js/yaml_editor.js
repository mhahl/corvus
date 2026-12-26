/**
 * Corvus Web Console — CodeMirror 6 YAML Editor
 *
 * Bundled by esbuild into `corvus/static/js/yaml-editor.min.js` (IIFE format).
 * Enhances visible `<textarea data-yaml-editor>` elements with:
 *   - Live YAML AST syntax highlighting
 *   - Client-side `js-yaml` syntax diagnostics & clickable status bar
 *   - Automatic Sigaint DaisyUI theme synchronization (light/dark + high-contrast)
 *   - Read-only inspection support and transparent two-way textarea syncing
 *
 * Security invariant:
 *   Debug logs MUST NEVER emit YAML document contents (which may include
 *   unredacted secret values); only log textarea IDs, line/column numbers,
 *   diagnostic counts, and lifecycle transitions.
 */

import { EditorState, Compartment } from "@codemirror/state";
import {
  EditorView,
  keymap,
  lineNumbers,
  highlightActiveLine,
  highlightActiveLineGutter,
  highlightSpecialChars,
  drawSelection,
} from "@codemirror/view";
import {
  defaultHighlightStyle,
  syntaxHighlighting,
  HighlightStyle,
  indentOnInput,
  indentUnit,
  bracketMatching,
  foldGutter,
  foldKeymap,
} from "@codemirror/language";
import {
  defaultKeymap,
  history,
  historyKeymap,
  indentWithTab,
  toggleComment,
} from "@codemirror/commands";
import { searchKeymap, highlightSelectionMatches } from "@codemirror/search";
import { closeBrackets, closeBracketsKeymap } from "@codemirror/autocomplete";
import { linter, lintGutter, lintKeymap } from "@codemirror/lint";
import { yaml } from "@codemirror/lang-yaml";
import { tags } from "@lezer/highlight";
import * as jsyaml from "js-yaml";

import { createLogger, describeElement } from "./app/debug.js";

const log = createLogger("yaml-editor");

/** Maps each enhanced `<textarea>` element to its live CodeMirror record. */
const EDITORS = new WeakMap();

/** Tracks active editor records for theme reconfiguration and disconnect pruning. */
const ACTIVE_RECORDS = new Set();

/**
 * Resolve the currently active Sigaint theme name from `<html data-theme>`.
 *
 * @returns {"sigaint-dark" | "sigaint-light" | "sigaint-dark-hc" | "sigaint-light-hc"}
 */
function getActiveTheme() {
  const t = document.documentElement.getAttribute("data-theme");
  if (
    t === "sigaint-light" ||
    t === "sigaint-dark" ||
    t === "sigaint-light-hc" ||
    t === "sigaint-dark-hc"
  ) {
    return t;
  }
  const prefersDark =
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-color-scheme: dark)").matches;
  return prefersDark ? "sigaint-dark" : "sigaint-light";
}

function isDarkModeTheme(themeName) {
  return themeName === "sigaint-dark" || themeName === "sigaint-dark-hc";
}

const EDITOR_PALETTES = {
  "sigaint-dark": {
    surface: "#070A0E",
    gutterBg: "#0B0F14",
    gutterInk: "#6B7E96",
    activeLine: "rgba(88, 166, 255, 0.08)",
    activeGutter: "rgba(88, 166, 255, 0.14)",
    selection: "#1A3A5C",
    keys: "#58A6FF",
    strings: "#3FB950",
    numbers: "#22D3EE",
    booleans: "#A371F7",
    comments: "#6B7E96",
    meta: "#22D3EE",
    label: "#67E8F9",
    punctuation: "#8B9BB0",
    invalid: "#F85149",
  },
  "sigaint-light": {
    surface: "#FFFFFF",
    gutterBg: "#F6F8FA",
    gutterInk: "#526071",
    activeLine: "rgba(11, 99, 206, 0.06)",
    activeGutter: "rgba(11, 99, 206, 0.08)",
    selection: "#D9ECFF",
    keys: "#0B63CE",
    strings: "#157347",
    numbers: "#0E7490",
    booleans: "#6D42C7",
    comments: "#526071",
    meta: "#0E7490",
    label: "#0E7490",
    punctuation: "#526071",
    invalid: "#C81E32",
  },
  "sigaint-dark-hc": {
    surface: "#000000",
    gutterBg: "#030508",
    gutterInk: "#B8C5D6",
    activeLine: "rgba(121, 192, 255, 0.14)",
    activeGutter: "rgba(121, 192, 255, 0.2)",
    selection: "#1F4B7A",
    keys: "#79C0FF",
    strings: "#56D364",
    numbers: "#67E8F9",
    booleans: "#BC8CFF",
    comments: "#B8C5D6",
    meta: "#67E8F9",
    label: "#67E8F9",
    punctuation: "#B8C5D6",
    invalid: "#FF7B72",
  },
  "sigaint-light-hc": {
    surface: "#FFFFFF",
    gutterBg: "#F2F5F8",
    gutterInk: "#364252",
    activeLine: "rgba(5, 78, 168, 0.09)",
    activeGutter: "rgba(5, 78, 168, 0.12)",
    selection: "#B2D8FF",
    keys: "#054EA8",
    strings: "#0F5334",
    numbers: "#155E75",
    booleans: "#472491",
    comments: "#364252",
    meta: "#155E75",
    label: "#155E75",
    punctuation: "#364252",
    invalid: "#881322",
  },
};

function buildSyntaxStyle(themeName) {
  const p = EDITOR_PALETTES[themeName] || EDITOR_PALETTES["sigaint-dark"];
  const dark = isDarkModeTheme(themeName);
  return HighlightStyle.define([
    { tag: tags.propertyName, color: p.keys, fontWeight: dark ? "500" : "600" },
    { tag: tags.string, color: p.strings },
    { tag: [tags.number, tags.float, tags.integer], color: p.numbers },
    { tag: [tags.bool, tags.atom, tags.null], color: p.booleans, fontWeight: "600" },
    { tag: tags.comment, color: p.comments, fontStyle: "italic" },
    { tag: [tags.meta, tags.documentMeta], color: p.meta, fontWeight: "600" },
    { tag: [tags.labelName, tags.special(tags.string)], color: p.label },
    { tag: tags.punctuation, color: p.punctuation },
    { tag: tags.invalid, color: p.invalid, textDecoration: "underline wavy" },
  ]);
}

function buildEditorTheme(themeName, heightMode) {
  const p = EDITOR_PALETTES[themeName] || EDITOR_PALETTES["sigaint-dark"];
  const dark = isDarkModeTheme(themeName);
  const heightRule =
    heightMode === "tall"
      ? { minHeight: "420px", maxHeight: "70vh" }
      : { minHeight: "280px", maxHeight: "56vh" };

  return EditorView.theme(
    {
      "&": {
        backgroundColor: p.surface,
        color: "var(--color-base-content)",
        fontSize: "12px",
        fontFamily:
          "var(--font-mono, 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace)",
        fontVariantNumeric: "tabular-nums",
        ...heightRule,
      },
      ".cm-scroller": {
        overflow: "auto",
        lineHeight: "1.55",
        fontFamily: "inherit",
      },
      ".cm-content": {
        padding: "10px 0",
        caretColor: "var(--color-primary)",
      },
      ".cm-line": {
        padding: "0 10px 0 6px",
      },
      ".cm-gutters": {
        backgroundColor: p.gutterBg,
        color: p.gutterInk,
        borderRight: "1px solid var(--color-base-300)",
        userSelect: "none",
      },
      ".cm-activeLineGutter": {
        backgroundColor: p.activeGutter,
        color: "var(--color-base-content)",
      },
      ".cm-activeLine": {
        backgroundColor: p.activeLine,
      },
      ".cm-selectionBackground, &.cm-focused .cm-selectionBackground, ::selection": {
        backgroundColor: `${p.selection} !important`,
      },
      ".cm-cursor, .cm-dropCursor": {
        borderLeftColor: "var(--color-primary)",
        borderLeftWidth: "2px",
      },
      "&.cm-focused": {
        outline: "none",
      },
      ".cm-foldGutter .cm-gutterElement": {
        padding: "0 4px",
        cursor: "pointer",
      },
      ".cm-panels": {
        backgroundColor: "var(--color-base-200)",
        color: "var(--color-base-content)",
        borderBottom: "1px solid var(--color-base-300)",
      },
      ".cm-search": {
        padding: "6px 10px",
        fontSize: "12px",
        display: "flex",
        flexWrap: "wrap",
        alignItems: "center",
        gap: "6px",
      },
      ".cm-textfield": {
        backgroundColor: "var(--color-base-100)",
        color: "var(--color-base-content)",
        border: "1px solid var(--color-base-300)",
        borderRadius: "6px",
        padding: "2px 8px",
        fontSize: "12px",
      },
      ".cm-button": {
        backgroundImage: "none",
        backgroundColor: "var(--color-base-100)",
        color: "var(--color-base-content)",
        border: "1px solid var(--color-base-300)",
        borderRadius: "6px",
        padding: "2px 8px",
        cursor: "pointer",
      },
      ".cm-button:hover": {
        borderColor: "var(--color-primary)",
      },
      ".cm-tooltip": {
        backgroundColor: "var(--color-base-100)",
        color: "var(--color-base-content)",
        border: "1px solid var(--color-base-300)",
        borderRadius: "8px",
        boxShadow: "0 8px 24px rgba(0, 0, 0, 0.2)",
      },
      ".cm-diagnostic-error": {
        borderLeft: "3px solid var(--color-error)",
        padding: "4px 8px",
        fontSize: "11px",
      },
    },
    { dark }
  );
}

/**
 * Parse multi-document YAML text strictly for syntax diagnostics.
 *
 * @param {string} docText
 * @returns {Array<{ mark: any, message: string }>}
 */
function lintYamlDocument(docText) {
  if (!docText || !docText.trim()) return [];
  try {
    jsyaml.loadAll(docText, () => {});
    return [];
  } catch (err) {
    const mark = err && err.mark ? err.mark : null;
    const rawReason = (err && (err.reason || err.message)) || "Invalid YAML syntax";
    const message = String(rawReason).split("\n")[0];
    return [{ mark, message }];
  }
}

/**
 * Refresh the bottom status bar (cursor coordinates, wrap mode, lint status).
 *
 * @param {object} rec
 */
function updateStatusBar(rec) {
  const { view, cursorEl, wrapEl, lintEl, lastDiag } = rec;
  const head = view.state.selection.main.head;
  const line = view.state.doc.lineAt(head);
  const col = head - line.from + 1;
  cursorEl.textContent = `Ln ${line.number}, Col ${col}`;
  wrapEl.textContent = rec.wrapped ? "Wrap" : "Scroll";

  if (lastDiag && lastDiag.length > 0) {
    const first = lastDiag[0];
    lintEl.className =
      "inline-flex items-center gap-1.5 text-error font-medium cursor-pointer hover:underline";
    lintEl.textContent = `1 syntax error (Ln ${first.line})`;
    lintEl.title = first.message;
  } else {
    lintEl.className = "inline-flex items-center gap-1.5 text-success/85";
    lintEl.textContent = rec.readOnly ? "Valid YAML (read-only)" : "Valid YAML";
    lintEl.title = "Client-side YAML syntax check passed";
  }
}

/**
 * Tear down an enhanced CodeMirror editor and restore the underlying textarea.
 *
 * @param {HTMLTextAreaElement} textarea
 */
function destroyTextarea(textarea) {
  const rec = EDITORS.get(textarea);
  if (rec) {
    if (rec.resizeObs) rec.resizeObs.disconnect();
    if (rec.view) rec.view.destroy();
    if (rec.shell && rec.shell.parentNode) rec.shell.remove();
    ACTIVE_RECORDS.delete(rec);
    EDITORS.delete(textarea);
    log.debug("Destroyed YAML editor instance", { target: describeElement(textarea) });
  }
  if (textarea) {
    delete textarea.__corvusYamlEditor;
    textarea.hidden = false;
    textarea.classList.remove("hidden");
  }
}

/**
 * Destroy all CodeMirror editor instances inside `root` (invoked before HTMX swaps).
 *
 * @param {ParentNode} [root]
 */
function destroyAll(root) {
  const scope = root && root.querySelectorAll ? root : document;
  scope.querySelectorAll("textarea[data-yaml-editor]").forEach((ta) => {
    destroyTextarea(ta);
  });
  scope.querySelectorAll('[data-yaml-editor-shell="1"]').forEach((el) => {
    el.remove();
  });
  pruneDisconnected();
}

/**
 * Mount a CodeMirror 6 instance next to a `<textarea data-yaml-editor>` and
 * keep `textarea.value` synchronized on every edit.
 *
 * @param {HTMLTextAreaElement} textarea
 */
function enhanceTextarea(textarea) {
  if (!textarea || !textarea.isConnected) {
    return null;
  }
  if (EDITORS.has(textarea)) {
    const existing = EDITORS.get(textarea);
    if (existing && existing.shell && existing.shell.isConnected) {
      existing.view.requestMeasure();
      return existing;
    }
    destroyTextarea(textarea);
  }

  // Remove any orphaned editor shells immediately following this textarea.
  while (
    textarea.nextElementSibling &&
    textarea.nextElementSibling.dataset &&
    textarea.nextElementSibling.dataset.yamlEditorShell === "1"
  ) {
    textarea.nextElementSibling.remove();
  }

  const heightMode = textarea.dataset.yamlHeight === "tall" ? "tall" : "modal";
  const isReadOnly = Boolean(textarea.readOnly || textarea.hasAttribute("readonly"));
  const themeComp = new Compartment();
  const wrapComp = new Compartment();

  const shell = document.createElement("div");
  shell.dataset.yamlEditorShell = "1";
  shell.className =
    "rounded-box border border-base-300 focus-within:border-primary transition-colors overflow-hidden bg-base-100";

  const host = document.createElement("div");
  shell.appendChild(host);

  const statusBar = document.createElement("div");
  statusBar.className =
    "sg-box-bar px-3 py-1.5 border-t border-base-300 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono tabular-nums text-base-content/70";

  const leftGroup = document.createElement("div");
  leftGroup.className = "flex items-center gap-3";

  const cursorEl = document.createElement("span");
  cursorEl.className = "sg-tabular text-base-content/75";
  cursorEl.textContent = "Ln 1, Col 1";

  const indentEl = document.createElement("span");
  indentEl.textContent = "Spaces: 2";

  const wrapBtn = document.createElement("button");
  wrapBtn.type = "button";
  wrapBtn.className = "hover:text-base-content cursor-pointer";
  wrapBtn.title = "Toggle line wrapping (Alt+Z)";
  wrapBtn.setAttribute("aria-label", "Toggle line wrapping");
  wrapBtn.textContent = "Scroll";

  leftGroup.appendChild(cursorEl);
  leftGroup.appendChild(indentEl);
  leftGroup.appendChild(wrapBtn);

  const rightGroup = document.createElement("div");
  rightGroup.className = "flex items-center gap-3";

  const hintEl = document.createElement("span");
  hintEl.className = "hidden sm:inline text-base-content/70";
  hintEl.textContent = isReadOnly
    ? "Ctrl+F search · Alt+Z wrap"
    : "Ctrl+F search · Ctrl+/ comment · Alt+Z wrap";

  const lintBtn = document.createElement("button");
  lintBtn.type = "button";
  lintBtn.className = "inline-flex items-center gap-1.5 text-success/85";
  lintBtn.setAttribute("aria-label", "YAML syntax status");
  lintBtn.textContent = isReadOnly ? "Valid YAML (read-only)" : "Valid YAML";

  rightGroup.appendChild(hintEl);
  rightGroup.appendChild(lintBtn);

  statusBar.appendChild(leftGroup);
  statusBar.appendChild(rightGroup);
  shell.appendChild(statusBar);

  textarea.classList.add("hidden");
  textarea.hidden = true;
  textarea.parentNode.insertBefore(shell, textarea.nextSibling);

  const rec = {
    textarea,
    shell,
    view: null,
    themeComp,
    wrapComp,
    heightMode,
    readOnly: isReadOnly,
    wrapped: false,
    cursorEl,
    wrapEl: wrapBtn,
    lintEl: lintBtn,
    lastDiag: [],
    resizeObs: null,
  };

  function toggleWrap() {
    rec.wrapped = !rec.wrapped;
    rec.view.dispatch({
      effects: wrapComp.reconfigure(rec.wrapped ? EditorView.lineWrapping : []),
    });
    updateStatusBar(rec);
    log.debug("Toggled line wrapping", {
      target: describeElement(textarea),
      wrapped: rec.wrapped,
    });
    return true;
  }

  wrapBtn.addEventListener("click", () => {
    toggleWrap();
    rec.view.focus();
  });

  lintBtn.addEventListener("click", () => {
    if (rec.lastDiag && rec.lastDiag.length > 0) {
      focusLine(textarea, rec.lastDiag[0].line, rec.lastDiag[0].col);
    }
  });

  const yamlLinter = linter(
    (view) => {
      const doc = view.state.doc;
      const issues = lintYamlDocument(doc.toString());
      if (!issues.length) {
        rec.lastDiag = [];
        updateStatusBar(rec);
        return [];
      }
      const diags = issues.map((iss) => {
        const lineNum = iss.mark
          ? Math.min(doc.lines, Math.max(1, (iss.mark.line || 0) + 1))
          : 1;
        const lineObj = doc.line(lineNum);
        const colOffset = iss.mark ? Math.max(0, Math.min(lineObj.length, iss.mark.column || 0)) : 0;
        const from = Math.min(doc.length, lineObj.from + colOffset);
        const to = Math.min(doc.length, Math.max(from + 1, Math.min(lineObj.to, from + 1)));
        return {
          from,
          to,
          line: lineNum,
          col: colOffset + 1,
          severity: "error",
          message: iss.message,
        };
      });
      rec.lastDiag = diags.map((d) => ({ line: d.line, col: d.col, message: d.message }));
      updateStatusBar(rec);
      log.debug("YAML syntax diagnostic reported", {
        target: describeElement(textarea),
        line: rec.lastDiag[0].line,
        col: rec.lastDiag[0].col,
      });
      return diags.map(({ from, to, severity, message }) => ({ from, to, severity, message }));
    },
    { delay: 220 }
  );

  const activeTheme = getActiveTheme();
  const extensions = [
    lineNumbers(),
    highlightActiveLineGutter(),
    highlightSpecialChars(),
    history(),
    foldGutter(),
    drawSelection(),
    EditorState.allowMultipleSelections.of(true),
    indentOnInput(),
    indentUnit.of("  "),
    EditorState.tabSize.of(2),
    bracketMatching(),
    closeBrackets(),
    highlightActiveLine(),
    highlightSelectionMatches(),
    yaml(),
    yamlLinter,
    lintGutter(),
    wrapComp.of([]),
    themeComp.of([
      buildEditorTheme(activeTheme, heightMode),
      syntaxHighlighting(buildSyntaxStyle(activeTheme), { fallback: true }),
      syntaxHighlighting(defaultHighlightStyle, { fallback: true }),
    ]),
    keymap.of([
      { key: "Alt-z", run: toggleWrap },
      { key: "Mod-/", run: toggleComment },
      ...closeBracketsKeymap,
      ...defaultKeymap,
      ...searchKeymap,
      ...historyKeymap,
      ...foldKeymap,
      ...lintKeymap,
      indentWithTab,
    ]),
    EditorView.updateListener.of((update) => {
      if (update.docChanged) {
        const nextText = update.state.doc.toString();
        if (textarea.value !== nextText) {
          textarea.value = nextText;
        }
      }
      if (update.selectionSet || update.docChanged) {
        updateStatusBar(rec);
      }
    }),
  ];

  if (isReadOnly) {
    extensions.push(EditorState.readOnly.of(true), EditorView.editable.of(false));
  }

  const state = EditorState.create({
    doc: textarea.value || "",
    extensions,
  });

  const view = new EditorView({ state, parent: host });
  rec.view = view;
  textarea.__corvusYamlEditor = rec;
  EDITORS.set(textarea, rec);
  ACTIVE_RECORDS.add(rec);
  updateStatusBar(rec);

  // Re-measure when an editor inside a hidden tab or modal transitions from 0px width to visible.
  if (typeof ResizeObserver !== "undefined") {
    let wasZero = shell.offsetWidth === 0;
    rec.resizeObs = new ResizeObserver(() => {
      const w = shell.offsetWidth;
      if (w > 0 && wasZero) {
        view.requestMeasure();
      }
      wasZero = w === 0;
    });
    rec.resizeObs.observe(shell);
  }

  log.debug("Mounted CodeMirror 6 YAML editor", {
    target: describeElement(textarea),
    heightMode,
    readOnly: isReadOnly,
    theme: activeTheme,
    lines: state.doc.lines,
  });

  return rec;
}

/**
 * Destroy and release any tracked editor whose backing `<textarea>` has been
 * detached from the DOM (e.g. after an HTMX swap).
 */
function pruneDisconnected() {
  let pruned = 0;
  for (const rec of ACTIVE_RECORDS) {
    if (!rec.textarea || !rec.textarea.isConnected) {
      if (rec.resizeObs) rec.resizeObs.disconnect();
      if (rec.view) rec.view.destroy();
      ACTIVE_RECORDS.delete(rec);
      pruned += 1;
    }
  }
  if (pruned > 0) {
    log.debug("Pruned disconnected YAML editor instances", { pruned, active: ACTIVE_RECORDS.size });
  }
}

function resolveTextarea(target) {
  if (!target) return null;
  if (typeof target === "string") return document.querySelector(target);
  return target;
}

/**
 * Enhance all visible `<textarea data-yaml-editor>` elements under `root`.
 * Skips textareas inside closed `<dialog>` modals until those dialogs open.
 *
 * @param {ParentNode} [root]
 */
function enhanceAll(root) {
  pruneDisconnected();
  const scope = root && root.querySelectorAll ? root : document;
  scope.querySelectorAll("textarea[data-yaml-editor]").forEach((ta) => {
    const closedDialog = ta.closest ? ta.closest("dialog:not([open])") : null;
    if (closedDialog) return;
    enhanceTextarea(ta);
  });
}

/**
 * Push a programmatic update to `textarea.value` into its CodeMirror document.
 *
 * @param {string | HTMLTextAreaElement} target
 */
function syncFromTextarea(target) {
  const ta = resolveTextarea(target);
  if (!ta) return;
  const rec = EDITORS.get(ta) || enhanceTextarea(ta);
  if (!rec || !rec.view) return;
  const next = ta.value || "";
  const curr = rec.view.state.doc.toString();
  if (next !== curr) {
    rec.view.dispatch({
      changes: { from: 0, to: curr.length, insert: next },
    });
    log.debug("Synced CodeMirror document from textarea", {
      target: describeElement(ta),
      lines: rec.view.state.doc.lines,
    });
  }
  rec.view.requestMeasure();
}

/**
 * Move the cursor and scroll an editor to a specific 1-based line and column.
 *
 * @param {string | HTMLTextAreaElement} target
 * @param {number} lineNum
 * @param {number} [colNum]
 */
function focusLine(target, lineNum, colNum) {
  const ta = resolveTextarea(target);
  if (!ta) return;
  const rec = EDITORS.get(ta) || enhanceTextarea(ta);
  if (!rec || !rec.view) return;
  const doc = rec.view.state.doc;
  const clampedLine = Math.min(doc.lines, Math.max(1, Number(lineNum) || 1));
  const line = doc.line(clampedLine);
  const clampedCol = Math.min(line.length, Math.max(0, (Number(colNum) || 1) - 1));
  const pos = Math.min(doc.length, line.from + clampedCol);
  rec.view.dispatch({
    selection: { anchor: pos, head: pos },
    effects: EditorView.scrollIntoView(pos, { y: "center" }),
  });
  rec.view.focus();
  log.debug("Focused YAML editor location", {
    target: describeElement(ta),
    line: clampedLine,
    col: clampedCol + 1,
  });
}

/**
 * Reconfigure all active CodeMirror instances to match the current DaisyUI theme.
 */
function syncEditorThemes() {
  pruneDisconnected();
  const activeTheme = getActiveTheme();
  const style = buildSyntaxStyle(activeTheme);
  for (const rec of ACTIVE_RECORDS) {
    if (!rec.view) continue;
    rec.view.dispatch({
      effects: rec.themeComp.reconfigure([
        buildEditorTheme(activeTheme, rec.heightMode),
        syntaxHighlighting(style, { fallback: true }),
        syntaxHighlighting(defaultHighlightStyle, { fallback: true }),
      ]),
    });
  }
  if (ACTIVE_RECORDS.size > 0) {
    log.debug("Synchronized YAML editor themes", {
      theme: activeTheme,
      editorCount: ACTIVE_RECORDS.size,
    });
  }
}

window.addEventListener("corvus:theme-changed", syncEditorThemes);

if (typeof MutationObserver !== "undefined" && document.documentElement) {
  new MutationObserver(syncEditorThemes).observe(document.documentElement, {
    attributes: true,
    attributeFilter: ["data-theme"],
  });
}

window.CorvusYamlEditor = {
  enhanceAll,
  destroyAll,
  syncFromTextarea,
  focusLine,
};
