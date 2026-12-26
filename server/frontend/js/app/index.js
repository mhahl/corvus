/**
 * Corvus Web Console — CSP-Safe Alpine.js & HTMX Entrypoint
 *
 * Bundled by esbuild into `corvus/static/js/app.js` (IIFE format) and loaded
 * with `defer` right before `alpine-csp.min.js`. Every Alpine.js component is
 * registered via `Alpine.data(...)` so templates work under `STRICT_CSP`
 * (`script-src 'self'`, zero `unsafe-eval`, zero inline scripts).
 *
 * Debugging:
 *   Set `CORVUS_LOG_LEVEL=DEBUG` on the server, append `?corvus_debug=1`, or
 *   call `CorvusDebug.enable()` in browser DevTools to enable verbose console
 *   diagnostics across all modules.
 */

import { commandPalette } from "./command_palette.js";
import { createLogger, getDebugState } from "./debug.js";
import { initGlobalDomAndHtmxListeners } from "./dom_utils.js";
import { bindingEditor, roleRulesBuilder, secretTypeBuilder } from "./rbac_and_types.js";
import {
  expiryPicker,
  fileLoaderControl,
  kvSecretEditor,
  metadataEditor,
  secretFieldControl,
} from "./secret_controls.js";
import {
  appShell,
  copyWidget,
  dismissibleBanner,
  profileTabs,
  rbacTabs,
  settingsTabs,
  themeControl,
  workspacePrefs,
} from "./shell.js";
import { dialogOpener, tabSwitcher, viewMode } from "./tabs_and_dialogs.js";
import { tableFilter, treeBranch, treeFilter, vaultTreeShell } from "./vault_tree.js";

const log = createLogger("app");

/** Registry of all CSP-safe Alpine.js components exposed to Jinja templates. */
const ALPINE_COMPONENTS = {
  dismissibleBanner,
  appShell,
  vaultTreeShell,
  themeControl,
  settingsTabs,
  rbacTabs,
  profileTabs,
  workspacePrefs,
  viewMode,
  treeFilter,
  treeBranch,
  tableFilter,
  copyWidget,
  dialogOpener,
  tabSwitcher,
  secretFieldControl,
  fileLoaderControl,
  commandPalette,
  roleRulesBuilder,
  bindingEditor,
  secretTypeBuilder,
  expiryPicker,
  metadataEditor,
  kvSecretEditor,
};

// Wire global DOM, keyboard shortcut, and HTMX lifecycle listeners immediately.
initGlobalDomAndHtmxListeners();
log.info("Frontend bundle initialized", getDebugState());

document.addEventListener("alpine:init", () => {
  const Alpine = window.Alpine;
  if (!Alpine || typeof Alpine.data !== "function") {
    log.warn("alpine:init fired without window.Alpine.data available");
    return;
  }

  const names = Object.keys(ALPINE_COMPONENTS);
  names.forEach((name) => {
    Alpine.data(name, ALPINE_COMPONENTS[name]);
  });

  log.info("Registered Alpine.js CSP components", { count: names.length, components: names });
});
