/**
 * Corvus Web Console — CSP-safe Alpine.js & HTMX Entrypoint
 * Zero unsafe-eval / zero inline scripts.
 */

import { commandPalette } from "./command_palette.js";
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

initGlobalDomAndHtmxListeners();

document.addEventListener("alpine:init", () => {
  const Alpine = window.Alpine;
  if (!Alpine || typeof Alpine.data !== "function") return;

  Alpine.data("dismissibleBanner", dismissibleBanner);
  Alpine.data("appShell", appShell);
  Alpine.data("vaultTreeShell", vaultTreeShell);
  Alpine.data("themeControl", themeControl);
  Alpine.data("settingsTabs", settingsTabs);
  Alpine.data("rbacTabs", rbacTabs);
  Alpine.data("profileTabs", profileTabs);
  Alpine.data("workspacePrefs", workspacePrefs);
  Alpine.data("viewMode", viewMode);
  Alpine.data("treeFilter", treeFilter);
  Alpine.data("treeBranch", treeBranch);
  Alpine.data("tableFilter", tableFilter);
  Alpine.data("copyWidget", copyWidget);
  Alpine.data("dialogOpener", dialogOpener);
  Alpine.data("tabSwitcher", tabSwitcher);
  Alpine.data("secretFieldControl", secretFieldControl);
  Alpine.data("fileLoaderControl", fileLoaderControl);
  Alpine.data("commandPalette", commandPalette);
  Alpine.data("roleRulesBuilder", roleRulesBuilder);
  Alpine.data("bindingEditor", bindingEditor);
  Alpine.data("secretTypeBuilder", secretTypeBuilder);
  Alpine.data("expiryPicker", expiryPicker);
  Alpine.data("metadataEditor", metadataEditor);
  Alpine.data("kvSecretEditor", kvSecretEditor);
});
