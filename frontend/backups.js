(function exposePersonaBackups(root, factory) {
  "use strict";
  const api = factory(root);
  root.PersonaBackups = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(globalThis, function createPersonaBackups(root) {
  "use strict";

  const MAX_FILE_BYTES = 8 * 1024 * 1024 + 66;
  const MAX_PASSPHRASE_BYTES = 1024;
  const MIN_PASSPHRASE_CHARACTERS = 12;

  function passphraseIsValid(value) {
    return Array.from(value).length >= MIN_PASSPHRASE_CHARACTERS
      && new TextEncoder().encode(value).length <= MAX_PASSPHRASE_BYTES;
  }

  function bytesToBase64(bytes) {
    let result = "";
    const chunkSize = 32 * 1024;
    for (let offset = 0; offset < bytes.length; offset += chunkSize) {
      result += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
    }
    return btoa(result);
  }

  function create(api, hooks = {}) {
    const byId = (id) => document.getElementById(id);
    let active = false;
    let generation = 0;
    let previewedFile = null;

    function clearPreview() {
      previewedFile = null;
      byId("backup-preview").hidden = true;
      byId("backup-preview-summary").textContent = "";
      byId("backup-preview-warnings").replaceChildren();
      byId("backup-import-button").disabled = true;
      byId("backup-import-button").textContent = "Import as new profiles";
    }

    function clear() {
      active = false;
      generation += 1;
      byId("backup-export-form").reset();
      byId("backup-inspect-form").reset();
      byId("backup-status").textContent = "";
      clearPreview();
    }

    function activate() {
      active = true;
    }

    function showWarnings(warnings) {
      const list = byId("backup-preview-warnings");
      list.replaceChildren();
      for (const warning of warnings) {
        const item = document.createElement("li");
        item.textContent = warning;
        list.append(item);
      }
    }

    async function readSelectedFile() {
      const file = byId("backup-import-file").files?.[0];
      if (!file || !file.name.toLowerCase().endsWith(".pvbackup")
          || file.size < 1 || file.size > MAX_FILE_BYTES) {
        throw new Error("Choose a valid .pvbackup file no larger than 8 MiB plus its format header.");
      }
      return { file, backupBase64: bytesToBase64(new Uint8Array(await file.arrayBuffer())) };
    }

    byId("backup-export-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      if (!active) return;
      const form = event.currentTarget;
      if (!form.reportValidity()) return;
      const accountPassword = byId("backup-account-password").value;
      const backupPassphrase = byId("backup-export-passphrase").value;
      const confirmation = byId("backup-export-confirm").value;
      if (!passphraseIsValid(backupPassphrase)) {
        byId("backup-status").textContent =
          "Use at least 12 characters and no more than 1,024 UTF-8 bytes for the backup passphrase.";
        return;
      }
      if (backupPassphrase !== confirmation) {
        byId("backup-status").textContent = "The backup passphrases do not match.";
        return;
      }

      const taskGeneration = generation;
      const button = byId("backup-export-button");
      button.disabled = true;
      byId("backup-status").textContent = "Encrypting your profile backup…";
      try {
        const blob = await api.postBlob("/backups/export", {
          account_password: accountPassword,
          backup_passphrase: backupPassphrase,
          include_photographs: byId("backup-include-photos").checked,
        });
        if (!active || taskGeneration !== generation) return;
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = "persona-vault-profiles.pvbackup";
        link.hidden = true;
        document.body.append(link);
        link.click();
        link.remove();
        root.setTimeout(() => URL.revokeObjectURL(url), 1000);
        byId("backup-status").textContent =
          "Encrypted backup downloaded. Keep the passphrase separate from the file.";
      } catch (error) {
        if (!active || taskGeneration !== generation) return;
        if (error.status === 401 && hooks.onUnauthorized) {
          await hooks.onUnauthorized(error);
        }
        byId("backup-status").textContent = error.message || "The backup could not be exported.";
      } finally {
        form.reset();
        if (taskGeneration === generation) button.disabled = !active;
      }
    });

    byId("backup-import-file").addEventListener("change", () => {
      clearPreview();
      byId("backup-status").textContent = "";
    });

    byId("backup-inspect-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      if (!active) return;
      const form = event.currentTarget;
      if (!form.reportValidity()) return;
      const backupPassphrase = byId("backup-import-passphrase").value;
      if (!passphraseIsValid(backupPassphrase)) {
        byId("backup-status").textContent =
          "Use the backup passphrase of at least 12 characters.";
        return;
      }
      const taskGeneration = generation;
      const button = byId("backup-inspect-button");
      button.disabled = true;
      clearPreview();
      byId("backup-status").textContent = "Authenticating and validating the backup…";
      try {
        const { file, backupBase64 } = await readSelectedFile();
        const preview = await api.post("/backups/inspect", {
          backup_base64: backupBase64,
          backup_passphrase: backupPassphrase,
        });
        if (!active || taskGeneration !== generation) return;
        previewedFile = file;
        byId("backup-preview-summary").textContent =
          `${preview.profile_count} profile(s), ${preview.photograph_count} photograph(s), `
          + `${preview.duplicate_count} exact duplicate(s) found.`;
        showWarnings(preview.warnings || []);
        byId("backup-preview").hidden = false;
        byId("backup-import-button").disabled = false;
        updateImportLabel();
        byId("backup-status").textContent = "Preview ready. No destination profiles have been changed.";
      } catch (error) {
        if (!active || taskGeneration !== generation) return;
        if (error.status === 401 && hooks.onUnauthorized) {
          await hooks.onUnauthorized(error);
        }
        byId("backup-status").textContent = error.message || "The backup could not be inspected.";
      } finally {
        if (taskGeneration === generation) button.disabled = !active;
      }
    });

    function updateImportLabel() {
      byId("backup-import-button").textContent =
        byId("backup-duplicate-handling").value === "skip_exact_matches"
          ? "Import, skipping exact matches"
          : "Import as new profiles";
    }
    byId("backup-duplicate-handling").addEventListener("change", updateImportLabel);

    byId("backup-import-button").addEventListener("click", async () => {
      if (!active || !previewedFile) return;
      const file = byId("backup-import-file").files?.[0];
      if (file !== previewedFile) {
        clearPreview();
        byId("backup-status").textContent = "Inspect the selected file again before importing.";
        return;
      }
      const backupPassphrase = byId("backup-import-passphrase").value;
      const taskGeneration = generation;
      const handling = byId("backup-duplicate-handling").value;
      if (!passphraseIsValid(backupPassphrase)) {
        byId("backup-status").textContent = "Enter the backup passphrase used for the preview.";
        return;
      }
      if (!root.confirm(
        "Import copies profiles into this vault as new destination-encrypted records. "
        + "Existing profiles will not be overwritten. Continue?",
      )) return;

      const button = byId("backup-import-button");
      button.disabled = true;
      byId("backup-status").textContent = "Re-encrypting and adding profiles…";
      try {
        const { backupBase64 } = await readSelectedFile();
        const result = await api.post("/backups/import", {
          backup_base64: backupBase64,
          backup_passphrase: backupPassphrase,
          duplicate_handling: handling,
        });
        if (!active || taskGeneration !== generation) return;
        byId("backup-status").textContent =
          `${result.imported_count} profile(s) imported; `
          + `${result.skipped_duplicate_count} exact duplicate(s) skipped.`;
        byId("backup-inspect-form").reset();
        clearPreview();
      } catch (error) {
        if (!active || taskGeneration !== generation) return;
        if (error.status === 401 && hooks.onUnauthorized) {
          await hooks.onUnauthorized(error);
        }
        byId("backup-status").textContent = error.message || "The backup could not be imported.";
        button.disabled = false;
      }
    });

    return Object.freeze({ activate, clear });
  }

  return Object.freeze({ create });
});
