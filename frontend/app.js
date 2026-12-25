(function startPersonaVault(root) {
  "use strict";

  const byId = (id) => document.getElementById(id);
  const state = {
    recoveryKeyPending: false,
    recoveryKeyAvailable: false,
    deliveryKind: null,
    issuingKey: false,
    busy: false,
    vaultState: "unknown",
    idleTimer: null,
  };
  const loginTab = byId("show-login");
  const registerTab = byId("show-register");
  const loginPanel = byId("login-panel");
  const registerPanel = byId("register-panel");
  const authView = byId("auth-view");
  const dashboardView = byId("dashboard-view");
  const statusMessage = byId("status-message");
  const recoveryPanel = byId("recovery-panel");
  const recoveryKeyText = byId("recovery-key");
  const recoveryCopyStatus = byId("recovery-copy-status");
  const dashboardMessage = byId("dashboard-message");

  function canonicalUsername(value) {
    return value.trim().replace(/[A-Z]/g, (character) => character.toLowerCase());
  }

  function showMessage(message, isError) {
    statusMessage.textContent = message || "";
    statusMessage.classList.toggle("is-error", Boolean(isError));
    statusMessage.classList.toggle("is-success", Boolean(message) && !isError);
  }

  function setBusy(isBusy) {
    state.busy = isBusy;
    document.querySelectorAll("button[type='submit'], #forgot-password, #cancel-reset, #start-migration, #logout-button, #logout-all-button").forEach((button) => {
      button.disabled = isBusy;
      button.setAttribute("aria-busy", String(isBusy));
    });
    loginTab.disabled = isBusy || state.recoveryKeyPending;
    registerTab.disabled = isBusy || state.recoveryKeyPending;
  }

  function switchPanel(showRegister) {
    if (state.recoveryKeyPending) {
      showMessage("Save your recovery key before changing account views.", true);
      return;
    }
    registerPanel.hidden = !showRegister;
    clearResetForm();
    byId("reset-panel").hidden = true;
    loginPanel.hidden = showRegister;
    registerTab.classList.toggle("is-active", showRegister);
    loginTab.classList.toggle("is-active", !showRegister);
    registerTab.setAttribute("aria-selected", String(showRegister));
    loginTab.setAttribute("aria-selected", String(!showRegister));
    showMessage("", false);
  }

  function renderVaultState(vaultState, message) {
    const previousVaultState = state.vaultState;
    state.vaultState = vaultState;
    dashboardMessage.classList.remove("is-error");
    byId("locked-vault").hidden = vaultState !== "locked";
    byId("migration-required").hidden = vaultState !== "migration_required";
    byId("vault-unavailable").hidden = vaultState !== "unavailable";
    byId("unlocked-vault").hidden = vaultState !== "unlocked";
    byId("vault-locked-message").textContent =
      message || "Unlock to enable key access in this session.";
    byId("vault-unlocked-message").textContent =
      message || "Key access is available only in this session. The vault will lock after inactivity.";
    if (state.idleTimer !== null) {
      root.clearTimeout(state.idleTimer);
      state.idleTimer = null;
    }
    if (vaultState === "unlocked") {
      resetVaultIdleTimer();
      backups.activate();
      if (previousVaultState !== "unlocked") {
        profiles.activate();
        sharing.activate();
      }
    } else {
      profiles.clear();
      sharing.clear();
      backups.clear();
    }
  }

  function setSignedOut(message) {
    if (state.idleTimer !== null) root.clearTimeout(state.idleTimer);
    state.idleTimer = null;
    state.vaultState = "unknown";
    profiles.clear();
    sharing.clear();
    backups.clear();
    dashboardView.hidden = true;
    authView.hidden = false;
    byId("login-form").reset();
    byId("login-password").value = "";
    byId("unlock-password").value = "";
    byId("current-password").value = "";
    byId("new-password").value = "";
    byId("rotate-form").reset();
    byId("rotate-form").hidden = true;
    byId("rotate-message").textContent = "";
    dashboardMessage.textContent = "";
    switchPanel(false);
    showMessage(message || "", false);
  }

  async function setAuthenticated(username) {
    authView.hidden = true;
    dashboardView.hidden = false;
    byId("dashboard-username").textContent = username;
    showMessage("", false);
    dashboardMessage.textContent = "Checking vault status…";
    if (await loadVaultStatus()) await loadRecoveryStatus();
  }

  async function loadRecoveryStatus() {
    byId("rotate-form").hidden = true;
    byId("recovery-status").textContent = "Checking recovery key status…";
    try {
      const result = await root.PersonaApi.get("/recovery/status");
      byId("recovery-status").textContent = result?.envelope_available
        ? "A recovery key is configured. The server cannot show a previously issued key."
        : "No supported recovery envelope is available.";
      byId("rotate-form").hidden = result?.rotation_available !== true;
    } catch (error) {
      if (error.status === 401) setSignedOut("Your session expired. Sign in again.");
      else byId("recovery-status").textContent = "Recovery key status is unavailable.";
    }
  }

  async function loadVaultStatus() {
    try {
      const result = await root.PersonaApi.get("/vault/status");
      renderVaultState(
        result && typeof result.vault_state === "string"
          ? result.vault_state
          : "unavailable",
        result && typeof result.message === "string" ? result.message : "",
      );
      dashboardMessage.textContent = "";
      return true;
    } catch (error) {
      if (error && error.status === 401) {
        setSignedOut("Your sign-in session expired. Sign in again to continue.");
        return false;
      }
      dashboardMessage.textContent = messageFor(error);
      dashboardMessage.classList.add("is-error");
      return false;
    }
  }

  function resetVaultIdleTimer() {
    if (state.idleTimer !== null) root.clearTimeout(state.idleTimer);
    if (state.vaultState !== "unlocked") {
      state.idleTimer = null;
      return;
    }
    state.idleTimer = root.setTimeout(() => {
      void lockVault(true);
    }, 14 * 60 * 1000);
  }

  async function checkSessionAfterUnauthorized(error) {
    if (!error || error.status !== 401) return false;
    try {
      await root.PersonaApi.get("/vault/status");
      return false;
    } catch (statusError) {
      if (statusError && statusError.status === 401) {
        setSignedOut("Your sign-in session expired. Sign in again to continue.");
        return true;
      }
      return false;
    }
  }

  const sharing = root.PersonaSharing.create(root.PersonaApi, {
    onUnauthorized: checkSessionAfterUnauthorized,
    onLocked: () => loadVaultStatus(),
  });

  const profiles = root.PersonaProfiles.create(root.PersonaApi, {
    onUnauthorized: checkSessionAfterUnauthorized,
    onLocked: () => loadVaultStatus(),
    onShare: (profile) => sharing.open(profile),
  });

  const backups = root.PersonaBackups.create(root.PersonaApi, {
    onUnauthorized: checkSessionAfterUnauthorized,
  });

  async function lockVault(afterIdle) {
    if (state.vaultState !== "unlocked") return;
    const button = byId("lock-vault-button");
    button.disabled = true;
    try {
      await root.PersonaApi.post("/vault/lock", {});
      renderVaultState(
        "locked",
        afterIdle
          ? "The vault locked after inactivity. Unlock it again to continue."
          : "Vault locked for this session.",
      );
      byId("current-password").value = "";
      byId("new-password").value = "";
      byId("password-change-error").textContent = "";
    } catch (error) {
      if (!(await checkSessionAfterUnauthorized(error))) {
        dashboardMessage.textContent = messageFor(error);
        dashboardMessage.classList.add("is-error");
      }
    } finally {
      button.disabled = false;
    }
  }

  function issuingKey(active) {
    state.issuingKey = active;
    if (active) root.addEventListener("beforeunload", warnAboutRecoveryKey);
    else if (!state.recoveryKeyPending) root.removeEventListener("beforeunload", warnAboutRecoveryKey);
  }

  function displayRecoveryKey(key, kind = "registration") {
    const keyAvailable = typeof key === "string" && key.length > 0;
    const validFormat = keyAvailable && /^[0-9a-f]{64}$/.test(key);
    state.recoveryKeyPending = true;
    state.recoveryKeyAvailable = keyAvailable;
    state.deliveryKind = kind;
    recoveryKeyText.textContent = keyAvailable
      ? key
      : "No recovery key was returned.";
    recoveryCopyStatus.textContent = "";
    recoveryPanel.hidden = false;
    loginTab.disabled = true;
    registerTab.disabled = true;
    authView.inert = true;
    dashboardView.inert = true;
    byId("acknowledge-recovery-key").textContent = keyAvailable
      ? "I saved my key"
      : "I understand";
    const notice = kind === "rotation"
      ? "Recovery key replaced. Your previous key is no longer valid for this account."
      : "Account created.";
    let instruction = "Save this key before leaving the page.";
    if (!keyAvailable) instruction = "No recovery key was returned. Keep your password and rotate again with fresh authorization.";
    else if (!validFormat) instruction = "The key has an unexpected format. Keep your password and rotate again with fresh authorization.";
    byId("delivery-notice").textContent = `${notice} ${instruction}`;
    showMessage(byId("delivery-notice").textContent, !validFormat);
    byId("copy-recovery-key").focus();
    root.addEventListener("beforeunload", warnAboutRecoveryKey);
  }

  function warnAboutRecoveryKey(event) {
    if (!state.recoveryKeyPending && !state.issuingKey) return;
    event.preventDefault();
    event.returnValue = "";
  }

  function acknowledgeRecoveryKey() {
    const keyAvailable = state.recoveryKeyAvailable;
    const kind = state.deliveryKind;
    state.deliveryKind = null;
    state.recoveryKeyPending = false;
    state.recoveryKeyAvailable = false;
    recoveryKeyText.textContent = "";
    recoveryPanel.hidden = true;
    authView.inert = false;
    dashboardView.inert = false;
    byId("delivery-notice").textContent = "";
    recoveryCopyStatus.textContent = "";
    loginTab.disabled = false;
    registerTab.disabled = false;
    root.removeEventListener("beforeunload", warnAboutRecoveryKey);
    if (kind === "rotation" && !dashboardView.hidden) {
      byId("rotate-message").textContent = "Key display cleared. Replacing it again requires your current password.";
      byId("rotate-password").focus();
      return;
    }
    switchPanel(false);
    byId("login-username").focus();
    showMessage(
      keyAvailable
        ? "Recovery key cleared from the page. You can now sign in."
        : "No recovery key was delivered. Sign in and rotate the key with your current password.",
      !keyAvailable,
    );
  }

  function messageFor(error) {
    if (error?.retryAfter) return `Too many attempts. Try again in ${error.retryAfter} seconds.`;
    if (error && typeof error.message === "string" && error.message) return error.message;
    return "The server could not be reached. Check your connection and try again.";
  }

  byId("login-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    if (!form.reportValidity()) return;

    const formData = new FormData(form);
    setBusy(true);
    showMessage("Signing in…", false);
    try {
      const result = await root.PersonaApi.post("/login", {
        username: canonicalUsername(String(formData.get("username") || "")),
        password: String(formData.get("password") || ""),
      });
      await setAuthenticated(result.username);
      form.reset();
    } catch (error) {
      showMessage(messageFor(error), true);
    } finally {
      byId("login-password").value = "";
      setBusy(false);
    }
  });

  byId("register-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    if (state.busy || state.recoveryKeyPending || !form.reportValidity()) return;

    const formData = new FormData(form);
    const password = String(formData.get("password") || "");
    const passwordLength = Array.from(password).length;
    const passwordBytes = new TextEncoder().encode(password).length;
    if (passwordLength < 15 || passwordLength > 128 || passwordBytes > 1024) {
      showMessage("Choose a password containing 15–128 characters and no more than 1,024 UTF-8 bytes.", true);
      return;
    }

    setBusy(true);
    issuingKey(true);
    showMessage("Creating your account…", false);
    try {
      const result = await root.PersonaApi.post("/register", {
        username: canonicalUsername(String(formData.get("username") || "")),
        password,
      });
      displayRecoveryKey(result && typeof result === "object" ? result.recovery_key : null);
      form.reset();
    } catch (error) {
      showMessage(messageFor(error), true);
    } finally {
      byId("register-password").value = "";
      issuingKey(false);
      setBusy(false);
    }
  });

  function clearResetForm() {
    byId("reset-form").reset();
    byId("reset-password").type = "password";
    byId("reset-confirm").type = "password";
  }

  function openReset(username) {
    switchPanel(false);
    loginPanel.hidden = true;
    loginTab.setAttribute("aria-selected", "false");
    loginTab.classList.remove("is-active");
    byId("login-password").value = "";
    byId("reset-username").value = username;
    byId("reset-panel").hidden = false;
    byId(username ? "reset-key" : "reset-username").focus();
  }

  byId("forgot-password").addEventListener("click", () => openReset(byId("login-username").value));
  byId("cancel-reset").addEventListener("click", () => {
    switchPanel(false);
    byId("login-username").focus();
  });
  byId("start-migration").addEventListener("click", async () => {
    const username = byId("dashboard-username").textContent;
    setBusy(true);
    try {
      await root.PersonaApi.post("/logout", {});
      setSignedOut();
      openReset(username);
    } catch (error) {
      dashboardMessage.textContent = messageFor(error);
    } finally {
      setBusy(false);
    }
  });
  byId("reset-visible").addEventListener("change", (event) => {
    const type = event.target.checked ? "text" : "password";
    byId("reset-password").type = type;
    byId("reset-confirm").type = type;
  });

  byId("reset-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (state.busy || !event.currentTarget.reportValidity()) return;
    const username = canonicalUsername(byId("reset-username").value);
    const password = byId("reset-password").value;
    if (Array.from(password).length < 15 || Array.from(password).length > 128 ||
        new TextEncoder().encode(password).length > 1024 || password !== byId("reset-confirm").value) {
      showMessage("Enter the same new password twice, using 15–128 characters.", true);
      return;
    }
    setBusy(true);
    showMessage("Recovering your account…", false);
    try {
      await root.PersonaApi.post("/recovery/reset-password", {
        username, recovery_key: byId("reset-key").value, new_password: password,
      });
      setSignedOut("Account recovered. All sessions were signed out. Sign in with your new password. If your recovery key may have been copied, rotate it in Account security.");
      byId("login-username").value = username;
      byId("login-password").focus();
    } catch (error) {
      showMessage(error.status === 401 ? "The account could not be recovered with those credentials." : messageFor(error), true);
    } finally {
      clearResetForm();
      if (!byId("reset-panel").hidden) byId("reset-username").value = username;
      setBusy(false);
    }
  });

  byId("rotate-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    if (state.busy || state.recoveryKeyPending || !form.reportValidity()) return;
    setBusy(true);
    issuingKey(true);
    byId("rotate-message").textContent = "Replacing the recovery key…";
    try {
      const result = await root.PersonaApi.post("/recovery/rotate-key", {
        current_password: byId("rotate-password").value,
      });
      displayRecoveryKey(result?.recovery_key, "rotation");
      byId("rotate-message").textContent = "";
    } catch (error) {
      if (!(await checkSessionAfterUnauthorized(error))) {
        byId("rotate-message").textContent = error.status === 401
          ? "Rotation was not authorized. Verify your current password."
          : `${messageFor(error)} If delivery failed, verify your password and rotate again to get a different key.`;
      }
    } finally {
      form.reset();
      issuingKey(false);
      setBusy(false);
    }
  });

  byId("unlock-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    if (!form.reportValidity()) return;
    const password = String(new FormData(form).get("password") || "");
    byId("unlock-error").textContent = "";
    setBusy(true);
    try {
      const result = await root.PersonaApi.post("/vault/unlock", { password });
      form.reset();
      renderVaultState("unlocked", result && result.message);
      dashboardMessage.textContent = "";
    } catch (error) {
      if (!(await checkSessionAfterUnauthorized(error))) {
        byId("unlock-error").textContent =
          error && error.status === 401
            ? "The password could not unlock this vault."
            : messageFor(error);
      }
    } finally {
      byId("unlock-password").value = "";
      setBusy(false);
    }
  });

  byId("password-change-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    if (!form.reportValidity()) return;
    const formData = new FormData(form);
    const currentPassword = String(formData.get("current_password") || "");
    const newPassword = String(formData.get("new_password") || "");
    const characters = Array.from(newPassword).length;
    const bytes = new TextEncoder().encode(newPassword).length;
    if (characters < 15 || characters > 128 || bytes > 1024) {
      byId("password-change-error").textContent =
        "Choose a password containing 15–128 characters and no more than 1,024 UTF-8 bytes.";
      return;
    }
    byId("password-change-error").textContent = "";
    setBusy(true);
    try {
      await root.PersonaApi.post("/password/change", {
        current_password: currentPassword,
        new_password: newPassword,
      });
      form.reset();
      setSignedOut("Password changed. Sign in again using your new password.");
    } catch (error) {
      if (!(await checkSessionAfterUnauthorized(error))) {
        byId("password-change-error").textContent =
          error && error.status === 401
            ? "The current password was not accepted."
            : messageFor(error);
      }
    } finally {
      byId("current-password").value = "";
      byId("new-password").value = "";
      setBusy(false);
    }
  });

  byId("lock-vault-button").addEventListener("click", () => lockVault(false));

  byId("copy-recovery-key").addEventListener("click", async () => {
    if (!state.recoveryKeyPending) return;
    if (!state.recoveryKeyAvailable) {
      recoveryCopyStatus.textContent = "No key is available to copy. Contact the server administrator.";
      return;
    }
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
      recoveryCopyStatus.textContent = "Clipboard access is unavailable. Select and copy the key.";
      return;
    }
    try {
      await navigator.clipboard.writeText(recoveryKeyText.textContent);
      recoveryCopyStatus.textContent = "Copied. Remember to store it somewhere private.";
    } catch (_error) {
      recoveryCopyStatus.textContent = "Copy was blocked. Select and copy the key manually.";
    }
  });

  byId("acknowledge-recovery-key").addEventListener("click", acknowledgeRecoveryKey);
  byId("logout-button").addEventListener("click", async () => {
    setBusy(true);
    try {
      await root.PersonaApi.post("/logout", {});
      setSignedOut("You have signed out.");
    } catch (error) {
      showMessage(messageFor(error), true);
    } finally {
      setBusy(false);
    }
  });

  byId("logout-all-button").addEventListener("click", async () => {
    setBusy(true);
    try {
      await root.PersonaApi.post("/logout-all", {});
      setSignedOut("You have signed out of all sessions.");
    } catch (error) {
      showMessage(messageFor(error), true);
    } finally {
      setBusy(false);
    }
  });

  loginTab.addEventListener("click", () => switchPanel(false));
  registerTab.addEventListener("click", () => switchPanel(true));
  document.querySelector(".brand").addEventListener("click", (event) => {
    if (state.issuingKey || state.recoveryKeyPending) {
      event.preventDefault();
      if (state.recoveryKeyPending) byId("acknowledge-recovery-key").focus();
    }
  });
  for (const eventName of ["pointerdown", "keydown", "touchstart", "mousemove"]) {
    root.addEventListener(eventName, () => {
      if (state.vaultState === "unlocked") resetVaultIdleTimer();
    }, { passive: true });
  }
  root.addEventListener("focus", () => {
    if (!dashboardView.hidden) void loadVaultStatus();
  });

  root.PersonaApi.get("/me")
    .then((result) => setAuthenticated(result.username))
    .catch((error) => {
      if (error && error.status === 401) return;
      showMessage(messageFor(error), true);
    });
})(globalThis);
