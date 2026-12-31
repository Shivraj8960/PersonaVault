import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";
import { buildRelocatedRelease, checkDashboard } from "./portable-release.mjs";

const testDirectory = fileURLToPath(new URL(".", import.meta.url));
const serverDirectory = resolve(testDirectory, "../../server");
const chromeBinary = process.env.CHROME_BIN || "/usr/bin/google-chrome";
const username = `browser_${process.pid}`;
const password = "Synthetic backend browser passphrase";
const replacementPassword = "Synthetic replacement browser passphrase";

async function reservePort() {
  const listener = createServer();
  await new Promise((resolveListen, reject) => {
    listener.once("error", reject);
    listener.listen(0, "127.0.0.1", resolveListen);
  });
  const { port } = listener.address();
  await new Promise((resolveClose, reject) =>
    listener.close((error) => (error ? reject(error) : resolveClose())),
  );
  return port;
}

async function waitForBackend(port, child, getLogs) {
  for (let attempt = 0; attempt < 2400; attempt += 1) {
    if (child.exitCode !== null) {
      throw new Error(`Temporary Rust backend exited early.\n${getLogs()}`);
    }
    try {
      const response = await fetch(`http://127.0.0.1:${port}/api/health`, {
        signal: AbortSignal.timeout(500),
      });
      if (response.ok) return;
    } catch {
      // The temporary backend is still starting.
    }
    await delay(50);
  }
  throw new Error(`Temporary Rust backend did not start.\n${getLogs()}`);
}

async function waitForDebuggingPort(activePortFile, child) {
  for (let attempt = 0; attempt < 200; attempt += 1) {
    if (child.exitCode !== null) throw new Error("Chrome exited before startup.");
    try {
      const contents = await readFile(activePortFile, "utf8");
      const port = Number(contents.split(/\r?\n/, 1)[0]);
      if (Number.isInteger(port) && port > 0) return port;
    } catch {
      // Chrome writes DevToolsActivePort after launching the isolated profile.
    }
    await delay(50);
  }
  throw new Error("Chrome did not expose a DevTools port within 10 seconds.");
}

function connectDevTools(socketUrl) {
  const socket = new WebSocket(socketUrl);
  const pending = new Map();
  let nextId = 0;
  socket.addEventListener("message", (event) => {
    const message = JSON.parse(event.data.toString());
    if (!message.id) return;
    const callbacks = pending.get(message.id);
    if (!callbacks) return;
    pending.delete(message.id);
    if (message.error) {
      callbacks.reject(
        new Error(`${callbacks.method}: ${message.error.message}`),
      );
    }
    else callbacks.resolve(message.result);
  });

  return new Promise((resolveSocket, reject) => {
    socket.addEventListener("open", () => {
      resolveSocket({
        send(method, params = {}) {
          const id = ++nextId;
          return new Promise((resolveCommand, rejectCommand) => {
            pending.set(id, {
              resolve: resolveCommand,
              reject: rejectCommand,
              method,
            });
            socket.send(JSON.stringify({ id, method, params }));
          });
        },
        close() {
          socket.close();
        },
      });
    });
    socket.addEventListener("error", reject);
  });
}

async function stopProcess(child) {
  if (!child || child.exitCode !== null) return;
  const exited = new Promise((resolveExit) => child.once("exit", resolveExit));
  child.kill("SIGTERM");
  await Promise.race([
    exited,
    delay(3000),
  ]);
  if (child.exitCode === null) {
    child.kill("SIGKILL");
    await exited;
  }
}

async function createSeparateSession(port, username, password) {
  const csrfResponse = await fetch(
    `http://127.0.0.1:${port}/api/csrf?scope=anonymous`,
  );
  assert.equal(csrfResponse.status, 200);
  const csrfToken = (await csrfResponse.json()).csrf_token;
  const csrfCookie = csrfResponse.headers
    .get("set-cookie")
    ?.split(";", 1)[0];
  assert.ok(csrfCookie);
  const login = await fetch(`http://127.0.0.1:${port}/api/login`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Cookie: csrfCookie,
      "X-CSRF-Token": csrfToken,
      Origin: `http://127.0.0.1:${port}`,
    },
    body: JSON.stringify({ username, password }),
  });
  assert.equal(login.status, 200);
  return login.headers.get("set-cookie")?.split(";", 1)[0];
}

async function createSyntheticAccount(port, username, password) {
  const csrfResponse = await fetch(
    `http://127.0.0.1:${port}/api/csrf?scope=anonymous`,
  );
  assert.equal(csrfResponse.status, 200);
  const csrfToken = (await csrfResponse.json()).csrf_token;
  const csrfCookie = csrfResponse.headers
    .get("set-cookie")
    ?.split(";", 1)[0];
  assert.ok(csrfCookie);
  const registration = await fetch(`http://127.0.0.1:${port}/api/register`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Cookie: csrfCookie,
      "X-CSRF-Token": csrfToken,
      Origin: `http://127.0.0.1:${port}`,
    },
    body: JSON.stringify({ username, password }),
  });
  assert.equal(registration.status, 201);
  await registration.json();
  const sessionCookie = await createSeparateSession(port, username, password);
  assert.ok(sessionCookie);
  return sessionCookie;
}

async function unlockSeparateSession(port, sessionCookie, password) {
  const csrfResponse = await fetch(
    `http://127.0.0.1:${port}/api/csrf?scope=session`,
    { headers: { Cookie: sessionCookie } },
  );
  assert.equal(csrfResponse.status, 200);
  const csrfToken = (await csrfResponse.json()).csrf_token;
  const csrfCookie = csrfResponse.headers
    .get("set-cookie")
    ?.split(";", 1)[0];
  assert.ok(csrfCookie);
  const response = await fetch(`http://127.0.0.1:${port}/api/vault/unlock`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Cookie: `${sessionCookie}; ${csrfCookie}`,
      "X-CSRF-Token": csrfToken,
      Origin: `http://127.0.0.1:${port}`,
    },
    body: JSON.stringify({ password }),
  });
  assert.equal(response.status, 200);
}

async function postWithSession(port, sessionCookie, path, body) {
  const csrfResponse = await fetch(
    `http://127.0.0.1:${port}/api/csrf?scope=session`,
    { headers: { Cookie: sessionCookie } },
  );
  assert.equal(csrfResponse.status, 200);
  const csrfToken = (await csrfResponse.json()).csrf_token;
  const csrfCookie = csrfResponse.headers
    .get("set-cookie")
    ?.split(";", 1)[0];
  assert.ok(csrfCookie);
  return fetch(`http://127.0.0.1:${port}${path}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Cookie: `${sessionCookie}; ${csrfCookie}`,
      "X-CSRF-Token": csrfToken,
      Origin: `http://127.0.0.1:${port}`,
    },
    body: JSON.stringify(body),
  });
}

async function main() {
  const directory = await mkdtemp(join(tmpdir(), "personavault-backend-test-"));
  const profile = await mkdtemp(join(tmpdir(), "personavault-chrome-backend-"));
  const databasePath = join(directory, "synthetic.sqlite3");
  let backend;
  let chrome;
  let devTools;
  let ownerTab;
  let browserControl;
  let backendLogs = "";

  try {
    const cleanEnv = Object.fromEntries(
      Object.entries(process.env).filter(([key]) => !key.startsWith("PERSONAVAULT_")),
    );
    const binary = process.argv.includes("--relocated-release")
      ? await buildRelocatedRelease(directory, cleanEnv)
      : null;
    const port = await reservePort();
    const startTemporaryBackend = () => {
      const child = spawn(
        binary || cleanEnv.CARGO || "cargo",
        binary ? [] : ["run", "--quiet", "--locked", "--bin", "personavault"],
        {
          cwd: binary ? directory : serverDirectory,
          env: {
            ...cleanEnv,
            PERSONAVAULT_HOST: "127.0.0.1",
            PERSONAVAULT_PORT: String(port),
            PERSONAVAULT_DATABASE_PATH: databasePath,
            PERSONAVAULT_ENVIRONMENT: "test",
            PERSONAVAULT_COOKIE_SECURE: "false",
            PERSONAVAULT_LOG_LEVEL: "error",
          },
          stdio: ["ignore", "ignore", "pipe"],
        },
      );
      child.stderr.setEncoding("utf8");
      child.stderr.on("data", (chunk) => {
        backendLogs = (backendLogs + chunk).slice(-8000);
      });
      return child;
    };
    backend = startTemporaryBackend();
    await waitForBackend(port, backend, () => backendLogs);
    await checkDashboard(port);
    if (process.argv.includes("--assets-only")) {
      console.log("Backend dashboard HTTP checks passed.");
      return;
    }

    chrome = spawn(
      chromeBinary,
      [
        "--headless=new",
        "--no-sandbox",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        "--disable-background-networking",
        "--disable-extensions",
        "--no-first-run",
        "--no-default-browser-check",
        "--remote-allow-origins=*",
        "--remote-debugging-port=0",
        `--user-data-dir=${profile}`,
        "about:blank",
      ],
      { env: cleanEnv, stdio: "ignore" },
    );
    const debuggingPort = await waitForDebuggingPort(
      join(profile, "DevToolsActivePort"),
      chrome,
    );
    const targetResponse = await fetch(
      `http://127.0.0.1:${debuggingPort}/json/new?${encodeURIComponent(
        `http://127.0.0.1:${port}/`,
      )}`,
      { method: "PUT" },
    );
    assert.equal(targetResponse.status, 200);
    const target = await targetResponse.json();
    devTools = await connectDevTools(target.webSocketDebuggerUrl);
    await devTools.send("Page.enable");
    await devTools.send("Runtime.enable");

    const evaluate = async (expression) => {
      const result = await devTools.send("Runtime.evaluate", {
        expression,
        awaitPromise: true,
        returnByValue: true,
      });
      if (result.exceptionDetails) {
        throw new Error("Browser script evaluation failed.");
      }
      return result.result.value;
    };
    const waitUntil = async (expression, expected, label) => {
      for (let attempt = 0; attempt < 200; attempt += 1) {
        if ((await evaluate(expression)) === expected) return;
        await delay(50);
      }
      throw new Error(`Browser did not reach expected state: ${label}`);
    };
    const waitUntilAfterNavigation = async (expression, expected, label) => {
      for (let attempt = 0; attempt < 200; attempt += 1) {
        try {
          if ((await evaluate(expression)) === expected) return;
        } catch {
          // Runtime.evaluate can briefly lose its execution context during reload.
        }
        await delay(50);
      }
      throw new Error(`Browser did not reach expected state: ${label}`);
    };
    const profileList = async () =>
      evaluate("fetch('/api/profiles?page=1&page_size=20').then(r => r.json())");
    const setProfileForm = async (values) =>
      evaluate(`(() => {
        for (const [id, value] of Object.entries(${JSON.stringify(values)})) {
          const input = document.getElementById(id);
          if (input.type === 'checkbox') input.checked = value;
          else input.value = value;
          input.dispatchEvent(new Event('input', { bubbles: true }));
        }
        document.getElementById('profile-form').requestSubmit();
      })()`);

    await waitUntil("document.readyState", "complete", "document ready");
    await waitUntil(
      "typeof globalThis.PersonaApi === 'object'",
      true,
      "frontend API client initialization",
    );
    await waitUntil(
      "document.getElementById('show-register') !== null",
      true,
      "application page served by Rust backend",
    );

    const missingCsrfStatus = await evaluate(`(async () => {
      const response = await fetch('/api/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: ${JSON.stringify(`${username}_csrf`)},
          password: ${JSON.stringify(password)}
        })
      });
      return response.status;
    })()`);
    assert.equal(missingCsrfStatus, 403, "real backend must reject a mutation without CSRF");

    await evaluate("document.getElementById('show-register').click()");
    await waitUntil(
      "document.getElementById('register-panel').hidden === false",
      true,
      "registration view activation",
    );
    await evaluate(`(() => {
      document.getElementById('register-username').value = ${JSON.stringify(username)};
      document.getElementById('register-password').value = ${JSON.stringify(password)};
      document.getElementById('register-form').requestSubmit();
    })()`);
    await waitUntil(
      "(() => { const panel = document.getElementById('recovery-panel'); return panel ? !panel.hidden : false; })()",
      true,
      "registration against temporary Rust backend",
    );
    const recoveryKey = await evaluate(
      "document.getElementById('recovery-key').textContent",
    );
    assert.ok(/^[0-9a-f]{64}$/.test(recoveryKey));
    assert.equal(await evaluate("document.getElementById('show-login').disabled"), true);

    await evaluate("document.getElementById('acknowledge-recovery-key').click()");
    await waitUntil(
      "document.getElementById('recovery-key').textContent",
      "",
      "recovery key cleared from the page",
    );
    await evaluate(`(() => {
      document.getElementById('login-username').value = ${JSON.stringify(username)};
      document.getElementById('login-password').value = ${JSON.stringify(password)};
      document.getElementById('login-form').requestSubmit();
    })()`);
    await waitUntil(
      "!document.getElementById('dashboard-view').hidden",
      true,
      "authenticated dashboard after real backend login",
    );
    assert.equal(
      await evaluate("document.getElementById('dashboard-username').textContent"),
      username,
    );
    await waitUntil(
      "document.getElementById('login-password').value",
      "",
      "login password clears after authentication completes",
    );
    assert.equal(await evaluate("document.getElementById('login-password').value"), "");

    const separateSessionCookie = await createSeparateSession(
      port,
      username,
      password,
    );
    assert.ok(separateSessionCookie);
    assert.equal(
      (await fetch(`http://127.0.0.1:${port}/api/me`, {
        headers: { Cookie: separateSessionCookie },
      })).status,
      200,
      "a second independent synthetic session should be active before password change",
    );

    await waitUntil(
      "document.getElementById('locked-vault').hidden === false",
      true,
      "new authenticated session starts with a locked vault",
    );
    await evaluate(`(() => {
      document.getElementById('unlock-password').value = 'incorrect synthetic password';
      document.getElementById('unlock-form').requestSubmit();
    })()`);
    await waitUntil(
      "document.getElementById('unlock-error').textContent.length > 0",
      true,
      "incorrect vault password rejection",
    );
    assert.equal(
      await evaluate("document.getElementById('unlocked-vault').hidden"),
      true,
    );

    await evaluate(`(() => {
      document.getElementById('unlock-password').value = ${JSON.stringify(password)};
      document.getElementById('unlock-form').requestSubmit();
    })()`);
    await waitUntil(
      "document.getElementById('unlocked-vault').hidden === false",
      true,
      "vault unlock with the correct password",
    );
    await waitUntil(
      "!document.getElementById('profiles-empty').hidden",
      true,
      "empty real-backend profile collection",
    );
    await evaluate("document.getElementById('add-profile-button').click()");
    await waitUntil(
      "!document.getElementById('profile-form-view').hidden",
      true,
      "real-backend profile creation form",
    );
    await evaluate(`(async () => {
      const canvas = document.createElement('canvas');
      canvas.width = 24;
      canvas.height = 24;
      const context = canvas.getContext('2d');
      context.fillStyle = '#347b69';
      context.fillRect(0, 0, canvas.width, canvas.height);
      const blob = await new Promise((resolve, reject) =>
        canvas.toBlob(value => value ? resolve(value) : reject(new Error('synthetic image encode failed')), 'image/jpeg', 0.9));
      const transfer = new DataTransfer();
      transfer.items.add(new File([blob], 'synthetic-profile.jpg', { type: 'image/jpeg' }));
      const photoInput = document.getElementById('profile-photo-input');
      photoInput.files = transfer.files;
      photoInput.dispatchEvent(new Event('change', { bubbles: true }));
      return true;
    })()`);
    await waitUntil(
      "!document.getElementById('profile-photo-preview').hidden",
      true,
      "normalized synthetic photo preview",
    );
    const privateProfileMarker = "RealBackendPrivateProfileMarker-5c9e731a";
    await setProfileForm({
      "profile-full-name": "Real Backend Synthetic Person",
      "profile-preferred-name": "Synthetic",
      "profile-date-of-birth": "1990-02-28",
      "profile-phones": "+1 555 010 1234",
      "profile-emails": "person@example.test",
      "profile-website": "https://example.test/person",
      "profile-occupation": "Synthetic Engineer",
      "profile-github": "https://github.com/example",
      "profile-other-social": "Portfolio | https://example.test/portfolio",
      "profile-relationship": "Friend",
      "profile-interests": "Synthetic testing",
      "profile-important-dates": "Met | 2020-05-12",
      "profile-tags": "synthetic\nbrowser",
      "profile-favorite": true,
      "profile-notes": privateProfileMarker,
    });
    await waitUntil(
      "document.getElementById('profile-detail-content').textContent.includes('Real Backend Synthetic Person')",
      true,
      "profile detail returned by the real backend",
    );
    assert.equal(
      await evaluate("document.querySelector('#profile-detail-content .profile-detail-photo') !== null"),
      true,
      "normalized photo should render in the profile detail",
    );
    const contactDownload = await evaluate(`(async () => {
      const panel = document.querySelector('#profile-detail-content .contact-export');
      if (!panel) throw new Error('Contact export is missing');
      panel.open = true;
      const create = URL.createObjectURL;
      const click = HTMLAnchorElement.prototype.click;
      let blob, filename;
      URL.createObjectURL = function (value) { blob = value; return create.call(URL, value); };
      HTMLAnchorElement.prototype.click = function () {
        if (this.download) filename = this.download;
        else click.call(this);
      };
      try {
        panel.querySelector('button').click();
        return { filename, type: blob?.type, text: blob ? await blob.text() : '' };
      } finally {
        URL.createObjectURL = create;
        HTMLAnchorElement.prototype.click = click;
        panel.open = false;
      }
    })()`);
    assert.equal(contactDownload.filename, "persona-contact.vcf");
    assert.ok(contactDownload.type.startsWith("text/vcard"));
    assert.ok(contactDownload.text.includes("FN:Real Backend Synthetic Person"));
    assert.ok(contactDownload.text.includes("EMAIL:person@example.test"));
    assert.ok(!contactDownload.text.includes(privateProfileMarker));
    assert.ok(!contactDownload.text.includes("1990-02-28"));
    let realProfileList = await profileList();
    assert.equal(realProfileList.items.length, 1);
    assert.equal(realProfileList.items[0].favorite, true);
    assert.equal(realProfileList.items[0].tags.join(","), "synthetic,browser");
    const realProfileId = realProfileList.items[0].profile_id;
    await waitUntil(
      "document.getElementById('profile-stat-total').textContent === '1'",
      true,
      "dashboard decrypts owner-scoped collection statistics",
    );
    await evaluate("document.getElementById('profile-detail-back').click()");
    await evaluate(`(() => {
      document.getElementById('profile-search-query').value = ${JSON.stringify(privateProfileMarker)};
      document.getElementById('profile-search-form').requestSubmit();
    })()`);
    await waitUntil(
      "document.getElementById('profile-search-status').textContent.includes('Private scan complete')",
      true,
      "private note search completes through POST",
    );
    assert.equal(
      await evaluate("document.querySelectorAll('.profile-card').length"),
      1,
      "private note search should find only its matching profile",
    );
    assert.equal(
      await evaluate(`location.search === '' &&
        performance.getEntriesByType('resource')
          .filter(entry => entry.name.includes('/api/profiles/search'))
          .every(entry => !entry.name.includes(${JSON.stringify(privateProfileMarker)}))`),
      true,
      "private search terms must not enter the URL or resource history",
    );
    await evaluate(`(() => {
      document.getElementById('profile-search-query').value = '';
      document.getElementById('profile-filter-category').value = 'Friend';
      document.getElementById('profile-filter-favorite').value = 'true';
      document.getElementById('profile-filter-tags').value = 'synthetic, browser';
      document.getElementById('profile-sort').value = 'name_asc';
      document.getElementById('profile-filter-panel').open = true;
      document.getElementById('profile-search-form').requestSubmit();
    })()`);
    await waitUntil(
      "document.getElementById('profile-search-status').textContent.includes('Private scan complete')",
      true,
      "combined encrypted tags, category and favorite filters complete",
    );
    assert.equal(
      await evaluate("document.querySelectorAll('.profile-card').length"),
      1,
      "combined private filters should retain the matching profile",
    );
    await evaluate("document.getElementById('profile-list-view-button').click()");
    assert.equal(
      await evaluate("document.getElementById('profiles-grid').classList.contains('is-list')"),
      true,
      "list display mode should be available",
    );
    assert.equal(
      await evaluate("window.innerWidth >= 768 && document.documentElement.scrollWidth <= window.innerWidth"),
      true,
      "the dashboard should fit the desktop viewport without horizontal overflow",
    );
    await devTools.send("Emulation.setDeviceMetricsOverride", {
      width: 390,
      height: 844,
      deviceScaleFactor: 1,
      mobile: true,
    });
    assert.equal(
      await evaluate("document.documentElement.scrollWidth <= window.innerWidth"),
      true,
      "the dashboard should not overflow horizontally on a mobile viewport",
    );
    await devTools.send("Emulation.clearDeviceMetricsOverride");
    await evaluate("document.getElementById('profile-grid-view').click()");
    await evaluate("document.getElementById('profile-detail-back').click()");
    await evaluate("document.getElementById('profile-filter-clear').click()");
    await waitUntil(
      "document.getElementById('profile-search-status').textContent.includes('Private scan complete')",
      true,
      "clearing organization filters restores the collection",
    );
    await waitUntil(
      "document.getElementById('profile-search-cancel').hidden",
      true,
      "combined filter scan releases its cancellation control",
    );
    const isolatedUsername = `${username}_isolated`;
    const isolatedPassword = "Synthetic isolated account passphrase";
    const isolatedSessionCookie = await createSyntheticAccount(
      port,
      isolatedUsername,
      isolatedPassword,
    );
    assert.equal(
      (await fetch(`http://127.0.0.1:${port}/api/profiles`, {
        headers: { Cookie: isolatedSessionCookie },
      })).status,
      423,
      "a different account also needs its own unlocked vault",
    );
    await unlockSeparateSession(port, isolatedSessionCookie, isolatedPassword);
    const isolatedListResponse = await fetch(
      `http://127.0.0.1:${port}/api/profiles`,
      { headers: { Cookie: isolatedSessionCookie } },
    );
    assert.equal(isolatedListResponse.status, 200);
    assert.deepEqual(
      (await isolatedListResponse.json()).items,
      [],
      "the second synthetic account must not list the owner's profile",
    );
    assert.equal(
      (await fetch(
        `http://127.0.0.1:${port}/api/profiles/${realProfileId}`,
        { headers: { Cookie: isolatedSessionCookie } },
      )).status,
      404,
      "the second synthetic account must not read the owner's profile",
    );

    await evaluate("document.querySelector('.profile-card').click()");
    await waitUntil(
      "document.getElementById('profile-detail-content').textContent.includes('Real Backend Synthetic Person')",
      true,
      "owner opens the profile to share",
    );
    await evaluate(`(() => {
      [...document.querySelectorAll('.profile-detail-actions button')]
        .find(button => button.textContent.includes('Share snapshot')).click();
      document.getElementById('share-recipient-username').value = ${JSON.stringify(isolatedUsername)};
      const basic = document.querySelector('#share-create-form input[name="basic"]');
      basic.checked = true;
      basic.dispatchEvent(new Event('input', { bubbles: true }));
      document.getElementById('preview-share').click();
    })()`);
    await waitUntil(
      "document.getElementById('share-preview').hidden === false",
      true,
      "real-backend server-projected sharing preview",
    );
    assert.equal(
      await evaluate("document.getElementById('share-preview-content').textContent.includes('Real Backend Synthetic Person')"),
      true,
    );
    assert.equal(
      await evaluate("document.getElementById('share-preview-content').textContent.includes('RealBackendPrivateProfileMarker-5c9e731a')"),
      false,
      "unselected private notes must not appear in the preview",
    );
    await evaluate("document.getElementById('confirm-share-create').click()");
    await waitUntil(
      "document.querySelector('#sharing-outgoing .sharing-state-pending') !== null",
      true,
      "real encrypted invitation appears in the owner's collection",
    );
    const outgoingShares = await evaluate(
      "fetch('/api/shares/outgoing?page=1&page_size=50').then(response => response.json())",
    );
    assert.equal(outgoingShares.items.length, 1);
    assert.equal(outgoingShares.items[0].recipient_username, isolatedUsername);
    assert.equal(
      JSON.stringify(outgoingShares).includes(privateProfileMarker),
      false,
      "owner metadata list must not contain profile content",
    );
    const shareId = outgoingShares.items[0].share_id;
    const acceptInvitation = await postWithSession(
      port,
      isolatedSessionCookie,
      `/api/shares/${shareId}/accept`,
      {},
    );
    assert.equal(acceptInvitation.status, 200);
    const acceptedSnapshotResponse = await fetch(
      `http://127.0.0.1:${port}/api/shares/${shareId}/snapshot`,
      { headers: { Cookie: isolatedSessionCookie } },
    );
    assert.equal(acceptedSnapshotResponse.status, 200);
    assert.equal(acceptedSnapshotResponse.headers.get("cache-control"), "no-store");
    const acceptedSnapshot = await acceptedSnapshotResponse.json();
    assert.equal(
      acceptedSnapshot.snapshot.fields.basic.full_name,
      "Real Backend Synthetic Person",
    );
    assert.equal(acceptedSnapshot.snapshot.fields.contact, undefined);
    assert.equal(acceptedSnapshot.snapshot.fields.personal_notes, undefined);
    await evaluate(`(() => {
      window.confirm = () => true;
      document.querySelector('#sharing-outgoing .button-danger').click();
    })()`);
    await waitUntil(
      "document.querySelector('#sharing-outgoing .sharing-state-revoked') !== null",
      true,
      "owner revokes the real-backend invitation",
    );
    const revokedSnapshotResponse = await fetch(
      `http://127.0.0.1:${port}/api/shares/${shareId}/snapshot`,
      { headers: { Cookie: isolatedSessionCookie } },
    );
    assert.equal(revokedSnapshotResponse.status, 404);

    const privateProfileDb = new DatabaseSync(databasePath);
    try {
      const encryptedProfile = privateProfileDb
        .prepare("SELECT ciphertext FROM profiles WHERE id = ?")
        .get(realProfileId);
      assert.ok(encryptedProfile);
      assert.equal(
        Buffer.from(encryptedProfile.ciphertext).includes(Buffer.from(privateProfileMarker)),
        false,
        "profile notes must not be stored in plaintext",
      );
    } finally {
      privateProfileDb.close();
    }

    await evaluate("document.querySelector('#profile-detail-content .profile-detail-actions button').click()");
    await waitUntil(
      "!document.getElementById('profile-form-view').hidden",
      true,
      "real-backend profile edit form",
    );
    await setProfileForm({
      "profile-full-name": "Updated Real Backend Synthetic Person",
      "profile-notes": "UpdatedBackendPrivateProfileMarker-60e67",
    });
    await waitUntil(
      "document.getElementById('profile-detail-content').textContent.includes('Updated Real Backend Synthetic Person')",
      true,
      "profile update returned by the real backend",
    );
    assert.equal(
      await evaluate("document.querySelector('#profile-detail-content .profile-detail-photo') !== null"),
      true,
      "editing other fields should preserve the encrypted photograph",
    );

    await evaluate("globalThis.__personaRefreshProbe = 'before-reload'");
    await devTools.send("Page.reload", { ignoreCache: true });
    await waitUntilAfterNavigation(
      "typeof globalThis.__personaRefreshProbe === 'undefined'",
      true,
      "a fresh browser document after refresh",
    );
    await waitUntilAfterNavigation(
      "document.readyState",
      "complete",
      "page load after refresh",
    );
    await waitUntilAfterNavigation(
      "!document.getElementById('unlocked-vault').hidden",
      true,
      "unlocked session restored after refresh",
    );
    await waitUntilAfterNavigation(
      "document.querySelectorAll('.profile-card').length === 1",
      true,
      "profile card restored after browser refresh",
    );
    assert.equal(
      await evaluate("document.getElementById('profile-search-query').value === ''"),
      true,
      "sensitive search terms must not survive browser refresh",
    );
    await evaluate("document.querySelector('.profile-card').click()");
    await waitUntil(
      "document.getElementById('profile-detail-content').textContent.includes('Updated Real Backend Synthetic Person')",
      true,
      "encrypted profile details restored after browser refresh",
    );

    await evaluate("globalThis.__personaRestartProbe = 'before-restart'");
    await stopProcess(backend);
    backend = startTemporaryBackend();
    await waitForBackend(port, backend, () => backendLogs);
    await checkDashboard(port);
    await devTools.send("Page.reload", { ignoreCache: true });
    await waitUntilAfterNavigation(
      "typeof globalThis.__personaRestartProbe === 'undefined'",
      true,
      "a fresh browser document after backend restart",
    );
    await waitUntilAfterNavigation(
      "!document.getElementById('locked-vault').hidden",
      true,
      "vault requires unlock after backend restart",
    );
    assert.equal(
      await evaluate(
        "document.getElementById('profile-detail-content').textContent === '' && document.getElementById('profiles-grid').children.length === 0 && document.getElementById('profile-full-name').value === ''",
      ),
      true,
      "backend restart must not retain decrypted profile DOM",
    );
    await evaluate(`(() => {
      document.getElementById('unlock-password').value = ${JSON.stringify(password)};
      document.getElementById('unlock-form').requestSubmit();
    })()`);
    await waitUntil(
      "document.getElementById('unlocked-vault').hidden === false",
      true,
      "vault unlock after backend restart",
    );
    await waitUntil(
      "document.querySelectorAll('.profile-card').length === 1",
      true,
      "profile card restored after backend restart",
    );
    await evaluate("document.querySelector('.profile-card').click()");
    await waitUntil(
      "document.getElementById('profile-detail-content').textContent.includes('Updated Real Backend Synthetic Person')",
      true,
      "encrypted profile details restored after backend restart",
    );

    await evaluate("document.getElementById('lock-vault-button').click()");
    await waitUntil(
      "document.getElementById('locked-vault').hidden === false",
      true,
      "explicit vault lock",
    );
    assert.equal(
      await evaluate(
        "document.getElementById('profile-detail-content').textContent === '' && document.getElementById('profiles-grid').children.length === 0 && document.getElementById('profile-full-name').value === ''",
      ),
      true,
      "locking must clear decrypted profile DOM and editor state",
    );
    assert.equal(
      await evaluate("fetch('/api/profiles').then(response => response.status)"),
      423,
      "the real backend must reject profile access after vault lock",
    );
    await evaluate(`(() => {
      document.getElementById('unlock-password').value = ${JSON.stringify(password)};
      document.getElementById('unlock-form').requestSubmit();
    })()`);
    await waitUntil(
      "document.getElementById('unlocked-vault').hidden === false",
      true,
      "second vault unlock",
    );
    await waitUntil(
      "document.querySelectorAll('.profile-card').length === 1",
      true,
      "profile persistence after vault unlock",
    );
    assert.equal(
      await evaluate("document.querySelector('.profile-card img') !== null"),
      true,
      "encrypted profile photograph should load after relock",
    );

    await evaluate(`(() => {
      document.getElementById('current-password').value = ${JSON.stringify(password)};
      document.getElementById('new-password').value = ${JSON.stringify(replacementPassword)};
      document.getElementById('password-change-form').requestSubmit();
    })()`);
    await waitUntil(
      "!document.getElementById('auth-view').hidden",
      true,
      "password change requires fresh authentication",
    );
    assert.equal(
      await evaluate("(async () => (await fetch('/api/me')).status)()"),
      401,
      "password change revokes the current session",
    );
    assert.equal(
      (await fetch(`http://127.0.0.1:${port}/api/me`, {
        headers: { Cookie: separateSessionCookie },
      })).status,
      401,
      "password change revokes other account sessions too",
    );

    await evaluate(`(() => {
      document.getElementById('login-username').value = ${JSON.stringify(username)};
      document.getElementById('login-password').value = ${JSON.stringify(password)};
      document.getElementById('login-form').requestSubmit();
    })()`);
    await waitUntil(
      "document.getElementById('status-message').classList.contains('is-error')",
      true,
      "old password rejected after password change",
    );
    assert.equal(
      await evaluate("document.getElementById('dashboard-view').hidden"),
      true,
    );

    await evaluate(`(() => {
      document.getElementById('login-username').value = ${JSON.stringify(username)};
      document.getElementById('login-password').value = ${JSON.stringify(replacementPassword)};
      document.getElementById('login-form').requestSubmit();
    })()`);
    await waitUntil(
      "document.getElementById('locked-vault').hidden === false",
      true,
      "new password authenticates to a locked vault",
    );
    await evaluate(`(() => {
      document.getElementById('unlock-password').value = ${JSON.stringify(replacementPassword)};
      document.getElementById('unlock-form').requestSubmit();
    })()`);
    await waitUntil(
      "document.getElementById('unlocked-vault').hidden === false",
      true,
      "new password unlocks the rewrapped DEK",
    );
    await waitUntil(
      "document.querySelectorAll('.profile-card').length === 1",
      true,
      "profile ciphertext survives password change",
    );

    await evaluate("document.getElementById('logout-button').click()");
    await waitUntil(
      "document.getElementById('dashboard-view').hidden",
      true,
      "logout after vault unlock",
    );
    assert.equal(
      await evaluate("document.getElementById('auth-view').hidden"),
      false,
    );
    assert.equal(
      await evaluate(
        "document.getElementById('profile-detail-content').textContent === '' && document.getElementById('profiles-grid').children.length === 0 && document.getElementById('profile-full-name').value === '' && document.getElementById('profile-photo-preview').hidden && !document.getElementById('profile-photo-preview').hasAttribute('src')",
      ),
      true,
      "logout must clear profile details, cards, form values and photo preview from the DOM",
    );
    assert.equal(
      await evaluate("(async () => (await fetch('/api/me')).status)()"),
      401,
      "logout-all must revoke the backend session",
    );
    assert.equal(
      await evaluate("localStorage.length === 0 && sessionStorage.length === 0"),
      true,
      "the browser must not persist credentials or recovery keys",
    );

    async function submit(formId, fields) {
      await waitUntil(`(() => {
        const form = document.getElementById(${JSON.stringify(formId)});
        return !!form && !form.closest('[hidden], [inert]') && !form.querySelector('[type=submit]').disabled;
      })()`, true, `${formId} available`);
      await evaluate(`(() => {
        for (const [id, value] of Object.entries(${JSON.stringify(fields)})) {
          const input = document.getElementById(id);
          if (input.type === 'checkbox') input.checked = value;
          else input.value = value;
        }
        document.getElementById(${JSON.stringify(formId)}).requestSubmit();
      })()`);
    }
    const visible = (id) => waitUntil(`!document.getElementById('${id}').closest('[hidden]')`, true, `${id} visible`);
    const click = async (id) => {
      await visible(id);
      await waitUntil(`!document.getElementById('${id}').disabled`, true, `${id} enabled`);
      await evaluate(`document.getElementById('${id}').click()`);
    };
    const loginAs = (name, pass) => submit("login-form", { "login-username": name, "login-password": pass });
    const unlockWith = (pass) => submit("unlock-form", { "unlock-password": pass });
    const recover = (name, key, pass) => submit("reset-form", {
      "reset-username": name, "reset-key": key, "reset-password": pass, "reset-confirm": pass,
    });
    const waitRecovered = () => waitUntil(
      "document.getElementById('status-message').textContent.includes('Account recovered')", true, "fresh login required",
    );
    const waitRejected = () => waitUntil(
      "document.getElementById('status-message').textContent.includes('could not be recovered')", true, "generic refusal",
    );
    const noStorage = `localStorage.length === 0 && sessionStorage.length === 0 &&
      (await indexedDB.databases()).length === 0 && (await caches.keys()).length === 0 && location.search === '' && location.hash === ''`;

    await loginAs(username, replacementPassword);
    await unlockWith(replacementPassword);
    await visible("unlocked-vault");
    const secondCookie = await createSeparateSession(port, username, replacementPassword);
    assert.ok(secondCookie);
    // Retain the original unlocked tab and a second independent session while
    // resetting anonymously in a distinct, disposable Chrome cookie/storage context.
    ownerTab = devTools;
    const version = await (await fetch(`http://127.0.0.1:${debuggingPort}/json/version`)).json();
    browserControl = await connectDevTools(version.webSocketDebuggerUrl);
    const { browserContextId } = await browserControl.send("Target.createBrowserContext", { disposeOnDetach: true });
    const { targetId } = await browserControl.send("Target.createTarget", { browserContextId, url: `http://127.0.0.1:${port}/` });
    const targets = await (await fetch(`http://127.0.0.1:${debuggingPort}/json/list`)).json();
    devTools = await connectDevTools(targets.find((page) => page.id === targetId).webSocketDebuggerUrl);
    await waitUntil("typeof globalThis.PersonaApi === 'object'", true, "isolated recovery context");
    const recoveredPassword = "Recovered synthetic browser credential";
    await click("forgot-password");
    await recover(username, "00".repeat(32), recoveredPassword);
    await waitRejected();
    await recover(username, recoveryKey, recoveredPassword);
    await waitRecovered();
    assert.equal(await evaluate("fetch('/api/me').then(r => r.status)"), 401);
    const revoked = await ownerTab.send("Runtime.evaluate", {
      expression: "fetch('/api/vault/status').then(r => r.status)", awaitPromise: true, returnByValue: true,
    });
    assert.equal(revoked.result.value, 401);
    assert.equal((await fetch(`http://127.0.0.1:${port}/api/me`, { headers: { Cookie: secondCookie } })).status, 401);
    await loginAs(username, replacementPassword);
    await waitUntil("document.getElementById('status-message').classList.contains('is-error')", true, "old login revoked");
    await loginAs(username, recoveredPassword);
    await visible("locked-vault");
    await unlockWith(recoveredPassword);
    await visible("unlocked-vault");
    await waitUntil(
      "document.querySelectorAll('.profile-card').length === 1",
      true,
      "profile ciphertext survives recovery reset",
    );
    await evaluate("document.querySelector('.profile-card').click()");
    await waitUntil(
      "document.getElementById('profile-detail-content').textContent.includes('Updated Real Backend Synthetic Person')",
      true,
      "recovered account can decrypt its existing profile",
    );
    await evaluate("document.querySelectorAll('.profile-detail-actions button')[3].click()");
    await waitUntil(
      "document.getElementById('profile-delete-dialog').open",
      true,
      "real-backend profile delete confirmation",
    );
    await evaluate("document.getElementById('confirm-profile-delete').click()");
    await waitUntil(
      "!document.getElementById('profiles-empty').hidden",
      true,
      "real-backend profile deletion",
    );
    await submit("rotate-form", { "rotate-password": recoveredPassword, "rotate-confirm": true });
    await visible("recovery-panel");
    const rotatedKey = await evaluate("document.getElementById('recovery-key').textContent");
    assert.ok(/^[0-9a-f]{64}$/.test(rotatedKey) && rotatedKey !== recoveryKey);
    assert.ok(await evaluate("document.getElementById('dashboard-view').inert"));
    assert.ok(await evaluate("document.getElementById('delivery-notice').textContent.includes('previous key')"));
    await click("acknowledge-recovery-key");
    assert.ok(await evaluate("document.getElementById('recovery-key').textContent === ''"));
    await click("logout-button");
    await click("forgot-password");
    await recover(username, recoveryKey, replacementPassword);
    await waitRejected();
    await recover(username, rotatedKey, replacementPassword);
    await waitRecovered();

    const legacy = `${username}_legacy`;
    await click("show-register");
    await submit("register-form", { "register-username": legacy, "register-password": password });
    await visible("recovery-panel");
    const legacyKey = await evaluate("document.getElementById('recovery-key').textContent");
    assert.ok(/^[0-9a-f]{64}$/.test(legacyKey));
    await click("acknowledge-recovery-key");
    // Reproduce the pre-0003 row set in this test's private database only.
    const fixtureDb = new DatabaseSync(databasePath);
    try {
      assert.equal(fixtureDb.prepare(`DELETE FROM password_key_envelopes
        WHERE account_id=(SELECT id FROM accounts WHERE username=?)`).run(legacy).changes, 1);
    } finally {
      fixtureDb.close();
    }
    await loginAs(legacy, password);
    await visible("migration-required");
    await click("start-migration");
    await recover(legacy, legacyKey, recoveredPassword);
    await waitRecovered();
    await loginAs(legacy, recoveredPassword);
    await unlockWith(recoveredPassword);
    await visible("unlocked-vault");
    assert.ok(await evaluate(`(async () => ${noStorage})()`));
    const originalStorage = await ownerTab.send("Runtime.evaluate", {
      expression: `(async () => ${noStorage})()`, awaitPromise: true, returnByValue: true,
    });
    assert.equal(originalStorage.result.value, true);
    console.log("Real-backend Chrome passed: encrypted profile/photo CRUD, sharing preview/invitation/recipient acceptance and read/revocation, dashboard and private search/filtering, URL/history privacy, desktop/mobile layout, refresh/restart persistence, second-account isolation, lock/logout cleanup, password/recovery persistence, rotation, legacy migration, and empty client storage.");
  } catch (error) {
    console.error("Backend browser integration diagnostics:", {
      chromeExitCode: chrome?.exitCode,
      backendExitCode: backend?.exitCode,
      backendLogs,
    });
    throw error;
  } finally {
    devTools?.close();
    ownerTab?.close();
    browserControl?.close();
    await stopProcess(chrome);
    await stopProcess(backend);
    await rm(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    await rm(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}

await main();
