import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { mkdtemp, rm } from "node:fs/promises";
import { join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";

const serverDirectory = resolve(fileURLToPath(new URL("../../server/", import.meta.url)));
const username = `benchmark_${process.pid}`;
const password = "Synthetic private-search benchmark passphrase";

async function reservePort() {
  const listener = createServer();
  await new Promise((resolveListen, reject) => {
    listener.once("error", reject);
    listener.listen(0, "127.0.0.1", resolveListen);
  });
  const port = listener.address().port;
  await new Promise((resolveClose, reject) =>
    listener.close((error) => (error ? reject(error) : resolveClose())),
  );
  return port;
}

async function waitForBackend(port, child, readLogs) {
  for (let attempt = 0; attempt < 1200; attempt += 1) {
    if (child.exitCode !== null) throw new Error(`Temporary backend exited.\n${readLogs()}`);
    try {
      const response = await fetch(`http://127.0.0.1:${port}/api/health`, {
        signal: AbortSignal.timeout(500),
      });
      if (response.ok) return;
    } catch {
      // Startup is still in progress.
    }
    await delay(50);
  }
  throw new Error(`Temporary backend did not start.\n${readLogs()}`);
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

async function csrf(baseUrl, scope, cookie = "") {
  const response = await fetch(`${baseUrl}/api/csrf?scope=${scope}`, {
    headers: cookie ? { Cookie: cookie } : {},
    cache: "no-store",
  });
  assert.equal(response.status, 200);
  const token = (await response.json()).csrf_token;
  const csrfCookie = response.headers.get("set-cookie")?.split(";", 1)[0];
  assert.ok(token && csrfCookie);
  return { token, cookie: csrfCookie };
}

async function mutation(baseUrl, path, method, body, session) {
  const response = await fetch(`${baseUrl}/api${path}`, {
    method,
    headers: {
      "Content-Type": "application/json",
      Cookie: `${session.cookie}; ${session.csrfCookie}`,
      "X-CSRF-Token": session.csrfToken,
      Origin: baseUrl,
    },
    body: JSON.stringify(body),
    cache: "no-store",
    signal: AbortSignal.timeout(30000),
  });
  return response;
}

async function benchmarkSearch(baseUrl, session, expectedCount) {
  const started = performance.now();
  let cursor;
  let scanned = 0;
  let matched = 0;
  let requests = 0;
  while (true) {
    const response = await mutation(
      baseUrl,
      "/profiles/search",
      "POST",
      {
        query: "syntheticbenchmark",
        sort: "name_asc",
        filters: {},
        ...(cursor ? { cursor } : {}),
      },
      session,
    );
    assert.equal(response.status, 200, `search failed at ${expectedCount} profiles`);
    assert.equal(response.headers.get("cache-control"), "no-store");
    const page = await response.json();
    scanned = page.scanned_count;
    matched += page.items.length;
    requests += 1;
    if (page.complete) break;
    assert.equal(typeof page.next_cursor, "string");
    cursor = page.next_cursor;
  }
  assert.equal(scanned, expectedCount);
  assert.equal(matched, expectedCount);
  return { milliseconds: performance.now() - started, requests, scanned, matched };
}

async function benchmarkDashboard(baseUrl, session, expectedCount) {
  const started = performance.now();
  const response = await fetch(`${baseUrl}/api/profiles/dashboard`, {
    headers: { Cookie: session.cookie, Accept: "application/json" },
    cache: "no-store",
    signal: AbortSignal.timeout(60000),
  });
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("cache-control"), "no-store");
  const result = await response.json();
  assert.equal(result.statistics.total_profiles, expectedCount);
  return { milliseconds: performance.now() - started };
}

function median(values) {
  const sorted = [...values].sort((left, right) => left - right);
  return sorted[Math.floor(sorted.length / 2)];
}

async function main() {
  const port = await reservePort();
  const directory = await mkdtemp("/tmp/opencode/personavault-search-benchmark-");
  const databasePath = join(directory, "synthetic.sqlite3");
  const baseUrl = `http://127.0.0.1:${port}`;
  let backendLogs = "";
  let backend;

  try {
    backend = spawn(
      process.env.CARGO || "cargo",
      ["run", "--quiet", "--bin", "personavault"],
      {
        cwd: serverDirectory,
        env: {
          ...process.env,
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
    backend.stderr.setEncoding("utf8");
    backend.stderr.on("data", (chunk) => {
      backendLogs = (backendLogs + chunk).slice(-8000);
    });
    await waitForBackend(port, backend, () => backendLogs);

    const anonymousCsrf = await csrf(baseUrl, "anonymous");
    const registration = await fetch(`${baseUrl}/api/register`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: anonymousCsrf.cookie,
        "X-CSRF-Token": anonymousCsrf.token,
        Origin: baseUrl,
      },
      body: JSON.stringify({ username, password }),
      cache: "no-store",
    });
    assert.equal(registration.status, 201);
    await registration.json();

    const loginCsrf = await csrf(baseUrl, "anonymous");
    const login = await fetch(`${baseUrl}/api/login`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: loginCsrf.cookie,
        "X-CSRF-Token": loginCsrf.token,
        Origin: baseUrl,
      },
      body: JSON.stringify({ username, password }),
      cache: "no-store",
    });
    assert.equal(login.status, 200);
    const sessionCookie = login.headers.get("set-cookie")?.split(";", 1)[0];
    assert.ok(sessionCookie);
    const sessionCsrf = await csrf(baseUrl, "session", sessionCookie);
    const session = {
      cookie: sessionCookie,
      csrfCookie: sessionCsrf.cookie,
      csrfToken: sessionCsrf.token,
    };
    const unlock = await mutation(baseUrl, "/vault/unlock", "POST", { password }, session);
    assert.equal(unlock.status, 200);

    const benchmarkResults = [];
    let profileIndex = 0;
    for (const targetCount of [100, 500, 1000]) {
      while (profileIndex < targetCount) {
        profileIndex += 1;
        const response = await mutation(baseUrl, "/profiles", "POST", {
          profile: {
            basic: { full_name: `SyntheticBenchmark Person ${String(profileIndex).padStart(4, "0")}` },
            personal: {
              tags: ["syntheticbenchmark", "performance"],
              notes: "Synthetic benchmark fixture; no real person data.",
            },
          },
        }, session);
        assert.equal(response.status, 201, `profile ${profileIndex} was not created`);
        await response.body?.cancel();
      }

      const searchTrials = [];
      const dashboardTrials = [];
      for (let trial = 0; trial < 3; trial += 1) {
        searchTrials.push(await benchmarkSearch(baseUrl, session, targetCount));
        dashboardTrials.push(await benchmarkDashboard(baseUrl, session, targetCount));
      }
      benchmarkResults.push({
        profiles: targetCount,
        search_median_ms: Number(median(searchTrials.map((trial) => trial.milliseconds)).toFixed(1)),
        search_requests: searchTrials[0].requests,
        scanned_per_trial: searchTrials[0].scanned,
        matched_per_trial: searchTrials[0].matched,
        dashboard_median_ms: Number(median(dashboardTrials.map((trial) => trial.milliseconds)).toFixed(1)),
      });
    }
    console.log(JSON.stringify({
      benchmark: "synthetic private search and encrypted dashboard",
      trials_per_operation: 3,
      results: benchmarkResults,
    }, null, 2));
  } finally {
    await stopProcess(backend);
    await rm(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}

await main();
