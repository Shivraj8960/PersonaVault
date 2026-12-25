"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");

globalThis.PERSONA_CONFIG = require("../config.js");
const PersonaApi = require("../api.js");

test("API requests remain same-origin and send JSON without browser storage", async () => {
  let captured;
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, options) => {
    if (url.startsWith("/api/csrf")) {
      return {
        ok: true,
        status: 200,
        headers: { get: () => "application/json" },
        json: async () => ({ csrf_token: "synthetic-csrf-token" }),
      };
    }
    captured = { url, options };
    return {
      ok: true,
      status: 201,
      headers: { get: () => "application/json" },
      json: async () => ({ id: "synthetic-account" }),
    };
  };

  try {
    const response = await PersonaApi.post("/register", { username: "fixture" });
    assert.equal(response.id, "synthetic-account");
    assert.equal(captured.url, "/api/register");
    assert.equal(captured.options.credentials, "same-origin");
    assert.equal(captured.options.cache, "no-store");
    assert.equal(captured.options.headers["Content-Type"], "application/json");
    assert.equal(captured.options.headers["X-CSRF-Token"], "synthetic-csrf-token");
    assert.equal(captured.options.body, JSON.stringify({ username: "fixture" }));
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("binary export requests remain same-origin, CSRF-protected, JSON-in, no-store-out", async () => {
  const originalFetch = globalThis.fetch;
  let captured;
  globalThis.fetch = async (url, options) => {
    if (url.startsWith("/api/csrf")) {
      return Response.json({ csrf_token: "synthetic-backup-csrf" });
    }
    captured = { url, options };
    return new Response(new Uint8Array([80, 86, 66, 65, 67, 75, 85, 80]), {
      status: 200,
      headers: { "Content-Type": "application/octet-stream" },
    });
  };
  try {
    const input = { account_password: "synthetic password", backup_passphrase: "synthetic backup passphrase" };
    const blob = await PersonaApi.postBlob("/backups/export", input);
    assert.equal(captured.url, "/api/backups/export");
    assert.equal(captured.options.method, "POST");
    assert.equal(captured.options.credentials, "same-origin");
    assert.equal(captured.options.cache, "no-store");
    assert.equal(captured.options.headers["Content-Type"], "application/json");
    assert.equal(captured.options.headers["X-CSRF-Token"], "synthetic-backup-csrf");
    assert.equal(captured.options.body, JSON.stringify(input));
    assert.equal(await blob.text(), "PVBACKUP");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("API errors use the structured server message and status", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) =>
    url.startsWith("/api/csrf")
      ? {
          ok: true,
          status: 200,
          headers: { get: () => "application/json" },
          json: async () => ({ csrf_token: "synthetic-csrf-token" }),
        }
      : {
          ok: false,
          status: 409,
          headers: { get: () => "application/json" },
          json: async () => ({
            error: { code: "conflict", message: "A resource already exists." },
          }),
        };

  try {
    await assert.rejects(PersonaApi.post("/register", {}), (error) => {
      assert.equal(error.name, "ApiError");
      assert.equal(error.status, 409);
      assert.equal(error.code, "conflict");
      assert.equal(error.message, "A resource already exists.");
      return true;
    });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("API client refreshes an expired CSRF token and retries one forbidden mutation", async () => {
  const originalFetch = globalThis.fetch;
  const mutations = [];
  globalThis.fetch = async (url, options) => {
    if (url.startsWith("/api/csrf")) {
      return {
        ok: true,
        status: 200,
        headers: { get: () => "application/json" },
        json: async () => ({ csrf_token: "rotated-synthetic-csrf-token" }),
      };
    }
    mutations.push(options);
    if (mutations.length === 1) {
      return {
        ok: false,
        status: 403,
        headers: { get: () => "application/json" },
        json: async () => ({
          error: { code: "forbidden", message: "The request is not allowed." },
        }),
      };
    }
    return {
      ok: true,
      status: 200,
      headers: { get: () => "application/json" },
      json: async () => ({ unlocked: true }),
    };
  };

  try {
    const response = await PersonaApi.post("/vault/unlock", { password: "synthetic" });
    assert.equal(response.unlocked, true);
    assert.equal(mutations.length, 2);
    assert.equal(mutations[1].headers["X-CSRF-Token"], "rotated-synthetic-csrf-token");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("API client rejects non-local and malformed paths", async () => {
  await assert.rejects(PersonaApi.get("https://example.invalid"), TypeError);
  await assert.rejects(PersonaApi.get("//example.invalid/path"), TypeError);
});

test("204 responses are handled without attempting to parse a body", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) =>
    url.startsWith("/api/csrf")
      ? {
          ok: true,
          status: 200,
          headers: { get: () => "application/json" },
          json: async () => ({ csrf_token: "synthetic-csrf-token" }),
        }
      : {
          ok: true,
          status: 204,
          headers: { get: () => null },
          json: async () => {
            throw new Error("204 response must not be parsed");
          },
        };

  try {
    assert.equal(await PersonaApi.post("/logout", {}), null);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("password change refreshes CSRF into the anonymous scope after revoking its session", async () => {
  const originalFetch = globalThis.fetch;
  const csrfRequests = [];
  globalThis.fetch = async (url) => {
    if (url.startsWith("/api/csrf")) {
      csrfRequests.push(url);
      return {
        ok: true,
        status: 200,
        headers: { get: () => "application/json" },
        json: async () => ({ csrf_token: `synthetic-token-${csrfRequests.length}` }),
      };
    }
    return {
      ok: true,
      status: 204,
      headers: { get: () => null },
    };
  };

  try {
    assert.equal(await PersonaApi.post("/password/change", {
      current_password: "synthetic current passphrase",
      new_password: "synthetic new passphrase",
    }), null);
    assert.equal(csrfRequests.at(-1), "/api/csrf?scope=anonymous");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("reset uses anonymous CSRF and posts credentials only in the body; rotation switches scope", async () => {
  const originalFetch = globalThis.fetch;
  const scopes = [];
  const posts = [];
  globalThis.fetch = async (url, init) => {
    if (url.startsWith("/api/csrf")) {
      scopes.push(url);
      return Response.json({ csrf_token: "synthetic-csrf" });
    }
    posts.push({ url, init });
    return Response.json({ message: "done" });
  };
  try {
    await PersonaApi.post("/recovery/rotate-key", { current_password: "fixture" });
    const input = { username: "fixture", recovery_key: "synthetic input", new_password: "fixture" };
    await PersonaApi.post("/recovery/reset-password", input);
    assert.deepEqual(scopes.slice(-2), ["/api/csrf", "/api/csrf?scope=anonymous"]);
    assert.equal(posts[1].url, "/api/recovery/reset-password");
    assert.ok(posts[1].init.body === JSON.stringify(input));
    assert.equal(posts[1].init.cache, "no-store");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("recovery surfaces retry-after and never retries an ambiguous rotation", async () => {
  const originalFetch = globalThis.fetch;
  let rotations = 0;
  globalThis.fetch = async (url) => {
    if (url.startsWith("/api/csrf")) return Response.json({ csrf_token: "fixture" });
    if (url.endsWith("rotate-key")) {
      rotations++;
      throw new TypeError("Connection lost");
    }
    return Response.json({ error: { code: "rate_limited" } }, { status: 429, headers: { "Retry-After": "60" } });
  };
  try {
    await assert.rejects(PersonaApi.post("/recovery/reset-password", {}), { status: 429, retryAfter: 60 });
    await assert.rejects(PersonaApi.post("/recovery/rotate-key", {}), TypeError);
    assert.equal(rotations, 1);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("profile PUT and DELETE use session CSRF, same-origin JSON, and no-store requests", async () => {
  const originalFetch = globalThis.fetch;
  const requests = [];
  globalThis.fetch = async (url, init) => {
    if (url.startsWith("/api/csrf")) {
      return Response.json({ csrf_token: "synthetic-profile-csrf" });
    }
    requests.push({ url, init });
    return Response.json({ message: "ok" });
  };
  try {
    const profile = { profile: { basic: { full_name: "Synthetic" } } };
    await PersonaApi.put("/profiles/synthetic-id", profile);
    await PersonaApi.delete("/profiles/synthetic-id", {
      expected_revision: "synthetic-revision",
    });
    assert.equal(requests.length, 2);
    assert.equal(requests[0].init.method, "PUT");
    assert.equal(requests[1].init.method, "DELETE");
    for (const { url, init } of requests) {
      assert.equal(url.startsWith("/api/profiles/"), true);
      assert.equal(init.credentials, "same-origin");
      assert.equal(init.cache, "no-store");
      assert.equal(init.headers["Content-Type"], "application/json");
      assert.equal(typeof init.headers["X-CSRF-Token"], "string");
      assert.ok(init.headers["X-CSRF-Token"].length > 0);
    }
    assert.equal(
      requests[1].init.body,
      JSON.stringify({ expected_revision: "synthetic-revision" }),
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("private search sends criteria only in a protected, no-store POST body and supports cancellation", async () => {
  const originalFetch = globalThis.fetch;
  let captured;
  globalThis.fetch = async (url, init) => {
    if (url.startsWith("/api/csrf")) {
      return Response.json({ csrf_token: "synthetic-search-csrf" });
    }
    captured = { url, init };
    return Response.json({ items: [], complete: true, scanned_count: 0 });
  };
  const controller = new AbortController();
  const criteria = {
    query: "Synthetic private query",
    filters: { tags: ["Synthetic"] },
    sort: "name_asc",
  };
  try {
    await PersonaApi.post("/profiles/search", criteria, { signal: controller.signal });
    assert.equal(captured.url, "/api/profiles/search");
    assert.equal(captured.url.includes("Synthetic"), false);
    assert.equal(captured.init.method, "POST");
    assert.equal(captured.init.credentials, "same-origin");
    assert.equal(captured.init.cache, "no-store");
    assert.equal(captured.init.signal, controller.signal);
    assert.equal(captured.init.headers["Content-Type"], "application/json");
    assert.equal(typeof captured.init.headers["X-CSRF-Token"], "string");
    assert.ok(captured.init.headers["X-CSRF-Token"].length > 0);
    assert.equal(captured.init.body, JSON.stringify(criteria));
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("favorite updates use a CSRF-protected PATCH request", async () => {
  const originalFetch = globalThis.fetch;
  let captured;
  globalThis.fetch = async (url, init) => {
    if (url.startsWith("/api/csrf")) {
      return Response.json({ csrf_token: "synthetic-favorite-csrf" });
    }
    captured = { url, init };
    return Response.json({ profile: { profile_id: "synthetic-profile" } });
  };
  try {
    await PersonaApi.patch("/profiles/synthetic-profile/favorite", {
      expected_revision: "synthetic-revision",
      favorite: true,
    });
    assert.equal(captured.url, "/api/profiles/synthetic-profile/favorite");
    assert.equal(captured.init.method, "PATCH");
    assert.equal(captured.init.cache, "no-store");
    assert.equal(typeof captured.init.headers["X-CSRF-Token"], "string");
    assert.ok(captured.init.headers["X-CSRF-Token"].length > 0);
    assert.equal(
      captured.init.body,
      JSON.stringify({ expected_revision: "synthetic-revision", favorite: true }),
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});
