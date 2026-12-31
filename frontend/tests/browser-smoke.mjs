import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { checkDashboard } from "./portable-release.mjs";

const root = new URL("../", import.meta.url);
const chromeBinary = process.env.CHROME_BIN || "/usr/bin/google-chrome";
const recoveryKey = "ab".repeat(32);
const browserPassword = "Synthetic browser passphrase";
const csrfToken = "synthetic-browser-csrf-token";
let mockVaultUnlocked = false;
let mockVaultState = "locked";
let rotations = 0;
let profileSequence = 0;
const mockProfiles = new Map();
const mockShares = [];
const mockIncomingShares = [{
  share_id: "00000000-0000-4000-8000-000000000777",
  profile_id: "00000000-0000-4000-8000-000000000778",
  owner_username: "synthetic_friend",
  recipient_username: "browser_user",
  state: "accepted",
  permission: "read",
  snapshot_revision: "00000000-0000-4000-8000-000000000779",
  snapshot_published_at: new Date().toISOString(),
  created_at: new Date().toISOString(),
  expires_at: null,
  selection: { basic: true, personal_notes: true },
  fields: {
    basic: { full_name: "Incoming Synthetic Person" },
    personal_notes: "INCOMING_PRIVATE_MARKER",
  },
}];
let shareSequence = 0;
let privateSearchCount = 0;
const contentTypes = {
  ".css": "text/css; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
};
const staticFiles = new Map([
  ["/", "index.html"],
  ["/static/config.js", "config.js"],
  ["/static/api.js", "api.js"],
  ["/static/profiles.js", "profiles.js"],
  ["/static/sharing.js", "sharing.js"],
  ["/static/backups.js", "backups.js"],
  ["/static/app.js", "app.js"],
  ["/static/styles.css", "styles.css"],
]);

const server = createServer(async (request, response) => {
  const url = new URL(request.url || "/", "http://127.0.0.1");
  if (request.method === "GET" && staticFiles.has(url.pathname)) {
    const fileName = staticFiles.get(url.pathname);
    const body = await readFile(new URL(fileName, root));
    response.writeHead(200, {
      "Content-Type": contentTypes[fileName.slice(fileName.lastIndexOf("."))],
      "Cache-Control": "no-store",
      "Content-Security-Policy":
        "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'",
    });
    response.end(body);
    return;
  }

  if (request.method === "GET" && url.pathname === "/api/csrf") {
    response.writeHead(200, {
      "Content-Type": "application/json",
      "Set-Cookie": `persona_csrf=${csrfToken}; Path=/; HttpOnly; SameSite=Strict`,
    });
    response.end(JSON.stringify({ csrf_token: csrfToken }));
    return;
  }

  if (request.method === "GET" && url.pathname === "/api/me") {
    response.writeHead(401, { "Content-Type": "application/json" });
    response.end(
      JSON.stringify({
        error: {
          code: "unauthorized",
          message: "Authentication is required or the credentials are invalid.",
        },
      }),
    );
    return;
  }

  if (request.method === "POST" && url.pathname.startsWith("/api/backups/")) {
    assert.equal(request.headers["x-csrf-token"], csrfToken);
    let body = "";
    for await (const chunk of request) body += chunk;
    const input = JSON.parse(body);
    if (url.pathname === "/api/backups/export") {
      assert.equal(input.account_password, browserPassword);
      assert.equal(input.backup_passphrase, "Synthetic browser backup passphrase");
      response.writeHead(200, {
        "Content-Type": "application/octet-stream",
        "Cache-Control": "no-store",
      });
      response.end(Buffer.from("PVBACKUP"));
      return;
    }
    if (url.pathname === "/api/backups/inspect") {
      assert.equal(input.backup_passphrase, "Synthetic browser backup passphrase");
      response.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      response.end(JSON.stringify({
        format_version: 1,
        payload_schema_version: 1,
        created_at: "2026-01-02T03:04:05.678Z",
        profile_count: 2,
        photograph_count: 1,
        duplicate_count: 1,
        duplicate_scan_complete: true,
        duplicate_candidates: [],
        estimated_import_bytes: 2048,
        warnings: [
          "Profiles are added as new encrypted records.",
          "<img src=x onerror=alert(1)> is literal backup metadata",
        ],
      }));
      return;
    }
    if (url.pathname === "/api/backups/import") {
      assert.equal(input.duplicate_handling, "skip_exact_matches");
      response.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      response.end(JSON.stringify({
        imported_count: 1,
        skipped_duplicate_count: 1,
        imported_photograph_count: 1,
        message: "Synthetic import complete",
      }));
      return;
    }
    response.writeHead(404, { "Content-Type": "application/json" });
    response.end(JSON.stringify({ error: { code: "not_found", message: "Not found" } }));
    return;
  }

  if (request.method === "GET" && url.pathname === "/api/vault/status") {
    response.writeHead(200, { "Content-Type": "application/json" });
    response.end(JSON.stringify({
      vault_state: mockVaultState === "migration_required"
        ? "migration_required"
        : mockVaultUnlocked
          ? "unlocked"
          : "locked",
      message: mockVaultState === "migration_required"
        ? "Synthetic recovery migration required"
        : mockVaultUnlocked
          ? "Synthetic unlocked state"
          : "Synthetic locked state",
    }));
    return;
  }

  if (request.method === "GET" && url.pathname === "/api/recovery/status") {
    response.writeHead(200, { "Content-Type": "application/json" });
    response.end(JSON.stringify({ envelope_available: true, rotation_available: mockVaultState !== "migration_required" }));
    return;
  }
  if (request.method === "POST" && url.pathname === "/api/recovery/rotate-key") {
    assert.equal(request.headers["x-csrf-token"], csrfToken);
    rotations++;
    response.writeHead(200, { "Content-Type": "application/json" });
    // Exercise a lost/malformed delivery independently from the real success flow.
    response.end("{}");
    return;
  }
  if (request.method === "POST" && url.pathname === "/api/recovery/reset-password") {
    response.writeHead(429, { "Content-Type": "application/json", "Retry-After": "60" });
    response.end(JSON.stringify({ error: { code: "rate_limited" } }));
    return;
  }

  if (
    request.method === "GET" &&
    ["/api/shares/outgoing", "/api/shares/incoming"].includes(url.pathname)
  ) {
    const items = url.pathname.endsWith("/outgoing")
      ? mockShares.map((share) => ({ ...share }))
      : mockIncomingShares
        .filter((share) => share.state !== "removed")
        .map((share) => ({ ...share }));
    response.writeHead(200, {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
    });
    response.end(JSON.stringify({ items, page: 1, page_size: 50, has_more: false }));
    return;
  }
  const previewShare = url.pathname.match(/^\/api\/profiles\/([^/]+)\/shares\/preview$/);
  const createShare = url.pathname.match(/^\/api\/profiles\/([^/]+)\/shares$/);
  const shareMutation = url.pathname.match(
    /^\/api\/shares\/([^/]+)\/(accept|decline|revoke|remove|refresh)$/,
  );
  const readShare = url.pathname.match(/^\/api\/shares\/([^/]+)\/snapshot$/);
  if (previewShare && request.method === "POST") {
    assert.equal(request.headers["x-csrf-token"], csrfToken);
    let body = "";
    for await (const chunk of request) body += chunk;
    const input = JSON.parse(body);
    const profile = mockProfiles.get(previewShare[1]);
    if (!profile) {
      response.writeHead(404, { "Content-Type": "application/json" });
      response.end(JSON.stringify({ error: { code: "not_found", message: "Not found" } }));
      return;
    }
    const fields = {};
    if (input.selection.basic) {
      const { full_name, preferred_name, date_of_birth, birthplace, pronouns, nationality } = profile.basic;
      fields.basic = { full_name, preferred_name, date_of_birth, birthplace, pronouns, nationality };
    }
    if (input.selection.photo && profile.basic.photo) fields.photo = profile.basic.photo;
    if (input.selection.contact) fields.contact = profile.contact;
    if (input.selection.professional) fields.professional = profile.professional;
    if (input.selection.social_links) fields.social_links = profile.social;
    if (input.selection.interests) {
      fields.interests = {
        interests: profile.personal.interests,
        hobbies: profile.personal.hobbies,
        important_dates: profile.personal.important_dates,
      };
    }
    if (input.selection.relationship_information) {
      fields.relationship_information = {
        relationship_category: profile.personal.relationship_category,
      };
    }
    if (input.selection.tags) fields.tags = profile.personal.tags;
    if (input.selection.personal_notes && profile.personal.notes) {
      fields.personal_notes = profile.personal.notes;
    }
    response.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
    response.end(JSON.stringify({ preview: { fields } }));
    return;
  }
  if (createShare && request.method === "POST") {
    assert.equal(request.headers["x-csrf-token"], csrfToken);
    let body = "";
    for await (const chunk of request) body += chunk;
    const input = JSON.parse(body);
    const profile = mockProfiles.get(createShare[1]);
    if (!profile) {
      response.writeHead(404, { "Content-Type": "application/json" });
      response.end(JSON.stringify({ error: { code: "not_found", message: "Not found" } }));
      return;
    }
    const shareId = `00000000-0000-4000-8000-${String(++shareSequence + 900).padStart(12, "0")}`;
    const share = {
      share_id: shareId,
      profile_id: profile.profile_id,
      owner_username: "browser_user",
      recipient_username: input.recipient_username,
      state: "pending",
      permission: "read",
      snapshot_revision: `00000000-0000-4000-8000-${String(shareSequence + 1000).padStart(12, "0")}`,
      snapshot_published_at: new Date().toISOString(),
      created_at: new Date().toISOString(),
      expires_at: input.expires_at,
      selection: input.selection,
      fields: input.selection.basic ? { basic: { full_name: profile.basic.full_name } } : {},
    };
    mockShares.push(share);
    response.writeHead(201, { "Content-Type": "application/json", "Cache-Control": "no-store" });
    response.end(JSON.stringify({
      share_id: shareId,
      state: "pending",
      snapshot_revision: share.snapshot_revision,
      snapshot_published_at: share.snapshot_published_at,
      expires_at: share.expires_at,
    }));
    return;
  }
  if (shareMutation && request.method === "POST") {
    assert.equal(request.headers["x-csrf-token"], csrfToken);
    const share = mockShares.find((item) => item.share_id === shareMutation[1]);
    if (!share) {
      response.writeHead(404, { "Content-Type": "application/json" });
      response.end(JSON.stringify({ error: { code: "not_found", message: "Not found" } }));
      return;
    }
    const action = shareMutation[2];
    if (action === "accept") share.state = "accepted";
    else if (action === "decline") share.state = "declined";
    else if (action === "revoke") share.state = "revoked";
    else if (action === "remove") share.state = "removed";
    else if (action === "refresh") {
      share.snapshot_revision = `00000000-0000-4000-8000-${String(++shareSequence + 1000).padStart(12, "0")}`;
    }
    response.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
    response.end(JSON.stringify({ message: "synthetic transition", state: share.state }));
    return;
  }
  if (readShare && request.method === "GET") {
    const share = [...mockShares, ...mockIncomingShares]
      .find((item) => item.share_id === readShare[1]);
    if (!share || share.state !== "accepted") {
      response.writeHead(404, { "Content-Type": "application/json" });
      response.end(JSON.stringify({ error: { code: "not_found", message: "Not found" } }));
      return;
    }
    response.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
    response.end(JSON.stringify({ snapshot: { fields: share.fields } }));
    return;
  }

  if (
    url.pathname === "/api/profiles" ||
    url.pathname === "/api/profiles/dashboard" ||
    url.pathname === "/api/profiles/search" ||
    /^\/api\/profiles\/[^/]+(?:\/(?:photo|favorite))?$/.test(url.pathname)
  ) {
    if (!mockVaultUnlocked) {
      response.writeHead(423, { "Content-Type": "application/json" });
      response.end(JSON.stringify({
        error: { code: "vault_locked", message: "Unlock the vault to access profiles." },
      }));
      return;
    }
    if (request.method === "GET" && url.pathname === "/api/profiles/dashboard") {
      const profiles = [...mockProfiles.values()];
      const categories = new Map();
      const tags = new Map();
      for (const profile of profiles) {
        const category = profile.personal.relationship_category;
        if (category) categories.set(category, (categories.get(category) || 0) + 1);
        for (const tag of profile.personal.tags || []) tags.set(tag, (tags.get(tag) || 0) + 1);
      }
      const summaries = profiles.map((profile) => ({
        profile_id: profile.profile_id,
        revision: profile.revision,
        full_name: profile.basic.full_name,
        preferred_name: profile.basic.preferred_name,
        photo_url: profile.basic.photo ? `/api/profiles/${profile.profile_id}/photo` : null,
        relationship_category: profile.personal.relationship_category,
        occupation: profile.professional.occupation,
        organization: profile.professional.organization,
        city: profile.contact.current_city,
        favorite: profile.personal.favorite,
        tags: profile.personal.tags,
        created_at: profile.created_at,
        modified_at: profile.modified_at,
      }));
      const counts = (map) => [...map].map(([name, count]) => ({ name, count }));
      const recent = [...summaries].sort((a, b) => b.modified_at.localeCompare(a.modified_at));
      response.writeHead(200, {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
      });
      response.end(JSON.stringify({
        statistics: {
          total_profiles: profiles.length,
          favorite_profiles: profiles.filter((profile) => profile.personal.favorite).length,
          categories: categories.size,
          tags: tags.size,
          profiles_with_photos: profiles.filter((profile) => Boolean(profile.basic.photo)).length,
        },
        category_counts: counts(categories),
        tag_counts: counts(tags),
        recently_updated: recent.slice(0, 5),
        recently_created: [...summaries].sort((a, b) => b.created_at.localeCompare(a.created_at)).slice(0, 5),
        scan_limit: 10000,
      }));
      return;
    }
    if (request.method === "POST" && url.pathname === "/api/profiles/search") {
      assert.equal(url.search, "", "private search terms must not be sent in a URL");
      assert.equal(request.headers["x-csrf-token"], csrfToken);
      let body = "";
      for await (const chunk of request) body += chunk;
      const criteria = JSON.parse(body);
      privateSearchCount += 1;
      const query = String(criteria.query || "").toLocaleLowerCase();
      const filters = criteria.filters || {};
      const items = [...mockProfiles.values()]
        .filter((profile) => {
          const values = JSON.stringify(profile).toLocaleLowerCase();
          if (query && !values.includes(query)) return false;
          const personal = profile.personal || {};
          const professional = profile.professional || {};
          const contact = profile.contact || {};
          if (filters.relationship_category &&
              !String(personal.relationship_category || "").toLocaleLowerCase().includes(filters.relationship_category)) return false;
          if (filters.favorite !== null && filters.favorite !== undefined &&
              personal.favorite !== filters.favorite) return false;
          if (filters.has_photo !== null && filters.has_photo !== undefined &&
              Boolean(profile.basic.photo) !== filters.has_photo) return false;
          if ((filters.tags || []).some((tag) =>
            !(personal.tags || []).some((item) => item.toLocaleLowerCase() === tag))) return false;
          for (const [key, value] of [
            ["occupation", professional.occupation],
            ["organization", professional.organization],
            ["city", contact.current_city],
          ]) {
            if (filters[key] && !String(value || "").toLocaleLowerCase().includes(filters[key])) return false;
          }
          return true;
        })
        .map((profile) => ({
          profile_id: profile.profile_id,
          revision: profile.revision,
          full_name: profile.basic.full_name,
          preferred_name: profile.basic.preferred_name,
          photo_url: profile.basic.photo ? `/api/profiles/${profile.profile_id}/photo` : null,
          relationship_category: profile.personal.relationship_category,
          occupation: profile.professional.occupation,
          organization: profile.professional.organization,
          city: profile.contact.current_city,
          favorite: profile.personal.favorite,
          tags: profile.personal.tags,
          created_at: profile.created_at,
          modified_at: profile.modified_at,
        }));
      if (query === "synthetic continuation marker" && !criteria.cursor) {
        response.writeHead(200, {
          "Content-Type": "application/json",
          "Cache-Control": "no-store",
        });
        response.end(JSON.stringify({
          items: [],
          complete: false,
          scanned_count: 1,
          scan_limit: 10000,
          next_cursor: "synthetic-continuation-token",
        }));
        return;
      }
      if (query === "synthetic capped search") {
        response.writeHead(200, {
          "Content-Type": "application/json",
          "Cache-Control": "no-store",
        });
        response.end(JSON.stringify({
          items: [],
          complete: false,
          scanned_count: 10000,
          scan_limit: 10000,
          next_cursor: null,
        }));
        return;
      }
      response.writeHead(200, {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
      });
      response.end(JSON.stringify({
        items,
        complete: true,
        scanned_count: query === "synthetic continuation marker"
          ? mockProfiles.size + 1
          : mockProfiles.size,
        scan_limit: 10000,
        next_cursor: null,
      }));
      return;
    }
    if (request.method === "GET" && url.pathname === "/api/profiles") {
      const items = [...mockProfiles.values()].map((profile) => ({
        profile_id: profile.profile_id,
        revision: profile.revision,
        full_name: profile.basic.full_name,
        preferred_name: profile.basic.preferred_name,
        photo_url: profile.basic.photo ? `/api/profiles/${profile.profile_id}/photo` : null,
        relationship_category: profile.personal.relationship_category,
        occupation: profile.professional.occupation,
        favorite: profile.personal.favorite,
        tags: profile.personal.tags,
        modified_at: profile.modified_at,
      }));
      response.writeHead(200, { "Content-Type": "application/json" });
      response.end(JSON.stringify({ items, page: 1, page_size: 20, has_more: false }));
      return;
    }
    const photoMatch = url.pathname.match(/^\/api\/profiles\/([^/]+)\/photo$/);
    if (request.method === "GET" && photoMatch) {
      const profile = mockProfiles.get(photoMatch[1]);
      if (!profile || !profile.basic.photo) {
        response.writeHead(404, { "Content-Type": "application/json" });
        response.end(JSON.stringify({ error: { code: "not_found", message: "Not found" } }));
        return;
      }
      response.writeHead(200, { "Content-Type": "image/jpeg", "Cache-Control": "no-store" });
      response.end(Buffer.from(profile.basic.photo.data_base64, "base64"));
      return;
    }
    const profileMatch = url.pathname.match(/^\/api\/profiles\/([^/]+)$/);
    const favoriteMatch = url.pathname.match(/^\/api\/profiles\/([^/]+)\/favorite$/);
    if (request.method === "PATCH" && favoriteMatch) {
      assert.equal(request.headers["x-csrf-token"], csrfToken);
      let body = "";
      for await (const chunk of request) body += chunk;
      const input = JSON.parse(body);
      const profile = mockProfiles.get(favoriteMatch[1]);
      if (!profile || profile.revision !== input.expected_revision) {
        response.writeHead(409, { "Content-Type": "application/json" });
        response.end(JSON.stringify({
          error: { code: "stale_profile", message: "The profile changed." },
        }));
        return;
      }
      profile.personal.favorite = input.favorite;
      profile.modified_at = new Date().toISOString();
      profile.revision = `00000000-0000-4000-8000-${String(++profileSequence + 300).padStart(12, "0")}`;
      response.writeHead(200, {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
      });
      response.end(JSON.stringify({ profile }));
      return;
    }
    if (request.method === "GET" && profileMatch) {
      const profile = mockProfiles.get(profileMatch[1]);
      response.writeHead(profile ? 200 : 404, { "Content-Type": "application/json" });
      response.end(profile
        ? JSON.stringify({ profile })
        : JSON.stringify({ error: { code: "not_found", message: "Not found" } }));
      return;
    }
    if (request.method === "POST" && url.pathname === "/api/profiles") {
      assert.equal(request.headers["x-csrf-token"], csrfToken);
      let body = "";
      for await (const chunk of request) body += chunk;
      const input = JSON.parse(body);
      profileSequence += 1;
      const profileId = `00000000-0000-4000-8000-${String(profileSequence).padStart(12, "0")}`;
      const now = new Date().toISOString();
      const profile = {
        profile_id: profileId,
        owner_account_id: "synthetic-browser-account",
        schema_version: 1,
        crypto_version: 1,
        created_at: now,
        modified_at: now,
        revision: `00000000-0000-4000-8000-${String(profileSequence + 100).padStart(12, "0")}`,
        ...input.profile,
      };
      if (profile.basic.photo) profile.basic.photo.mime_type = "image/jpeg";
      mockProfiles.set(profileId, profile);
      response.writeHead(201, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      response.end(JSON.stringify({ profile }));
      return;
    }
    if (request.method === "PUT" && profileMatch) {
      assert.equal(request.headers["x-csrf-token"], csrfToken);
      let body = "";
      for await (const chunk of request) body += chunk;
      const input = JSON.parse(body);
      const existing = mockProfiles.get(profileMatch[1]);
      if (!existing || existing.revision !== input.expected_revision) {
        response.writeHead(409, { "Content-Type": "application/json" });
        response.end(JSON.stringify({
          error: { code: "stale_profile", message: "The profile changed." },
        }));
        return;
      }
      const profile = {
        ...existing,
        ...input.profile,
        profile_id: existing.profile_id,
        owner_account_id: existing.owner_account_id,
        created_at: existing.created_at,
        modified_at: new Date().toISOString(),
        revision: `00000000-0000-4000-8000-${String(profileSequence + 200).padStart(12, "0")}`,
      };
      if (profile.basic.photo) profile.basic.photo.mime_type = "image/jpeg";
      mockProfiles.set(profile.profile_id, profile);
      response.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      response.end(JSON.stringify({ profile }));
      return;
    }
    if (request.method === "DELETE" && profileMatch) {
      assert.equal(request.headers["x-csrf-token"], csrfToken);
      let body = "";
      for await (const chunk of request) body += chunk;
      const input = JSON.parse(body);
      const existing = mockProfiles.get(profileMatch[1]);
      if (!existing || existing.revision !== input.expected_revision) {
        response.writeHead(409, { "Content-Type": "application/json" });
        response.end(JSON.stringify({
          error: { code: "stale_profile", message: "The profile changed." },
        }));
        return;
      }
      mockProfiles.delete(profileMatch[1]);
      response.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      response.end(JSON.stringify({ message: "Profile deleted." }));
      return;
    }
  }

  if (request.method === "POST" && url.pathname === "/api/vault/unlock") {
    assert.equal(request.headers["x-csrf-token"], csrfToken);
    let body = "";
    for await (const chunk of request) body += chunk;
    const input = JSON.parse(body);
    if (input.password !== browserPassword) {
      response.writeHead(401, { "Content-Type": "application/json" });
      response.end(JSON.stringify({
        error: { code: "unauthorized", message: "The password was not accepted." },
      }));
      return;
    }
    mockVaultUnlocked = true;
    response.writeHead(200, { "Content-Type": "application/json" });
    response.end(JSON.stringify({ vault_state: "unlocked", message: "Synthetic unlocked state" }));
    return;
  }

  if (request.method === "POST" && url.pathname === "/api/vault/lock") {
    assert.equal(request.headers["x-csrf-token"], csrfToken);
    mockVaultUnlocked = false;
    response.writeHead(200, { "Content-Type": "application/json" });
    response.end(JSON.stringify({ vault_state: "locked", message: "Synthetic locked state" }));
    return;
  }

  if (request.method === "POST" && url.pathname === "/api/register") {
    assert.equal(request.headers["x-csrf-token"], csrfToken);
    let body = "";
    for await (const chunk of request) body += chunk;
    const registration = JSON.parse(body);
    assert.ok(["browser_user", "missing_key_user"].includes(registration.username));
    assert.equal(registration.password, browserPassword);
    response.writeHead(201, { "Content-Type": "application/json" });
    const result = {
      id: "synthetic-browser-account",
      username: registration.username,
      message: "Synthetic browser registration",
    };
    if (registration.username === "browser_user") result.recovery_key = recoveryKey;
    response.end(JSON.stringify(result));
    return;
  }

  if (request.method === "POST" && url.pathname === "/api/login") {
    assert.equal(request.headers["x-csrf-token"], csrfToken);
    let body = "";
    for await (const chunk of request) body += chunk;
    const login = JSON.parse(body);
    mockVaultState = login.username === "legacy_user" ? "migration_required" : "locked";
    mockVaultUnlocked = false;
    response.writeHead(200, {
      "Content-Type": "application/json",
      "Set-Cookie": `persona_session=${"cd".repeat(32)}; Path=/; HttpOnly; SameSite=Strict`,
    });
    response.end(
      JSON.stringify({
        id: "synthetic-browser-account",
        username: login.username,
        message: "Synthetic browser login",
      }),
    );
    return;
  }

  if (request.method === "POST" && url.pathname === "/api/logout") {
    assert.equal(request.headers["x-csrf-token"], csrfToken);
    response.writeHead(204, {
      "Set-Cookie": "persona_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0",
    });
    response.end();
    return;
  }

  response.writeHead(404, { "Content-Type": "application/json" });
  response.end(JSON.stringify({ error: { code: "not_found", message: "Not found" } }));
});

function waitForServer() {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.removeListener("error", reject);
      resolve(server.address().port);
    });
  });
}

async function waitForDebuggingPort(activePortFile, child) {
  for (let attempt = 0; attempt < 200; attempt += 1) {
    if (child.exitCode !== null) throw new Error("Chrome exited before startup.");
    try {
      const contents = await readFile(activePortFile, "utf8");
      const port = Number(contents.split(/\r?\n/, 1)[0]);
      if (Number.isInteger(port) && port > 0) return port;
    } catch {
      // Chrome writes DevToolsActivePort after launching its isolated profile.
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
    if (message.error) callbacks.reject(new Error(message.error.message));
    else callbacks.resolve(message.result);
  });

  return new Promise((resolve, reject) => {
    socket.addEventListener("open", () => {
      resolve({
        send(method, params = {}) {
          const id = ++nextId;
          return new Promise((commandResolve, commandReject) => {
            pending.set(id, { resolve: commandResolve, reject: commandReject });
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

async function main() {
  const port = await waitForServer();
  const profile = await mkdtemp(join(tmpdir(), "personavault-chrome-"));
  let chrome;
  let devTools;
  try {
    await checkDashboard(port);
    if (process.argv.includes("--assets-only")) {
      console.log("Mock dashboard HTTP checks passed.");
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
      { stdio: "ignore" },
    );
    const debuggingPort = await waitForDebuggingPort(join(profile, "DevToolsActivePort"), chrome);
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
        throw new Error(
          result.exceptionDetails.exception?.description ||
            result.exceptionDetails.text ||
            "Browser script evaluation failed.",
        );
      }
      return result.result.value;
    };
    const waitUntil = async (expression, expected, label) => {
      for (let attempt = 0; attempt < 100; attempt += 1) {
        if ((await evaluate(expression)) === expected) return;
        await delay(50);
      }
      throw new Error(`Browser did not reach expected state: ${label}`);
    };

    await waitUntil(
      "document.readyState",
      "complete",
      "document ready",
    );
    await waitUntil(
      "document.getElementById('show-register') !== null",
      true,
      "PERSONA Vault page load",
    );
    await evaluate("document.getElementById('show-register').click()");
    await evaluate(
      `(() => {
        document.getElementById('register-username').value = 'Browser_User';
        document.getElementById('register-password').value = ${JSON.stringify(browserPassword)};
        document.getElementById('register-form').requestSubmit();
      })()`,
    );
    await waitUntil(
      "!document.getElementById('recovery-panel').hidden",
      true,
      "one-time recovery key display",
    );
    assert.ok((await evaluate("document.getElementById('recovery-key').textContent")) === recoveryKey);
    assert.equal(await evaluate("document.getElementById('show-login').disabled"), true);
    assert.equal(
      await evaluate(
        "(() => { const event = new Event('beforeunload', { cancelable: true }); window.dispatchEvent(event); return event.defaultPrevented; })()",
      ),
      true,
      "navigation should be warned while a recovery key is pending",
    );

    await evaluate("document.getElementById('acknowledge-recovery-key').click()");
    await waitUntil(
      "document.getElementById('recovery-key').textContent",
      "",
      "recovery-key clearing",
    );
    assert.equal(await evaluate("document.getElementById('recovery-panel').hidden"), true);
    assert.equal(await evaluate("document.getElementById('show-login').disabled"), false);

    await evaluate(
      `(() => {
        document.getElementById('login-username').value = 'Browser_User';
        document.getElementById('login-password').value = ${JSON.stringify(browserPassword)};
        document.getElementById('login-form').requestSubmit();
      })()`,
    );
    await waitUntil(
      "!document.getElementById('dashboard-view').hidden",
      true,
      "authenticated dashboard",
    );
    assert.equal(await evaluate("document.getElementById('dashboard-username').textContent"), "browser_user");
    assert.equal(await evaluate("document.getElementById('login-password').value"), "");
    await waitUntil(
      "!document.getElementById('locked-vault').hidden",
      true,
      "locked vault screen",
    );
    await evaluate(`(() => {
      document.getElementById('unlock-password').value = 'incorrect synthetic password';
      document.getElementById('unlock-form').requestSubmit();
    })()`);
    await waitUntil(
      "document.getElementById('unlock-error').textContent.length > 0",
      true,
      "accessible incorrect-password message",
    );
    await evaluate(`(() => {
      document.getElementById('unlock-password').value = ${JSON.stringify(browserPassword)};
      document.getElementById('unlock-form').requestSubmit();
    })()`);
    await waitUntil(
      "!document.getElementById('unlocked-vault').hidden",
      true,
      "unlocked vault screen",
    );
    await waitUntil(
      "!document.getElementById('profiles-empty').hidden",
      true,
      "empty private profile collection",
    );
    await evaluate(`(() => {
      document.getElementById('backup-account-password').value = ${JSON.stringify(browserPassword)};
      document.getElementById('backup-export-passphrase').value = 'Synthetic browser backup passphrase';
      document.getElementById('backup-export-confirm').value = 'not-the-same-synthetic-passphrase';
      document.getElementById('backup-export-form').requestSubmit();
    })()`);
    await waitUntil(
      "document.getElementById('backup-status').textContent.includes('do not match')",
      true,
      "backup export passphrase confirmation",
    );
    assert.equal(
      await evaluate("document.getElementById('backup-account-password').value"),
      browserPassword,
      "mismatched backup passphrases should not send the account password",
    );
    await evaluate(`(() => {
      window.__syntheticBackupBlob = null;
      window.__syntheticBackupFilename = null;
      URL.createObjectURL = (blob) => { window.__syntheticBackupBlob = blob; return 'blob:synthetic-backup'; };
      URL.revokeObjectURL = () => {};
      HTMLAnchorElement.prototype.click = function captureSyntheticDownload() {
        window.__syntheticBackupFilename = this.download;
      };
      document.getElementById('backup-export-confirm').value = 'Synthetic browser backup passphrase';
      document.getElementById('backup-export-form').requestSubmit();
    })()`);
    await waitUntil(
      "document.getElementById('backup-status').textContent.includes('Encrypted backup downloaded')",
      true,
      "portable backup download",
    );
    assert.equal(await evaluate("window.__syntheticBackupFilename"), "persona-vault-profiles.pvbackup");
    assert.equal(await evaluate("window.__syntheticBackupBlob.text()"), "PVBACKUP");
    await waitUntil(
      "document.getElementById('backup-account-password').value === ''",
      true,
      "backup export credential cleanup",
    );
    assert.equal(
      await evaluate("document.getElementById('backup-account-password').value"),
      "",
      "successful export clears the account password field",
    );
    await evaluate(`(() => {
      const file = new File([new Uint8Array([80, 86, 66, 65, 67, 75, 85, 80])], 'synthetic.pvbackup');
      const transfer = new DataTransfer();
      transfer.items.add(file);
      const input = document.getElementById('backup-import-file');
      input.files = transfer.files;
      input.dispatchEvent(new Event('change', { bubbles: true }));
      document.getElementById('backup-import-passphrase').value = 'Synthetic browser backup passphrase';
      document.getElementById('backup-inspect-form').requestSubmit();
    })()`);
    await waitUntil(
      "!document.getElementById('backup-preview').hidden",
      true,
      "portable backup preview",
    );
    assert.equal(
      await evaluate("document.getElementById('backup-preview-summary').textContent"),
      "2 profile(s), 1 photograph(s), 1 exact duplicate(s) found.",
    );
    assert.equal(
      await evaluate("document.querySelector('#backup-preview-warnings img') === null"),
      true,
      "untrusted preview content should be rendered as text",
    );
    await evaluate(`(() => {
      document.getElementById('backup-duplicate-handling').value = 'skip_exact_matches';
      document.getElementById('backup-duplicate-handling').dispatchEvent(new Event('change'));
      window.confirm = () => true;
      document.getElementById('backup-import-button').click();
    })()`);
    await waitUntil(
      "document.getElementById('backup-status').textContent.includes('1 profile(s) imported')",
      true,
      "non-destructive portable import",
    );
    assert.equal(
      await evaluate("document.getElementById('backup-import-passphrase').value"),
      "",
      "successful import clears the backup passphrase",
    );
    await evaluate("document.querySelector('#sharing-incoming .button-primary').click()");
    await waitUntil(
      "document.getElementById('shared-snapshot-dialog').open",
      true,
      "recipient can open an accepted read-only snapshot",
    );
    assert.equal(
      await evaluate("document.getElementById('shared-snapshot-content').textContent.includes('INCOMING_PRIVATE_MARKER')"),
      true,
      "recipient snapshot values are rendered",
    );
    await evaluate("document.getElementById('close-shared-snapshot').click()");
    assert.equal(
      await evaluate("document.getElementById('shared-snapshot-content').textContent === ''"),
      true,
      "closing the recipient snapshot clears its rendered content",
    );
    await evaluate("document.getElementById('add-profile-button').click()");
    await evaluate(`(() => {
      const input = document.getElementById('profile-full-name');
      input.value = '<img src=x onerror=alert(1)> Synthetic Person';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      document.getElementById('profile-notes').value = '<script>synthetic-note</script>';
      document.getElementById('profile-notes').dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    assert.equal(
      await evaluate(
        "(() => { const event = new Event('beforeunload', { cancelable: true }); window.dispatchEvent(event); return event.defaultPrevented; })()",
      ),
      true,
      "unsaved personal information should warn before navigation",
    );
    await evaluate("document.getElementById('profile-form').requestSubmit()");
    await waitUntil(
      "!document.getElementById('profile-detail-view').hidden",
      true,
      "created profile detail view",
    );
    assert.match(
      await evaluate("document.getElementById('profile-detail-content').textContent"),
      /<img src=x onerror=alert\(1\)> Synthetic Person/,
    );
    assert.equal(
      await evaluate("document.querySelector('#profile-detail-content script') === null"),
      true,
      "untrusted profile notes must be rendered as text",
    );
    await evaluate("document.querySelectorAll('.profile-detail-actions button')[2].click()");
    await waitUntil(
      "document.getElementById('share-create-dialog').open",
      true,
      "owner sharing dialog",
    );
    await evaluate(`(() => {
      document.getElementById('share-recipient-username').value = 'synthetic_recipient';
      const basic = document.querySelector('#share-create-form input[name="basic"]');
      basic.checked = true;
      basic.dispatchEvent(new Event('input', { bubbles: true }));
      document.getElementById('preview-share').click();
    })()`);
    await waitUntil(
      "document.getElementById('share-preview').hidden === false",
      true,
      "server-projected sharing preview",
    );
    const sharePreviewText = await evaluate("document.getElementById('share-preview-content').textContent");
    assert.match(sharePreviewText, /<img src=x onerror=alert\(1\)> Synthetic Person/);
    assert.equal(sharePreviewText.includes("synthetic-note"), false, "unselected notes are not previewed");
    assert.equal(
      await evaluate("document.querySelector('#share-preview-content script') === null"),
      true,
      "preview values must be rendered as text",
    );
    await evaluate("document.getElementById('confirm-share-create').click()");
    await waitUntil(
      "document.querySelector('#sharing-outgoing .sharing-state-pending') !== null",
      true,
      "pending invitation in the owner collection",
    );
    await evaluate("window.confirm = () => true; document.querySelector('#sharing-outgoing .button-danger').click()");
    await waitUntil(
      "document.querySelector('#sharing-outgoing .sharing-state-revoked') !== null",
      true,
      "owner revocation",
    );
    await evaluate("document.getElementById('profile-detail-back').click()");
    await waitUntil(
      "document.querySelectorAll('.profile-card').length === 1",
      true,
      "profile card is rendered",
    );
    await evaluate(`(() => {
      const query = document.getElementById('profile-search-query');
      query.value = 'Synthetic continuation marker';
      document.getElementById('profile-search-form').requestSubmit();
    })()`);
    await waitUntil(
      "document.getElementById('profile-scan-note').textContent.includes('Incomplete scan')",
      true,
      "incomplete private search is labeled before continuation",
    );
    assert.equal(
      await evaluate("document.getElementById('profile-search-more').hidden"),
      false,
      "an incomplete scan must expose an explicit continuation action",
    );
    await evaluate("document.getElementById('profile-search-more').click()");
    await waitUntil(
      "document.getElementById('profile-search-status').textContent.includes('Private scan complete')",
      true,
      "continued private search completes",
    );
    await waitUntil(
      "document.getElementById('profile-search-cancel').hidden",
      true,
      "private scan releases its cancellation control after completion",
    );
    await evaluate(`(() => {
      document.getElementById('profile-search-query').value = 'Synthetic capped search';
      document.getElementById('profile-search-form').requestSubmit();
    })()`);
    await waitUntil(
      "document.getElementById('profile-scan-note').textContent.includes('safe limit')",
      true,
      "search cap is presented as incomplete",
    );
    assert.equal(
      await evaluate("document.getElementById('profile-search-more').hidden"),
      true,
      "a capped incomplete scan must not offer a nonexistent continuation",
    );
    await evaluate("document.getElementById('profile-search-query').value = ''");
    await evaluate("document.getElementById('profile-search-form').requestSubmit()");
    await waitUntil(
      "document.querySelectorAll('.profile-card').length === 1",
      true,
      "cleared private query restores the complete collection",
    );
    await evaluate("document.getElementById('profile-list-view-button').click()");
    assert.equal(
      await evaluate("document.getElementById('profiles-grid').classList.contains('is-list')"),
      true,
      "the list display preference should apply immediately",
    );
    await evaluate("document.getElementById('profile-grid-view').click()");
    await evaluate("document.querySelector('.profile-card').click()");
    await waitUntil(
      "!document.getElementById('profile-detail-view').hidden",
      true,
      "clicking a profile card opens the complete profile",
    );
    await evaluate("document.querySelectorAll('.profile-detail-actions button')[1].click()");
    await waitUntil(
      "document.querySelectorAll('.profile-detail-actions button')[1].textContent.includes('Remove favorite')",
      true,
      "favorite setting is updated in the detail view",
    );
    await evaluate("document.querySelector('.profile-detail-actions button').click()");
    await waitUntil(
      "!document.getElementById('profile-form-view').hidden",
      true,
      "edit profile view",
    );
    await evaluate(`(() => {
      const input = document.getElementById('profile-full-name');
      input.value = 'Updated Synthetic Person';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      document.getElementById('profile-form').requestSubmit();
    })()`);
    await waitUntil(
      "document.getElementById('profile-detail-content').textContent.includes('Updated Synthetic Person')",
      true,
      "profile update appears in detail view",
    );
    await evaluate("document.querySelectorAll('.profile-detail-actions button')[3].click()");
    await waitUntil("document.getElementById('profile-delete-dialog').open", true, "delete confirmation dialog");
    await evaluate("document.getElementById('confirm-profile-delete').click()");
    await waitUntil(
      "!document.getElementById('profiles-empty').hidden",
      true,
      "profile deletion refreshes the empty collection",
    );
    assert.equal(
      await evaluate("document.getElementById('profile-search-status').textContent.includes('Private scan complete')"),
      true,
      "the collection view must report when the encrypted scan completed",
    );
    assert.ok(privateSearchCount > 0, "the browser should use the private POST search API");
    await evaluate("document.getElementById('add-profile-button').click()");
    await evaluate(`(() => {
      document.getElementById('profile-full-name').value = 'Lock Cleanup Synthetic';
      document.getElementById('profile-form').requestSubmit();
    })()`);
    await waitUntil(
      "document.getElementById('profile-detail-content').textContent.includes('Lock Cleanup Synthetic')",
      true,
      "sensitive profile detail is present before lock",
    );
    const idleTimerCaptured = await evaluate(`(() => {
      const nativeSetTimeout = window.setTimeout.bind(window);
      window.setTimeout = (callback, milliseconds, ...arguments_) => {
        if (milliseconds === 14 * 60 * 1000) {
          window.__syntheticVaultIdleLock = callback;
          return -1;
        }
        return nativeSetTimeout(callback, milliseconds, ...arguments_);
      };
      window.dispatchEvent(new Event('mousemove'));
      return typeof window.__syntheticVaultIdleLock === 'function';
    })()`);
    await evaluate("document.querySelector('#sharing-incoming .button-primary').click()");
    await waitUntil(
      "document.getElementById('shared-snapshot-dialog').open",
      true,
      "recipient snapshot is visible before vault lock",
    );
    assert.equal(idleTimerCaptured, true, "unlocked state should arm client idle lock");
    await evaluate(`(() => {
      document.getElementById('backup-account-password').value = 'Synthetic lingering account password';
      document.getElementById('backup-export-passphrase').value = 'Synthetic lingering backup passphrase';
      document.getElementById('backup-import-passphrase').value = 'Synthetic lingering import passphrase';
    })()`);
    await evaluate("window.__syntheticVaultIdleLock()");
    await waitUntil(
      "!document.getElementById('locked-vault').hidden",
      true,
      "client idle lock",
    );
    assert.equal(
      await evaluate(
        "document.getElementById('profile-detail-content').textContent === '' && document.getElementById('profiles-grid').children.length === 0 && document.getElementById('profile-full-name').value === ''",
      ),
      true,
      "locking must clear decrypted profile DOM and editor state",
    );
    assert.equal(
      await evaluate(
        "['backup-account-password','backup-export-passphrase','backup-export-confirm','backup-import-passphrase'].every(id => !document.getElementById(id).value) && document.getElementById('backup-preview').hidden",
      ),
      true,
      "locking must clear backup credentials and preview state",
    );
    assert.equal(
      await evaluate(
        "document.getElementById('shared-snapshot-content').textContent === '' && !document.getElementById('shared-snapshot-dialog').open",
      ),
      true,
      "locking must close and clear the recipient snapshot",
    );
    assert.equal(
      await evaluate(
        "document.getElementById('sharing-outgoing').textContent === 'No outgoing shares.' && document.getElementById('sharing-status').textContent === ''",
      ),
      true,
      "locking must clear sharing metadata and status text",
    );

    await waitUntil("!document.getElementById('rotate-form').hidden", true, "rotation available");
    await evaluate(`(() => {
      document.getElementById('rotate-password').value = ${JSON.stringify(browserPassword)};
      document.getElementById('rotate-confirm').checked = true;
      document.getElementById('rotate-form').requestSubmit();
      document.getElementById('rotate-form').requestSubmit();
    })()`);
    await waitUntil("!document.getElementById('recovery-panel').hidden", true, "missing rotated key warning");
    assert.match(await evaluate("document.getElementById('delivery-notice').textContent"), /previous key.*no longer valid/i);
    assert.equal(rotations, 1);
    assert.equal(await evaluate("document.getElementById('dashboard-view').inert"), true);
    await evaluate("document.getElementById('acknowledge-recovery-key').click()");

    await evaluate("document.getElementById('logout-button').click()");
    await waitUntil(
      "document.getElementById('dashboard-view').hidden",
      true,
      "logout",
    );
    assert.equal(await evaluate("document.getElementById('auth-view').hidden"), false);
    assert.equal(
      await evaluate("localStorage.length === 0 && sessionStorage.length === 0"),
      true,
      "credentials and recovery keys must not be saved in browser storage",
    );

    await evaluate("document.getElementById('show-register').click()");
    await evaluate(
      `(() => {
        document.getElementById('register-username').value = 'Missing_Key_User';
        document.getElementById('register-password').value = ${JSON.stringify(browserPassword)};
        document.getElementById('register-form').requestSubmit();
      })()`,
    );
    await waitUntil(
      "!document.getElementById('recovery-panel').hidden",
      true,
      "missing recovery-key warning",
    );
    assert.match(
      await evaluate("document.getElementById('status-message').textContent"),
      /no recovery key was returned/i,
    );
    assert.equal(await evaluate("document.getElementById('show-login').disabled"), true);
    await evaluate("document.getElementById('copy-recovery-key').click()");
    assert.match(
      await evaluate("document.getElementById('recovery-copy-status').textContent"),
      /no key is available/i,
    );
    await evaluate("document.getElementById('acknowledge-recovery-key').click()");
    await waitUntil(
      "document.getElementById('recovery-key').textContent",
      "",
      "missing key acknowledgment clears warning",
    );
    await evaluate(`(() => {
      document.getElementById('login-username').value = 'legacy_user';
      document.getElementById('login-password').value = ${JSON.stringify(browserPassword)};
      document.getElementById('login-form').requestSubmit();
    })()`);
    await waitUntil(
      "!document.getElementById('migration-required').hidden",
      true,
      "legacy recovery migration-required screen",
    );
    assert.match(
      await evaluate("document.getElementById('migration-required').textContent"),
      /recovery migration workflow/i,
    );
    await evaluate("document.getElementById('start-migration').click()");
    await waitUntil("!document.getElementById('reset-panel').hidden", true, "legacy recovery form");
    await evaluate(`(() => {
      document.getElementById('reset-key').value = ${JSON.stringify(recoveryKey)};
      document.getElementById('reset-password').value = ${JSON.stringify(browserPassword)};
      document.getElementById('reset-confirm').value = ${JSON.stringify(`${browserPassword} different`)};
      document.getElementById('reset-visible').click();
      document.getElementById('reset-form').requestSubmit();
    })()`);
    assert.match(await evaluate("document.getElementById('status-message').textContent"), /same new password/i);
    assert.equal(await evaluate("document.getElementById('reset-password').type"), "text");
    await evaluate(`(() => {
      document.getElementById('reset-confirm').value = ${JSON.stringify(browserPassword)};
      document.getElementById('reset-form').requestSubmit();
    })()`);
    await waitUntil("document.getElementById('status-message').textContent.includes('60 seconds')", true, "rate limit feedback");
    await evaluate(`(() => {
      document.getElementById('reset-key').value = ${JSON.stringify(recoveryKey)};
      document.getElementById('reset-password').value = ${JSON.stringify(browserPassword)};
      document.getElementById('reset-confirm').value = ${JSON.stringify(browserPassword)};
    })()`);
    await evaluate("document.getElementById('cancel-reset').click()");
    assert.ok(await evaluate("['reset-key','reset-password','reset-confirm'].every(id => !document.getElementById(id).value)"));

  console.log("Chrome smoke passed: profile CRUD, safe rendering, private-search continuation, sharing preview/invitation/revocation, portable backup preview/import and lock cleanup, list/grid and favorite controls, recovery safeguards, and reset throttling.");
  } finally {
    devTools?.close();
    if (chrome && chrome.exitCode === null) {
      chrome.kill("SIGTERM");
      await Promise.race([
        new Promise((resolve) => chrome.once("exit", resolve)),
        delay(2000),
      ]);
      if (chrome.exitCode === null) chrome.kill("SIGKILL");
    }
    await rm(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    await new Promise((resolve) => server.close(resolve));
  }
}

await main();
