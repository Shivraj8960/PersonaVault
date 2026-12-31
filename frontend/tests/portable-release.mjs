import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { copyFile, glob, lstat, mkdir, readFile, rename } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../", import.meta.url));

async function publicFiles() {
  const html = await readFile(join(root, "frontend/index.html"), "utf8");
  const names = [...html.matchAll(/(?:src|href)="\/static\/([\w.-]+)"/g)].map((match) => match[1]);
  assert.ok(names.includes("app.js") && names.includes("styles.css"));
  return ["index.html", ...new Set(names)];
}

// Only copy build inputs. Never rename, hide or remove the developer's own frontend.
export async function buildRelocatedRelease(directory, env) {
  const source = join(directory, "build-source");
  const target = join(directory, "target");
  const inputs = [
    "server/Cargo.toml", "server/Cargo.lock", "server/src/**/*.rs", "server/migrations/*.sql",
    ...(await publicFiles()).map((name) => `frontend/${name}`),
  ];
  for await (const relative of glob(inputs, { cwd: root })) {
    const from = join(root, relative);
    const to = join(source, relative);
    assert.ok((await lstat(from)).isFile(), `Expected a regular file: ${relative}`);
    await mkdir(dirname(to), { recursive: true });
    await copyFile(from, to);
  }
  execFileSync(env.CARGO || "cargo", [
    "build", "--release", "--locked", "--bin", "personavault", "--target-dir", target,
  ], { cwd: join(source, "server"), env, stdio: "inherit" });

  const binary = join(directory, "personavault");
  await rename(join(target, "release", "personavault"), binary);
  // A binary still reading its compile-time frontend path must fail the HTTP checks.
  await rename(source, join(directory, "retired-source"));
  return binary;
}

export async function checkDashboard(port) {
  const base = `http://127.0.0.1:${port}`;
  for (const name of await publicFiles()) {
    const path = name === "index.html" ? "/" : `/static/${name}`;
    const response = await fetch(base + path, { redirect: "error", signal: AbortSignal.timeout(5000) });
    assert.equal(response.status, 200, path);
    const expected = await readFile(join(root, "frontend", name));
    const actual = Buffer.from(await response.arrayBuffer());
    assert.ok(actual.equals(expected), `Mismatched dashboard file: ${path}`);
  }
  for (const path of ["/tests/api.test.cjs", "/static/tests/browser-smoke.mjs"]) {
    const response = await fetch(base + path, { redirect: "error", signal: AbortSignal.timeout(5000) });
    await response.body?.cancel();
    assert.equal(response.status, 404, path);
  }
}
