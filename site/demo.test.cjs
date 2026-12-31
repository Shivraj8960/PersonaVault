const test = require("node:test");
const assert = require("node:assert/strict");
const { filterProfiles } = require("./demo.js");
const profiles = [
  { name: "Mira Vale", role: "Designer", category: "Friend", tags: ["Design"], favorite: true },
  { name: "Alex Rowan", role: "Engineer", category: "Colleague", tags: ["Rust"], favorite: false },
];
test("showcase search matches name, role, category and tags", () => {
  assert.equal(filterProfiles(profiles, "  RUST ", false)[0].name, "Alex Rowan");
  assert.equal(filterProfiles(profiles, "friend", false)[0].name, "Mira Vale");
  assert.equal(filterProfiles(profiles, "missing", false).length, 0);
});
test("favorites filter composes with search without modifying input", () => {
  assert.equal(filterProfiles(profiles, "", true).length, 1);
  assert.equal(filterProfiles(profiles, "engineer", true).length, 0);
  assert.equal(profiles.length, 2);
});
