const test = require("node:test");
const assert = require("node:assert/strict");
const { formatVCard } = require("../profiles.js");

test("exports selected contact fields as a vCard 4.0", () => {
  const card = formatVCard({
    basic: { full_name: "Ada Example", date_of_birth: "1990-01-01", photo: { data_base64: "secret" } },
    contact: { email_addresses: ["ada@example.test"], phone_numbers: ["+1 555 010 1234"],
      personal_website: "https://example.test/ada", address: "Private address" },
    professional: { organization: "Example Lab", job_title: "Engineer" },
    personal: { notes: "Private notes" },
  });
  assert.match(card, /^BEGIN:VCARD\r\nVERSION:4\.0\r\nFN:Ada Example\r\n/);
  assert.ok(card.includes("EMAIL:ada@example.test\r\n"));
  assert.ok(card.includes("TEL;VALUE=text:+1 555 010 1234\r\n"));
  assert.ok(card.includes("ORG:Example Lab\r\n"));
  assert.ok(card.includes("TITLE:Engineer\r\n"));
  assert.ok(card.includes("URL:https://example.test/ada\r\n"));
  assert.ok(card.endsWith("END:VCARD\r\n"));
  for (const value of ["1990-01-01", "Private address", "Private notes", "secret"]) {
    assert.ok(!card.includes(value));
  }
});

test("escapes values and prevents injected properties", () => {
  const card = formatVCard({
    basic: { full_name: "A, B; C\\D\r\nEMAIL:injected" },
    contact: { personal_website: "javascript:alert(1)" },
  });
  assert.ok(card.includes("FN:A\\, B\\; C\\\\D\\nEMAIL:injected\r\n"));
  assert.ok(!card.includes("\r\nEMAIL:injected"));
  assert.ok(!card.includes("URL:"));
});

test("folds long Unicode lines at 75 UTF-8 octets without splitting characters", () => {
  const name = "नाम🙂".repeat(20);
  const card = formatVCard({ basic: { full_name: name } });
  for (const line of card.split("\r\n")) assert.ok(Buffer.byteLength(line) <= 75);
  assert.ok(card.replace(/\r\n /g, "").includes("FN:" + name));
});

test("requires a name and ignores unsafe website credentials", () => {
  assert.throws(() => formatVCard({}), /name is required/);
  const card = formatVCard({ basic: { full_name: "Example" },
    contact: { personal_website: "https://user:pass@example.test/" } });
  assert.ok(!card.includes("URL:"));
});
