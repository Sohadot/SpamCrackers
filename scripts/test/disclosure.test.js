// Offline regression tests for SC-PSI-001 Phase 2: public privacy and data-flow
// claims (SC-04) and the hero animation counter (SC-05).
// Run: node --test scripts/test/disclosure.test.js
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.join(__dirname, "../..");
const read = (p) => fs.readFileSync(path.join(ROOT, p), "utf8");
const index = read("index.html");

function publicFiles(dir = ROOT, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (e.name.startsWith(".") || e.name === "scripts" || e.name === "node_modules") continue;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) publicFiles(p, out);
    else if (/\.(html|txt|md)$/.test(e.name)) out.push(p);
  }
  return out;
}

/* ---------- SC-04: no unsupported privacy claims anywhere public ---------- */

const RETIRED_CLAIMS = [
  /Nothing you enter is sent to a server/i,
  /no server in the loop/i,
  /there is none in the loop/i,
  /never reaches our servers/i,
  /none in the loop/i,
  /Nothing is logged, stored/i,
  /nothing about the domain or the visitor is stored/i,
  /no storage, no tracking/i,
  /running entirely in your browser/i,
  /stored only in this browser/i,
];

test("SC-04: retired privacy claims appear in no public page or text file", () => {
  const hits = [];
  for (const f of publicFiles()) {
    const s = fs.readFileSync(f, "utf8");
    for (const re of RETIRED_CLAIMS) if (re.test(s)) hits.push(`${path.relative(ROOT, f)}: ${re}`);
  }
  assert.deepEqual(hits, []);
});

function faqJsonLd() {
  const blocks = [...index.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)].map((m) => JSON.parse(m[1]));
  const flat = blocks.flatMap((b) => (b["@graph"] ? b["@graph"] : [b]));
  const faq = flat.find((b) => b["@type"] === "FAQPage");
  assert.ok(faq, "FAQPage JSON-LD present");
  return faq.mainEntity;
}

const Q = "What happens to the domains and messages I enter?";
const strip = (h) => h.replace(/<[^>]+>/g, "").replace(/&amp;/g, "&").replace(/\s+/g, " ").trim();

test("SC-04: visible FAQ answer and structured-data answer say the same thing", () => {
  const ld = faqJsonLd().find((q) => q.name === Q);
  assert.ok(ld, "question present in JSON-LD");
  const m = index.match(new RegExp(`<summary>${Q.replace(/\?/g, "\\?")}</summary>\\s*<div class="faq-a">([\\s\\S]*?)</div>`));
  assert.ok(m, "question present in the visible FAQ");
  const visible = strip(m[1]).replace(/ Full details: .*$/, "");
  assert.equal(visible, ld.acceptedAnswer.text);
});

test("SC-04: disclosure names every actual data flow", () => {
  const ld = faqJsonLd().find((q) => q.name === Q).acceptedAnswer.text;
  for (const must of [/analysed only in your browser/, /dns\.google/, /IP address/, /local storage/, /Clear/, /Formspree/, /host that serves these pages/]) {
    assert.match(ld, must);
  }
  const mth = read("methodology/index.html");
  assert.match(mth, /id="data-flows"/);
  for (const must of [/sc_ledger/, /dns\.google/, /formspree\.io/, /Hosting/, /no analytics or tracking scripts of its own/]) assert.match(mth, must);
});

test("SC-04: every link to the data-flow section resolves", () => {
  assert.match(read("methodology/index.html"), /id="data-flows"/);
  for (const f of ["index.html", "standard/index.html", "observatory/index.html"]) assert.match(read(f), /\/methodology\/#data-flows/, f);
});

test("SC-04: the domain and message panels each state where input goes", () => {
  assert.match(index, /the domain name is sent to Google Public DNS \(dns\.google\)/);
  assert.match(index, /Analysed only in your browser: the message is never sent anywhere or saved\./);
});

/* ---------- SC-04: actual data flows match the words ---------- */

const CSP = (s) => (s.match(/http-equiv="Content-Security-Policy" content="([^"]+)"/) || [])[1];

test("SC-04: no new network destinations (CSP connect-src and fetch targets unchanged)", () => {
  assert.match(CSP(index), /connect-src 'self' https:\/\/dns\.google https:\/\/formspree\.io;/);
  const targets = [...index.matchAll(/fetch\(\s*("https?:[^"]+"|[A-Z_]+)/g)].map((m) => m[1]);
  assert.deepEqual([...new Set(targets)].sort(), ['"https://dns.google/resolve?name="', "WAITLIST_ENDPOINT"].sort());
  assert.match(index, /var WAITLIST_ENDPOINT = "https:\/\/formspree\.io\/f\//);
});

test("SC-04: the waitlist keeps no local copy of email addresses", () => {
  assert.doesNotMatch(index, /setItem\("sc_waitlist"/);
  assert.match(index, /localStorage\.removeItem\("sc_waitlist"\)/);
  assert.match(index, /Nothing is saved in your browser\./);
});

test("SC-04: waitlist outcomes are truthful (no fake reservation or queue position)", () => {
  assert.doesNotMatch(index, /spot reserved|in the queue|we'll be in touch/);
  assert.match(index, /not confirmed — the list couldn't be reached or returned an error, so your signup may not have been recorded/);
  assert.match(index, /signups are closed right now — your address was not sent or saved/);
});

test("SC-04: recent scans are bounded, disclosed and clearable", () => {
  assert.match(index, /JSON\.stringify\(l\.slice\(0,8\)\)/);
  assert.match(index, /your last 8 domains and grades, kept in this browser\\'s local storage until you clear them/);
  assert.match(index, /localStorage\.removeItem\("sc_ledger"\)/);
});

/* ---------- SC-05: the hero animation is not presented as usage ---------- */

test("SC-05: no LIVE usage counter; the animation is labelled as an illustration", () => {
  assert.doesNotMatch(index, /id="cleared"|clearedCount|noise samples cracked|LIVE ·/);
  assert.match(index, /Illustration — an animated field, not live data/);
});
