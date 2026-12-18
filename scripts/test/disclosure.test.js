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
  /Nothing is saved in your browser/i,
  /keeps no copy\b(?! of)/i,
  /receives no copy/i,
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
  for (const must of [/analysed in your browser/, /dns\.google/, /IP address/, /local storage/, /Clear/, /Formspree/, /host serving these pages/]) {
    assert.match(ld, must);
  }
  const mth = read("methodology/index.html");
  assert.match(mth, /id="data-flows"/);
  // "no copy on a server of ours" is kept distinct from the local ledger and Formspree
  assert.match(ld, /No scan is sent to a server of ours/);
  for (const must of [/sc_ledger/, /dns\.google/, /formspree\.io/, /Hosting/, /no analytics or tracking scripts of its own/]) assert.match(mth, must);
});

test("SC-04: every link to the data-flow section resolves", () => {
  assert.match(read("methodology/index.html"), /id="data-flows"/);
  for (const f of ["index.html", "standard/index.html", "observatory/index.html"]) assert.match(read(f), /\/methodology\/#data-flows/, f);
});

test("SC-04: the domain and message panels each state where input goes", () => {
  assert.match(index, /the domain name is sent to Google Public DNS \(dns\.google\)/);
  assert.match(index, /Six keyword rules written for English, run in your browser\. They have not been validated for other languages\. The message is never sent or stored\./);
});

/* ---------- SC-04: actual data flows match the words ---------- */

const CSP = (s) => (s.match(/http-equiv="Content-Security-Policy" content="([^"]+)"/) || [])[1];

test("SC-04: no new network destinations (CSP connect-src and fetch targets unchanged)", () => {
  assert.match(CSP(index), /connect-src 'self' https:\/\/dns\.google https:\/\/formspree\.io;/);
  const targets = [...index.matchAll(/fetch\(\s*("https?:[^"]+"|[A-Z_]+)/g)].map((m) => m[1]);
  assert.deepEqual([...new Set(targets)].sort(), ["WAITLIST_ENDPOINT"]);
  // DNS lookups go through tool-core.js, whose only network target is Google Public DNS
  const core = fs.readFileSync(path.join(__dirname, "../../tool-core.js"), "utf8");
  assert.deepEqual([...new Set(core.match(/https?:\/\/[^\s"')]+/g))], ["https://dns.google/resolve"]);
  assert.match(core, /p = fetchFn\(DOH_URL \+ "\?name=" \+ encodeURIComponent\(name\) \+ "&type=" \+ type, init\);/);
  assert.equal((core.match(/fetchFn\(/g) || []).length, 1);
  assert.match(index, /function dohQuery\(name, type\)\{ return SCTool\.dohQuery\(name, type\); \}/);
  assert.match(index, /var WAITLIST_ENDPOINT = "https:\/\/formspree\.io\/f\//);
});

test("SC-04: the waitlist keeps no local copy of email addresses", () => {
  assert.doesNotMatch(index, /setItem\("sc_waitlist"/);
  assert.match(index, /localStorage\.removeItem\("sc_waitlist"\)/);
  assert.match(index, /This page keeps no copy of your address in your browser's storage\./);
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

test("SC-05: no LIVE usage counter and no metric presented in its place", () => {
  assert.doesNotMatch(index, /id="cleared"|clearedCount|noise samples cracked|LIVE ·|not live data/);
});

/* ---------- ADR-0001: dated note appended, original record unchanged ---------- */

test("ADR-0001: dated supersession note is appended without rewriting the original", () => {
  const d = JSON.parse(read("decisions.json"));
  const a = d.decisions.find((x) => x.id === "ADR-0001");
  assert.equal(a.decision, "Ship a fully static site; run domain checks in the browser over DNS-over-HTTPS. No server, no accounts, no storage.");
  assert.match(a.tradeoff, /There is no place to persist per-user history\.$/);
  assert.equal(a.notes.length, 1);
  assert.equal(a.notes[0].date, "2026-12-18");
  assert.match(a.notes[0].note, /local storage/);
  assert.match(a.notes[0].note, /Formspree/);
  const page = read("decisions/index.html");
  assert.match(page, /No server, no accounts, no storage\./);
  assert.match(page, /id="adr-0001-note-2026-12-18"/);
  assert.equal(JSON.parse(read("catalog.json")).documents.find((x) => x.id === "decisions").version, d.version);
});

/* ---------- SC-06/07: grade claims match the arithmetic; scope is labelled ---------- */

const RETIRED_GRADE_CLAIMS = [
  /means your domain is armored/i,
  /fully armored/i,
  /meets every check in the Standard/i,
  /protected against impersonation/i,
  /wide open to impersonation/i,
  /armored against/i,
  /One armored domain/i,
  /no effective authentication/i,
];

test("SC-06: retired categorical grade claims appear in no public page or text file", () => {
  const hits = [];
  for (const f of publicFiles()) {
    const s = fs.readFileSync(f, "utf8");
    for (const re of RETIRED_GRADE_CLAIMS) if (re.test(s)) hits.push(`${path.relative(ROOT, f)}: ${re}`);
  }
  assert.deepEqual(hits, []);
});

// The full-grade arithmetic as published (Methodology table).
const SPF = [["-all", 25], ["~all", 18], ["neutral", 10], ["none", 0]];
const DKIM = [["found", 25], ["not found", 0]];
const DMARC = [["reject", 25], ["quarantine", 20], ["none", 10], ["absent", 0]];
const MXS = [["mx", 25], ["none", 0]];
function* fullCombos() {
  for (const s of SPF) for (const k of DKIM) for (const d of DMARC) for (const m of MXS)
    yield { spf: s[0], dkim: k[0], dmarc: d[0], mx: m[0], score: s[1] + k[1] + d[1] + m[1] };
}

test("SC-06: the FAQ's A+ requirement is exactly what the full-grade arithmetic gives", () => {
  for (const c of fullCombos()) {
    const stated = c.spf === "-all" && c.dkim === "found" && (c.dmarc === "quarantine" || c.dmarc === "reject") && c.mx === "mx";
    assert.equal(c.score >= 95, stated, JSON.stringify(c));
  }
  // and the stated A example is a real 85
  assert.equal([...fullCombos()].find((c) => c.spf === "-all" && c.dkim === "found" && c.dmarc === "none" && c.mx === "mx").score, 85);
  const ld = faqJsonLd().find((q) => q.name === "What is a good email security score?").acceptedAnswer.text;
  assert.match(ld, /A\+ needs a hard-fail SPF \(-all\), a DKIM key found on a probed selector, DMARC at quarantine or reject, and MX/);
  assert.match(ld, /SPF -all, a DKIM key, DMARC p=none and MX \(exactly 85\)/);
});

test("SC-06: visible FAQ and structured-data FAQ give the same grade answer", () => {
  const q = "What is a good email security score?";
  const ld = faqJsonLd().find((x) => x.name === q).acceptedAnswer.text;
  const m = index.match(new RegExp(`<summary>${q.replace(/\?/g, "\\?")}</summary>\\s*<div class="faq-a">([\\s\\S]*?)</div>`));
  assert.ok(m);
  assert.equal(strip(m[1]).replace(/ Full details: .*$/, ""), ld);
});

test("SC-06: one wording for the grade bands everywhere", () => {
  const std = read("standard/index.html"), mth = read("methodology/index.html");
  const terms = JSON.parse(std.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/)[1])["@graph"]
    .find((x) => x["@type"] === "DefinedTermSet").hasDefinedTerm;
  assert.equal(terms.length, 6);
  for (const t of terms) {
    const desc = t.description.replace(/ \(score [^)]+\)$/, "");
    const lower = (desc[0].toLowerCase() + desc.slice(1)).replace(/\.$/, "");
    assert.ok(std.includes(`<span class="grade2-desc">${desc}</span>`), `standard table: ${t.termCode}`);
    assert.ok(mth.includes(`<td>${lower}</td>`), `methodology table: ${t.termCode}`);
    assert.ok(index.includes(`g:"${t.termCode}"`) && index.includes(`desc:"${lower}"`), `homepage seal: ${t.termCode}`);
  }
});

test("SC-06: the two grades are named wherever a grade is shown", () => {
  const obsPage = read("observatory/index.html"), mth = read("methodology/index.html"), std = read("standard/index.html");
  assert.match(mth, /id="index"/);
  assert.match(mth, /<b>full grade<\/b>/);
  assert.match(mth, /<b>index grade<\/b>/);
  assert.match(index, /Full grade · SpamCrackers Standard v1\.0/);
  assert.match(index, /on the <b>index grade<\/b> — SPF · DMARC · MX only/);
  assert.match(std, /separate <b>index grade<\/b>/);
  assert.match(obsPage, /<meta name="description" content="[^"]*index grade[^"]*"/);
  assert.match(obsPage, /index A or better/);
  // the "reject" count is labelled as what it counts
  assert.match(obsPage, /<div class="l">DMARC p=reject<\/div>/);
  assert.doesNotMatch(obsPage, /DMARC enforced/);
});

test("SC-06: DKIM not found is described as not proof of absence", () => {
  const mth = read("methodology/index.html"), std = read("standard/index.html");
  assert.match(mth, /not proof that DKIM is absent/);
  assert.match(mth, /Not found is not absent\./);
  assert.match(std, /Not found is not absent\./);
});

test("SC-07: the message check is described as English rules, not validated for other languages, with no language detection implied", () => {
  const mth = read("methodology/index.html");
  assert.match(index, /Six keyword rules written for English, run in your browser\. They have not been validated for other languages\./);
  assert.match(mth, /<dt>Message mode<\/dt><dd>The message check is six keyword rules written for English\. They have not been validated for other languages, and the check does not detect the language of a message\./);
  for (const s of [index, mth]) assert.doesNotMatch(s, /not assessed, whatever its script|does not read other languages|such text gets no verdict/);
  const T = require("../../tool-core.js");
  const fr = T.analyzeMessage("Bonjour, merci pour le rapport du troisième trimestre. Pouvons-nous nous voir jeudi ?");
  assert.equal(fr.verdict.key, "inconclusive");
  assert.match(fr.verdict.desc, /written for English/);
});

test("SC-06: rubric rows describe what is read from DNS, not sending, signing or receiver behaviour", () => {
  const std = read("standard/index.html");
  assert.match(index, /<th>What is read from public DNS<\/th>/);
  for (const re of [/What it proves/, /Only authori[sz]ed servers may send as/, /Messages carry a verifiable signature/,
    /Receivers are told to reject/, /Mail is actually received/, /impossible to forge/, /The only control that reliably stops/,
    /Mail is received and can be filtered/, /One grade for email trust/, /A single grade\./, /Anyone can send mail as your domain\./])
    for (const [f, s] of [["index.html", index], ["standard/index.html", std]]) assert.doesNotMatch(s, re, `${f}: ${re}`);
  assert.match(std, /The grade reads the published policy, not how a receiver applies it\./);
  for (const f of ["glossary/index.html", "playbook/index.html"])
    assert.doesNotMatch(read(f), /the only control that (reliably|actually) stops|shut that down completely/i, f);
  assert.match(std, /not that mail is actually signed/);
  assert.match(std, /not that they accept or filter mail/);
});

/* ---------- SC-08: social preview cards ---------- */
{
  const ROOT = path.join(__dirname, "../..");
  const { cards } = JSON.parse(fs.readFileSync(path.join(ROOT, "scripts/og/cards.json"), "utf8"));
  const gen = require("../og/generate.js");
  const unesc = (s) => s.replace(/&amp;/g, "&").replace(/&quot;/g, '"').replace(/&lt;/g, "<").replace(/&gt;/g, ">");
  const meta = (src, attr, key) => {
    const m = src.match(new RegExp(`<meta ${attr}="${key.replace(/[:.]/g, "\\$&")}" content="([^"]*)" />`));
    return m ? unesc(m[1]) : null;
  };
  const pngSize = (file) => {
    const b = fs.readFileSync(path.join(ROOT, file));
    assert.equal(b.subarray(0, 8).toString("hex"), "89504e470d0a1a0a", file + " is a PNG");
    assert.equal(b.subarray(12, 16).toString("ascii"), "IHDR", file);
    return [b.readUInt32BE(16), b.readUInt32BE(20)];
  };

  test("SC-08: 15 cards, each a true 1200x630 PNG", () => {
    assert.equal(cards.length, 15);
    assert.equal(new Set(cards.map((c) => c.file)).size, 15);
    for (const c of cards) assert.deepEqual(pngSize(c.file), [1200, 630], c.file);
  });

  test("SC-08: every page's og/twitter image is its card, with true size and matching alt text", () => {
    const pages = execSyncList();
    const covered = new Map();
    for (const c of cards) for (const p of c.pages) covered.set(p, c);
    for (const p of pages) {
      const src = fs.readFileSync(path.join(ROOT, p), "utf8");
      const img = meta(src, "property", "og:image");
      if (!img) continue;
      const c = covered.get(p);
      assert.ok(c, p + " has an og:image but no card");
      assert.equal(img, "https://spamcrackers.com/" + c.file, p);
      assert.equal(meta(src, "name", "twitter:image"), img, p);
      assert.equal(meta(src, "name", "twitter:card"), "summary_large_image", p);
      assert.equal(meta(src, "property", "og:image:width"), "1200", p);
      assert.equal(meta(src, "property", "og:image:height"), "630", p);
      assert.equal(meta(src, "property", "og:image:alt"), c.alt, p);
      assert.equal(meta(src, "name", "twitter:image:alt"), c.alt, p);
      covered.delete(p);
    }
    assert.deepEqual([...covered.keys()], [], "every page named in cards.json exists and uses its card");
  });
  function execSyncList() {
    const out = [];
    (function walk(d) {
      for (const e of fs.readdirSync(path.join(ROOT, d), { withFileTypes: true })) {
        if (e.name.startsWith(".") || e.name === "node_modules" || e.name === "scripts") continue;
        const rel = d ? d + "/" + e.name : e.name;
        if (e.isDirectory()) walk(rel); else if (e.name === "index.html") out.push(rel);
      }
    })("");
    return out;
  }

  test("SC-08: card names match the page they preview (og:title)", () => {
    for (const c of cards) {
      if (c.kind === "brand") continue;
      const src = fs.readFileSync(path.join(ROOT, c.pages[0]), "utf8");
      const name = meta(src, "property", "og:title").split(" — ")[0].toLowerCase();
      assert.ok((c.eyebrow + " " + c.title).toLowerCase().includes(name), `${c.file}: "${name}" not named on the card`);
    }
  });

  test("SC-08: cards make no grade claim, and every number on them matches the published data", () => {
    for (const c of cards) {
      const text = [c.eyebrow, c.title, c.sub, c.chip, c.alt].join(" ");
      assert.doesNotMatch(text.replace(/A\+ to F/g, ""), /\bA\+|\bSOVEREIGN\b|\bARMORED\b|\bgrade[sd]? (A|B|C|D|F)\b|\bscore[sd]? \d/i, c.file);
    }
    const model = JSON.parse(fs.readFileSync(path.join(ROOT, "intelligence/model.json"), "utf8"));
    const per = {};
    for (const t of model.techniques) per[t.pillar] = (per[t.pillar] || 0) + 1;
    const patterns = JSON.parse(fs.readFileSync(path.join(ROOT, "intelligence/patterns.json"), "utf8"));
    const evidence = JSON.parse(fs.readFileSync(path.join(ROOT, "intelligence/evidence.json"), "utf8"));
    const decisions = JSON.parse(fs.readFileSync(path.join(ROOT, "decisions.json"), "utf8"));
    const want = {
      "intelligence/og/intelligence.png": `${model.pillars.length} pillars · ${model.techniques.length} techniques`,
      "intelligence/og/techniques.png": `${model.pillars.length} pillars · searchable`,
      "intelligence/og/patterns.png": `${patterns.patterns.length} patterns · CC BY 4.0`,
      "intelligence/og/evidence.png": `${evidence.evidenceClasses.length} classes · ${evidence.confidenceTiers.length} tiers`,
      "intelligence/og/governance.png": `v${model.version} · ${model.license}`,
      "intelligence/og/decisions.png": `${decisions.decisions.length} decisions`,
    };
    for (const code of ["PHI", "BEC", "MAL", "SCM", "SPO"]) {
      const c = cards.find((x) => x.chip.startsWith("Pillar " + code));
      assert.ok(c, code);
      assert.equal(c.chip, `Pillar ${code} · ${per[code]} techniques`);
    }
    for (const [file, chip] of Object.entries(want)) assert.equal(cards.find((c) => c.file === file).chip, chip, file);
    assert.match(cards.find((c) => c.file === "intelligence/og/techniques.png").sub, new RegExp("^" + model.techniques.length + " techniques"));
    assert.match(cards.find((c) => c.file === "intelligence/og/intelligence.png").sub, /six pillars/);
    assert.equal(model.pillars.length, 6);
  });

  test("SC-08: the generator keeps text inside a safe area that survives platform crops, offline", () => {
    const { W, H, SAFE } = gen;
    assert.deepEqual([W, H], [1200, 630]);
    assert.ok(SAFE.left >= 60 && W - SAFE.right >= 60, "side margins");
    // X large cards crop to 2:1 (1200x600): 15 px top and bottom
    assert.ok(SAFE.top >= 15 + 40 && H - SAFE.bottom >= 15 + 40, "vertical margins beyond the 2:1 crop");
    for (const c of cards) {
      const h = gen.html(c);
      assert.doesNotMatch(h, /https?:\/\//, c.file + ": no network resources in the card");
    }
  });
}

/* ---------- SC-08: generator failure modes (validation before publication; atomic per PNG, not per set) ---------- */
{
  const os = require("node:os");
  const crypto = require("node:crypto");
  const gen = require("../og/generate.js");
  const ROOT = path.join(__dirname, "../..");
  const { cards } = JSON.parse(fs.readFileSync(path.join(ROOT, "scripts/og/cards.json"), "utf8"));
  const recorded = JSON.parse(fs.readFileSync(path.join(ROOT, "scripts/og/renderer.json"), "utf8"));
  const hash = (f) => crypto.createHash("sha256").update(fs.readFileSync(f)).digest("hex");

  // A scratch "repository" holding copies of the 15 committed cards and renderer.json.
  function scratch() {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "og-root-"));
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), "og-tmp-"));
    for (const c of cards) {
      fs.mkdirSync(path.dirname(path.join(root, c.file)), { recursive: true });
      fs.copyFileSync(path.join(ROOT, c.file), path.join(root, c.file));
    }
    fs.mkdirSync(path.join(root, "scripts/og"), { recursive: true });
    fs.copyFileSync(path.join(ROOT, "scripts/og/renderer.json"), path.join(root, "scripts/og/renderer.json"));
    const snap = () => Object.fromEntries([...cards.map((c) => c.file), "scripts/og/renderer.json"].map((f) => [f, hash(path.join(root, f))]));
    return { root, tmpBase, snap, done: () => { fs.rmSync(root, { recursive: true, force: true }); fs.rmSync(tmpBase, { recursive: true, force: true }); } };
  }
  // A fake renderer: returns the committed bytes (or other bytes) without a browser.
  function fake({ env = recorded, bad = null, throwAt = null, alter = null } = {}) {
    const r = { renders: 0, closed: 0 };
    r.env = async () => env;
    r.render = async (card) => {
      r.renders++;
      if (card.file === throwAt) throw new Error("renderer crashed");
      let png = fs.readFileSync(path.join(ROOT, card.file));
      if (card.file === alter) png = Buffer.concat([png, Buffer.from([0])]);
      return { png, problems: card.file === bad ? [card.file + ': "x" outside the safe area'] : [] };
    };
    r.close = async () => { r.closed++; };
    return r;
  }

  test("SC-08 generator: an invalid layout writes nothing and cleans up", async () => {
    const s = scratch(), before = s.snap(), rd = fake({ bad: cards[7].file, alter: cards[0].file });
    const r = await gen.run({ mode: "write", root: s.root, cards, renderer: rd, recorded, tmpBase: s.tmpBase });
    assert.equal(r.code, 1);
    assert.match(r.problems[0], /outside the safe area/);
    assert.deepEqual(s.snap(), before, "tracked cards and renderer.json unchanged");
    assert.equal(rd.renders, cards.length, "every card is validated before deciding");
    assert.equal(rd.closed, 1);
    assert.deepEqual(fs.readdirSync(s.tmpBase), [], "temporary directory removed");
    s.done();
  });

  test("SC-08 generator: a render error writes nothing and still closes the browser", async () => {
    const s = scratch(), before = s.snap(), rd = fake({ throwAt: cards[3].file });
    await assert.rejects(gen.run({ mode: "write", root: s.root, cards, renderer: rd, recorded, tmpBase: s.tmpBase }), /renderer crashed/);
    assert.deepEqual(s.snap(), before);
    assert.equal(rd.closed, 1);
    assert.deepEqual(fs.readdirSync(s.tmpBase), []);
    s.done();
  });

  test("SC-08 generator --check: byte comparison, nonzero on mismatch, never writes", async () => {
    const s = scratch(), before = s.snap();
    let r = await gen.run({ mode: "check", root: s.root, cards, renderer: fake(), recorded, tmpBase: s.tmpBase });
    assert.deepEqual([r.code, r.mismatches], [0, []]);
    r = await gen.run({ mode: "check", root: s.root, cards, renderer: fake({ alter: cards[3].file }), recorded, tmpBase: s.tmpBase });
    assert.deepEqual([r.code, r.mismatches], [1, [cards[3].file]]);
    fs.rmSync(path.join(s.root, cards[5].file));
    r = await gen.run({ mode: "check", root: s.root, cards, renderer: fake(), recorded, tmpBase: s.tmpBase });
    assert.deepEqual([r.code, r.mismatches], [1, [cards[5].file]], "a missing committed card is a mismatch");
    fs.copyFileSync(path.join(ROOT, cards[5].file), path.join(s.root, cards[5].file));
    r = await gen.run({ mode: "check", root: s.root, cards, renderer: fake({ bad: cards[2].file }), recorded, tmpBase: s.tmpBase });
    assert.equal(r.code, 1, "an invalid layout fails the check");
    const otherEnv = { ...recorded, chromium: "0.0.0" }, rd = fake({ env: otherEnv });
    r = await gen.run({ mode: "check", root: s.root, cards, renderer: rd, recorded, tmpBase: s.tmpBase });
    assert.equal(r.code, 2, "a different renderer is reported, not compared");
    assert.equal(rd.renders, 0);
    assert.equal(rd.closed, 1);
    assert.deepEqual(s.snap(), before, "check mode wrote nothing");
    assert.deepEqual(fs.readdirSync(s.tmpBase), []);
    s.done();
  });

  test("SC-08 generator: a valid run replaces every card and records the renderer", async () => {
    const s = scratch(), env = { ...recorded, chromium: "test" };
    const r = await gen.run({ mode: "write", root: s.root, cards, renderer: fake({ env, alter: cards[1].file }), recorded, tmpBase: s.tmpBase });
    assert.equal(r.code, 0);
    assert.equal(hash(path.join(s.root, cards[1].file)) === hash(path.join(ROOT, cards[1].file)), false, "replaced");
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(s.root, "scripts/og/renderer.json"), "utf8")), env);
    const leftovers = []; (function walk(d) { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) walk(p); else if (p.endsWith(".part")) leftovers.push(p); } })(s.root);
    assert.deepEqual(leftovers, []);
    s.done();
  });

  test("SC-08 generator: a publication I/O failure removes its .part and does not record the renderer", async () => {
    const s = scratch(), before = s.snap(), k = 4;
    const blocked = path.join(s.root, cards[k].file);    // a non-empty directory where a PNG should go: rename fails
    fs.rmSync(blocked); fs.mkdirSync(blocked); fs.writeFileSync(path.join(blocked, "keep"), "x");
    const rd = fake({ env: { ...recorded, chromium: "test" } });
    await assert.rejects(gen.run({ mode: "write", root: s.root, cards, renderer: rd, recorded, tmpBase: s.tmpBase }),
      new RegExp("publishing " + cards[k].file.replace(/[.\/]/g, "\\$&") + " failed; cards before it may already be replaced \\(no rollback\\)"));
    assert.equal(fs.existsSync(blocked + ".part"), false, ".part removed on a handled failure");
    assert.equal(hash(path.join(s.root, "scripts/og/renderer.json")), before["scripts/og/renderer.json"], "renderer.json not rewritten");
    for (const c of cards.slice(k + 1)) assert.equal(hash(path.join(s.root, c.file)), before[c.file], "cards after the failure untouched");
    assert.equal(rd.closed, 1);
    assert.deepEqual(fs.readdirSync(s.tmpBase), []);
    s.done();
  });

  test("SC-08 generator: an unidentifiable font fails closed and writes nothing", async () => {
    assert.throws(() => gen.fontRecord("DejaVu Sans:style=Book", () => { throw new Error("fc-match: not found"); }),
      /cannot identify font "DejaVu Sans:style=Book".*refusing/);
    assert.throws(() => gen.fontRecord("DejaVu Sans:style=Book", (cmd) => (cmd === "fc-match" ? "/x/DejaVuSans.ttf" : "")),
      /no font file or version/);
    // fontRecord's second parameter is the exec function: never pass it to .map directly (the index would become exec)
    assert.doesNotMatch(fs.readFileSync(path.join(ROOT, "scripts/og/generate.js"), "utf8"), /\.map\(fontRecord\)/);
    const s = scratch(), before = s.snap(), rd = fake();
    rd.env = async () => gen.fontRecord("DejaVu Sans:style=Book", () => { throw new Error("fc-match: not found"); });
    await assert.rejects(gen.run({ mode: "write", root: s.root, cards, renderer: rd, recorded, tmpBase: s.tmpBase }), /refusing/);
    assert.equal(rd.renders, 0);
    assert.deepEqual(s.snap(), before);
    assert.equal(rd.closed, 1);
    assert.deepEqual(fs.readdirSync(s.tmpBase), []);
    s.done();
  });

  test("SC-08: the committed renderer record names exact versions and font hashes", () => {
    assert.match(recorded.playwright, /^\d+\.\d+\.\d+$/);
    assert.match(recorded.chromium, /^\d+(\.\d+){3}$/);
    assert.equal(recorded.viewport, "1200x630@1x");
    assert.deepEqual(recorded.fonts.map((f) => f.spec), ["DejaVu Sans:style=Book", "DejaVu Sans:style=Bold", "DejaVu Sans Mono:style=Book", "DejaVu Sans Mono:style=Bold"]);
    for (const f of recorded.fonts) { assert.match(f.sha256, /^[0-9a-f]{64}$/); assert.match(f.fontversion, /^\d+$/); }
    const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, "scripts/og/cards.json"), "utf8"))._comment;
    assert.match(manifest, /scripts\/test\/disclosure\.test\.js/);
    assert.doesNotMatch(manifest, /og\.test\.js/);
  });

  test("SC-08: cards carry no unsupported superlatives (BEC line is neutral)", () => {
    for (const c of cards) assert.doesNotMatch([c.title, c.sub, c.chip, c.alt].join(" "), /costliest|\bmost\b|\bbest\b|\bworst\b|guarantee|\bno malware\b/i, c.file);
    assert.equal(cards.find((c) => c.file === "intelligence/og/bec.png").sub, "Payment diversion and impersonation.");
  });
}

/* ---------- SC-PROM-001: BEC copy does not claim BEC never involves malware ---------- */
{
  const ROOT = path.join(__dirname, "../..");
  test("SC-PROM-001: BEC pillar and glossary qualify malware claims consistently with the lede", () => {
    const bec = fs.readFileSync(path.join(ROOT, "intelligence/bec/index.html"), "utf8");
    const glossary = fs.readFileSync(path.join(ROOT, "glossary/index.html"), "utf8");
    assert.match(bec, /it can occur with or without malware\./, "corrected lede kept");
    assert.match(bec, /some also use malware\./, "thesis acknowledges malware-assisted BEC");
    for (const [name, html] of [["bec", bec], ["glossary", glossary]]) {
      assert.doesNotMatch(html, /carries neither|There is no attachment to sandbox|<h2>Nothing to detonate|[Ii]t carries no malware/, name + ": no categorical no-malware claim");
    }
  });

  test("SC-PROM-001: scam pillar thesis does not claim scams never carry malicious code", () => {
    const scam = fs.readFileSync(path.join(ROOT, "intelligence/scam/index.html"), "utf8");
    assert.match(scam, /Many scams rely primarily on social engineering rather than malicious code/);
    assert.match(scam, /Some also use malicious links, attachments or software\./);
    assert.match(scam, /essential alongside technical detection/);
    assert.doesNotMatch(scam, /carry no payload a scanner can catch|There is nothing to detonate|the defence is pattern recognition/);
    assert.match(scam, /href="#matrix">broadcast, hook, trust, extraction, escalation and cash-out<\/a>/, "thesis links kept");
  });

  test("SC-PROM-001: scam lede, heading and social card are qualified consistently", () => {
    const scam = fs.readFileSync(path.join(ROOT, "intelligence/scam/index.html"), "utf8");
    const card = JSON.parse(fs.readFileSync(path.join(ROOT, "scripts/og/cards.json"), "utf8")).cards.find((c) => c.file === "intelligence/og/scam.png");
    assert.match(scam, /Advance-fee, romance, investment, prize, employment and extortion fraud rely mainly on persuasion; some also use malicious links, attachments or software\./);
    assert.match(scam, /<h2>The human is often the primary target\.<\/h2>/);
    assert.equal(card.sub, "Trust, persuasion and deception.");
    for (const t of [scam, card.sub, card.alt]) assert.doesNotMatch(t, /needs no code|persuasion alone|not the host/);
  });
}
