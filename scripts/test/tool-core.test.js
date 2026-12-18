// Offline regression tests for the homepage tool core (SC-PSI-001 Phase 1:
// SC-01 DNS failure, SC-02 "clean" verdicts, SC-03 nonexistent domains).
// All inputs are synthetic. Run: node --test scripts/test/tool-core.test.js
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const T = require("../../tool-core.js");

const ok = (answers = []) => ({ Status: 0, Answer: answers });
const nx = () => ({ Status: 3 });
const servfail = () => ({ Status: 2 });
const refused = () => ({ Status: 5 });
const txt = (data) => ({ type: 16, data: `"${data}"` });
const mxa = (data) => ({ type: 15, data });
const SEL = 19;
const dkimNone = () => Array.from({ length: SEL }, nx);

function full(over = {}) {
  return Object.assign({
    root: ok([txt("v=spf1 -all")]),
    dmarc: ok([txt("v=DMARC1; p=reject")]),
    mx: ok([mxa("10 mx.example.net.")]),
    dkim: dkimNone(),
  }, over);
}

/* ---------- SC-01: DNS transport failure never yields a verdict ---------- */

test("SC-01: resolver unreachable -> unavailable, no verdict", () => {
  const a = T.assessEvidence({ root: null, dmarc: null, mx: null, dkim: Array(SEL).fill(null) });
  assert.equal(a.state, "unavailable");
});

test("SC-01: partial transport failure (MX missing) -> incomplete", () => {
  assert.equal(T.assessEvidence(full({ mx: null })).state, "incomplete");
});

test("SC-01: partial transport failure (DMARC missing) -> incomplete", () => {
  assert.equal(T.assessEvidence(full({ dmarc: null })).state, "incomplete");
});

test("SC-01: DKIM lookups failed and no key found -> incomplete, not 'no DKIM'", () => {
  const dkim = dkimNone(); dkim[3] = null; dkim[7] = servfail();
  const a = T.assessEvidence(full({ dkim }));
  assert.equal(a.state, "incomplete");
  assert.match(a.reason, /2 of 19/);
});

test("SC-01: DKIM key found even though another selector failed -> complete", () => {
  const dkim = dkimNone(); dkim[0] = ok([txt("v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEB")]); dkim[5] = null;
  assert.equal(T.assessEvidence(full({ dkim })).state, "complete");
});

test("SC-01: index.html no longer carries a sample readout fallback", () => {
  const html = fs.readFileSync(path.join(__dirname, "../../index.html"), "utf8");
  assert.doesNotMatch(html, /SAMPLE_DOMAIN/);
  assert.doesNotMatch(html, /Preview sandbox/);
  assert.doesNotMatch(html, /sample<\/b> readout/);
});

/* ---------- SC-03: nonexistent domains and DNS error statuses ---------- */

test("SC-03: NXDOMAIN for the domain -> nxdomain, no grade", () => {
  const a = T.assessEvidence({ root: nx(), dmarc: nx(), mx: nx(), dkim: dkimNone() });
  assert.equal(a.state, "nxdomain");
});

test("SC-03: NXDOMAIN on TXT but MX answered -> incomplete (contradiction)", () => {
  assert.equal(T.assessEvidence(full({ root: nx() })).state, "incomplete");
});

for (const [name, resp] of [["SERVFAIL", servfail], ["REFUSED", refused]]) {
  test(`SC-03: ${name} on the domain -> incomplete`, () => {
    assert.equal(T.assessEvidence(full({ root: resp() })).state, "incomplete");
  });
  test(`SC-03: ${name} on MX -> incomplete`, () => {
    assert.equal(T.assessEvidence(full({ mx: resp() })).state, "incomplete");
  });
  test(`SC-03: ${name} on _dmarc -> incomplete`, () => {
    assert.equal(T.assessEvidence(full({ dmarc: resp() })).state, "incomplete");
  });
}

test("SC-03: malformed DoH body (no Status) -> treated as an error", () => {
  assert.equal(T.dnsOutcome({ Answer: [] }), "error");
  assert.equal(T.assessEvidence(full({ mx: {} })).state, "incomplete");
});

test("existing domain with no DMARC (_dmarc NXDOMAIN) and no MX answers -> complete", () => {
  assert.equal(T.assessEvidence(full({ dmarc: nx(), mx: ok([]) })).state, "complete");
});

test("lite grading (no DKIM array) ignores DKIM", () => {
  const e = full(); delete e.dkim;
  assert.equal(T.assessEvidence(e).state, "complete");
});

/* ---------- domain input ---------- */

test("input: URL forms are normalized", () => {
  assert.deepEqual(T.normalizeDomain("https://www.Example.com/path?x=1"), { ok: true, domain: "example.com" });
  assert.deepEqual(T.normalizeDomain("example.com."), { ok: true, domain: "example.com" });
});

test("input: an Arabic IDN is rejected instead of collapsing to '.'", () => {
  const r = T.normalizeDomain("مثال.مصر");
  assert.equal(r.ok, false);
  assert.match(r.reason, /punycode/);
});

test("input: punycode IDN is accepted", () => {
  assert.equal(T.normalizeDomain("xn--mgbh0fb.xn--wgbh1c").ok, true);
});

test("input: invalid shapes are rejected", () => {
  for (const bad of ["", ".", "..", "localhost", "-a.com", "a-.com", "a..com", "exa mple.com", "example.c0m", "<b>x</b>.com"]) {
    assert.equal(T.normalizeDomain(bad).ok, false, bad);
  }
});

/* ---------- SC-02: the message heuristic never asserts "clean" ---------- */

const NEVER_CLEAN = /clean|safe|legitimate|passed/i;

function assertNoCleanClaim(r) {
  assert.doesNotMatch(r.verdict.label, NEVER_CLEAN);
  assert.doesNotMatch(r.verdict.desc.replace(/not a sign that the message is safe/, ""), NEVER_CLEAN);
  for (const f of r.factors) assert.doesNotMatch(f.label, NEVER_CLEAN, f.label);
}

test("SC-02: the originally missed invoice phishing is not called clean", () => {
  const r = T.analyzeMessage("Hello, your invoice #4471 is ready. Please review and sign in to view it here: https://docu-sharefile.net/view?id=4471. Thanks, Accounts team");
  assert.equal(r.verdict.key, "inconclusive");
  assert.equal(r.verdict.label, "INCONCLUSIVE");
  assert.match(r.verdict.desc, /not a sign that the message is safe/);
  assertNoCleanClaim(r);
});

test("SC-02: a benign message is inconclusive, not 'SIGNAL / passed clean'", () => {
  const r = T.analyzeMessage("Hi Sara, thanks for the Q3 report. Could we grab 20 minutes on Thursday? Best, Omar");
  assert.equal(r.verdict.key, "inconclusive");
  assertNoCleanClaim(r);
});

test("SC-02/SC-07: Arabic phishing is flagged as outside the rules' language", () => {
  const r = T.analyzeMessage("عزيزي العميل، تم إيقاف حسابك البنكي مؤقتاً. يرجى تأكيد بياناتك فوراً عبر الرابط التالي: http://bank-secure-check.example/ar");
  assert.equal(r.nonEnglish, true);
  assert.equal(r.verdict.key, "inconclusive");
  assert.match(r.verdict.desc, /written for English and are not validated for other languages/);
  assertNoCleanClaim(r);
});

test("SC-02/SC-07: Arabic spam giveaway is not called clean", () => {
  const r = T.analyzeMessage("مبروك! لقد ربحت جائزة قيمتها ألف دولار، اضغط هنا الآن للمطالبة بها قبل انتهاء العرض");
  assert.notEqual(r.verdict.key, "noise");
  assertNoCleanClaim(r);
});

test("SC-02: weak matches below threshold read 'WEAK SIGNALS', not clean", () => {
  const r = T.analyzeMessage("Get 20% off this week — free shipping on all orders. Shop at https://shop.example.com");
  assert.equal(r.verdict.key, "inconclusive");
  assert.equal(r.verdict.label, "WEAK SIGNALS");
  assertNoCleanClaim(r);
});

test("SC-02: useful positive warnings are preserved (site samples)", () => {
  const spam = T.analyzeMessage("CONGRATULATIONS!!! You have been SELECTED to WIN a FREE $1000 gift card!!! Click here NOW to claim your PRIZE before it expires!!! 100% FREE, no credit card needed. Act fast — limited time offer!!! http://bit.ly/claim-prize-now");
  assert.equal(spam.verdict.key, "noise");
  const phish = T.analyzeMessage("Dear Customer, We detected unusual activity on your account. Your account will be SUSPENDED within 24 hours unless you verify your identity immediately. Please confirm your password and banking details here: http://secure-account-verify.ru/login");
  assert.equal(phish.verdict.key, "noise");
  assert.ok(phish.factors.some((f) => f.hit && /credentials/.test(f.label)));
});

test("SC-02: empty input returns null", () => {
  assert.equal(T.analyzeMessage("   "), null);
});

test("SC-02: index.html no longer promises 'Real mail passes clean'", () => {
  const html = fs.readFileSync(path.join(__dirname, "../../index.html"), "utf8");
  assert.doesNotMatch(html, /passes clean|passed clean/);
});

/* ---------- GM review (Dec 17): response shape, truncation, DKIM evidence ---------- */

test("response shape: truncated (TC) answers are unusable", () => {
  assert.equal(T.dnsOutcome({ Status: 0, TC: true, Answer: [] }), "error");
  assert.equal(T.assessEvidence(full({ root: { Status: 0, TC: true, Answer: [txt("v=spf1 -all")] } })).state, "incomplete");
  assert.equal(T.assessEvidence(full({ mx: { Status: 0, TC: true } })).state, "incomplete");
});

test("response shape: malformed Answer is unusable", () => {
  for (const bad of [{ Status: 0, Answer: "x" }, { Status: 0, Answer: [null] }, { Status: 0, Answer: [{ type: "16", data: "a" }] },
    { Status: 0, Answer: [{ type: 16 }] }, [], "ok", 42, { Status: "0" }]) {
    assert.equal(T.dnsOutcome(bad), "error", JSON.stringify(bad));
  }
  assert.equal(T.assessEvidence(full({ dmarc: { Status: 0, Answer: [{ type: 16, data: 7 }] } })).state, "incomplete");
});

test("answers()/txtRecords() return nothing from unusable responses", () => {
  assert.deepEqual(T.txtRecords({ Status: 2, Answer: [txt("v=spf1 -all")] }), []);
  assert.deepEqual(T.txtRecords({ Status: 0, TC: true, Answer: [txt("v=spf1 -all")] }), []);
  assert.deepEqual(T.answers({ Status: 0, Answer: [mxa("10 mx.example.net.")] }, 15).length, 1);
});

test("findDkim ignores keys inside SERVFAIL or truncated responses", () => {
  const key = txt("v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEB");
  assert.equal(T.findDkim([{ Status: 2, Answer: [key] }]), null);
  assert.equal(T.findDkim([{ Status: 0, TC: true, Answer: [key] }]), null);
  const hit = T.findDkim([nx(), ok([key])], ["a", "b"]);
  assert.equal(hit.sel, "b");
});

test("DKIM key only inside a SERVFAIL response -> incomplete, not a pass", () => {
  const dkim = dkimNone(); dkim[2] = { Status: 2, Answer: [txt("v=DKIM1; p=MIGfMA0GCSqGSIb3DQEB")] };
  assert.equal(T.assessEvidence(full({ dkim })).state, "incomplete");
});

test("DKIM: all selectors answered with no key -> complete (reported as 'not found', not 'absent')", () => {
  assert.equal(T.assessEvidence(full()).state, "complete");
  assert.equal(T.findDkim(dkimNone()), null);
  const html = fs.readFileSync(path.join(__dirname, "../../index.html"), "utf8");
  assert.match(html, /ck\("DKIM","unknown",0,null,"No DKIM key found on the "\+DKIM_SELECTORS\.length\+" common selectors checked\. This does not show that DKIM is absent/);
  assert.doesNotMatch(html, /Receivers can't verify your signature/);
});

test("assurance wording: no 'fully armored' or blanket protection claims in grades", () => {
  const html = fs.readFileSync(path.join(__dirname, "../../index.html"), "utf8");
  assert.doesNotMatch(html, /fully armored|desc:"protected against impersonation"|can be cryptographically verified/);
});

test("reasons name the cause: truncated, malformed, SERVFAIL", () => {
  assert.match(T.assessEvidence(full({ root: { Status: 0, TC: true } })).reason, /truncated answer/);
  assert.match(T.assessEvidence(full({ mx: { Status: 0, Answer: "x" } })).reason, /malformed answer/);
  assert.match(T.assessEvidence(full({ root: servfail() })).reason, /status 2 SERVFAIL/);
});

/* ---------- GM PR #49 review: NOERROR with no records (NODATA) omits Answer ---------- */

// Shape of a real DoH NODATA reply: Question and Authority, no Answer key.
const nodata = (name, type) => ({ Status: 0, TC: false, RD: true, RA: true, AD: false, CD: false,
  Question: [{ name, type }], Authority: [{ name: "example.com.", type: 6, TTL: 900, data: "ns.example.net. hostmaster.example.com. 1 7200 900 1209600 86400" }] });

test("NODATA: answers()/txtRecords() return [] instead of throwing", () => {
  assert.deepEqual(T.answers(nodata("example.com.", 15), 15), []);
  assert.deepEqual(T.txtRecords(nodata("example.com.", 16)), []);
  assert.equal(T.dnsOutcome(nodata("example.com.", 16)), "ok");
});

test("NODATA on root TXT, MX, DMARC and every DKIM selector -> complete, nothing found", () => {
  const ev = { root: nodata("example.com.", 16), dmarc: nodata("_dmarc.example.com.", 16),
    mx: nodata("example.com.", 15), dkim: Array.from({ length: SEL }, () => nodata("s._domainkey.example.com.", 16)) };
  assert.equal(T.assessEvidence(ev).state, "complete");
  assert.equal(T.findDkim(ev.dkim), null);
  assert.deepEqual(T.txtRecords(ev.root), []);
  assert.deepEqual(T.answers(ev.mx, 15), []);
});

for (const key of ["root", "mx", "dmarc"]) {
  test(`NODATA on ${key} alone -> complete, no throw`, () => {
    const ev = full({ [key]: nodata("example.com.", key === "mx" ? 15 : 16) });
    assert.equal(T.assessEvidence(ev).state, "complete");
    assert.deepEqual(T.txtRecords(ev[key]), []);
  });
}

test("NODATA on some DKIM selectors with a key on another -> key found", () => {
  const dkim = Array.from({ length: SEL }, () => nodata("s._domainkey.example.com.", 16));
  dkim[4] = ok([txt("v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEB")]);
  const hit = T.findDkim(dkim, Array.from({ length: SEL }, (_, i) => "sel" + i));
  assert.equal(hit.sel, "sel4");
});

test("index.html ends both DNS paths in an explicit non-verdict on unexpected errors", () => {
  const html = fs.readFileSync(path.join(__dirname, "../../index.html"), "utf8");
  assert.match(html, /\}\)\.catch\(function\(\)\{\s*if\(stale\(\)\) return;\s*\/\/ Any unexpected processing error[\s\S]{0,200}renderNoVerdict\(d, \{state:"incomplete"/);
  assert.match(html, /try\{ return liteScore\(r\); \}catch\(_\)\{ return null; \}/);
});

/* ---------- Observatory live grade (SC-01/03 on /observatory/) ---------- */

const obs = require("../observatory-core.js");
const OK = (...ans) => ({ Status: 0, Answer: ans });
const TXT = (data) => ({ type: 16, data });
const MXR = (data) => ({ type: 15, data });
const NX = { Status: 3 };
const SERVFAIL = { Status: 2 };
const NODATA = { Status: 0 };

// The published rubric, fed the same answers through its own classifier.
function published(root, dmarc, mx) {
  const res = (j) => ({ statusCode: 200, body: JSON.stringify(j) });
  const t = obs.classify("a.example", "TXT", res(root));
  const d = obs.classify("_dmarc.a.example", "TXT", res(dmarc));
  const m = obs.classify("a.example", "MX", res(mx));
  const entry = (r, all, keep) => ({ rcode: r.rcode, records: all.filter(keep) });
  return obs.derive({ queries: {
    spf: entry(t, obs.txtStrings(t), obs.isSpf),
    dmarc: entry(d, obs.txtStrings(d), obs.isDmarc),
    mx: entry(m, m.answer.filter((a) => a.type === 15).map((a) => a.data), () => true),
  } });
}

test("Observatory live grade: score, grade and DMARC match the published rubric", () => {
  const roots = [OK(), OK(TXT("v=spf1 -all")), OK(TXT("v=spf1 include:x ~all")), OK(TXT("v=spf1 ?all")), OK(TXT("google-site-verification=x"), TXT("v=spf1 mx -all"))];
  const dmarcs = [NX, NODATA, OK(TXT("v=DMARC1; p=reject")), OK(TXT("v=DMARC1; p=quarantine")), OK(TXT("v=DMARC1; p=none")), OK(TXT("v=DMARC1"))];
  const mxs = [NODATA, OK(MXR("10 mx.a.example.")), OK(MXR("0 ."))];
  let n = 0;
  for (const r of roots) for (const d of dmarcs) for (const m of mxs) {
    const live = T.liteAssess(r, d, m), pub = published(r, d, m);
    assert.equal(live.state, "complete");
    assert.deepEqual([live.score, live.grade, live.dmarc], [pub.score, pub.grade, pub.dmarc], JSON.stringify([r, d, m]));
    n++;
  }
  assert.equal(n, 90);
});

test("Observatory live grade: root NXDOMAIN is 'not found', never a score", () => {
  const a = T.liteAssess(NX, NX, NX);
  assert.equal(a.state, "nxdomain");
  assert.equal(a.score, undefined);
  assert.equal(a.grade, undefined);
});

test("Observatory live grade: absent subordinate records are graded as absent, not as failures", () => {
  // _dmarc.<domain> NXDOMAIN = no DMARC record; MX NODATA = no MX.
  const a = T.liteAssess(OK(TXT("v=spf1 -all")), NX, NODATA);
  assert.equal(a.state, "complete");
  assert.equal(a.dmarc, "none");
  assert.equal(a.score, 33);
});

test("Observatory live grade: failed or unusable lookups fail closed", () => {
  const good = OK(TXT("v=spf1 -all"));
  const cases = [
    [null, NX, NODATA, "unavailable"],
    [SERVFAIL, NX, NODATA, "incomplete"],
    [{ Status: 0, TC: true }, NX, NODATA, "incomplete"],
    [{ Answer: [] }, NX, NODATA, "incomplete"],
    [good, SERVFAIL, NODATA, "incomplete"],
    [good, null, NODATA, "incomplete"],
    [good, NX, SERVFAIL, "incomplete"],
    [good, NX, null, "incomplete"],
    [good, NX, NX, "incomplete"],                    // root exists, MX says it does not
    [NX, NX, OK(MXR("10 mx.a.example.")), "incomplete"], // contradictory existence
  ];
  for (const [r, d, m, state] of cases) {
    const a = T.liteAssess(r, d, m);
    assert.equal(a.state, state, JSON.stringify([r, d, m]));
    assert.equal(a.score, undefined);
    assert.equal(typeof a.reason, "string");
  }
});

test("Observatory page: every live path goes through the shared, tested grade", () => {
  const page = fs.readFileSync(path.join(__dirname, "../../observatory/index.html"), "utf8");
  const core = page.indexOf('<script src="/tool-core.js"></script>');
  assert.ok(core > -1 && core < page.indexOf("function lite(d)"), "tool-core.js loads before the page script");
  assert.match(page, /SCTool\.liteAssess\(r\[0\], r\[1\], r\[2\]\)/);
  assert.match(page, /SCTool\.normalizeDomain\(q\.value\)/);
  // the old path swallowed DMARC/MX failures as empty answers and ignored Status
  assert.doesNotMatch(page, /catch\(function\(\)\{return \{\};\}\)/);
  assert.doesNotMatch(page, /function txt\(j\)|cleanDomain|Preview sandbox/);
  // fromLive and runAdhoc both use lite(); no other DNS consumer on the page
  assert.equal((page.match(/dohQuery\(/g) || []).length, 3); // definition (delegating to SCTool.dohQuery) + the one call in lite()
  assert.equal((page.match(/\blite\(d\)/g) || []).length, 3); // definition + fromLive + runAdhoc
});

/* ---------- shared hardening: answers bound to their question ---------- */

const Qs = (name, type) => ({ Question: [{ name, type }] });

test("checkAnswer: a consistent answer passes unchanged (case and trailing dot ignored)", () => {
  const j = { Status: 0, ...Qs("Example.COM.", 16), Answer: [{ type: 16, data: "v=spf1 -all" }] };
  assert.equal(T.checkAnswer(j, "example.com", "TXT"), j);
  const noQ = { Status: 0, Answer: [] };
  assert.equal(T.checkAnswer(noQ, "example.com", "TXT"), noQ); // Question absent: allowed, as in the weekly pipeline
  assert.equal(T.checkAnswer(null, "example.com", "TXT"), null); // transport failure stays null
});

test("checkAnswer: an answer for another name or type is unusable evidence", () => {
  const good = { Status: 0, Answer: [{ type: 16, data: "v=spf1 -all" }] };
  for (const [q, label] of [[Qs("evil.example.", 16), "name"], [Qs("example.com.", 15), "type"],
    [{ Question: {} }, "not an array"], [{ Question: [] }, "empty"], [{ Question: [null] }, "null entry"]]) {
    const c = T.checkAnswer({ ...good, ...q }, "example.com", "TXT");
    assert.equal(T.dnsOutcome(c), "error", label);
    assert.deepEqual(T.answers(c, 16), [], label);
  }
  const a = T.assessEvidence({ root: T.checkAnswer({ ...good, ...Qs("evil.example.", 16) }, "example.com", "TXT"),
    dmarc: { Status: 3 }, mx: { Status: 0 } });
  assert.equal(a.state, "incomplete");
  assert.match(a.reason, /answer for a different question/);
});

test("checkAnswer: NXDOMAIN carrying records of the queried type is rejected; other sections are not", () => {
  const bad = T.checkAnswer({ Status: 3, Answer: [{ type: 16, data: "v=spf1 -all" }] }, "example.com", "TXT");
  assert.equal(T.dnsOutcome(bad), "error");
  assert.equal(T.assessEvidence({ root: bad, dmarc: { Status: 3 }, mx: { Status: 3 } }).state, "incomplete");
  // a CNAME chain ending in NXDOMAIN is a real NXDOMAIN
  const cname = { Status: 3, Answer: [{ type: 5, data: "gone.example." }] };
  assert.equal(T.dnsOutcome(T.checkAnswer(cname, "example.com", "TXT")), "nxdomain");
});

test("checkAnswer agrees with the weekly pipeline's classify() on what is unusable", () => {
  const obsCore = require("../observatory-core.js");
  const cases = [
    { Status: 0, ...Qs("a.example.", 16), Answer: [{ type: 16, data: "x" }] },
    { Status: 0, ...Qs("b.example.", 16), Answer: [{ type: 16, data: "x" }] },
    { Status: 0, ...Qs("a.example.", 15) },
    { Status: 0, Question: {} },
    { Status: 3, ...Qs("a.example.", 16) },
    { Status: 3, ...Qs("a.example.", 16), Answer: [{ type: 16, data: "x" }] },
    { Status: 3, ...Qs("a.example.", 16), Answer: [{ type: 5, data: "c.example." }] },
    { Status: 0 },
  ];
  for (const j of cases) {
    let server = "ok";
    try { obsCore.classify("a.example", "TXT", { statusCode: 200, body: JSON.stringify(j) }); }
    catch (e) { server = "rejected"; }
    const browser = T.dnsOutcome(T.checkAnswer(j, "a.example", "TXT")) === "error" ? "rejected" : "ok";
    assert.equal(browser, server, JSON.stringify(j));
  }
});

test("pages: every DoH answer is bound to its question, and only the latest run may draw", () => {
  const home = fs.readFileSync(path.join(__dirname, "../../index.html"), "utf8");
  const obsPage = fs.readFileSync(path.join(__dirname, "../../observatory/index.html"), "utf8");
  for (const [label, page] of [["home", home], ["observatory", obsPage]]) {
    // the page has no DoH call of its own: it uses the shared, bounded lookup
    assert.equal((page.match(/dns\.google\/resolve/g) || []).length, 0, label + ": no own DoH call site");
    assert.match(page, /function dohQuery\(name, ?type\)\{ return SCTool\.dohQuery\(name, ?type\); \}/, label);
    assert.doesNotMatch(page, /\bfetch\("https:\/\/dns/, label);
  }
  // homepage lab: animation and domain lookups carry a run ticket
  assert.match(home, /var my=\+\+runSeq;/);
  assert.match(home, /if\(my!==runSeq\)\{ clearInterval\(iv\); return; \}/);
  assert.equal((home.match(/if\(stale\(\)\) return;/g) || []).length, 2);
  // Observatory ad hoc box
  assert.match(obsPage, /var my=\+\+adhocSeq;/);
  assert.equal((obsPage.match(/if\(my!==adhocSeq\) return;/g) || []).length, 2);
});

// =========================================================================
// SPF parser (RFC 7208 terms), shared by the domain check, the registry, the
// live Observatory and the weekly record. Weights unchanged: an effective
// -all earns 25, an effective ~all 18, any other SPF record 10, none 0.
// =========================================================================
const SPF_CASES = [
  // [records, kind, bucket]
  [[], "none", "none"],
  [["google-site-verification=x"], "none", "none"],
  [["v=spf10 -all"], "none", "none"],                       // not version 1
  [["spf1 -all"], "none", "none"],
  [["v=spf1 -all"], "hardfail", "-all"],
  [["V=SPF1 MX -ALL"], "hardfail", "-all"],                  // case-insensitive
  [["v=spf1   ip4:192.0.2.0/24    -all"], "hardfail", "-all"], // repeated spaces
  [["v=spf1 ~all"], "softfail", "~all"],
  [["v=spf1 ?all"], "neutral", "soft"],
  [["v=spf1 +all"], "pass", "soft"],
  [["v=spf1 all"], "pass", "soft"],
  // hostnames that merely contain "-all" / "~all" are not the all term
  [["v=spf1 include:spf-all.example ~all"], "softfail", "~all"],
  [["v=spf1 include:_spf.mail-all.example ?all"], "neutral", "soft"],
  [["v=spf1 include:spf-all.example"], "no-all", "soft"],
  [["v=spf1 exists:%{i}.spf-all.example ~all"], "softfail", "~all"],
  // the first all term wins; later terms are never reached
  [["v=spf1 ~all -all"], "softfail", "~all"],
  [["v=spf1 -all ~all"], "hardfail", "-all"],
  [["v=spf1 ?all -all"], "neutral", "soft"],
  // redirect= applies only when there is no all term
  [["v=spf1 mx -all redirect=_spf.example.com"], "hardfail", "-all"],
  [["v=spf1 redirect=_spf.example.com"], "redirect", "soft"],
  [["v=spf1 include:_spf.example.com"], "no-all", "soft"],
  [["v=spf1"], "no-all", "soft"],
  // valid mechanisms and modifiers
  [["v=spf1 ip6:2001:db8::/32 a/24 mx:mail.example.com/24//64 ptr -all"], "hardfail", "-all"],
  [["v=spf1 exp=explain._spf.example.com -all"], "hardfail", "-all"],
  [["v=spf1 unknown-mod=value ~all"], "softfail", "~all"],
  // malformed: a permanent error, so no -all / ~all credit
  [["v=spf1 -all-"], "malformed", "soft"],
  [["v=spf1 -allow"], "malformed", "soft"],
  [["v=spf1 include -all"], "malformed", "soft"],
  [["v=spf1 ip4:192.0.2 -all"], "malformed", "soft"],
  [["v=spf1 all:example.com"], "malformed", "soft"],
  [["v=spf1 redirect=a.example redirect=b.example"], "malformed", "soft"],
  [["v=spf1 redirect= -all"], "malformed", "soft"],
  // more than one SPF record: a permanent error, ambiguous by definition
  [["v=spf1 -all", "v=spf1 ~all"], "multiple", "soft"],
  [["v=spf1 -all", "v=spf1 -all"], "multiple", "soft"],
  [["v=spf1 -all", "v=spf10 ~all"], "hardfail", "-all"],
];
const POINTS = { none: 0, "-all": 25, "~all": 18, soft: 10 };

test("SPF parser: adversarial records are read as whole RFC 7208 terms", () => {
  for (const [recs, kind, bucket] of SPF_CASES) {
    const p = T.parseSpf(recs), b = T.spfBucket(p);
    assert.equal(p.kind, kind, JSON.stringify(recs));
    assert.equal(b.bucket, bucket, JSON.stringify(recs));
    assert.equal(b.points, POINTS[bucket], JSON.stringify(recs));
    if (kind === "malformed" || kind === "multiple") assert.equal(typeof p.reason, "string");
  }
});

test("SPF parser: the old substring rule credited hostnames containing -all (regression)", () => {
  const rec = "v=spf1 include:spf-all.example ~all";
  assert.ok(rec.indexOf("-all") > -1 && /-all\b/.test(rec), "the old rules would have matched");
  assert.equal(T.spfBucket(T.parseSpf([rec])).points, 18);
});

test("SPF parity: weekly derive, live Observatory and homepage registry agree on every SPF case", () => {
  const mx = OK(MXR("10 mx.a.example."));
  for (const dm of [NX, OK(TXT("v=DMARC1; p=reject"))]) {
    for (const [recs] of SPF_CASES) {
      const root = OK(TXT("google-site-verification=x"), ...recs.map((r) => TXT(r)));
      const live = T.liteAssess(root, dm, mx), pub = published(root, dm, mx);
      assert.equal(live.state, "complete");
      assert.deepEqual([live.score, live.grade, live.spf], [pub.score, pub.grade, pub.spf], JSON.stringify(recs));
    }
  }
});

test("SPF parity: no grading path keeps its own SPF qualifier test", () => {
  const files = ["tool-core.js", "scripts/observatory-core.js", "index.html", "observatory/index.html"];
  for (const f of files) {
    const src = fs.readFileSync(path.join(__dirname, "../..", f), "utf8");
    assert.doesNotMatch(src, /indexOf\("[-~]all"\)|\/[-~]all\\b\//, f);
  }
  const page = fs.readFileSync(path.join(__dirname, "../../index.html"), "utf8");
  assert.match(page, /spf = SCTool\.parseSpf\(spfTxt\);/);
  assert.match(page, /var a=SCTool\.liteAssess\(r\[0\], r\[1\], r\[2\]\);/);
  for (const kind of ["hardfail", "softfail", "neutral", "pass", "redirect", "\"no-all\"", "multiple", "malformed"])
    assert.ok(page.includes(kind + ": ["), "homepage explains SPF kind " + kind);
  assert.match(fs.readFileSync(path.join(__dirname, "../observatory-core.js"), "utf8"),
    /const \{ parseSpf, spfBucket \} = require\("\.\.\/tool-core\.js"\);/);
});

test("SPF history: every archived evidence record replays to its published SPF value and score", () => {
  const dir = path.join(__dirname, "../../observatory/evidence");
  const files = fs.readdirSync(dir).filter((f) => f.endsWith(".json"));
  assert.ok(files.length >= 5);
  let n = 0;
  for (const f of files) {
    const sc = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8"));
    for (const d of sc.domains) {
      const want = obs.derive(d.evidence);
      assert.deepEqual([want.spf, want.score, want.grade], [d.spf, d.score, d.grade], `${f} ${d.domain}`);
      // and the old substring reading agrees, so the archive is unaffected
      const first = d.evidence.queries.spf.records[0];
      const old = !first ? "none" : first.indexOf("-all") > -1 ? "-all" : (first.indexOf("~all") > -1 ? "~all" : "soft");
      assert.equal(old, d.spf, `${f} ${d.domain}`);
      n++;
    }
  }
  assert.ok(n >= 120, `replayed ${n} archived SPF records`);
});

// RFC 7208 §12 grammar inside terms (GM CODE-018 amendment).
const SPF_GRAMMAR = [
  // literal IP and prefix bounds
  ["v=spf1 ip4:999.1.2.3/99 -all", "malformed"],
  ["v=spf1 ip4:192.0.2.1/33 -all", "malformed"],
  ["v=spf1 ip4:01.2.3.4 -all", "malformed"],            // qnum has no leading zero
  ["v=spf1 ip4:192.0.2.0/24 ip4:0.0.0.0/0 -all", "hardfail"],
  ["v=spf1 ip6::::/999 -all", "malformed"],
  ["v=spf1 ip6:2001:db8::/129 -all", "malformed"],
  ["v=spf1 ip6:1:2:3:4:5:6:7:8:9 -all", "malformed"],
  ["v=spf1 ip6:12345:: -all", "malformed"],
  ["v=spf1 ip6:1::2::3 -all", "malformed"],
  ["v=spf1 ip6:::1 ip6:1:2:3:4:5:6:7:8/128 ip6:::ffff:192.0.2.1 -all", "hardfail"],
  ["v=spf1 a/99 -all", "malformed"],
  ["v=spf1 mx//999 -all", "malformed"],
  ["v=spf1 a/32 mx//128 a:mail.example.com/0//0 -all", "hardfail"],
  // domain-specs and macros (RFC 7208 §7.1)
  ["v=spf1 include:%{d2r/}.example -all", "hardfail"],
  ["v=spf1 include:%{d2r.}.example -all", "hardfail"],
  ["v=spf1 include:%{D}._spf.example.com -all", "hardfail"],    // upper case = URL-escaped
  ["v=spf1 exists:%{i}._spf.%{d} -all", "hardfail"],            // domain-end may be a macro
  ["v=spf1 exists:%{ir}.%{l1r+-}._spf.%{d} -all", "hardfail"],
  ["v=spf1 exp=explain._spf.%{d} -all", "hardfail"],
  ["v=spf1 include:%{d2r:}.example -all", "malformed"],         // ":" is not a macro delimiter
  ["v=spf1 include:%{x}.example -all", "malformed"],            // no macro letter x
  ["v=spf1 include:%{c}.example -all", "malformed"],            // c is exp-only
  ["v=spf1 include:%{d.example -all", "malformed"],             // unclosed macro
  ["v=spf1 include:50%off.example -all", "malformed"],          // bare % must be %%, %_ or %-
  ["v=spf1 include:localhost -all", "malformed"],               // domain-end needs "." toplabel
  ["v=spf1 include:example.123 -all", "malformed"],             // toplabel is not all digits
  ["v=spf1 include:_spf.example.com. -all", "hardfail"],        // trailing dot allowed
  ["v=spf1 redirect=%{d}.example.com", "redirect"],
  ["v=spf1 redirect=bad%domain", "malformed"],
  ["v=spf1 future-mod=%{d} ~all", "softfail"],
  ["v=spf1 future-mod=%z ~all", "malformed"],
];

test("SPF parser: literal IPs, prefix lengths and macro syntax follow the RFC 7208 grammar", () => {
  for (const [rec, kind] of SPF_GRAMMAR) assert.equal(T.parseSpf([rec]).kind, kind, rec);
});

test("SPF parity: grammar cases score the same in the weekly derive and the live grades", () => {
  const mx = OK(MXR("10 mx.a.example."));
  for (const [rec] of SPF_GRAMMAR) {
    const root = OK(TXT(rec));
    const live = T.liteAssess(root, NX, mx), pub = published(root, NX, mx);
    assert.deepEqual([live.score, live.grade, live.spf], [pub.score, pub.grade, pub.spf], rec);
  }
});

test("SPF record selection: the weekly measurement and the browser pick the same record (v=spf10 ignored)", async () => {
  const sets = [
    ["v=spf10 -all"],
    ["v=spf10 -all", "v=spf1 ~all"],
    ["v=spf1 ~all", "v=spf1x -all"],
    ["v=spf1 -all", "v=spf1 ~all"],
    ["v=spf1"],
    ["V=Spf1 -all"],
  ];
  for (const recs of sets) {
    const body = (name, type) => JSON.stringify(type === "TXT" && !name.startsWith("_dmarc.")
      ? { Status: 0, Question: [{ name, type: 16 }], Answer: recs.map((r) => ({ name, type: 16, data: `"${r}"` })) }
      : type === "MX" ? { Status: 0, Question: [{ name, type: 15 }], Answer: [{ name, type: 15, data: "10 mx.a.example." }] }
      : { Status: 3, Question: [{ name, type: 16 }] });
    const transport = async (url) => {
      const u = new URL(url);
      return { statusCode: 200, body: body(u.searchParams.get("name"), u.searchParams.get("type")) };
    };
    const weekly = await obs.measure("a.example", { transport, tries: 1, retryDelayMs: 0 });
    const root = OK(...recs.map((r) => TXT(`"${r}"`)));
    const live = T.liteAssess(root, NX, OK(MXR("10 mx.a.example.")));
    assert.deepEqual([weekly.spf, weekly.score], [live.spf, live.score], JSON.stringify(recs));
    // the evidence lists every string beginning v=spf1, so an ignored one stays visible
    assert.deepEqual(weekly.evidence.queries.spf.records, recs.filter((r) => /^v=spf1/i.test(r)));
  }
});

test("SPF wording: results are SPF results, not receiver actions; the rubric names the first all term", () => {
  const pages = ["index.html", "standard/index.html", "methodology/index.html", "glossary/index.html", "playbook/index.html"]
    .map((f) => [f, fs.readFileSync(path.join(__dirname, "../..", f), "utf8")]);
  for (const [f, src] of pages) {
    assert.doesNotMatch(src, /asks receivers to (reject|accept|fail)|asks them to reject|-all<\/code> rejects it|-all rejects it|only marks spoofed mail|class="wt">ends in -all/, f);
  }
  const home = pages[0][1];
  assert.match(home, /<td class="wt">first all term is -all<\/td>/);
  assert.match(home, /gets an SPF result of fail\. What a receiver then does with it is the receiver's decision\./);
  assert.match(home, /gets an SPF result of softfail/);
  assert.match(pages[1][1], /the first <code>all<\/code> term sets the fallback SPF result, if evaluation reaches it/);
  assert.match(pages[2][1], /not a guaranteed result for any message/);
  assert.match(pages[2][1], /id="spf"><dt>How SPF is read<\/dt>/);
  assert.match(pages[2][1], /Whether the names in the record exist is not checked\./);
});

// GM CODE-019 residuals: zero transformers, printable ASCII, absolute end.
const SPF_RESIDUAL = [
  ["v=spf1 include:%{d0}.example -all", "malformed"],
  ["v=spf1 include:%{d00r}.example -all", "malformed"],
  ["v=spf1 exists:%{i0.}.%{d} -all", "malformed"],
  ["v=spf1 include:%{d}.example -all", "hardfail"],       // omitted transformer
  ["v=spf1 include:%{d1}.example -all", "hardfail"],
  ["v=spf1 include:%{d01r}.example -all", "hardfail"],    // value 1
  ["v=spf1 include:%{d10r.}.example -all", "hardfail"],
  ["v=spf1 -all\n", "malformed"],
  ["v=spf1 -all\r", "malformed"],
  ["v=spf1 -all\r\n", "malformed"],
  ["v=spf1 a\t-all", "malformed"],
  ["v=spf1 ip4:192.0.2.1\u0000 -all", "malformed"],
  ["v=spf1 include:ex\u00e4mple.com -all", "malformed"],
  ["v=spf1 -all\u00a0", "malformed"],
  ["v=spf1\n-all", "none"],                               // not "v=spf1" + space or end
  ["v=spf1 ~all", "softfail"],
];

test("SPF parser: zero transformers, control and non-ASCII characters are syntax errors", () => {
  for (const [rec, kind] of SPF_RESIDUAL) assert.equal(T.parseSpf([rec]).kind, kind, JSON.stringify(rec));
  // the end of a record is its absolute end: a trailing newline is not ignored
  assert.equal(T.isSpfRecord("v=spf1\n"), false);
  assert.equal(T.parseSpf(["v=spf1 -all\n"]).reason, "a character outside printable ASCII");
});

test("SPF parity: residual cases score the same in the weekly derive and the live grades", () => {
  const mx = OK(MXR("10 mx.a.example."));
  for (const [rec] of SPF_RESIDUAL) {
    const live = T.liteAssess(OK(TXT(rec)), NX, mx), pub = published(OK(TXT(rec)), NX, mx);
    assert.deepEqual([live.score, live.grade, live.spf], [pub.score, pub.grade, pub.spf], JSON.stringify(rec));
  }
});

// =========================================================================
// PR3: bounded DNS lookups and a deep link that never overrides the visitor
// =========================================================================
function fakeTimers() {
  const t = { pending: new Map(), cleared: 0, n: 0 };
  t.setTimeout = (fn, ms) => { const id = ++t.n; t.pending.set(id, { fn, ms }); return id; };
  t.clearTimeout = (id) => { if (t.pending.delete(id)) t.cleared++; };
  t.fire = () => { for (const [id, x] of [...t.pending]) { t.pending.delete(id); x.fn(); } };
  return t;
}
function fakeAC() {
  const made = [];
  function AC() { this.aborted = false; this.signal = { owner: this }; made.push(this); }
  AC.prototype.abort = function () { this.aborted = true; };
  AC.made = made;
  return AC;
}
const never = () => new Promise(() => {});
const jsonRes = (j, status = 200) => ({ ok: status >= 200 && status < 300, status, json: async () => j });
const goodTxt = { Status: 0, Question: [{ name: "a.example.", type: 16 }], Answer: [{ name: "a.example.", type: 16, data: "\"v=spf1 -all\"" }] };

test("DNS lookup: a hung request is abandoned at the time limit and aborted", async () => {
  const timers = fakeTimers(), AC = fakeAC();
  let url, init;
  const p = T.dohQuery("a.example", "TXT", { fetch: (u, i) => { url = u; init = i; return never(); }, timeoutMs: 8000, AbortController: AC, ...timers });
  assert.equal(url, "https://dns.google/resolve?name=a.example&type=TXT");
  assert.equal(init.headers.accept, "application/dns-json");
  assert.equal(init.signal, AC.made[0].signal);
  assert.equal([...timers.pending.values()][0].ms, 8000);
  timers.fire();
  await assert.rejects(p, /dns timeout after 8000ms/);
  assert.equal(AC.made[0].aborted, true);
});

test("DNS lookup: a response whose body never arrives also times out", async () => {
  const timers = fakeTimers();
  const p = T.dohQuery("a.example", "TXT", { fetch: async () => ({ ok: true, status: 200, json: never }), AbortController: null, ...timers });
  await new Promise((r) => setImmediate(r));
  timers.fire();
  await assert.rejects(p, /dns timeout/);
});

test("DNS lookup: a prompt answer is checked and clears its timer; a late answer cannot revive a timed-out lookup", async () => {
  const timers = fakeTimers();
  const ok = await T.dohQuery("a.example", "TXT", { fetch: async () => jsonRes(goodTxt), AbortController: null, ...timers });
  assert.deepEqual(ok, goodTxt);
  assert.equal(timers.cleared, 1);
  assert.equal(timers.pending.size, 0);

  const t2 = fakeTimers();
  let release;
  const p = T.dohQuery("a.example", "TXT", { fetch: () => new Promise((r) => { release = r; }), AbortController: null, ...t2 });
  t2.fire();
  release(jsonRes(goodTxt));
  await assert.rejects(p, /dns timeout/);
});

test("DNS lookup: transport errors, non-2xx and mismatched answers never become evidence", async () => {
  const timers = () => ({ ...fakeTimers(), AbortController: null });
  await assert.rejects(T.dohQuery("a.example", "TXT", { fetch: async () => { throw new TypeError("network"); }, ...timers() }), /network/);
  await assert.rejects(T.dohQuery("a.example", "TXT", { fetch: () => { throw new TypeError("sync"); }, ...timers() }), /sync/);
  await assert.rejects(T.dohQuery("a.example", "TXT", { fetch: async () => jsonRes({}, 503), ...timers() }), /dns 503/);
  const other = await T.dohQuery("b.example", "TXT", { fetch: async () => jsonRes(goodTxt), ...timers() });
  assert.equal(other.invalid, "answer for a different question");
  // a timed-out lookup is null evidence to the grades: no score
  assert.equal(T.liteAssess(null, NX, NODATA).state, "unavailable");
});

test("DNS lookup: browser and weekly measurement share the time limit and the resolver", () => {
  assert.equal(T.DNS_TIMEOUT_MS, 8000);
  assert.equal(T.DOH_URL, obs.RESOLVER);
  assert.match(obs.httpsTransport.toString(), /timeoutMs = 8000/);
});

test("deep link: the delayed run only happens if the visitor did nothing in the meantime", () => {
  const s = { seq: 3, rev: 0, value: "a.example", mode: "domain" };
  const now = (o) => ({ seq: 3, rev: 0, value: "a.example", mode: "domain", ...o });
  assert.equal(T.deepLinkMayRun(s, now({})), true);                          // untouched link runs
  assert.equal(T.deepLinkMayRun(s, now({ seq: 4 })), false);                 // another check started
  assert.equal(T.deepLinkMayRun(s, now({ value: "b.example", rev: 1 })), false); // field edited
  assert.equal(T.deepLinkMayRun(s, now({ rev: 2 })), false);                 // edited, then restored
  assert.equal(T.deepLinkMayRun(s, now({ mode: "message", rev: 1 })), false);   // tab switched
  assert.equal(T.deepLinkMayRun(s, now({ rev: 2 })), false);                 // tab round trip
  assert.equal(T.deepLinkMayRun(s, now({ value: "b.example" })), false);     // backstop: value
  assert.equal(T.deepLinkMayRun(s, now({ mode: "message" })), false);        // backstop: tab
  assert.equal(T.deepLinkMayRun(s, now({ rev: undefined })), false);         // no revision, no run
  assert.equal(T.deepLinkMayRun(null, now({})), false);
});

test("homepage: the deep link checks the visitor's intent before it scrolls or runs", () => {
  const home = fs.readFileSync(path.join(__dirname, "../../index.html"), "utf8");
  const i = home.indexOf("var scheduled={seq:runSeq, rev:intentRev, value:domainInput.value, mode:currentMode};");
  assert.ok(i > -1);
  const body = home.slice(i, home.indexOf("}, 500);", i));
  const guard = body.indexOf("if(!SCTool.deepLinkMayRun(scheduled, {seq:runSeq, rev:intentRev, value:domainInput.value, mode:currentMode})) return;");
  assert.ok(guard > -1 && guard < body.indexOf("scrollIntoView") && guard < body.indexOf("runDomain();"));
  assert.match(home, /function switchTab\(mode\)\{\n    currentMode=mode;/);
  // the visitor's own actions bump the revision; programmatic switchTab does not
  assert.match(home, /domainInput\.addEventListener\("input", function\(\)\{ intentRev\+\+; \}\);/);
  assert.match(home, /tab\.addEventListener\("click", function\(\)\{ if\(tab\.dataset\.mode!==currentMode\) intentRev\+\+; switchTab\(tab\.dataset\.mode\); \}\);/);
  const sw = home.slice(home.indexOf("function switchTab(mode){"), home.indexOf("}", home.indexOf("function switchTab(mode){") + 60));
  assert.doesNotMatch(sw, /intentRev/);
});

test("Methodology states the lookup time limit and the deep-link rule", () => {
  const m = fs.readFileSync(path.join(__dirname, "../../methodology/index.html"), "utf8");
  assert.match(m, /id="timeout"><dt>Time limit<\/dt><dd>Each individual lookup attempt must answer within 8 seconds/);
  assert.match(m, /This is not a limit on a whole scan, and the weekly measurement may retry an attempt \(up to 3 tries\)/);
  assert.match(m, /if one selector returns a key, a failed lookup on another selector does not matter/);
  assert.match(m, /even if you then undid the edit\) or switched tab \(even if you switched back\)/);
  // and the code does what the text says about DKIM
  const okRoot = OK(TXT("v=spf1 -all")), dm = OK(TXT("v=DMARC1; p=reject")), mx = OK(MXR("10 mx.a.example."));
  const key = OK(TXT("v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA"));
  assert.equal(T.assessEvidence({ root: okRoot, dmarc: dm, mx, dkim: [key, null] }).state, "complete");
  assert.equal(T.assessEvidence({ root: okRoot, dmarc: dm, mx, dkim: [NX, null] }).state, "incomplete");
  assert.equal(T.assessEvidence({ root: okRoot, dmarc: dm, mx: null, dkim: [key] }).state, "incomplete");
  assert.equal(T.DNS_TIMEOUT_MS / 1000, 8);
});
