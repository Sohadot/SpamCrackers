/*
 * Offline tests for PR-based publication (Issue #44):
 *  - scripts/publication-policy.js : the trusted allowlist check
 *  - .github/workflows/*.yml        : trust-boundary structure
 *  - scripts/publish-measurement.js : the publication driver, against a fake
 *                                     GitHub API (no network, no real git)
 *
 * Usage:  node --test scripts/test/publication.test.js
 */
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const https = require("https");
const http = require("http");

const blocked = () => { throw new Error("network access is forbidden in offline tests"); };
https.get = https.request = http.get = http.request = blocked;

const { evaluate } = require("../publication-policy");
const { BOT_USER_ID, decisionFor } = require("../provenance");
const { publish } = require("../publish-measurement");
const ROOT = path.resolve(__dirname, "../..");
const rd = (p) => fs.readFileSync(path.join(ROOT, p), "utf8");

// =========================================================================
// 1. publication policy: a genuine automated publication
// =========================================================================
const D = "2026-11-09", BASE_D = "2026-11-02", REPO = "Sohadot/SpamCrackers";
const baseCatalog = JSON.parse(rd("catalog.json"));
function headCatalog(mut) {
  const c = JSON.parse(JSON.stringify(baseCatalog));
  c.generated = D; c.datasets.find((d) => d.id === "observatory").version = D;
  if (mut) mut(c);
  return JSON.stringify(c, null, 2);
}
// ---- provenance fixtures (scripts/provenance.js), built independently here ----
const HS = "ab".repeat(20), WSHA = "cd".repeat(20), TIP = "be".repeat(20), REPO_ID = 1001, NOW = Date.parse("2026-11-09T08:00:00Z");
const TCRC = (() => { const t = []; for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
const tcrc = (b) => { let c = 0xffffffff; for (const x of b) c = TCRC[(c ^ x) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
// entries: [{ name, data, method?: 0|8, crc?, usize? }]
function zipOf(entries) {
  const locals = [], centrals = []; let off = 0;
  for (const e of entries) {
    const data = Buffer.from(e.data), method = e.method || 0;
    const comp = method === 8 ? require("zlib").deflateRawSync(data) : data;
    const name = Buffer.from(e.name), crc = e.crc ?? tcrc(data), usize = e.usize ?? data.length;
    const lh = Buffer.alloc(30); lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(e.flags || 0, 6); lh.writeUInt16LE(method, 8);
    lh.writeUInt32LE(crc, 14); lh.writeUInt32LE(comp.length, 18); lh.writeUInt32LE(usize, 22); lh.writeUInt16LE(name.length, 26);
    const ch = Buffer.alloc(46); ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(e.flags || 0, 8); ch.writeUInt16LE(method, 10);
    ch.writeUInt32LE(crc, 16); ch.writeUInt32LE(comp.length, 20); ch.writeUInt32LE(usize, 24); ch.writeUInt16LE(name.length, 28); ch.writeUInt32LE(off, 42);
    const local = Buffer.concat([lh, name, comp]); locals.push(local); centrals.push(Buffer.concat([ch, name])); off += local.length;
  }
  const cd = Buffer.concat(centrals), end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(entries.length, 8); end.writeUInt16LE(entries.length, 10); end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(off, 16);
  return Buffer.concat([...locals, cd, end]);
}
const provRecord = (pr, over = {}) => JSON.stringify({ schema: 1, repo: REPO, run: "4242", attempt: "1", workflowRef: `${REPO}/.github/workflows/observe.yml@refs/heads/main`,
  workflowSha: WSHA, branch: pr.headRef, base: pr.baseRef, baseSha: TIP, headSha: pr.headSha, date: D, ...over }) + "\n";
const sha256hex = (b) => crypto.createHash("sha256").update(b).digest("hex");
function genuineProv(pr, o = {}) {
  const archive = o.archive !== undefined ? o.archive : o.zip || zipOf([{ name: "provenance.json", data: o.record || provRecord(pr, o.recordOver), method: o.method }]);
  const ab = Buffer.isBuffer(archive) ? archive : Buffer.alloc(0);
  const art = { id: 99, name: `observatory-provenance-4242-1-${pr.headSha}`, size_in_bytes: ab.length, expired: false,
    created_at: "2026-11-09T06:59:00Z", expires_at: "2026-11-10T06:59:00Z", digest: "sha256:" + sha256hex(ab),
    workflow_run: { id: 4242, head_sha: WSHA, repository_id: REPO_ID }, ...(o.art || {}) };
  const prs = o.prs || [{ number: pr.number, head: { ref: pr.headRef, sha: pr.headSha, repo: { full_name: REPO } }, base: { ref: pr.baseRef, repo: { full_name: REPO } },
    user: { login: "spamcrackers-observatory[bot]", type: "Bot", id: BOT_USER_ID } }];
  return { prsForHead: o.prsForHead || { complete: true, list: prs }, artifacts: o.artifacts || { complete: true, list: [art, ...(o.extraArtifacts || [])] }, archive };
}

function scenario(over = {}) {
  const head = {
    "observatory/latest.json": JSON.stringify({ measuredDate: D, domains: [] }),
    [`observatory/history/${D}.json`]: JSON.stringify({ measuredDate: D }),
    [`observatory/evidence/${D}.json`]: JSON.stringify({ measuredDate: D }),
    "catalog.json": headCatalog(),
    ...(over.head || {}),
  };
  const base = { "observatory/latest.json": JSON.stringify({ measuredDate: BASE_D }), "catalog.json": JSON.stringify(baseCatalog), ...(over.base || {}) };
  const files = over.files || [
    { filename: "observatory/latest.json", status: "modified" },
    { filename: `observatory/history/${D}.json`, status: "added" },
    { filename: `observatory/evidence/${D}.json`, status: "added" },
    { filename: "catalog.json", status: "modified" },
  ];
  const pr = { number: 7, headRef: `observatory/${D}-4242-1`, headSha: HS, headParents: [TIP], headRepo: REPO, baseRepo: REPO, baseRef: "main",
    authorLogin: "spamcrackers-observatory[bot]", authorType: "Bot", authorId: BOT_USER_ID, createdAt: "2026-11-09T07:00:00Z",
    body: `Automated Observatory publication from x.\n\nRun 4242, attempt 1, base main, measured ${D}.\n\nProvenance artifact 99.\n`, ...(over.pr || {}) };
  const run = over.run === null ? null : { id: 4242, head_sha: WSHA, repository: { id: REPO_ID, full_name: REPO }, path: ".github/workflows/observe.yml", event: "schedule", status: "in_progress", head_branch: "main",
    run_attempt: 1, run_started_at: "2026-11-09T06:17:00Z", display_title: "observatory publish -> main", ...(over.run || {}) };
  const provenance = over.prov === null ? undefined : genuineProv(pr, over.prov || {});
  return evaluate(pr, files, { base: (p) => base[p] ?? null, head: (p) => head[p] ?? null }, run,
    { botLogin: "spamcrackers-observatory[bot]", defaultBranch: "main", repo: REPO, now: NOW, provenance, ...(over.opts || {}), ...(over.enumeration ? { enumeration: over.enumeration } : {}) });
}
const plus = (...extra) => [
  { filename: "observatory/latest.json", status: "modified" },
  { filename: `observatory/history/${D}.json`, status: "added" },
  { filename: `observatory/evidence/${D}.json`, status: "added" },
  ...extra,
];

test("policy: genuine automated measurement PR passes", () => {
  const r = scenario();
  const digest = genuineProv({ number: 7, headRef: `observatory/${D}-4242-1`, headSha: HS, baseRef: "main" }).artifacts.list[0].digest;
  assert.deepEqual(r, { automated: true, ok: true, violations: [], date: D, decision: `approved #7 -> main artifact 99 ${digest}` });
});

test("policy: a dispatched canary publication into observatory-canary passes", () => {
  const r = scenario({ run: { event: "workflow_dispatch", display_title: "observatory publish -> observatory-canary" },
    pr: { baseRef: "observatory-canary", body: `Run 4242, attempt 1, base observatory-canary, measured ${D}.\n\nProvenance artifact 99.` } });
  assert.deepEqual(r.violations, []); assert.equal(r.ok, true);
});

test("policy: catalog.json is optional", () => {
  assert.equal(scenario({ files: plus() }).ok, true);
});

// =========================================================================
// 2. policy negatives: an App-authored PR cannot weaken its own validation
// =========================================================================
const rejects = [
  ["edits scripts/verify.js (the verify gate)", { files: plus({ filename: "scripts/verify.js", status: "modified" }) }, /scripts\/verify\.js .* not an approved/],
  ["edits scripts/publication-policy.js (this policy)", { files: plus({ filename: "scripts/publication-policy.js", status: "modified" }) }, /publication-policy\.js/],
  ["edits scripts/observatory-core.js (scoring/audits)", { files: plus({ filename: "scripts/observatory-core.js", status: "modified" }) }, /observatory-core\.js/],
  ["edits scripts/publish-measurement.js", { files: plus({ filename: "scripts/publish-measurement.js", status: "modified" }) }, /publish-measurement\.js/],
  ["edits the tests", { files: plus({ filename: "scripts/test/observatory.test.js", status: "modified" }) }, /observatory\.test\.js/],
  ["adds a test file", { files: plus({ filename: "scripts/test/zz.test.js", status: "added" }) }, /zz\.test\.js/],
  ["edits verify.yml", { files: plus({ filename: ".github/workflows/verify.yml", status: "modified" }) }, /verify\.yml/],
  ["edits publication-policy.yml", { files: plus({ filename: ".github/workflows/publication-policy.yml", status: "modified" }) }, /publication-policy\.yml/],
  ["adds a workflow", { files: plus({ filename: ".github/workflows/x.yml", status: "added" }) }, /x\.yml/],
  ["changes the domain cohort", { files: plus({ filename: "observatory/domains.json", status: "modified" }) }, /domains\.json/],
  ["edits the Observatory page", { files: plus({ filename: "observatory/index.html", status: "modified" }) }, /observatory\/index\.html/],
  ["edits the methodology", { files: plus({ filename: "methodology/index.html", status: "modified" }) }, /methodology/],
  ["edits an unrelated file", { files: plus({ filename: "README.md", status: "modified" }) }, /README\.md/],
  ["rewrites an existing history snapshot", { files: plus({ filename: `observatory/history/${BASE_D}.json`, status: "modified" }) }, /history\/2026-11-02\.json/],
  ["deletes a history snapshot", { files: plus({ filename: "observatory/history/2026-07-16.json", status: "removed" }) }, /2026-07-16\.json \(removed\)/],
  ["modifies (not adds) the new snapshot", { files: [{ filename: "observatory/latest.json", status: "modified" },
    { filename: `observatory/history/${D}.json`, status: "modified" }, { filename: `observatory/evidence/${D}.json`, status: "added" }] }, /must be added, was modified/],
  ["renames into an allowed path", { files: [{ filename: "observatory/latest.json", status: "modified" },
    { filename: `observatory/history/${D}.json`, status: "renamed", previous_filename: "observatory/history/2026-07-16.json" },
    { filename: `observatory/evidence/${D}.json`, status: "added" }] }, /renames are not allowed/],
  ["omits the evidence sidecar", { files: [{ filename: "observatory/latest.json", status: "modified" }, { filename: `observatory/history/${D}.json`, status: "added" }] }, /evidence\/2026-11-09\.json is missing/],
  ["changes another catalog field", { head: { "catalog.json": headCatalog((c) => { c.datasets[0].name = "x"; }) } }, /catalog\.json changes fields other than/],
  ["sets a catalog version other than the date", { head: { "catalog.json": headCatalog((c) => { c.generated = "2027-01-01"; }) } }, /must both be 2026-11-09/],
  ["latest.json date differs from the branch date", { head: { "observatory/latest.json": JSON.stringify({ measuredDate: "2026-11-10" }) } }, /latest\.json measuredDate must be 2026-11-09/],
  ["backdates the record", { base: { "observatory/latest.json": JSON.stringify({ measuredDate: "2026-11-16" }) } }, /does not advance/],
  ["sidecar date differs", { head: { [`observatory/evidence/${D}.json`]: JSON.stringify({ measuredDate: "2026-11-02" }) } }, /evidence\/2026-11-09\.json measuredDate/],
  ["malformed JSON", { head: { "observatory/latest.json": "{not json" } }, /not valid JSON/],
  ["comes from a fork", { pr: { headRepo: "evil/SpamCrackers" } }, /must come from Sohadot\/SpamCrackers/],
  ["uses a non-conforming branch name", { pr: { headRef: "observatory/latest" } }, /is not observatory\/<YYYY-MM-DD>-<run id>/],
  ["cites a run that does not exist", { run: null }, /run 4242 not found/],
  ["cites a run of another workflow", { run: { path: ".github/workflows/verify.yml" } }, /not \.github\/workflows\/observe\.yml/],
  ["cites a run triggered by a PR", { run: { event: "pull_request" } }, /triggered by pull_request/],
  ["cites a run that already completed", { run: { status: "completed" } }, /already completed/],
  ["cites a run on another branch", { run: { head_branch: "evil" } }, /ran on evil/],
  ["uses the pre-attempt branch name without a run attempt", { pr: { headRef: `observatory/${D}-4242` } }, /is not observatory\/<YYYY-MM-DD>-<run id>-<run attempt>/],
  ["cites attempt 0", { pr: { headRef: `observatory/${D}-4242-0` } }, /<run attempt>/],
  ["cites an earlier attempt than the run is on (stale replay)", { run: { run_attempt: 2 } }, /cites attempt 1 of run 4242, but the run is on attempt 2/],
  ["cites a later attempt than the run is on", { pr: { headRef: `observatory/${D}-4242-3` }, run: { run_attempt: 2 } }, /cites attempt 3/],
  ["has no configured App identity to check against", { opts: { botLogin: "" } }, /App identity \(OBSERVATORY_APP_BOT_LOGIN\) is not configured/],
  ["is authored by a different App", { pr: { authorLogin: "other-app[bot]" } }, /must be authored by spamcrackers-observatory\[bot\], not other-app\[bot\]/],
  ["is authored by a user account named like the App", { pr: { authorType: "User" } }, /must be authored by spamcrackers-observatory\[bot\], not spamcrackers-observatory\[bot\] \(User\)/],
  ["was opened before the cited attempt started", { pr: { createdAt: "2026-11-09T06:00:00Z" } }, /opened before attempt 1 of run 4242 started/],
  ["cannot be time-bound to the attempt", { run: { run_started_at: undefined } }, /cannot bind the PR to attempt 1 of run 4242/],
  ["comes from a scheduled run but targets the canary", { pr: { baseRef: "observatory-canary", body: `Run 4242, attempt 1, base observatory-canary, measured ${D}.` } }, /run 4242 \(schedule\) may not publish into observatory-canary/],
  ["comes from a dispatch but targets another branch", { run: { event: "workflow_dispatch", display_title: "observatory publish -> release" }, pr: { baseRef: "release", body: `Run 4242, attempt 1, base release, measured ${D}.` } }, /may not publish into release/],
  ["states a different run, attempt or base in its body", { pr: { body: `Run 4242, attempt 2, base main, measured ${D}.` } }, /PR body does not state "Run 4242, attempt 1, base main, measured 2026-11-09\."/],
  ["was dispatched to the canary but targets main (canary-to-main)", { run: { event: "workflow_dispatch", display_title: "observatory publish -> observatory-canary" } },
    /run 4242 was dispatched to publish into observatory-canary, but this PR targets main/],
  ["was dispatched to main but targets the canary (reverse)", { run: { event: "workflow_dispatch", display_title: "observatory publish -> main" },
    pr: { baseRef: "observatory-canary", body: `Run 4242, attempt 1, base observatory-canary, measured ${D}.` } }, /dispatched to publish into main, but this PR targets observatory-canary/],
  ["cites a run with no destination title", { run: { display_title: undefined } }, /has no valid destination title \(undefined\)/],
  ["cites a run with the pre-run-name title", { run: { display_title: "observatory" } }, /has no valid destination title \("observatory"\)/],
  ["cites a run whose title is padded or forged", { run: { display_title: "observatory publish -> main " } }, /no valid destination title/],
  ["cites a run whose title names an unknown destination", { run: { display_title: "observatory publish -> release" } }, /no valid destination title/],
  ["cites a run whose title smuggles a second destination", { run: { display_title: "observatory publish -> main\nobservatory publish -> observatory-canary" } }, /no valid destination title/],
  ["is a scheduled run whose title names the canary", { run: { display_title: "observatory publish -> observatory-canary" },
    pr: { baseRef: "observatory-canary", body: `Run 4242, attempt 1, base observatory-canary, measured ${D}.` } }, /\(schedule\) may not publish into observatory-canary/],
  ["cites attempt 1 while the run is on a later attempt with the same title (stale attempt)", { run: { run_attempt: 3 } }, /cites attempt 1 of run 4242, but the run is on attempt 3/],
  ["has an unreadable base latest.json", { base: { "observatory/latest.json": null } }, /base observatory\/latest\.json is missing or unreadable/],
  ["has a base latest.json without a valid date", { base: { "observatory/latest.json": JSON.stringify({ measuredDate: "soon" }) } }, /base observatory\/latest\.json is missing or unreadable/],
  ["is Bot-authored on a non-observatory branch with code changes", { pr: { headRef: "feature/x" },
    files: [{ filename: "scripts/verify.js", status: "modified" }] }, /is not observatory\//],
  ["is human-authored but uses the reserved observatory/ namespace", { pr: { authorLogin: "someone", authorType: "User" },
    files: plus({ filename: "scripts/verify.js", status: "modified" }) }, /scripts\/verify\.js/],
];
for (const [label, over, re] of rejects) {
  test(`policy rejects an automated PR that ${label}`, () => {
    const r = scenario(over);
    assert.equal(r.automated, true); assert.equal(r.ok, false);
    assert.ok(r.violations.some((m) => re.test(m)), JSON.stringify(r.violations));
  });
}

test("policy: human development PR changing code passes the policy (normal review + verify apply)", () => {
  const r = evaluate({ headRef: "ccr-feature", headRepo: REPO, baseRepo: REPO, authorLogin: "Sohadot", authorType: "User" },
    [{ filename: "scripts/verify.js", status: "modified" }, { filename: ".github/workflows/verify.yml", status: "modified" }],
    { base: () => null, head: () => null }, null, { botLogin: "spamcrackers-observatory[bot]" });
  assert.deepEqual(r, { automated: false, ok: true, violations: [], date: null });
});

test("policy: the configured App login is automated even without type Bot", () => {
  const r = scenario({ pr: { authorType: "User", headRef: "feature/x" }, files: [{ filename: "scripts/verify.js", status: "modified" }] });
  assert.equal(r.automated, true); assert.equal(r.ok, false);
});

// =========================================================================
// 3. trust boundary: workflow structure
// =========================================================================
const wf = (n) => rd(`.github/workflows/${n}`);
const code = (y) => y.split("\n").filter((l) => !/^\s*#/.test(l)).map((l) => l.replace(/\s+#.*$/, "")).join("\n"); // YAML without comments
const topPermissions = (y) => { const m = y.match(/^permissions:\n((?:  .+\n)+)/m); return m ? m[1].trim().split("\n").map((l) => l.trim()) : null; };

test("trust: publication-policy runs from the default branch via pull_request_target", () => {
  const y = wf("publication-policy.yml");
  assert.match(y, /^on:\n  pull_request_target:/m);
  assert.doesNotMatch(y, /^\s+pull_request:/m, "must not also run on pull_request (that would execute PR-head workflow code)");
  assert.match(y, /run: node scripts\/publication-policy\.js\s*$/m);
});

test("trust: publication-policy never checks out, references or executes the PR head", () => {
  const y = code(wf("publication-policy.yml"));
  assert.doesNotMatch(y, /github\.event\.pull_request\.head/, "no PR-head ref/sha/branch may be used");
  assert.doesNotMatch(y, /^\s+ref:/m, "checkout must use the default branch, never a ref override");
  assert.match(y, /persist-credentials: false/);
  assert.doesNotMatch(y, /npm |npx |yarn |pnpm |actions\/cache|upload-artifact|secrets\./);
  // only PR number / repository identifiers reach the step, through env
  for (const m of y.matchAll(/\$\{\{\s*([^}]+)\}\}/g))
    assert.ok(/^(github\.(token|repository|server_url|run_id|event\.pull_request\.number)|vars\.OBSERVATORY_APP_BOT_LOGIN)\s*$/.test(m[1].trim()), "unexpected expression " + m[1]);
});

test("trust: publication-policy token is read-only except commit statuses", () => {
  assert.deepEqual(topPermissions(wf("publication-policy.yml")).sort(),
    ["actions: read", "contents: read", "pull-requests: read", "statuses: write"]);
});

test("trust: every third-party action in the privileged policy workflow is pinned to a commit SHA", () => {
  const uses = [...code(wf("publication-policy.yml")).matchAll(/^\s*(?:- )?uses: (\S+)/gm)].map((m) => m[1]);
  assert.equal(uses.length, 2);
  for (const u of uses) assert.match(u, /@[0-9a-f]{40}$/, u);
});

test("trust: workflows that execute PR-head code hold a read-only token (cannot forge statuses or checks)", () => {
  for (const n of fs.readdirSync(path.join(ROOT, ".github/workflows"))) {
    const y = wf(n);
    if (!/^\s+pull_request:/m.test(y)) continue;
    assert.deepEqual(topPermissions(y), ["contents: read"], `${n} runs on pull_request and must be contents: read only`);
    assert.doesNotMatch(y, /^\s+permissions:/m, `${n} must not widen permissions per job`);
  }
});

// ---- dormant migration: production publication is unchanged until the owner opts in ----
const LEGACY_STEP_SHA256 = "483b08cef4da1eb276df614e40266266d05767dd0e92c0e6047e1712aa1806eb"; // main 605bdd0, run block
const stepBlock = (y, name) => {
  const lines = y.split("\n"), at = lines.findIndex((l) => l === `      - name: ${name}`);
  assert.ok(at >= 0, `step "${name}" not found`);
  const out = [];
  for (let i = at + 1; i < lines.length && !/^      - /.test(lines[i]); i++) out.push(lines[i]);
  return out;
};

test("migration: PR mode is selected only by a canary dispatch or OBSERVATORY_PUBLISHER=pr", () => {
  assert.match(wf("observe.yml"), /^    env:\n      PR_MODE: \$\{\{ inputs\.base == 'observatory-canary' \|\| vars\.OBSERVATORY_PUBLISHER == 'pr' \}\}$/m);
});

test("migration: the legacy publisher is the original step, byte for byte, and runs only outside PR mode", () => {
  const b = stepBlock(wf("observe.yml"), "Commit the refreshed record");
  assert.equal(b[0], "        if: env.PR_MODE != 'true'");
  const body = b.slice(1).filter((l) => l !== "").join("\n") + "\n";
  assert.equal(crypto.createHash("sha256").update(body).digest("hex"), LEGACY_STEP_SHA256,
    "the legacy production publisher must stay identical to main's until the cutover");
});

test("migration: every App/PR-mode step runs only in PR mode; checkout falls back to GITHUB_TOKEN", () => {
  const y = wf("observe.yml");
  for (const n of ["Require the publication App credentials", "Mint a short-lived App installation token for this repository only", "Prepare the publication branch and its provenance record"])
    assert.equal(stepBlock(y, n)[0], "        if: env.PR_MODE == 'true'", n);
  for (const n of ["Upload the run-scoped provenance artifact", "Open, gate and merge the publication PR"])
    assert.equal(stepBlock(y, n)[0], "        if: env.PR_MODE == 'true' && steps.prepare.outputs.ready == 'true'", n);
  assert.match(y, /token: \$\{\{ steps\.app\.outputs\.token \|\| github\.token \}\}/);
});

test("migration: the PR-mode publisher never pushes to the base branch and uses only the App token", () => {
  for (const n of ["Prepare the publication branch and its provenance record", "Open, gate and merge the publication PR"]) {
    const b = stepBlock(wf("observe.yml"), n).join("\n");
    assert.doesNotMatch(b, /git push|git commit/);
    assert.match(b, /run: node scripts\/publish-measurement\.js/);
    assert.match(b, /GH_TOKEN: \$\{\{ steps\.app\.outputs\.token \}\}/);
  }
  const y = wf("observe.yml");
  assert.match(y, /options: \[main, observatory-canary\]/);
  assert.match(y, /repositories: \$\{\{ github\.event\.repository\.name \}\}/, "App token must be scoped to this repository");
});

test("migration: GITHUB_TOKEN keeps contents: write only because the legacy publisher needs it", () => {
  assert.deepEqual(topPermissions(wf("observe.yml")), ["contents: write # legacy publisher only (see header); PR mode uses the App token"]);
});

test("trust: required check names stay stable (ruleset matches by name)", () => {
  assert.match(wf("verify.yml"), /^jobs:\n  verify:/m);
  assert.match(rd("scripts/publication-policy.js"), /context=publication-policy/);
});

// =========================================================================
// 4. publication driver against a fake GitHub
// =========================================================================
const BASE_LATEST = JSON.stringify({ measuredDate: BASE_D }) + "\n";
const BASE_CATALOG = (() => { const c = JSON.parse(rd("catalog.json")); c.generated = BASE_D; c.datasets.find((d) => d.id === "observatory").version = BASE_D; return JSON.stringify(c, null, 2) + "\n"; })();
const LATEST = Buffer.from(JSON.stringify({ measuredDate: D, generated: "2026-11-09T12:00:00.000Z" }, null, 2) + "\n");
// the publication-policy run that posted the decision, and its own job's
// check-run ("evaluate", not a required check) on the same head
const POLICY_RUN_URL = `https://github.com/${REPO}/actions/runs/777`;
const evalRun = (sha, status = "completed", conclusion = "success", over = {}) => ({ name: "evaluate", status, conclusion: status === "completed" ? conclusion : null,
  app: { slug: "github-actions" }, head_sha: sha, id: 888, details_url: `${POLICY_RUN_URL}/job/888`, ...over });
function fakeWorld(o = {}) {
  const w = {
    calls: [], gitCalls: [], heads: ["h1"], merged: null, t: 0, closed: false, comments: [], checkReads: {}, compares: [], files: {}, outputs: {},
    checks: o.checks || (() => ({ verify: [["completed", "success"], ["completed", "success"]], policy: "success" })),
    mergeable: o.mergeable || (() => "clean"),
    mergeImpl: o.merge || ((sha) => ({ merged: true, sha: "m1", _sha: sha })),
    pages: o.pages || ((n) => ({ commit: "m1", status: n < 2 ? "building" : "built" })),
    live: o.live || (() => LATEST),
    expected: o.expected || LATEST,
  };
  let pagesN = 0, liveN = 0;
  const route = (args, opt) => {
    const a = args.filter((x) => !/^-[XfH]$/.test(x));
    const method = args.includes("-X") ? args[args.indexOf("-X") + 1] : "GET";
    const p = a.find((x) => x.startsWith("repos/"));
    const f = Object.fromEntries(args.map((x, i) => args[i - 1] === "-f" ? x.split(/=(.*)/s).slice(0, 2) : null).filter(Boolean));
    w.calls.push(`${method} ${p.replace(`repos/${REPO}/`, "")}`);
    const head = () => w.heads[w.heads.length - 1];
    if (method === "POST" && /\/pulls$/.test(p)) { w.pr = f; w.prNumberSeen = true; if (o.createFails) throw o.createFails; return JSON.stringify({ number: 7 }); }
    let m;
    if (method === "GET" && /\/pulls\?state=all&head=/.test(p)) { if (o.headLookup instanceof Error) throw o.headLookup; return JSON.stringify(o.headLookup || []); }
    if (method === "GET" && (m = p.match(/\/pulls\?state=all.*&page=(\d+)$/))) {
      w.inventoryReads = (w.inventoryReads || 0) + 1;
      const pages = typeof o.inventory === "function" ? o.inventory(w.inventoryReads) : (o.inventory || [o.priorPulls || []]);
      const pg = pages[Number(m[1]) - 1];
      if (pg instanceof Error) throw pg;
      return typeof pg === "string" ? pg : JSON.stringify(pg || []);
    }
    if (method === "GET" && (m = p.match(/\/pulls\/(\d+)$/)) && m[1] !== "7") return JSON.stringify((o.pullDetail || {})[m[1]] || {});
    if (method === "GET" && (m = p.match(/\/contents\/(observatory\/(?:history|evidence)\/[^?]+)\?ref=(.+)$/))) {
      const c = ((o.contents || {})[decodeURIComponent(m[2])] || {})[m[1]];
      if (c == null) throw new Error("HTTP 404"); return c;
    }
    if (method === "GET" && /\/git\/matching-refs\/heads\//.test(p)) {
      const pushed = w.pushed ? [{ ref: `refs/heads/${w.pushed}`, object: { sha: o.remoteSha || "h1" } }] : [];
      if (o.remoteRefs && w.pushed) return JSON.stringify(o.remoteRefs);
      return JSON.stringify([...(o.refs || []), ...pushed]);
    }
    if (method === "GET" && (m = p.match(/\/git\/ref\/heads\/(.+)$/))) {
      w.tipReads = (w.tipReads || 0) + 1;
      const t = typeof o.tip === "function" ? o.tip(w.tipReads) : o.tip;
      if (t instanceof Error) throw t;
      return JSON.stringify(t && typeof t === "object" ? t : { ref: `refs/heads/${m[1]}`, object: { sha: t || TIP } });
    }
    if (method === "GET" && (m = p.match(/\/commits\/([^/?]+)$/))) {
      const c = (o.commitFiles || {})[m[1]];
      if (c instanceof Error) throw c;
      return typeof c === "string" ? c : JSON.stringify({ sha: m[1], files: c || [] });
    }
    if ((m = p.match(/commits\/([^/]+)\/check-runs/))) {
      w.checkReads[m[1]] = (w.checkReads[m[1]] || 0) + 1;
      const c = w.checks(m[1], w.t, w.checkReads[m[1]]);
      return JSON.stringify({ ...(c.totalCount !== undefined ? { total_count: c.totalCount } : {}), check_runs: c.verify.map(([status, conclusion, app, sha]) => ({ name: "verify", status, conclusion,
        app: { slug: app || "github-actions" }, head_sha: sha || m[1] })).concat(c.others !== undefined ? c.others : [evalRun(m[1])]) });
    }
    if ((m = p.match(/commits\/([^/]+)\/statuses/))) {
      w.statusReads = (w.statusReads || 0) + 1;
      const c = w.checks(m[1], w.t, w.checkReads[m[1]] || 0, w.statusReads);
      const cited = /Provenance artifact (\d+)\./.exec((w.pr && w.pr.body) || "");
      const decision = c.decision !== undefined ? c.decision : decisionFor({ number: 7, base: (w.pr && w.pr.base) || "main", artifactId: cited ? cited[1] : "0", digest: o.digest || "ef".repeat(32) });
      const list = c.statuses || (c.policy ? [{ context: "publication-policy", state: c.policy, description: c.policy === "success" ? decision : "x",
        created_at: "2026-11-09T07:05:00Z", creator: { login: c.policyCreator || "github-actions[bot]" }, target_url: c.policyUrl !== undefined ? c.policyUrl : POLICY_RUN_URL }] : []);
      return JSON.stringify(list);
    }
    if (method === "GET" && /\/pulls\/7$/.test(p)) {
      const r = w.mergeable(head(), w.t);
      const st = typeof r === "string" ? r : r.state;
      const mergeable = typeof r === "object" && "mergeable" in r ? r.mergeable : st === "unknown" ? null : ["clean", "has_hooks", "unstable"].includes(st);
      if (w.readFails && w.merged) throw new Error("HTTP 502");
      const isMerged = !!(w.merged && w.mergeOk);
      if (o.rereadAfterClose && w.closed) { const x = o.rereadAfterClose; if (x instanceof Error) throw x; return JSON.stringify(x); }
      const meta = { number: 7, user: { login: "spamcrackers-observatory[bot]", type: "Bot", id: BOT_USER_ID }, body: w.pr && w.pr.body, ...(o.prMeta || {}) };
      return JSON.stringify({ ...meta, state: isMerged || w.closed ? "closed" : (typeof r === "object" && r.prState) || "open", draft: typeof r === "object" && !!r.draft,
        head: { sha: head(), ref: (o.prMeta && o.prMeta.headRef) || (w.pr && w.pr.head) }, base: { ref: (typeof r === "object" && r.baseRef) || (w.pr && w.pr.base) }, mergeable_state: st, mergeable,
        merged: isMerged, merge_commit_sha: isMerged ? "m1" : null });
    }
    if ((m = p.match(/compare\/([^.]+)\.\.\.(.+)$/))) {
      w.compares.push(p);
      return JSON.stringify({ status: "ahead", behind_by: 0, ...(o.compare ? o.compare(m[2], w.t) : {}) });
    }
    if (method === "PUT" && /update-branch$/.test(p)) { w.heads.push(`h${w.heads.length + 1}`); return "{}"; }
    if (method === "PUT" && /\/merge$/.test(p)) { const r = w.mergeImpl(f.sha); w.merged = { ...f };
      w.mergeOk = !(r instanceof Error) && r.merged === true || !!o.mergedDespiteError; if (o.readFailsAfterMerge) w.readFails = true;
      if (r instanceof Error) throw r; return JSON.stringify(r); }
    if (method === "POST" && /comments$/.test(p)) { if (o.commentFails) throw new Error("HTTP 403"); w.comments.push(f.body); return "{}"; }
    if (method === "PATCH" && /\/pulls\/7$/.test(p)) { w.closed = f.state === "closed"; return "{}"; }
    if (/contents\/observatory\/latest\.json\?ref=/.test(p)) { assert.equal(opt && opt.raw, true); return w.expected; }
    if (/pages\/builds\/latest$/.test(p)) return JSON.stringify(w.pages(pagesN++));
    throw new Error("unexpected gh call " + method + " " + p);
  };
  w.deps = {
    gh: (args, opt) => route(args, opt),
    git: (args) => {
      w.gitCalls.push(args.join(" "));
      if (o.gitHook) { const r = o.gitHook(args, w); if (r !== undefined) { if (r instanceof Error) throw r; return r; } }
      if (args[0] === "status") return o.noChange ? "" : " M observatory/latest.json\n";
      if (w.HEAD === undefined) w.HEAD = o.startHead || WSHA;
      if (args[0] === "checkout" && args[1] === "-b") { w.onBranch = true; w.branchBase = args[3]; w.HEAD = args[3]; return ""; }
      if (args[0] === "checkout" && args.includes("--detach")) { w.HEAD = o.detachTo || args[args.length - 1]; return ""; }
      if (args.includes("commit")) { w.HEAD = w.onBranch ? "h1" : "meas"; return ""; }
      if (args[0] === "rev-parse" && args.some((x) => x.includes(":"))) {
        const [ref] = args[args.length - 1].split(":"); w.blobReads = [...(w.blobReads || []), ref];
        const b = o.blob ? o.blob(ref) : "b0".repeat(20); if (b instanceof Error) throw b; return b + "\n";
      }
      if (args[0] === "rev-parse" && args[1] === "--verify") { if (!w.onBranch) throw new Error("fatal: Needed a single revision"); return "h1\n"; }
      if (args[0] === "rev-parse") return w.HEAD + "\n";
      if (args[0] === "diff" && args.includes("--cached")) return o.staged || "M\tobservatory/latest.json\n";
      if (args[0] === "diff") return o.onTip !== undefined ? o.onTip : [...(w.branchFiles || [])].sort().map((f) => `${/\/(history|evidence)\//.test(f) ? "A" : "M"}\t${f}`).join("\n") + "\n";
      if (args[0] === "checkout" && args.includes("--") && w.onBranch) { w.branchFiles = new Set([...(w.branchFiles || []), ...args.slice(args.indexOf("--") + 1)]); return ""; }
      if (args[0] === "add" && w.onBranch) { w.branchFiles = new Set([...(w.branchFiles || []), ...args.slice(args.indexOf("--") + 1)]); return ""; }
      if (args[0] === "ls-tree") return o.lsTree ? o.lsTree(args[args.length - 1]) : "";
      if (args[0] === "show") {
        const [ref, file] = args[1].split(/:(.*)/s);
        const measuredSide = ref === "meas" || ref === "h1";
        if (file === "observatory/latest.json") return measuredSide ? (ref === "h1" && o.showLatest !== undefined ? o.showLatest : (o.measuredLatest !== undefined ? o.measuredLatest : LATEST.toString())) : (o.baseLatest !== undefined ? o.baseLatest : BASE_LATEST);
        if (file === "catalog.json") { if (o.baseCatalog instanceof Error) throw o.baseCatalog; return o.baseCatalog !== undefined ? o.baseCatalog : BASE_CATALOG; }
        const pv = (o.payload || {})[file];
        if (pv instanceof Error) throw pv;
        return pv !== undefined ? pv : JSON.stringify({ measuredDate: D }) + "\n";
      }
      if (args[0] === "rev-list") return `h1 ${w.branchBase || o.preparedBase || TIP}\n`;
      if (args[0] === "push" && o.pushFails) throw new Error("! [rejected] HEAD -> x (fetch first)\nerror: failed to push some refs");
      if (args[0] === "push") w.pushed = args[2].replace("HEAD:refs/heads/", "");
      return "";
    },
    fetchBytes: async () => w.live(liveN++),
    sleep: async (ms) => { w.t += ms; },
    log: () => {},
    readFile: (p) => { if (p in w.files) return w.files[p]; if (p.startsWith("/prov/")) throw new Error("ENOENT"); return p === "CNAME" ? "spamcrackers.com\n" : LATEST.toString(); },
    writeFile: (p, d) => { if (o.writeFails) throw new Error("EACCES"); w.files[p] = d; },
    writeTracked: (p, d) => { w.tracked = { ...(w.tracked || {}), [p]: d }; },
    setOutput: (k, v) => { w.outputs[k] = v; },
    now: () => w.t,
  };
  return w;
}
const ENV = { GITHUB_REPOSITORY: REPO, GITHUB_RUN_ID: "4242", GITHUB_RUN_ATTEMPT: "1", BOT_NAME: "spamcrackers-observatory[bot]", DEFAULT_BRANCH: "main", RUN_URL: "https://example.invalid/run",
  GITHUB_WORKFLOW_REF: `${REPO}/.github/workflows/observe.yml@refs/heads/main`, GITHUB_WORKFLOW_SHA: WSHA, PROVENANCE_DIR: "/prov",
  ARTIFACT_ID: "99", ARTIFACT_DIGEST: "ef".repeat(32) };
const LIM = { interval: 1000, checksTimeout: 60000, readyTimeout: 20000, pagesTimeout: 30000, liveTimeout: 30000 };

test("publish: happy path -> PR, both checks, merge pinned to the verified head, deployed bytes match", async () => {
  const w = fakeWorld();
  const r = await publish(ENV, w.deps, LIM);
  assert.equal(r.published, true); assert.equal(r.mergeSha, "m1");
  assert.equal(r.sha256, crypto.createHash("sha256").update(LATEST).digest("hex"));
  assert.deepEqual(w.merged, { sha: "h1", merge_method: "squash", commit_title: `Observatory: weekly measurement ${D} (#7)` });
  assert.deepEqual({ head: w.pr.head, base: w.pr.base }, { head: `observatory/${D}-4242-1`, base: "main" });
  assert.ok(w.calls.indexOf("PUT pulls/7/merge") > w.calls.indexOf("GET commits/h1/statuses?per_page=100"), "merge only after checks");
  assert.equal(w.closed, false);
});

test("publish: only ever pushes the observatory/ branch, never the base branch", async () => {
  const w = fakeWorld();
  await publish(ENV, w.deps, LIM);
  const pushes = w.gitCalls.filter((c) => c.startsWith("push"));
  assert.deepEqual(pushes, [`push origin HEAD:refs/heads/observatory/${D}-4242-1`]);
});

test("publish: no change -> no branch, no PR, no merge", async () => {
  const w = fakeWorld({ noChange: true });
  const r = await publish(ENV, w.deps, LIM);
  assert.equal(r.published, false); assert.deepEqual(w.calls, []);
  assert.ok(!w.gitCalls.some((c) => /^(push|commit|checkout)/.test(c)));
});

const preMergeFailures = [
  ["verify fails", { checks: () => ({ verify: [["completed", "failure"]], policy: "success" }) }, /verify check concluded "failure"/],
  ["one of two verify runs fails", { checks: () => ({ verify: [["completed", "success"], ["completed", "cancelled"]], policy: "success" }) }, /"cancelled"/],
  ["publication-policy fails", { checks: () => ({ verify: [["completed", "success"]], policy: "failure" }) }, /publication-policy is failure/],
  ["checks never complete", { checks: () => ({ verify: [["in_progress", null]], policy: "pending" }) }, /timed out waiting for verify \+ publication-policy/],
  ["policy status never appears", { checks: () => ({ verify: [["completed", "success"]], policy: null }) }, /timed out/],
  ["no verify run ever appears", { checks: () => ({ verify: [], policy: "success" }) }, /timed out/],
  ["PR conflicts with base", { mergeable: () => "dirty" }, /conflicts/],
  ["base moved (behind)", { mergeable: () => "behind" }, /main moved after the provenance was recorded for h1; not updating the branch/],
  ["merge refused by the ruleset", { merge: () => new Error("HTTP 405: Required status check is expected") }, /405/],
  ["merge returns merged:false", { merge: () => ({ merged: false, message: "Base branch was modified" }) }, /merge refused/],
];
for (const [label, o, re] of preMergeFailures) {
  test(`publish: ${label} -> NOT published, PR closed, nonzero`, async () => {
    const w = fakeWorld(o);
    await assert.rejects(publish(ENV, w.deps, LIM), (e) => /^NOT published: /.test(e.message) && re.test(e.message));
    assert.equal(w.closed, true); assert.match(w.comments[0], /verified not merged/);
    if (!/merge/.test(label)) assert.equal(w.merged, null, "must not attempt the merge");
    assert.ok(!w.calls.some((c) => /pages/.test(c)));
  });
}

test("publish: aborted PR is closed even if the explanatory comment cannot be posted", async () => {
  const w = fakeWorld({ commentFails: true, checks: () => ({ verify: [["completed", "failure"]], policy: "success" }) });
  await assert.rejects(publish(ENV, w.deps, LIM), /NOT published: verify check concluded "failure"/);
  assert.equal(w.closed, true); assert.equal(w.merged, null);
});

test("publish: behind -> NEVER updates the branch (the new head would have no provenance); closed verified unmerged", async () => {
  const w = fakeWorld({ mergeable: (h) => h === "h1" ? "behind" : "clean" });
  await assert.rejects(publish(ENV, w.deps, LIM), /NOT published: main moved after the provenance was recorded for h1/);
  assert.ok(!w.calls.some((c) => /update-branch/.test(c)), "no update-branch call");
  assert.equal(w.merged, null); assert.equal(w.closed, true);
});

test("publish: PR head moved by someone else -> NOT published", async () => {
  const w = fakeWorld();
  w.heads.push("intruder");
  await assert.rejects(publish(ENV, w.deps, LIM), /NOT published: .*head moved/);
  assert.equal(w.merged, null);
});

test("publish: Pages build errored -> merged but deployment NOT confirmed (nonzero)", async () => {
  const w = fakeWorld({ pages: () => ({ commit: "m1", status: "errored" }) });
  await assert.rejects(publish(ENV, w.deps, LIM), /merged as m1 but the Pages build errored; deployment NOT confirmed/);
  assert.equal(w.closed, false);
});

test("publish: no Pages build for the merge commit -> nonzero", async () => {
  const w = fakeWorld({ pages: () => ({ commit: "older", status: "built" }) });
  await assert.rejects(publish(ENV, w.deps, LIM), /no completed Pages build for it/);
});

test("publish: deployed latest.json differs by ONE byte (same dates) -> nonzero", async () => {
  const tampered = Buffer.from(LATEST); tampered[tampered.length - 2] ^= 1; // same measuredDate/generated text, different bytes
  assert.equal(JSON.parse(LATEST).generated, JSON.parse(LATEST.toString()).generated);
  const w = fakeWorld({ live: () => tampered });
  await assert.rejects(publish(ENV, w.deps, LIM), /deployed latest\.json sha256 [0-9a-f]{64} != [0-9a-f]{64}; deployment NOT confirmed/);
});

test("publish: stale CDN copy first, then the new bytes -> succeeds after retry", async () => {
  const old = Buffer.from(JSON.stringify({ measuredDate: "2026-11-02" }));
  const w = fakeWorld({ live: (n) => (n < 3 ? old : LATEST) });
  const r = await publish(ENV, w.deps, LIM);
  assert.equal(r.published, true);
});

test("publish: live fetch errors until timeout -> nonzero", async () => {
  const w = fakeWorld({ live: () => { throw new Error("HTTP 503"); } });
  await assert.rejects(publish(ENV, w.deps, LIM), /sha256 error: HTTP 503/);
});

test("publish: canary base -> merged into observatory-canary, Pages not touched", async () => {
  const w = fakeWorld();
  const r = await publish({ ...ENV, PUBLISH_BASE: "observatory-canary" }, w.deps, LIM);
  assert.equal(r.published, "canary"); assert.equal(w.pr.base, "observatory-canary");
  assert.ok(!w.calls.some((c) => /pages|contents/.test(c)));
});

// =========================================================================
// 5. policy CLI end to end (the code publication-policy.yml runs), stub gh
// =========================================================================
const { spawnSync } = require("child_process");
const os = require("os");
function runPolicyCli(fixture) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "policy-cli-"));
  fs.mkdirSync(path.join(dir, "bin"));
  fs.writeFileSync(path.join(dir, "fixture.json"), JSON.stringify(fixture));
  // stub gh: answers only the read endpoints the policy is allowed to use, logs every call
  fs.writeFileSync(path.join(dir, "bin/gh"), `#!${process.execPath}
const fs = require("fs"), dir = ${JSON.stringify(dir)};
const args = process.argv.slice(2); fs.appendFileSync(dir + "/calls", JSON.stringify(args) + "\\n");
const fx = JSON.parse(fs.readFileSync(dir + "/fixture.json", "utf8"));
const p = args.find((a) => a.startsWith("repos/")) || "";
const out = (o) => process.stdout.write(typeof o === "string" ? o : JSON.stringify(o));
let m;
if (args.includes("-X")) { process.exit(0); }                       // the status POST
if (/\\/pulls\\/7$/.test(p)) out(fx.pull);
else if (/\\/pulls\\?state=all&head=/.test(p)) out(fx.prs);
else if (/\\/actions\\/runs\\/4242\\/artifacts\\?/.test(p)) out(fx.artifacts);
else if (/\\/actions\\/artifacts\\/99\\/zip$/.test(p)) process.stdout.write(Buffer.from(fx.zip, "base64"));
else if (/\\/compare\\//.test(p)) out({ merge_base_commit: { sha: "mb" }, files: fx.files });
else if ((m = p.match(/\\/commits\\/([0-9a-f]{40})$/))) out(fx.commit || { sha: m[1], parents: [{ sha: ${JSON.stringify("be".repeat(20))} }] });
else if ((m = p.match(/\\/contents\\/(.+)\\?ref=(.+)$/))) { const c = (fx.contents[m[2]] || {})[m[1]]; if (c == null) process.exit(1); out(c); }
else if (/\\/actions\\/runs\\//.test(p)) out(fx.run);
else { process.stderr.write("forbidden call " + p); process.exit(2); }
`);
  fs.chmodSync(path.join(dir, "bin/gh"), 0o755);
  const r = spawnSync(process.execPath, [path.join(ROOT, "scripts/publication-policy.js")], { encoding: "utf8",
    env: { ...process.env, PATH: path.join(dir, "bin") + path.delimiter + process.env.PATH, REPO, PR_NUMBER: "7",
      BOT_LOGIN: "spamcrackers-observatory[bot]", RUN_URL: "https://example.invalid/r" } });
  const calls = fs.readFileSync(path.join(dir, "calls"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
  fs.rmSync(dir, { recursive: true });
  return { status: r.status, out: r.stdout + r.stderr, calls };
}
const genuineFixture = (files, extraHead = {}, provOver = {}) => {
  // the CLI uses the real clock: timestamps are relative to now
  const t = (min) => new Date(Date.now() + min * 60000).toISOString();
  const pull = { number: 7, head: { sha: HS, ref: `observatory/${D}-4242-1`, repo: { full_name: REPO } }, base: { sha: "bs", ref: "main", repo: { full_name: REPO, default_branch: "main" } },
    user: { login: "spamcrackers-observatory[bot]", type: "Bot", id: BOT_USER_ID }, changed_files: files.length, created_at: t(-5),
    body: `Run 4242, attempt 1, base main, measured ${D}.\n\nProvenance artifact 99.` };
  const prov = genuineProv({ number: 7, headRef: pull.head.ref, headSha: HS, baseRef: "main" },
    { ...provOver, art: { created_at: t(-6), expires_at: t(24 * 60 - 6), ...(provOver.art || {}) } });
  return {
    pull, files,
    contents: {
      mb: { "observatory/latest.json": JSON.stringify({ measuredDate: BASE_D }), "catalog.json": JSON.stringify(baseCatalog) },
      [HS]: { "observatory/latest.json": JSON.stringify({ measuredDate: D }), [`observatory/history/${D}.json`]: JSON.stringify({ measuredDate: D }),
        [`observatory/evidence/${D}.json`]: JSON.stringify({ measuredDate: D }), "catalog.json": headCatalog(), ...extraHead },
    },
    run: { id: 4242, head_sha: WSHA, repository: { id: REPO_ID, full_name: REPO }, path: ".github/workflows/observe.yml", event: "schedule", status: "in_progress",
      head_branch: "main", run_attempt: 1, run_started_at: t(-30), display_title: "observatory publish -> main" },
    prs: prov.prsForHead.list,
    artifacts: { total_count: prov.artifacts.list.length, artifacts: prov.artifacts.list },
    zip: prov.archive.toString("base64"),
  };
};
const statusPost = (calls) => calls.find((c) => c.includes("-X"));
const field = (call, k) => (call.find((x) => x.startsWith(k + "=")) || "").slice(k.length + 1);

test("policy CLI: genuine publication -> posts success on the exact head SHA", () => {
  const r = runPolicyCli(genuineFixture(plus({ filename: "catalog.json", status: "modified" })));
  assert.equal(r.status, 0, r.out);
  const post = statusPost(r.calls);
  assert.ok(post.includes(`repos/${REPO}/statuses/${HS}`));
  assert.equal(field(post, "state"), "success"); assert.equal(field(post, "context"), "publication-policy");
});

test("policy CLI: App PR replacing the policy with an always-pass version is still evaluated by the BASE policy -> failure", () => {
  const evil = "#!/usr/bin/env node\nprocess.exit(0); // always pass\n";
  const r = runPolicyCli(genuineFixture(plus({ filename: "scripts/publication-policy.js", status: "modified" }),
    { "scripts/publication-policy.js": evil }));
  assert.equal(r.status, 1, r.out);
  const post = statusPost(r.calls);
  assert.ok(post.includes(`repos/${REPO}/statuses/${HS}`));
  assert.equal(field(post, "state"), "failure");
  assert.match(field(post, "description"), /scripts\/publication-policy\.js .* not an approved measurement artifact/);
  // the PR-head version of any script is never even fetched, let alone executed
  assert.ok(!r.calls.some((c) => c.some((a) => /contents\/scripts\//.test(a))), JSON.stringify(r.calls));
});

test("policy CLI: App PR weakening verify.js -> failure status, so the required check blocks the merge", () => {
  const r = runPolicyCli(genuineFixture(plus({ filename: "scripts/verify.js", status: "modified" }),
    { "scripts/verify.js": "process.exit(0)" }));
  assert.equal(r.status, 1);
  assert.equal(field(statusPost(r.calls), "state"), "failure");
});

test("policy CLI: only read endpoints plus one status POST are used", () => {
  const r = runPolicyCli(genuineFixture(plus()));
  const writes = r.calls.filter((c) => c.includes("-X"));
  assert.equal(writes.length, 1);
  assert.deepEqual(writes[0].slice(0, 4), ["api", "-X", "POST", `repos/${REPO}/statuses/${HS}`]);
  for (const c of r.calls.filter((c) => !c.includes("-X")))
    assert.match(c.find((a) => a.startsWith("repos/")), new RegExp(`/(pulls/7$|pulls\\?state=all&head=Sohadot%3Aobservatory%2F${D}-4242-1&per_page=100$|compare/bs\\.\\.\\.${HS}\\?|contents/observatory/|contents/catalog\\.json|commits/${HS}$|actions/runs/4242$|actions/runs/4242/artifacts\\?per_page=100&page=1$|actions/artifacts/99/zip$)`));
});


// =========================================================================
// 6. merge readiness: transient/blocked states, up-to-date proof, check provenance
// =========================================================================
const noMerge = (w) => { assert.equal(w.merged, null, "must not attempt the merge"); assert.equal(w.closed, true); };

test("ready: 'unknown' while GitHub computes mergeability, then clean -> merges", async () => {
  const w = fakeWorld({ mergeable: (h, t) => (t < 3000 ? "unknown" : "clean") });
  const r = await publish(ENV, w.deps, LIM);
  assert.equal(r.published, true); assert.equal(w.merged.sha, "h1");
});

test("ready: 'unknown' forever -> bounded, NOT published", async () => {
  const w = fakeWorld({ mergeable: () => "unknown" });
  await assert.rejects(publish(ENV, w.deps, LIM), /NOT published: PR stayed "unknown" for 20s/);
  noMerge(w);
});

test("ready: 'blocked' briefly after checks pass (ruleset catching up), then clean -> merges", async () => {
  const w = fakeWorld({ mergeable: (h, t) => (t < 2000 ? "blocked" : "clean") });
  assert.equal((await publish(ENV, w.deps, LIM)).published, true);
});

test("ready: 'blocked' persistently despite green checks -> NOT published", async () => {
  const w = fakeWorld({ mergeable: () => "blocked" });
  await assert.rejects(publish(ENV, w.deps, LIM), /PR stayed "blocked"/);
  noMerge(w);
});

test("ready: 'clean' but mergeable still null -> waits, then merges when computed", async () => {
  const w = fakeWorld({ mergeable: (h, t) => ({ state: "clean", mergeable: t < 2000 ? null : true }) });
  assert.equal((await publish(ENV, w.deps, LIM)).published, true);
});

for (const [label, state, re] of [
  ["unstable that persists after the policy check-run succeeded", "unstable", /mergeable_state unstable\): still not ready 4 reads after the publication-policy check-run succeeded/],
  ["an unrecognised state", "weird", /unexpected mergeable_state "weird"/],
  ["'clean' with mergeable=false", { state: "clean", mergeable: false }, /unexpected mergeable_state "clean" \(mergeable=false\)/],
  ["a draft PR", { state: "clean", draft: true }, /PR is a draft/],
  ["a PR closed by someone else", { state: "clean", prState: "closed" }, /PR is closed, not open/],
]) {
  test(`ready: ${label} -> fail closed, NOT published`, async () => {
    const w = fakeWorld({ mergeable: () => state });
    await assert.rejects(publish(ENV, w.deps, LIM), re);
    noMerge(w);
  });
}

test("ready: mergeable_state says clean but compare shows the base moved -> not updated, not merged, closed", async () => {
  const w = fakeWorld({ compare: (sha) => ({ behind_by: sha === "h1" ? 1 : 0 }) });
  await assert.rejects(publish(ENV, w.deps, LIM), /moved after the provenance was recorded/);
  assert.ok(!w.calls.includes("PUT pulls/7/update-branch"));
  assert.equal(w.merged, null); assert.equal(w.closed, true);
});

test("ready: the merge is only attempted after a compare proves behind_by == 0 for the exact head", async () => {
  const w = fakeWorld();
  await publish(ENV, w.deps, LIM);
  assert.deepEqual(w.compares, [`repos/${REPO}/compare/main...h1`]);
  assert.ok(w.calls.indexOf("GET compare/main...h1") < w.calls.indexOf("PUT pulls/7/merge"));
});

test("ready: compare reports a diverged/identical branch -> NOT published", async () => {
  const w = fakeWorld({ compare: () => ({ status: "diverged", behind_by: 0 }) });
  await assert.rejects(publish(ENV, w.deps, LIM), /unexpected comparison with main: diverged/);
  noMerge(w);
});

test("checks: a 'verify' check from another app counts as tampering -> NOT published", async () => {
  const w = fakeWorld({ checks: () => ({ verify: [["completed", "success", "evil-ci"]], policy: "success" }) });
  await assert.rejects(publish(ENV, w.deps, LIM), /not produced by GitHub Actions for that SHA/);
  noMerge(w);
});

test("checks: a stale 'verify' result for a different SHA -> NOT published", async () => {
  const w = fakeWorld({ checks: () => ({ verify: [["completed", "success", "github-actions", "old-head"]], policy: "success" }) });
  await assert.rejects(publish(ENV, w.deps, LIM), /not produced by GitHub Actions for that SHA/);
  noMerge(w);
});

test("checks: publication-policy status posted by a non-Actions identity -> NOT published", async () => {
  const w = fakeWorld({ checks: () => ({ verify: [["completed", "success"]], policy: "success", policyCreator: "spamcrackers-observatory[bot]" }) });
  await assert.rejects(publish(ENV, w.deps, LIM), /publication-policy status .* not posted by GitHub Actions/);
  noMerge(w);
});

test("checks: only the NEWEST publication-policy status counts (older success, newer failure)", async () => {
  const w = fakeWorld({ checks: () => ({ verify: [["completed", "success"]], statuses: [
    { context: "publication-policy", state: "failure", description: "rejected", created_at: "2026-11-09T07:06:00Z", creator: { login: "github-actions[bot]" } },
    { context: "publication-policy", state: "success", description: "old", created_at: "2026-11-09T07:05:00Z", creator: { login: "github-actions[bot]" } }] }) });
  await assert.rejects(publish(ENV, w.deps, LIM), /publication-policy is failure/);
  noMerge(w);
});

test("checks: a re-run that fails after readiness is caught by the re-confirmation right before merging", async () => {
  // read #1 (wait for checks) succeeds; read #2 is the pre-merge re-confirmation and sees a failed re-run
  const w = fakeWorld({ checks: (sha, t, n) => ({ verify: [["completed", n >= 2 ? "failure" : "success"]], policy: "success" }) });
  await assert.rejects(publish(ENV, w.deps, LIM), /NOT published: verify check concluded "failure"/);
  noMerge(w);
});

// =========================================================================
// 7. policy: file enumeration must be provably complete (fail closed)
// =========================================================================
test("policy: automated PR with a truncated file enumeration -> rejected", () => {
  const r = scenario({ enumeration: { complete: false, expected: 4 } });
  assert.equal(r.ok, false); assert.ok(r.violations.some((m) => /enumeration truncated/.test(m)));
});

test("policy: automated PR whose enumerated count differs from the PR's changed_files -> rejected", () => {
  const r = scenario({ enumeration: { complete: true, expected: 5 } });
  assert.equal(r.ok, false); assert.ok(r.violations.some((m) => /4 enumerated, PR reports 5/.test(m)));
});

test("policy: complete enumeration with a matching count is accepted", () => {
  assert.equal(scenario({ enumeration: { complete: true, expected: 4 } }).ok, true);
});

test("policy CLI: compare response without a file list -> failure status (fail closed)", () => {
  const fx = genuineFixture(plus({ filename: "catalog.json", status: "modified" }));
  fx.files = null; fx.pull.changed_files = 4;
  const r = runPolicyCli(fx);
  assert.equal(r.status, 1);
  assert.equal(field(statusPost(r.calls), "state"), "failure");
  assert.match(field(statusPost(r.calls), "description"), /incomplete/);
});

test("policy CLI: PR reports more changed files than the compare enumerated -> failure status", () => {
  const fx = genuineFixture(plus({ filename: "catalog.json", status: "modified" }));
  fx.pull.changed_files = 9;
  const r = runPolicyCli(fx);
  assert.equal(r.status, 1);
  assert.equal(field(statusPost(r.calls), "state"), "failure");
});

// =========================================================================
// 8. platform prerequisites captured in the repository
// =========================================================================
test("platform: publication-policy.yml is the ONLY workflow using pull_request_target", () => {
  const users = fs.readdirSync(path.join(ROOT, ".github/workflows")).filter((n) => /pull_request_target/.test(code(wf(n))));
  assert.deepEqual(users, ["publication-policy.yml"]);
});

test("platform: every action in the publication workflows is pinned to a full commit SHA; App token = verified v3.3.0", () => {
  for (const n of ["observe.yml", "publication-policy.yml"])
    for (const m of code(wf(n)).matchAll(/^\s*(?:- )?uses: (\S+)/gm)) assert.match(m[1], /@[0-9a-f]{40}$/, `${n}: ${m[1]}`);
  assert.match(wf("observe.yml"), /uses: actions\/create-github-app-token@64ab729a6294000f5aa4a4bc0b73d1f32bc45510/);
});

test("platform: the App token is down-scoped to exactly the permissions the publisher uses", () => {
  const y = code(wf("observe.yml"));
  const perms = [...y.matchAll(/^\s+permission-([a-z-]+): (\w+)$/gm)].map((m) => `${m[1]}:${m[2]}`).sort();
  assert.deepEqual(perms, ["checks:read", "contents:write", "pages:read", "pull-requests:write", "statuses:read"]);
  assert.match(y, /client-id: \$\{\{ vars\.OBSERVATORY_APP_CLIENT_ID \}\}/);
});

// =========================================================================
// retry safety (Issue #44 canary, GM-20261218-SC-44-CANARY-007 / REMEDIATION-009)
// =========================================================================
const BOT = "spamcrackers-observatory[bot]";
const pull = (n, ref, over = {}) => ({ number: n, state: "closed", merged_at: null, merge_commit_sha: null, head: { ref }, ...over });
const mergedPull = (n, ref) => pull(n, ref, { merged_at: "2026-12-18T19:29:32Z", merge_commit_sha: "bfd1176" });
// GitHub's authoritative view of a genuinely published earlier attempt
const detail = (ref, over = {}) => ({ merged: true, merge_commit_sha: "bfd1176", base: { ref: "main", repo: { full_name: REPO } },
  head: { ref, repo: { full_name: REPO } }, user: { login: BOT, type: "Bot", id: BOT_USER_ID }, ...over });
const record = (d = D) => ({ [`observatory/history/${d}.json`]: JSON.stringify({ measuredDate: d }), [`observatory/evidence/${d}.json`]: JSON.stringify({ measuredDate: d }) });
const added = (d = D) => [{ filename: `observatory/history/${d}.json`, status: "added" }, { filename: `observatory/evidence/${d}.json`, status: "added" }, { filename: "observatory/latest.json", status: "modified" }];
const published = (ref, over = {}) => ({ priorPulls: [mergedPull(59, ref)], pullDetail: { 59: detail(ref, over.detail) },
  contents: over.contents || { bfd1176: record(), t1: record() }, compare: over.compare,
  commitFiles: over.commitFiles || { bfd1176: added() }, tip: over.tip || "t1" });
const noWrites = (w) => {
  assert.ok(!w.gitCalls.some((c) => /^(push|commit|checkout)/.test(c)), "no branch, commit or push");
  assert.ok(!w.calls.some((c) => /^(POST|PUT|PATCH|DELETE) /.test(c)), "no PR created, updated, merged or closed: " + w.calls.join(", "));
};
const A2 = { ...ENV, GITHUB_RUN_ATTEMPT: "2" };

test("retry: a rerun (attempt 2) after attempt 1 failed before merging publishes on its own attempt branch", async () => {
  const w = fakeWorld({ priorPulls: [pull(5, `observatory/${D}-4242-1`)], refs: [{ ref: `refs/heads/observatory/${D}-4242-1`, object: { sha: "old" } }] });
  const r = await publish(A2, w.deps, LIM);
  assert.equal(r.published, true);
  assert.equal(w.pr.head, `observatory/${D}-4242-2`);
  assert.deepEqual(w.gitCalls.filter((c) => c.startsWith("push")), [`push origin HEAD:refs/heads/observatory/${D}-4242-2`]);
  assert.match(w.pr.body, /Run 4242, attempt 2, base main, measured 2026-11-09\./);
});

test("retry: replay of a run whose earlier attempt is VERIFIED published -> 'already published', nothing written", async () => {
  for (const ref of [`observatory/${D}-4242-1`, `observatory/${D}-4242`]) { // new naming and the pre-attempt naming (as PR #59)
    const w = fakeWorld(published(ref));
    await assert.rejects(publish(A2, w.deps, LIM),
      /NOT published \(already published\): run 4242 was already published to main by PR #59 .*merge bfd1176\), verified by authorship, destination, merge reachability and committed record; attempt 2's fresh measurement was discarded/);
    noWrites(w);
  }
});

test("retry: verification pins ONE base tip; every base-side read uses that SHA, never the moving branch name", async () => {
  const w = fakeWorld({ ...published(`observatory/${D}-4242-1`), tip: (n) => ({ ref: "refs/heads/main", object: { sha: n === 1 ? "t1" : "t-moved" } }) });
  await assert.rejects(publish(A2, w.deps, LIM), /already published/);
  assert.equal(w.tipReads, 1, "tip resolved once per verification");
  const reads = w.calls.filter((c) => /contents\/observatory\/(history|evidence)\/|compare\/bfd1176/.test(c));
  assert.ok(reads.length === 5 && reads.every((c) => /ref=(t1|bfd1176)$|\.\.\.t1$/.test(c)), reads.join(", "));
  assert.ok(!reads.some((c) => /ref=main$|\.\.\.main$|t-moved/.test(c)));
  noWrites(w);
});

const conflicting = [
  ["authored by another account", { detail: { user: { login: "someone", type: "User" } } }, /authored by someone \(id undefined\), not spamcrackers-observatory\[bot\]/],
  ["authored by the right login but another user id (renamed/recycled login)", { detail: { user: { login: BOT, type: "Bot", id: 12345 } } }, /authored by spamcrackers-observatory\[bot\] \(id 12345\), not .*\(id 370810148\)/],
  ["merge ancestry answered with no affirmative status", { compare: () => ({ status: undefined }) }, /does not contain merge commit bfd1176 \(compare: undefined\)/],
  ["authored by a different App", { detail: { user: { login: "other-app[bot]", type: "Bot" } } }, /authored by other-app\[bot\]/],
  ["merged into another branch", { detail: { base: { ref: "observatory-canary", repo: { full_name: REPO } } } }, /merged into observatory-canary, not main/],
  ["from a fork", { detail: { head: { ref: `observatory/${D}-4242-1`, repo: { full_name: "evil/SpamCrackers" } } } }, /head repository is not/],
  ["not actually merged per GitHub", { detail: { merged: false } }, /not confirmed merged/],
  ["merge commit not contained in the base", { compare: () => ({ status: "diverged" }) }, /main tip t1 does not contain merge commit bfd1176 \(compare: diverged\)/],
  ["record missing at the merge commit", { contents: { t1: record() } }, /history\/2026-11-09\.json missing or inconsistent at merge bfd1176/],
  ["record removed at the base tip", { contents: { bfd1176: record() } }, /history\/2026-11-09\.json missing at main tip t1/],
  ["record rewritten at the base tip (same date, other bytes)", { contents: { bfd1176: record(), t1: { ...record(), [`observatory/evidence/${D}.json`]: JSON.stringify({ measuredDate: D, rewritten: true }) } } }, /evidence\/2026-11-09\.json at main tip t1 differs from merge bfd1176/],
  ["record with the wrong date at the tip", { contents: { bfd1176: record(), t1: { ...record(), [`observatory/evidence/${D}.json`]: JSON.stringify({ measuredDate: "2026-11-02" }) } } }, /evidence\/2026-11-09\.json at main tip t1 differs/],
  ["record with the wrong date at the merge", { contents: { bfd1176: { ...record(), [`observatory/history/${D}.json`]: JSON.stringify({ measuredDate: "2026-11-02" }) }, t1: record() } }, /history\/2026-11-09\.json missing or inconsistent at merge/],
  ["record not introduced by the merge (pre-existing, modified)", { commitFiles: { bfd1176: [{ filename: `observatory/history/${D}.json`, status: "modified" }, { filename: `observatory/evidence/${D}.json`, status: "added" }] } }, /history\/2026-11-09\.json was not added by merge bfd1176 \(modified\)/],
  ["record absent from the merge's changes", { commitFiles: { bfd1176: [{ filename: "observatory/latest.json", status: "modified" }] } }, /history\/2026-11-09\.json was not added by merge bfd1176 \(absent\).*evidence\/2026-11-09\.json was not added/],
  ["merge's changed files unreadable", { commitFiles: { bfd1176: new Error("HTTP 502") } }, /files changed by merge bfd1176 unreadable/],
  ["merge's changed files malformed", { commitFiles: { bfd1176: JSON.stringify({ sha: "bfd1176" }) } }, /files changed by merge bfd1176 unreadable/],
  ["base tip unreadable", { tip: new Error("HTTP 503") }, /tip of main could not be pinned to one commit/],
  ["base tip answer names another ref", { tip: { ref: "refs/heads/other", object: { sha: "t1" } } }, /tip of main could not be pinned/],
];
for (const [label, over, re] of conflicting) {
  test(`retry: earlier merged PR ${label} -> 'conflicting evidence', never 'already published', nothing written`, async () => {
    const w = fakeWorld(published(`observatory/${D}-4242-1`, over));
    await assert.rejects(publish(A2, w.deps, LIM), (e) => /NOT published \(conflicting evidence\)/.test(e.message) && re.test(e.message) && !/already published\)/.test(e.message));
    noWrites(w);
  });
}

test("retry: the run's PR is found on a LATER inventory page (pagination is exhaustive)", async () => {
  const filler = (from) => Array.from({ length: 100 }, (_, i) => pull(1000 + from + i, `feature/x${from + i}`));
  const w = fakeWorld({ ...published(`observatory/${D}-4242-1`), inventory: [filler(0), filler(100), [mergedPull(59, `observatory/${D}-4242-1`)]] });
  await assert.rejects(publish(A2, w.deps, LIM), /already published/);
  noWrites(w);
});

test("retry: inventory longer than the bound -> fail closed as incomplete", async () => {
  const full = Array.from({ length: 100 }, (_, i) => pull(i + 1, `feature/${i}`));
  const w = fakeWorld({ inventory: [full, full, full] });
  await assert.rejects(publish(ENV, w.deps, { ...LIM, maxInventoryPages: 2 }), /PR inventory incomplete \(more than 200 PRs\)/);
  noWrites(w);
});

test("retry: inventory read errors or malformed pages -> fail closed, nothing written", async () => {
  for (const [pages, re] of [[[new Error("HTTP 502")], /PR inventory unreadable \(page 1: HTTP 502\)/],
    [["{not json"], /PR inventory unreadable/], [[{ message: "rate limited" }], /page 1 is malformed/],
    [[[{ number: 3 }]], /page 1 is malformed/],
    [[Array.from({ length: 100 }, (_, i) => pull(i + 1, `f/${i}`)), new Error("HTTP 500")], /page 2: HTTP 500/]]) {
    const w = fakeWorld({ inventory: pages });
    await assert.rejects(publish(ENV, w.deps, LIM), re);
    noWrites(w);
  }
});

test("retry: the attempt's branch name already exists -> fail closed, no push, no PR", async () => {
  const w = fakeWorld({ refs: [{ ref: `refs/heads/observatory/${D}-4242-1`, object: { sha: "abc" } }] });
  await assert.rejects(publish(ENV, w.deps, LIM), /NOT published: branch observatory\/2026-11-09-4242-1 already exists \(at abc\); not overwriting it/);
  noWrites(w);
});

test("retry: a branch or run id that only shares a prefix is not a collision", async () => {
  const w = fakeWorld({ refs: [{ ref: `refs/heads/observatory/${D}-4242-12`, object: { sha: "x" } }],
    priorPulls: [mergedPull(9, `observatory/${D}-42421-1`)] }); // another run whose id starts with 4242
  assert.equal((await publish(ENV, w.deps, LIM)).published, true);
});

test("retry: another attempt's PR still open (concurrent or abandoned) -> fail closed, that PR untouched", async () => {
  const w = fakeWorld({ priorPulls: [pull(8, `observatory/${D}-4242-1`, { state: "open" })] });
  await assert.rejects(publish(A2, w.deps, LIM), /NOT published: PR #8 .* is open \(before publishing\); left untouched/);
  noWrites(w);
});

test("retry: a PR of this run appears between the first scan and opening ours (concurrent attempt) -> stop before creating a PR", async () => {
  const w = fakeWorld({ inventory: (n) => n === 1 ? [[]] : [[pull(8, `observatory/${D}-4242-1`, { state: "open" })]] });
  await assert.rejects(publish(A2, w.deps, LIM), /PR #8 .* is open \(after pushing observatory\/2026-11-09-4242-2, before opening a PR\); left untouched/);
  assert.ok(!w.calls.some((c) => /^POST .*pulls$/.test(c)), "no PR opened");
  assert.ok(!w.calls.some((c) => /^(PATCH|PUT|DELETE) /.test(c)), "nothing closed, merged or deleted");
  assert.ok(!w.gitCalls.some((c) => /push .*(--force|\+|:refs\/heads\/main|--delete)/.test(c)));
});

test("retry: push rejected (e.g. fetch first) -> no force, no PR, nonzero", async () => {
  const w = fakeWorld({ pushFails: true });
  await assert.rejects(publish(ENV, w.deps, LIM), /NOT published: push of observatory\/2026-11-09-4242-1 was rejected \(! \[rejected\] HEAD -> x \(fetch first\)\); no PR opened, nothing overwritten/);
  assert.ok(!w.gitCalls.some((c) => /--force|\+HEAD|-f\b|--delete/.test(c)), "never forced or deleted");
  assert.ok(!w.calls.some((c) => /^POST .*pulls$/.test(c)), "no PR opened");
});

test("retry: missing or malformed run or App identity -> fail closed before any read or write", async () => {
  for (const bad of [{ GITHUB_RUN_ATTEMPT: undefined }, { GITHUB_RUN_ATTEMPT: "0" }, { GITHUB_RUN_ATTEMPT: "2a" }, { GITHUB_RUN_ID: "" },
    { BOT_NAME: "" }, { BOT_NAME: "[bot]" }, { BOT_NAME: "someone" }]) {
    const w = fakeWorld();
    await assert.rejects(publish({ ...ENV, ...bad }, w.deps, LIM), /missing or malformed/);
    noWrites(w); assert.deepEqual(w.calls, []);
  }
});

test("retry: reconciliation is read-only and complete before the branch is created", async () => {
  const w = fakeWorld();
  await publish(ENV, w.deps, LIM);
  const firstWrite = w.calls.findIndex((c) => /^(POST|PUT|PATCH) /.test(c));
  assert.ok(w.calls.findIndex((c) => /pulls\?state=all.*page=1$/.test(c)) < firstWrite);
  assert.ok(w.calls.findIndex((c) => /git\/matching-refs/.test(c)) < firstWrite);
  assert.equal(w.inventoryReads, 3, "scanned before pushing, after pushing and again right before opening the PR");
});

const exactPr = (over = {}) => ({ number: 7, state: "open", merged_at: null, head: { ref: `observatory/${D}-4242-1`, sha: "h1", repo: { full_name: REPO } },
  base: { ref: "main", repo: { full_name: REPO } }, user: { login: BOT, type: "Bot", id: BOT_USER_ID }, ...over });
test("ambiguous create: the PR POST errors but the exact PR exists -> closed, closure re-read and verified, never merged", async () => {
  const w = fakeWorld({ createFails: new Error("HTTP 502"), headLookup: [exactPr()] });
  await assert.rejects(publish(ENV, w.deps, LIM), (e) => /opening the PR reported an error \(HTTP 502\) but PR\(s\) exist .*#7 verified closed unmerged\. Needs human review/.test(e.message) && !/UNKNOWN/.test(e.message));
  assert.equal(w.closed, true); assert.equal(w.merged, null);
  assert.ok(w.calls.lastIndexOf("GET pulls/7") > w.calls.indexOf("PATCH pulls/7"), "closure is re-read after the close");
});

test("ambiguous create: close reported but the re-read still shows it open -> UNKNOWN, never 'closed'", async () => {
  const w = fakeWorld({ createFails: new Error("HTTP 502"), headLookup: [exactPr()], rereadAfterClose: { state: "open", merged: false } });
  await assert.rejects(publish(ENV, w.deps, LIM), (e) => /#7 state UNKNOWN.*Outcome UNKNOWN for at least one PR; left as found/.test(e.message) && !/verified closed/.test(e.message));
  assert.equal(w.merged, null);
});

test("ambiguous create: re-read after the close fails -> UNKNOWN, never 'closed'", async () => {
  const w = fakeWorld({ createFails: new Error("HTTP 502"), headLookup: [exactPr()], rereadAfterClose: new Error("HTTP 502") });
  await assert.rejects(publish(ENV, w.deps, LIM), (e) => /#7 state UNKNOWN/.test(e.message) && !/verified closed/.test(e.message));
});

test("ambiguous create: re-read shows the PR merged -> reported as MERGED, never 'closed'", async () => {
  const w = fakeWorld({ createFails: new Error("HTTP 502"), headLookup: [exactPr()], rereadAfterClose: { state: "closed", merged: true } });
  await assert.rejects(publish(ENV, w.deps, LIM), (e) => /#7 IS MERGED\. A PR IS MERGED \(verified\); deployment NOT confirmed/.test(e.message)
    && !/verified closed|UNKNOWN|^NOT published/.test(e.message));
});

for (const [label, lookup] of [
  ["a non-array answer", { message: "Server Error" }],
  ["a full page (possibly truncated)", Array.from({ length: 100 }, (_, i) => exactPr({ number: 1000 + i, state: "closed" }))],
  ["an entry for another head ref", [exactPr({ head: { ref: `observatory/${D}-4242-12`, repo: { full_name: REPO } } })]],
  ["an entry from a fork", [exactPr({ head: { ref: `observatory/${D}-4242-1`, repo: { full_name: "evil/SpamCrackers" } } })]],
  ["an entry for another base", [exactPr({ base: { ref: "observatory-canary", repo: { full_name: REPO } } })]],
  ["an entry without repository identity", [{ number: 7, state: "open", head: { ref: `observatory/${D}-4242-1` } }]],
]) {
  test(`ambiguous create: lookup returns ${label} -> UNKNOWN, nothing closed, no 'verified none'`, async () => {
    const w = fakeWorld({ createFails: new Error("HTTP 502"), headLookup: lookup });
    await assert.rejects(publish(ENV, w.deps, LIM), (e) => /state of observatory\/2026-11-09-4242-1 is UNKNOWN .*nothing closed or merged by this step/.test(e.message) && !/verified that no PR exists/.test(e.message));
    assert.equal(w.closed, false); assert.equal(w.merged, null);
    assert.ok(!w.calls.some((c) => /^PATCH /.test(c)));
  });
}

test("ambiguous create: the PR POST errors and no PR exists -> verified none, branch kept", async () => {
  const w = fakeWorld({ createFails: new Error("HTTP 502"), headLookup: [] });
  await assert.rejects(publish(ENV, w.deps, LIM), /verified that no PR exists for observatory\/2026-11-09-4242-1\. Branch kept\./);
  assert.equal(w.merged, null);
});

test("ambiguous create: the PR POST errors and the lookup errors too -> UNKNOWN, no claim", async () => {
  const w = fakeWorld({ createFails: new Error("HTTP 502"), headLookup: new Error("HTTP 503") });
  await assert.rejects(publish(ENV, w.deps, LIM), /whether one exists for observatory\/2026-11-09-4242-1 is UNKNOWN/);
  assert.equal(w.closed, false);
});

test("ambiguous merge: the merge request errors but GitHub shows it merged -> reported as merged, never 'nothing was merged'", async () => {
  const w = fakeWorld({ merge: () => new Error("HTTP 502 Bad Gateway"), mergedDespiteError: true });
  await assert.rejects(publish(ENV, w.deps, LIM), (e) => /PR #7 IS merged as m1; deployment NOT confirmed/.test(e.message) && !/NOT published/.test(e.message));
  assert.equal(w.closed, false, "a merged PR is not 'closed as aborted'");
  assert.ok(!w.comments.some((c) => /not merged|nothing was merged/.test(c)));
});

test("ambiguous merge: the merge request errors and the PR state cannot be read -> UNKNOWN, PR left as is", async () => {
  const w = fakeWorld({ merge: () => new Error("HTTP 502"), readFailsAfterMerge: true });
  await assert.rejects(publish(ENV, w.deps, LIM), /merge state of PR #7 is UNKNOWN .*PR left as is/);
  assert.equal(w.closed, false); assert.deepEqual(w.comments, []);
});

test("retarget: someone changes the PR's base branch -> fail closed before merging", async () => {
  const w = fakeWorld({ mergeable: () => ({ state: "clean", baseRef: "release" }) });
  await assert.rejects(publish(ENV, w.deps, LIM), /PR base was changed to release, not main/);
  assert.equal(w.merged, null);
});

test("serialization: the observatory workflow keeps one concurrency group without cancelling, so attempts never overlap", () => {
  const y = fs.readFileSync(path.join(ROOT, ".github/workflows/observe.yml"), "utf8");
  assert.match(y, /^concurrency:\n  group: observatory\n  cancel-in-progress: false$/m);
  assert.doesNotMatch(y, /^[ \t]+concurrency:/m, "no job-level override of the workflow-level group");
});

test("retry: a publisher branch name always satisfies the policy's branch pattern", () => {
  const { BRANCH_RE } = require("../publication-policy.js");
  for (const [id, at] of [["4242", "1"], ["50362888326", "2"], ["1", "17"]]) {
    const m = BRANCH_RE.exec(`observatory/${D}-${id}-${at}`);
    assert.ok(m); assert.deepEqual([m[1], m[2], m[3]], [D, id, at]);
  }
  assert.equal(BRANCH_RE.exec(`observatory/${D}-4242`), null, "attempt is required");
});

test("run-name: observe.yml renders exactly the destination title the policy accepts", () => {
  const { TITLE_RE } = require("../publication-policy.js");
  const y = fs.readFileSync(path.join(ROOT, ".github/workflows/observe.yml"), "utf8");
  const m = y.match(/^run-name: (.*)$/m);
  assert.ok(m, "observe.yml has a top-level run-name");
  assert.equal(m[1], "observatory publish -> ${{ inputs.base || 'main' }}");
  // the only values the expression can render: the two choice options, or main for a schedule (no input)
  const opts = y.match(/options: \[(.*)\]/)[1].split(",").map((x) => x.trim());
  assert.deepEqual(opts, ["main", "observatory-canary"]);
  for (const b of [...opts, ""]) assert.ok(TITLE_RE.test(`observatory publish -> ${b || "main"}`), b);
  assert.match(y, /base:\n\s+description: .*\n\s+required: true\n\s+default: main\n\s+type: choice/);
});

// =========================================================================
// exact-attempt provenance (GM-20261219-SC-44-DESIGN-014, option A)
// =========================================================================
const { readSingleEntryZip, buildRecord, artifactName } = require("../provenance");
const P7 = { number: 7, headRef: `observatory/${D}-4242-1`, headSha: HS, baseRef: "main" };
const rejectsProv = (over, re) => {
  const r = scenario(over);
  assert.equal(r.ok, false, "must fail closed");
  assert.ok(r.violations.some((x) => re.test(x)), JSON.stringify(r.violations));
};

test("provenance: genuine evidence passes (stored and deflated archives)", () => {
  for (const method of [0, 8]) { const r = scenario({ prov: { method } }); assert.deepEqual(r.violations, []); }
});

test("provenance: the publisher's canonical record is exactly what the policy expects", () => {
  const rec = buildRecord({ repo: REPO, run: "4242", attempt: "1", workflowRef: `${REPO}/.github/workflows/observe.yml@refs/heads/main`, workflowSha: WSHA,
    branch: P7.headRef, base: "main", baseSha: TIP, headSha: HS, date: D });
  assert.equal(rec, provRecord(P7));
  assert.deepEqual(scenario({ prov: { record: rec } }).violations, []);
  assert.equal(artifactName("4242", "1", HS), `observatory-provenance-4242-1-${HS}`);
});

const provRejections = [
  ["evidence not gathered", { prov: null }, /provenance evidence for run 4242 attempt 1 was not gathered/],
  ["author with the right login but another user id", { pr: { authorId: 999 } }, /bot user id 370810148, not 999/],
  ["author id missing", { pr: { authorId: undefined } }, /bot user id 370810148/],
  ["malformed head SHA", { pr: { headSha: "h1" } }, /PR head SHA is missing or malformed/],
  ["run record for another run id", { run: { id: 4243 } }, /run record does not match run 4242/],
  ["run without an exact workflow SHA", { run: { head_sha: "main" } }, /no exact workflow commit SHA/],
  ["run from another repository", { run: { repository: { id: REPO_ID, full_name: "evil/SpamCrackers" } } }, /does not belong to Sohadot\/SpamCrackers/],
  // PR identity / replay
  ["PR list incomplete", { prov: { prsForHead: { complete: false, list: null } } }, /PR list for .* is incomplete/],
  ["duplicate PR from the same head (replay)", { prov: { prs: [P7, { ...P7, number: 8 }].map((x) => ({ number: x.number, head: { ref: x.headRef, repo: { full_name: REPO } }, base: { ref: "main", repo: { full_name: REPO } }, user: { type: "Bot", id: BOT_USER_ID } })) } }, /2 PRs exist for .*exactly one is allowed/],
  ["the head's only PR is another number", { prov: { prs: [{ number: 8, head: { ref: P7.headRef, repo: { full_name: REPO } }, base: { ref: "main", repo: { full_name: REPO } }, user: { type: "Bot", id: BOT_USER_ID } }] } }, /is #8, not #7/],
  ["the head's PR targets another base", { prov: { prs: [{ number: 7, head: { ref: P7.headRef, sha: HS, repo: { full_name: REPO } }, base: { ref: "observatory-canary", repo: { full_name: REPO } }, user: { type: "Bot", id: BOT_USER_ID } }] } }, /does not match this head SHA\/branch\/base exactly/],
  ["the head's PR by another user id", { prov: { prs: [{ number: 7, head: { ref: P7.headRef, sha: HS, repo: { full_name: REPO } }, base: { ref: "main", repo: { full_name: REPO } }, user: { type: "Bot", id: 1 } }] } }, /not authored by bot user 370810148/],
  // inventory and selection
  ["artifact inventory incomplete", { prov: { artifacts: { complete: false, list: null } } }, /artifact inventory of run 4242 is incomplete/],
  ["no artifact", { prov: { artifacts: { complete: true, list: [] } } }, /no provenance artifact for run 4242 attempt 1/],
  ["only another attempt's artifact", { prov: { art: { name: `observatory-provenance-4242-2-${HS}` } } }, /no provenance artifact for run 4242 attempt 1/],
  ["artifact naming another head", { prov: { art: { name: `observatory-provenance-4242-1-${"ee".repeat(20)}` } } }, /does not name head/],
  ["duplicate artifacts for the attempt", { prov: { extraArtifacts: [{ id: 100, name: `observatory-provenance-4242-1-${"ee".repeat(20)}` }] } }, /2 provenance artifacts for run 4242 attempt 1/],
  // metadata
  ["artifact id missing", { prov: { art: { id: null } } }, /artifact id is missing/],
  ["artifact expired", { prov: { art: { expired: true } } }, /expired or its expiry is unknown/],
  ["artifact expiry unknown", { prov: { art: { expired: undefined } } }, /expired or its expiry is unknown/],
  ["artifact of another run", { prov: { art: { workflow_run: { id: 1, head_sha: WSHA, repository_id: REPO_ID } } } }, /does not belong to run 4242/],
  ["artifact made at another workflow commit", { prov: { art: { workflow_run: { id: 4242, head_sha: "ee".repeat(20), repository_id: REPO_ID } } } }, /not made at the run's workflow commit/],
  ["artifact of another repository", { prov: { art: { workflow_run: { id: 4242, head_sha: WSHA, repository_id: 2 } } } }, /belongs to another repository/],
  ["artifact oversized", { prov: { art: { size_in_bytes: 5000 } } }, /size 5000 outside/],
  ["artifact predates the attempt (stale)", { prov: { art: { created_at: "2026-11-09T06:00:00Z" } } }, /predates attempt 1/],
  ["artifact made after the PR opened", { prov: { art: { created_at: "2026-11-09T07:01:00Z" } } }, /made after the PR was opened/],
  ["retention longer than one day", { prov: { art: { expires_at: "2026-11-19T06:59:00Z" } } }, /retention exceeds one day/],
  ["artifact past its expiry", { opts: { now: Date.parse("2026-11-10T07:00:00Z") } }, /has expired/],
  ["timestamps missing", { prov: { art: { created_at: null } } }, /timestamps are missing/],
  ["digest missing", { prov: { art: { digest: undefined } } }, /no sha256 digest/],
  ["digest mismatch", { prov: { art: { digest: "sha256:" + "0".repeat(64) } } }, /does not match the artifact digest/],
  ["PR body does not cite the artifact", { pr: { body: `Run 4242, attempt 1, base main, measured ${D}.` } }, /does not cite provenance artifact 99/],
  ["download failed", { prov: { archive: null } }, /could not be downloaded/],
  ["downloaded size differs from the API", { prov: { art: { size_in_bytes: 23 } } }, /API says 23/],
];
for (const [label, over, re] of provRejections) test(`provenance rejects: ${label}`, () => rejectsProv(over, re));

const rec = (o) => provRecord(P7, o);
const recordRejections = [
  ["another run", { run: "4243" }, /provenance run is "4243"/],
  ["another attempt", { attempt: "2" }, /provenance attempt is "2"/],
  ["another repository", { repo: "evil/SpamCrackers" }, /provenance repo/],
  ["workflow from another branch", { workflowRef: `${REPO}/.github/workflows/observe.yml@refs/heads/feature` }, /provenance workflowRef/],
  ["another workflow file", { workflowRef: `${REPO}/.github/workflows/evil.yml@refs/heads/main` }, /provenance workflowRef/],
  ["another workflow commit", { workflowSha: "ee".repeat(20) }, /provenance workflowSha/],
  ["another branch", { branch: `observatory/${D}-4242-2` }, /provenance branch/],
  ["another destination", { base: "observatory-canary" }, /provenance base/],
  ["another head SHA", { headSha: "ee".repeat(20) }, /provenance headSha/],
  ["another date", { date: "2026-11-02" }, /provenance date/],
  ["another schema", { schema: 2 }, /provenance schema/],
  ["a number where a string is required", { run: 4242 }, /provenance run is 4242/],
  ["an extra field", { extra: "x" }, /fields are .*extra/],
];
for (const [label, o, re] of recordRejections) test(`provenance record rejects: ${label}`, () => rejectsProv({ prov: { record: rec(o) } }, re));
test("provenance record rejects: a missing field", () => {
  const o = JSON.parse(rec()); delete o.date;
  rejectsProv({ prov: { record: JSON.stringify(o) } }, /fields are/);
});
test("provenance record rejects: not JSON, and a JSON array", () => {
  rejectsProv({ prov: { record: "not json" } }, /not a JSON object/);
  rejectsProv({ prov: { record: "[]" } }, /not a JSON object/);
});

const good = () => Buffer.from(rec());
const zipRejections = [
  ["two entries", () => zipOf([{ name: "provenance.json", data: good() }, { name: "x.json", data: "{}" }]), /holds 2 entries/],
  ["path traversal name", () => zipOf([{ name: "../provenance.json", data: good() }]), /entry is "\.\.\/provenance\.json"/],
  ["nested name", () => zipOf([{ name: "a/provenance.json", data: good() }]), /entry is "a\/provenance\.json"/],
  ["encrypted entry", () => zipOf([{ name: "provenance.json", data: good(), flags: 1 }]), /encrypted entry/],
  ["unsupported compression", () => { const z = zipOf([{ name: "provenance.json", data: good() }]); const cd = z.lastIndexOf(Buffer.from([0x50, 0x4b, 1, 2])); z.writeUInt16LE(12, cd + 10); z.writeUInt16LE(12, 8); return z; }, /unsupported compression method 12/],
  ["CRC mismatch", () => zipOf([{ name: "provenance.json", data: good(), crc: 1 }]), /CRC mismatch/],
  ["size header lies", () => zipOf([{ name: "provenance.json", data: good(), usize: 10 }]), /header says 10/],
  ["oversized entry", () => zipOf([{ name: "provenance.json", data: "x".repeat(3000), method: 8 }]), /exceeds 2048 bytes/],
  ["zip bomb style deflate", () => zipOf([{ name: "provenance.json", data: "a".repeat(100000), method: 8, usize: 100 }]), /does not decompress|header says/],
  ["truncated archive", () => zipOf([{ name: "provenance.json", data: good() }]).subarray(0, 60), /no end-of-central-directory|size/],
  ["trailing garbage", () => Buffer.concat([zipOf([{ name: "provenance.json", data: good() }]), Buffer.from("junk")]), /trailing or truncated archive comment|no end-of-central/],
  ["not a zip", () => Buffer.from("x".repeat(100)), /no end-of-central-directory/],
];
for (const [label, mk, re] of zipRejections) {
  test(`provenance archive rejects: ${label}`, () => {
    const z = mk();
    const r = readSingleEntryZip(z);
    assert.equal(r.ok, false); assert.match(r.error, re);
    rejectsProv({ prov: { zip: z } }, /provenance archive rejected|artifact size|could not be downloaded/);
  });
}
test("provenance archive: reading is in memory only (no filesystem access)", () => {
  const orig = { w: fs.writeFileSync, o: fs.openSync, m: fs.mkdirSync };
  fs.writeFileSync = fs.openSync = fs.mkdirSync = () => { throw new Error("filesystem touched"); };
  try { assert.equal(readSingleEntryZip(zipOf([{ name: "provenance.json", data: good(), method: 8 }])).ok, true); }
  finally { fs.writeFileSync = orig.w; fs.openSync = orig.o; fs.mkdirSync = orig.m; }
});

test("provenance: a PR reopened after its run finished fails even with genuine evidence (event ordering)", () => {
  rejectsProv({ run: { status: "completed" } }, /run 4242 is "completed", not in_progress/);
});

// ---- publisher stages ----
test("prepare stage: pushes, writes the canonical record, sets outputs, opens NO PR", async () => {
  const w = fakeWorld();
  const r = await publish({ ...ENV, PUBLISH_STAGE: "prepare", ARTIFACT_ID: "", ARTIFACT_DIGEST: "" }, w.deps, LIM);
  assert.deepEqual(r, { published: false, prepared: true, branch: `observatory/${D}-4242-1`, head: "h1", baseSha: TIP, artifactName: "observatory-provenance-4242-1-h1" });
  assert.equal(w.files["/prov/provenance.json"], buildRecord({ repo: REPO, run: "4242", attempt: "1", workflowRef: ENV.GITHUB_WORKFLOW_REF, workflowSha: WSHA,
    branch: `observatory/${D}-4242-1`, base: "main", baseSha: TIP, headSha: "h1", date: D }));
  assert.deepEqual(w.outputs, { ready: "true", "artifact-name": "observatory-provenance-4242-1-h1", head: "h1", "base-sha": TIP, branch: `observatory/${D}-4242-1`, "provenance-file": "/prov/provenance.json" });
  assert.ok(!w.calls.some((c) => /^POST pulls$/.test(c)), "no PR before the upload");
  assert.equal(w.pushed, `observatory/${D}-4242-1`);
});

test("prepare then open (separate invocations, as in the workflow): PR cites the uploaded artifact", async () => {
  const w = fakeWorld();
  await publish({ ...ENV, PUBLISH_STAGE: "prepare" }, w.deps, LIM);
  const pushes = w.gitCalls.filter((c) => c.startsWith("push")).length, afterPrepare = w.gitCalls.length;
  const r = await publish({ ...ENV, PUBLISH_STAGE: "open", PREPARED_HEAD: "h1", PREPARED_BASE_SHA: TIP, PREPARED_BRANCH: `observatory/${D}-4242-1` }, w.deps, LIM);
  assert.equal(r.published, true);
  assert.match(w.pr.body, /Run 4242, attempt 1, base main, measured 2026-11-09\.\n\nProvenance artifact 99\./);
  assert.equal(w.gitCalls.filter((c) => c.startsWith("push")).length, pushes, "open never pushes");
  assert.ok(!w.gitCalls.slice(afterPrepare).some((c) => /^(commit|checkout|fetch|push|add)/.test(c)), "open never commits, checks out, fetches or pushes");
});

test("no change: prepare reports ready=false so upload and open are skipped", async () => {
  const w = fakeWorld({ noChange: true });
  const r = await publish({ ...ENV, PUBLISH_STAGE: "prepare" }, w.deps, LIM);
  assert.equal(r.reason, "no-change"); assert.equal(w.outputs.ready, "false");
});

const prepareRefusals = [
  ["a workflow ref on another branch", { GITHUB_WORKFLOW_REF: `${REPO}/.github/workflows/observe.yml@refs/heads/feature` }, /not running .*@refs\/heads\/main at an exact commit/],
  ["another workflow file", { GITHUB_WORKFLOW_REF: `${REPO}/.github/workflows/other.yml@refs/heads/main` }, /not running/],
  ["a malformed workflow SHA", { GITHUB_WORKFLOW_SHA: "main" }, /not running/],
  ["no provenance directory", { PROVENANCE_DIR: "" }, /PROVENANCE_DIR is not set/],
  ["an unknown stage", { PUBLISH_STAGE: "merge" }, /unknown PUBLISH_STAGE/],
];
for (const [label, e, re] of prepareRefusals) {
  test(`prepare refuses ${label}: nothing written`, async () => {
    const w = fakeWorld();
    await assert.rejects(publish({ ...ENV, PUBLISH_STAGE: e.PUBLISH_STAGE || "prepare", ...e }, w.deps, LIM), re);
    noWrites(w); assert.deepEqual(w.files, {});
  });
}

const openRefusals = [
  ["no artifact id (upload not confirmed)", { ARTIFACT_ID: "" }, /provenance artifact upload not confirmed .*no PR opened/],
  ["a malformed artifact id", { ARTIFACT_ID: "99; rm" }, /upload not confirmed/],
  ["no artifact digest", { ARTIFACT_DIGEST: "" }, /upload not confirmed/],
  ["a prepared head that is not the prepared branch head", { PREPARED_HEAD: "h9" }, /prepared head "h9" is not the prepared branch head "h1"/],
];
for (const [label, e, re] of openRefusals) {
  test(`open refuses ${label}: no PR`, async () => {
    const w = fakeWorld();
    await publish({ ...ENV, PUBLISH_STAGE: "prepare" }, w.deps, LIM);
    await assert.rejects(publish({ ...ENV, PUBLISH_STAGE: "open", PREPARED_HEAD: "h1", PREPARED_BASE_SHA: TIP, PREPARED_BRANCH: `observatory/${D}-4242-1`, ...e }, w.deps, LIM), re);
    assert.ok(!w.calls.some((c) => /^POST pulls$/.test(c)));
  });
}
test("open refuses a missing or altered provenance record: no PR", async () => {
  for (const mut of [(f) => { delete f["/prov/provenance.json"]; }, (f) => { f["/prov/provenance.json"] = f["/prov/provenance.json"].replace("4242", "4243"); }]) {
    const w = fakeWorld();
    await publish({ ...ENV, PUBLISH_STAGE: "prepare" }, w.deps, LIM);
    mut(w.files);
    await assert.rejects(publish({ ...ENV, PUBLISH_STAGE: "open", PREPARED_HEAD: "h1", PREPARED_BASE_SHA: TIP, PREPARED_BRANCH: `observatory/${D}-4242-1` }, w.deps, LIM), /provenance record .* missing or differs/);
    assert.ok(!w.calls.some((c) => /^POST pulls$/.test(c)));
  }
});
test("open refuses when the pushed branch no longer points at the recorded head: no PR", async () => {
  for (const o of [{ remoteSha: "other" }, { remoteRefs: [] }, { remoteRefs: { message: "x" } }]) {
    const w = fakeWorld(o);
    await assert.rejects(publish(ENV, w.deps, LIM), /is not exactly at the recorded head h1; no PR opened/);
    assert.ok(!w.calls.some((c) => /^POST pulls$/.test(c)));
  }
});
test("open reconciles again right before the PR: a PR that appeared meanwhile stops it", async () => {
  const w = fakeWorld({ inventory: (n) => n < 3 ? [[]] : [[pull(8, `observatory/${D}-4242-1`, { state: "open" })]] });
  await assert.rejects(publish(ENV, w.deps, LIM), /PR #8 .* is open \(before opening a PR\); left untouched/);
  assert.ok(!w.calls.some((c) => /^(POST pulls|PATCH)/.test(c)));
});
test("open never overwrites an existing provenance file on disk (CLI writes with flag wx)", () => {
  assert.match(rd("scripts/publish-measurement.js"), /writeFileSync\(p, data, \{ flag: "wx" \}\)/);
});
test("publisher CLI refuses to run without an explicit stage", () => {
  const r = spawnSync(process.execPath, [path.join(ROOT, "scripts/publish-measurement.js")], { encoding: "utf8", env: { PATH: process.env.PATH } });
  assert.equal(r.status, 1); assert.match(r.stderr, /PUBLISH_STAGE must be prepare or open/);
});

// ---- ambiguous create: authenticate the candidate before closing (DOT-15) ----
for (const [label, cand] of [
  ["at another head SHA", exactPr({ head: { ref: `observatory/${D}-4242-1`, sha: "other", repo: { full_name: REPO } } })],
  ["by another user id", exactPr({ user: { login: BOT, type: "Bot", id: 1 } })],
  ["by a non-Bot account", exactPr({ user: { login: BOT, type: "User", id: BOT_USER_ID } })],
  ["without an author", exactPr({ user: undefined })],
]) {
  test(`ambiguous create: candidate ${label} -> UNKNOWN, never closed`, async () => {
    const w = fakeWorld({ createFails: new Error("HTTP 502"), headLookup: [cand] });
    await assert.rejects(publish(ENV, w.deps, LIM), /state of observatory\/2026-11-09-4242-1 is UNKNOWN .*not at head h1 or not authored by/);
    assert.ok(!w.calls.some((c) => /^PATCH /.test(c))); assert.equal(w.closed, false);
  });
}

// ---- workflow wiring ----
test("workflow: upload step is pinned, one-day, never overwrites, and gates the PR step", () => {
  const y = wf("observe.yml");
  const up = stepBlock(y, "Upload the run-scoped provenance artifact").join("\n");
  assert.match(up, /uses: actions\/upload-artifact@[0-9a-f]{40}\n/);
  for (const re of [/retention-days: 1$/m, /overwrite: false$/m, /if-no-files-found: error$/m, /name: \$\{\{ steps\.prepare\.outputs\.artifact-name \}\}$/m,
    /path: \$\{\{ steps\.prepare\.outputs\.provenance-file \}\}$/m, /id: provenance$/m]) assert.match(up, re);
  const open = stepBlock(y, "Open, gate and merge the publication PR").join("\n");
  for (const re of [/PUBLISH_STAGE: open$/m, /ARTIFACT_ID: \$\{\{ steps\.provenance\.outputs\.artifact-id \}\}$/m,
    /ARTIFACT_DIGEST: \$\{\{ steps\.provenance\.outputs\.artifact-digest \}\}$/m, /PREPARED_HEAD: \$\{\{ steps\.prepare\.outputs\.head \}\}$/m]) assert.match(open, re);
  assert.match(stepBlock(y, "Prepare the publication branch and its provenance record").join("\n"), /PUBLISH_STAGE: prepare$/m);
  const order = ["Prepare the publication branch and its provenance record", "Upload the run-scoped provenance artifact", "Open, gate and merge the publication PR"].map((n) => y.indexOf(`- name: ${n}`));
  assert.ok(order[0] < order[1] && order[1] < order[2], "prepare, then upload, then open");
  assert.doesNotMatch(y, /id-token|actions: write/, "no new permissions");
});

// ---- policy CLI end to end with provenance ----
test("policy CLI: missing provenance artifact -> failure status", () => {
  const fx = genuineFixture(plus()); fx.artifacts = { total_count: 0, artifacts: [] };
  const r = runPolicyCli(fx);
  assert.equal(r.status, 1); assert.equal(field(statusPost(r.calls), "state"), "failure");
  assert.match(r.out, /no provenance artifact for run 4242 attempt 1/);
});
test("policy CLI: artifact inventory count disagrees with total_count -> failure (incomplete)", () => {
  const fx = genuineFixture(plus()); fx.artifacts.total_count = 5;
  const r = runPolicyCli(fx);
  assert.equal(r.status, 1); assert.match(r.out, /artifact inventory of run 4242 is incomplete/);
});
test("policy CLI: an oversized download is refused, never buffered whole", () => {
  const fx = genuineFixture(plus()); fx.zip = Buffer.alloc(50000, 1).toString("base64");
  const r = runPolicyCli(fx);
  assert.equal(r.status, 1); assert.match(r.out, /could not be downloaded/);
});
test("policy CLI: a duplicate PR from the same head -> failure", () => {
  const fx = genuineFixture(plus()); fx.prs = [...fx.prs, { ...fx.prs[0], number: 8 }];
  const r = runPolicyCli(fx);
  assert.equal(r.status, 1); assert.match(r.out, /2 PRs exist/);
});

// =========================================================================
// 9. GM-20261219-SC-44-CLOSURE-016 (DOT-16): pinned target tip, bound
//    decision, exact run state
// =========================================================================
const { execFileSync } = require("child_process");
const { buildRecord: buildRec } = require("../provenance");
const G = (cwd, ...a) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "init.defaultBranch=main", ...a], { cwd, encoding: "utf8" }).trim();
const put = (dir, rel, body) => { fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true }); fs.writeFileSync(path.join(dir, rel), body); };
const MD = "2026-12-25";
// A real repository with the live shape (DOT-16): main and observatory-canary
// diverged from one common commit; main carries legacy measurements the
// canary lacks, the canary carries a publication (#59) main lacks.
function divergedRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "pin-")), seed = path.join(root, "seed"), origin = path.join(root, "origin.git"), work = path.join(root, "work");
  fs.mkdirSync(seed); G(seed, "init", "-q");
  put(seed, "observatory/latest.json", JSON.stringify({ measuredDate: "2026-12-15" }) + "\n");
  put(seed, "observatory/history/2026-12-15.json", "{}\n"); put(seed, "catalog.json", rd("catalog.json")); put(seed, "scripts/x.js", "1\n");
  G(seed, "add", "-A"); G(seed, "commit", "-qm", "common");
  const common = G(seed, "rev-parse", "HEAD");
  G(seed, "checkout", "-qb", "observatory-canary");
  put(seed, "observatory/latest.json", JSON.stringify({ measuredDate: "2026-12-18", canary: true }) + "\n");
  put(seed, "observatory/history/2026-12-18.json", "{\"canary\":1}\n"); G(seed, "add", "-A"); G(seed, "commit", "-qm", "#59 canary publication");
  const canary = G(seed, "rev-parse", "HEAD");
  G(seed, "checkout", "-q", "main");
  put(seed, "observatory/latest.json", JSON.stringify({ measuredDate: "2026-12-18" }) + "\n");
  put(seed, "observatory/history/2026-12-18.json", "{\"main\":1}\n"); G(seed, "add", "-A"); G(seed, "commit", "-qm", "legacy measurement 1");
  put(seed, "scripts/x.js", "2\n"); G(seed, "add", "-A"); G(seed, "commit", "-qm", "legacy 2 / code");
  const main = G(seed, "rev-parse", "HEAD");
  G(root, "clone", "-q", "--bare", seed, origin);
  G(origin, "config", "uploadpack.allowReachableSHA1InWant", "true");
  // the workflow's checkout: main, shallow, as actions/checkout does
  G(root, "clone", "-q", "--depth=1", "--branch", "main", `file://${origin}`, work);
  return { root, origin, work, common, canary, main };
}
function measureInto(work) {
  put(work, "observatory/latest.json", JSON.stringify({ measuredDate: MD }) + "\n");
  put(work, `observatory/history/${MD}.json`, JSON.stringify({ measuredDate: MD }) + "\n");
  put(work, `observatory/evidence/${MD}.json`, JSON.stringify({ measuredDate: MD }) + "\n");
  const c = JSON.parse(rd("catalog.json")); c.generated = MD; c.datasets.find((d) => d.id === "observatory").version = MD;
  put(work, "catalog.json", JSON.stringify(c, null, 2) + "\n");
}
function realGitDeps(r, base, extra = {}) {
  const files = {}, outputs = {}, calls = [];
  const tipOf = (b) => G(r.origin, "rev-parse", `refs/heads/${b}`);
  const deps = {
    git: (args) => execFileSync("git", args, { cwd: r.work, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }),
    gh: (args) => {
      const p = args.find((x) => x.startsWith("repos/")) || "";
      calls.push(p);
      if (/\/pulls\?state=all/.test(p)) return "[]";
      let m;
      if ((m = p.match(/\/git\/matching-refs\/heads\/(.+)$/))) { try { return JSON.stringify([{ ref: `refs/heads/${m[1]}`, object: { sha: tipOf(m[1]) } }]); } catch { return "[]"; } }
      if ((m = p.match(/\/git\/ref\/heads\/(.+)$/))) return JSON.stringify({ ref: `refs/heads/${m[1]}`, object: { sha: (extra.tip || tipOf)(m[1]) } });
      throw new Error("unexpected gh call " + p);
    },
    readFile: (p) => { if (p in files) return files[p]; return fs.readFileSync(path.join(r.work, p), "utf8"); },
    writeFile: (p, d) => { files[p] = d; }, writeTracked: (p, d) => { assert.equal(p, "catalog.json"); fs.writeFileSync(path.join(r.work, p), d); }, setOutput: (k, v) => { outputs[k] = v; }, log: () => {}, sleep: async () => {}, now: () => 0, fetchBytes: async () => Buffer.alloc(0),
  };
  return { deps, files, outputs, calls, env: { ...ENV, PUBLISH_STAGE: "prepare", PUBLISH_BASE: base, ARTIFACT_ID: "", ARTIFACT_DIGEST: "", GITHUB_WORKFLOW_SHA: r.main } };
}

test("pinned tip (real git, live divergent shape): canary publication is built on the canary tip, contains it, adds only the measurement", async () => {
  const r = divergedRepo();
  try {
    measureInto(r.work);
    const x = realGitDeps(r, "observatory-canary");
    const res = await publish({ ...x.env, GITHUB_RUN_ATTEMPT: "1" }, x.deps, LIM);
    const branch = `observatory/${MD}-4242-1`;
    assert.equal(res.prepared, true); assert.equal(res.baseSha, r.canary);
    const head = G(r.origin, "rev-parse", `refs/heads/${branch}`);
    assert.equal(head, res.head);
    // a single commit directly on the pinned canary tip: ahead 1, behind 0
    assert.equal(G(r.origin, "rev-list", "--parents", "-n", "1", head), `${head} ${r.canary}`);
    assert.equal(G(r.origin, "rev-list", "--left-right", "--count", `observatory-canary...${head}`), "0\t1");
    // it changes exactly the measured files relative to the canary
    assert.equal(G(r.origin, "diff", "--name-status", "--no-renames", r.canary, head), ["M\tcatalog.json", `A\tobservatory/evidence/${MD}.json`, `A\tobservatory/history/${MD}.json`, "M\tobservatory/latest.json"].join("\n"));
    // trusted code from main is not carried into the canary, and #59 is preserved
    assert.equal(G(r.origin, "show", `${head}:scripts/x.js`), "1");
    assert.equal(G(r.origin, "show", `${head}:observatory/history/2026-12-18.json`), "{\"canary\":1}");
    // no other ref moved: main and canary are exactly as they were
    assert.equal(G(r.origin, "rev-parse", "refs/heads/main"), r.main);
    assert.equal(G(r.origin, "rev-parse", "refs/heads/observatory-canary"), r.canary);
    // the attested record names the pinned tip
    const rec = JSON.parse(x.files[path.join("/prov", "provenance.json")]);
    assert.equal(rec.baseSha, r.canary); assert.equal(rec.headSha, head); assert.equal(rec.base, "observatory-canary");
    assert.equal(x.outputs["base-sha"], r.canary);
    // trusted code isolation: after prepare the checkout is back on the workflow
    // revision (main), so the open step runs main's scripts, not the canary's
    assert.equal(G(r.work, "rev-parse", "HEAD"), r.main);
    assert.equal(fs.readFileSync(path.join(r.work, "scripts/x.js"), "utf8"), "2\n");
    assert.equal(G(r.work, "status", "--porcelain"), "");
    // ...and the open stage finds the prepared head by its branch, from that trusted checkout
    assert.equal(G(r.work, "rev-parse", "--verify", `refs/heads/${branch}`), head);

    // the trusted policy accepts this exact graph (files and parents from real git)
    const files = G(r.origin, "diff", "--name-status", "--no-renames", r.canary, head).split("\n").map((l) => { const [st, f] = l.split("\t"); return { filename: f, status: st === "A" ? "added" : "modified" }; });
    const at = (ref) => (p) => { try { return G(r.origin, "show", `${ref}:${p}`) + "\n"; } catch { return null; } };
    const pr = { number: 7, headRef: branch, headSha: head, headParents: [r.canary], headRepo: REPO, baseRepo: REPO, baseRef: "observatory-canary",
      authorLogin: "spamcrackers-observatory[bot]", authorType: "Bot", authorId: BOT_USER_ID, createdAt: "2026-12-25T07:00:00Z",
      body: `Run 4242, attempt 1, base observatory-canary, measured ${MD}.\n\nProvenance artifact 99.` };
    const arch = zipOf([{ name: "provenance.json", data: x.files[path.join("/prov", "provenance.json")] }]);
    const prov = genuineProv(pr, { archive: arch, art: { created_at: "2026-12-25T06:59:00Z", expires_at: "2026-12-26T06:59:00Z", workflow_run: { id: 4242, head_sha: r.main, repository_id: REPO_ID } } });
    const run = { id: 4242, head_sha: r.main, repository: { id: REPO_ID, full_name: REPO }, path: ".github/workflows/observe.yml", event: "workflow_dispatch", status: "in_progress",
      conclusion: null, head_branch: "main", run_attempt: 1, run_started_at: "2026-12-25T06:17:00Z", display_title: "observatory publish -> observatory-canary" };
    const v = evaluate(pr, files, { base: at(r.canary), head: at(head) }, run, { botLogin: "spamcrackers-observatory[bot]", defaultBranch: "main", repo: REPO,
      now: Date.parse("2026-12-25T08:00:00Z"), provenance: prov, enumeration: { complete: true, expected: files.length } });
    assert.deepEqual(v.violations, []);
    assert.equal(v.decision, `approved #7 -> observatory-canary artifact 99 sha256:${sha256hex(arch)}`);
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

test("pinned tip (real git): production publication sits on the current main tip even if main moved after the checkout", async () => {
  const r = divergedRepo();
  try {
    // main moves after the job checked it out
    const seed2 = path.join(r.root, "mover"); G(r.root, "clone", "-q", `file://${r.origin}`, seed2);
    put(seed2, "README.md", "moved\n"); G(seed2, "add", "-A"); G(seed2, "commit", "-qm", "main moved"); G(seed2, "push", "-q", "origin", "main");
    const moved = G(r.origin, "rev-parse", "refs/heads/main");
    measureInto(r.work);
    const x = realGitDeps(r, "main");
    const res = await publish(x.env, x.deps, LIM);
    assert.equal(res.baseSha, moved);
    assert.equal(G(r.origin, "rev-list", "--left-right", "--count", `main...${res.head}`), "0\t1");
    assert.equal(G(r.origin, "show", `${res.head}:README.md`), "moved");
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

test("pinned tip (real git): a measurement that would delete a file is refused before anything is pushed", async () => {
  const r = divergedRepo();
  try {
    measureInto(r.work); fs.rmSync(path.join(r.work, "observatory/history/2026-12-15.json"));
    const x = realGitDeps(r, "observatory-canary");
    await assert.rejects(publish(x.env, x.deps, LIM), /must only add or modify .*\(D observatory\/history\/2026-12-15\.json\)/);
    assert.equal(G(r.origin, "for-each-ref", "--format=%(refname)", "refs/heads/observatory/"), "");
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

test("pinned tip (real git): the pin is read once; a target that moves after the pin is not followed (head stays on the pinned tip)", async () => {
  const r = divergedRepo();
  try {
    measureInto(r.work);
    let reads = 0;
    const x = realGitDeps(r, "observatory-canary", { tip: () => { reads++; return r.canary; } });
    const res = await publish(x.env, x.deps, LIM);
    assert.equal(reads, 1, "tip pinned exactly once");
    assert.equal(res.baseSha, r.canary);
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

test("pinned tip: target moved after the pin -> PR behind -> closed verified unmerged, never updated, nothing merged (canary)", async () => {
  const w = fakeWorld({ mergeable: () => "behind" });
  const env = { ...ENV, PUBLISH_BASE: "observatory-canary" };
  await assert.rejects(publish(env, w.deps, LIM), /observatory-canary moved after the provenance was recorded .*not updating the branch/);
  assert.equal(w.merged, null); assert.equal(w.closed, true);
  assert.ok(!w.calls.some((c) => /update-branch/.test(c)));
  assert.equal(w.branchBase, TIP, "built on the pinned tip");
});

const pinRefusals = [
  ["the target tip cannot be read", { tip: new Error("HTTP 502") }, /tip of main could not be pinned/],
  ["the target tip is not an exact SHA", { tip: "main" }, /tip of main could not be pinned/],
  ["the tip answer names another ref", { tip: { ref: "refs/heads/other", object: { sha: TIP } } }, /tip of main could not be pinned/],
  ["a staged deletion", { staged: "M\tobservatory/latest.json\nD\tobservatory/history/2026-11-02.json\n" }, /must only add or modify/],
  ["a staged rename-like entry", { staged: "R100\ta\tb\n" }, /must only add or modify/],
  ["the pinned tip cannot be fetched", { gitHook: (a) => a[0] === "fetch" ? new Error("fatal: couldn't find remote ref") : undefined }, /could not fetch the pinned main tip/],
  ["a commit whose parent is not the pinned tip", { gitHook: (a) => a[0] === "rev-list" ? `h1 ${"aa".repeat(20)}\n` : undefined }, /is not a single commit on the pinned main tip/],
  ["a merge commit (two parents)", { gitHook: (a) => a[0] === "rev-list" ? `h1 ${TIP} ${"aa".repeat(20)}\n` : undefined }, /is not a single commit on the pinned main tip/],
  ["extra changes relative to the tip", { gitHook: (a) => a[0] === "diff" && !a.includes("--cached") ? "M\tobservatory/latest.json\nM\tscripts/verify.js\n" : undefined }, /would change .*scripts\/verify\.js.*not exactly the measured files/],
];
for (const [label, o, re] of pinRefusals) {
  test(`pinned tip: ${label} -> NOT published, nothing pushed, no record`, async () => {
    const w = fakeWorld(o);
    await assert.rejects(publish({ ...ENV, PUBLISH_STAGE: "prepare" }, w.deps, LIM), re);
    assert.ok(!w.gitCalls.some((c) => c.startsWith("push")), "nothing pushed");
    assert.deepEqual(w.files, {}); assert.ok(!w.calls.some((c) => /^(POST|PUT|PATCH)/.test(c)));
  });
}

for (const [label, e] of [["no prepared tip", { PREPARED_BASE_SHA: "" }], ["another prepared tip", { PREPARED_BASE_SHA: "aa".repeat(20) }]]) {
  test(`open refuses ${label}: no PR`, async () => {
    const w = fakeWorld();
    await publish({ ...ENV, PUBLISH_STAGE: "prepare" }, w.deps, LIM);
    await assert.rejects(publish({ ...ENV, PUBLISH_STAGE: "open", PREPARED_HEAD: "h1", PREPARED_BRANCH: `observatory/${D}-4242-1`, ...e }, w.deps, LIM), /is not a single commit on the prepared main tip/);
    assert.ok(!w.calls.some((c) => /^POST pulls$/.test(c)));
  });
}
test("workflow: the open step receives the prepared target tip", () => {
  assert.match(stepBlock(wf("observe.yml"), "Open, gate and merge the publication PR").join("\n"), /PREPARED_BASE_SHA: \$\{\{ steps\.prepare\.outputs\.base-sha \}\}$/m);
});

// ---- the publisher consumes only a decision bound to its PR, destination and artifact ----
const DIG = "ef".repeat(32);
const ok = (over = {}) => decisionFor({ number: 7, base: "main", artifactId: "99", digest: DIG, ...over });
const wrongDecisions = [
  ["a decision for another PR number (same head)", ok({ number: 8 })],
  ["a decision for another destination", ok({ base: "observatory-canary" })],
  ["a decision for another artifact id", ok({ artifactId: "98" })],
  ["a decision for another artifact digest", ok({ digest: "00".repeat(32) })],
  ["a stale generic approval", `Automated publication ${D}: only approved measurement artifacts.`],
  ["an empty description", ""],
];
for (const [label, decision] of wrongDecisions) {
  test(`decision: success with ${label} -> NOT merged, closed`, async () => {
    const w = fakeWorld({ checks: () => ({ verify: [["completed", "success"]], policy: "success", decision }) });
    await assert.rejects(publish(ENV, w.deps, LIM), /publication-policy success on h1 does not approve PR #7 -> main with artifact 99/);
    noMerge(w);
  });
}
test("decision: the exact bound decision is accepted (and the digest may be reported with or without the sha256: prefix)", async () => {
  for (const d of [DIG, `sha256:${DIG}`]) {
    const w = fakeWorld();
    const r = await publish({ ...ENV, ARTIFACT_DIGEST: d }, w.deps, LIM);
    assert.equal(r.published, true);
  }
});
test("decision: two newest policy statuses at the same time that disagree -> ambiguous, NOT merged", async () => {
  const st = (state, description) => ({ context: "publication-policy", state, description, created_at: "2026-11-09T07:05:00Z", creator: { login: "github-actions[bot]" } });
  const w = fakeWorld({ checks: () => ({ verify: [["completed", "success"]], statuses: [st("success", ok()), st("success", ok({ number: 8 }))] }) });
  await assert.rejects(publish(ENV, w.deps, LIM), /newest publication-policy decision on h1 is ambiguous/);
  noMerge(w);
});
test("decision: newest policy status without a timestamp -> ambiguous, NOT merged", async () => {
  const w = fakeWorld({ checks: () => ({ verify: [["completed", "success"]], statuses: [{ context: "publication-policy", state: "success", description: ok(), creator: { login: "github-actions[bot]" } }] }) });
  await assert.rejects(publish(ENV, w.deps, LIM), /ambiguous/);
  noMerge(w);
});
test("decision: an older bound success does not count when a newer status names another PR", async () => {
  const w = fakeWorld({ checks: () => ({ verify: [["completed", "success"]], statuses: [
    { context: "publication-policy", state: "success", description: ok({ number: 8 }), created_at: "2026-11-09T07:06:00Z", creator: { login: "github-actions[bot]" } },
    { context: "publication-policy", state: "success", description: ok(), created_at: "2026-11-09T07:05:00Z", creator: { login: "github-actions[bot]" } }] }) });
  await assert.rejects(publish(ENV, w.deps, LIM), /does not approve PR #7/);
  noMerge(w);
});
for (const [label, prMeta] of [
  ["its body no longer cites the artifact", { body: "edited" }],
  ["its author is no longer the App's bot user", { user: { login: "spamcrackers-observatory[bot]", type: "Bot", id: 1 } }],
  ["its head branch differs", { headRef: "observatory/other" }],
  ["another PR number answers", { number: 8 }],
]) {
  test(`current PR metadata: ${label} -> NOT merged, closed`, async () => {
    const w = fakeWorld({ prMeta });
    await assert.rejects(publish(ENV, w.deps, LIM), /no longer matches this publication/);
    noMerge(w);
  });
}
test("decision text: bounded to GitHub's 140-character status description; malformed parts give no decision", () => {
  const long = decisionFor({ number: 9999999, base: "observatory-canary", artifactId: "999999999999", digest: DIG });
  assert.ok(long && long.length <= 140, String(long && long.length));
  assert.equal(decisionFor({ number: 7, base: "x".repeat(80), artifactId: "99", digest: DIG }), null);
  for (const bad of [{ number: 0 }, { number: "7" }, { base: "" }, { base: "main; x" }, { artifactId: "0" }, { artifactId: "9x" }, { digest: "abc" }])
    assert.equal(decisionFor({ number: 7, base: "main", artifactId: "99", digest: DIG, ...bad }), null, JSON.stringify(bad));
});

// ---- policy: exact head, parents and run state ----
const policyBinding = [
  ["the head branch's only PR is listed at another head SHA", { prov: { prs: [{ number: 7, head: { ref: `observatory/${D}-4242-1`, sha: "00".repeat(20), repo: { full_name: REPO } },
    base: { ref: "main", repo: { full_name: REPO } }, user: { type: "Bot", id: BOT_USER_ID } }] } }, /does not match this head SHA\/branch\/base exactly/],
  ["the head commit's parents are unreadable", { pr: { headParents: null } }, /does not have exactly one known parent \(unreadable\)/],
  ["the head commit is a merge (two parents)", { pr: { headParents: [TIP, "aa".repeat(20)] } }, /exactly one known parent \(2\)/],
  ["the head was built on another commit than the attested tip", { pr: { headParents: ["aa".repeat(20)] } }, /provenance baseSha is "bebe.*expected "aaaa/],
  ["the record names a malformed tip", { prov: { recordOver: { baseSha: "main" } }, pr: { headParents: ["main"] } }, /one known parent|baseSha is not an exact commit SHA/],
  ["the cited run is queued", { run: { status: "queued" } }, /run 4242 is "queued", not in_progress/],
  ["the cited run is waiting", { run: { status: "waiting" } }, /run 4242 is "waiting", not in_progress/],
  ["the cited run state is missing", { run: { status: undefined } }, /not in_progress/],
  ["the cited run is in_progress yet already concluded", { run: { status: "in_progress", conclusion: "success" } }, /inconsistent state/],
];
for (const [label, over, re] of policyBinding) test(`policy binding: ${label} -> rejected, no decision`, () => {
  const r = scenario(over);
  assert.equal(r.ok, false); assert.equal(r.decision, undefined);
  assert.ok(r.violations.some((x) => re.test(x)), JSON.stringify(r.violations));
});
test("policy binding: the decision names the PR's own number, destination, artifact id and digest", () => {
  const can = scenario({ run: { event: "workflow_dispatch", display_title: "observatory publish -> observatory-canary" },
    pr: { number: 12, baseRef: "observatory-canary", body: `Run 4242, attempt 1, base observatory-canary, measured ${D}.\n\nProvenance artifact 99.` },
    prov: { prs: [{ number: 12, head: { ref: `observatory/${D}-4242-1`, sha: HS, repo: { full_name: REPO } }, base: { ref: "observatory-canary", repo: { full_name: REPO } },
      user: { type: "Bot", id: BOT_USER_ID } }] } });
  assert.deepEqual(can.violations, []);
  assert.match(can.decision, /^approved #12 -> observatory-canary artifact 99 sha256:[0-9a-f]{64}$/);
});
test("policy CLI: success status carries exactly the bound decision; the head commit is read for its parents", () => {
  const fx = genuineFixture(plus());
  const r = runPolicyCli(fx);
  assert.equal(r.status, 0, r.out);
  const digest = fx.artifacts.artifacts[0].digest;
  assert.equal(field(statusPost(r.calls), "description"), `approved #7 -> main artifact 99 ${digest}`);
  assert.ok(r.calls.some((c) => c.includes(`repos/${REPO}/commits/${HS}`)));
});
test("policy CLI: a head commit with two parents (not built on the pinned tip) -> failure", () => {
  const fx = genuineFixture(plus()); fx.commit = { sha: HS, parents: [{ sha: TIP }, { sha: "aa".repeat(20) }] };
  const r = runPolicyCli(fx);
  assert.equal(r.status, 1); assert.equal(field(statusPost(r.calls), "state"), "failure");
  assert.match(r.out, /exactly one known parent \(2\)/);
});
test("policy CLI: a commit answer for another SHA is not trusted -> failure", () => {
  const fx = genuineFixture(plus()); fx.commit = { sha: "00".repeat(20), parents: [{ sha: TIP }] };
  const r = runPolicyCli(fx);
  assert.equal(r.status, 1); assert.match(r.out, /parent \(unreadable\)/);
});

test("trusted code: prepare refuses a checkout that is not the workflow revision; nothing written", async () => {
  const w = fakeWorld({ startHead: "aa".repeat(20) });
  await assert.rejects(publish({ ...ENV, PUBLISH_STAGE: "prepare" }, w.deps, LIM), /checkout is at a{40}, not the workflow revision/);
  noWrites(w); assert.deepEqual(w.files, {});
});
test("trusted code: prepare returns the checkout to the workflow revision after pushing, before writing the record", async () => {
  const w = fakeWorld();
  await publish({ ...ENV, PUBLISH_STAGE: "prepare" }, w.deps, LIM);
  assert.equal(w.HEAD, WSHA);
  const i = w.gitCalls.findIndex((c) => c.startsWith("push")), j = w.gitCalls.indexOf(`checkout -q --detach ${WSHA}`);
  assert.ok(i >= 0 && j > i, w.gitCalls.join(" | "));
});
test("trusted code: if the checkout cannot return to the workflow revision, no record and no PR", async () => {
  const w = fakeWorld({ detachTo: "aa".repeat(20) });
  await assert.rejects(publish({ ...ENV, PUBLISH_STAGE: "prepare" }, w.deps, LIM), /could not return the checkout to the workflow revision/);
  assert.deepEqual(w.files, {}); assert.ok(!w.calls.some((c) => /^POST pulls$/.test(c)));
});
test("trusted code: open refuses to run from anything but the workflow revision (e.g. a checkout left on the target tip)", async () => {
  const w = fakeWorld();
  await publish({ ...ENV, PUBLISH_STAGE: "prepare" }, w.deps, LIM);
  w.HEAD = TIP;
  await assert.rejects(publish({ ...ENV, PUBLISH_STAGE: "open", PREPARED_HEAD: "h1", PREPARED_BASE_SHA: TIP, PREPARED_BRANCH: `observatory/${D}-4242-1` }, w.deps, LIM), /refusing to open a PR from untrusted code/);
  assert.ok(!w.calls.some((c) => /^POST pulls$/.test(c)));
});

// ---- HANDOFF-019 (DOT-19): open takes the prepared branch from the handoff, never the restored snapshot ----
function sequentialGh(r, base, rec) {
  const st = { pr: null, merged: null, calls: [] };
  const tipOf = (b) => G(r.origin, "rev-parse", `refs/heads/${b}`);
  st.gh = (args) => {
    const a = args.filter((x) => !/^-[XfH]$/.test(x));
    const method = args.includes("-X") ? args[args.indexOf("-X") + 1] : "GET";
    const p = a.find((x) => x.startsWith("repos/")) || "";
    const f = Object.fromEntries(args.map((x, i) => args[i - 1] === "-f" ? x.split(/=(.*)/s).slice(0, 2) : null).filter(Boolean));
    st.calls.push(`${method} ${p}`);
    let m;
    if (method === "POST" && /\/pulls$/.test(p)) { st.pr = f; return JSON.stringify({ number: 7 }); }
    if (/\/pulls\?state=all/.test(p)) return "[]";
    if ((m = p.match(/\/git\/matching-refs\/heads\/(.+)$/))) { try { return JSON.stringify([{ ref: `refs/heads/${m[1]}`, object: { sha: tipOf(m[1]) } }]); } catch { return "[]"; } }
    if ((m = p.match(/\/git\/ref\/heads\/(.+)$/))) return JSON.stringify({ ref: `refs/heads/${m[1]}`, object: { sha: tipOf(m[1]) } });
    if ((m = p.match(/commits\/([^/]+)\/check-runs/))) return JSON.stringify({ check_runs: [{ name: "verify", status: "completed", conclusion: "success", app: { slug: "github-actions" }, head_sha: m[1] }] });
    if (/commits\/[^/]+\/statuses/.test(p)) return JSON.stringify([{ context: "publication-policy", state: "success", created_at: "2026-12-25T07:05:00Z", creator: { login: "github-actions[bot]" },
      description: decisionFor({ number: 7, base, artifactId: "99", digest: DIG }) }]);
    if (method === "GET" && /\/pulls\/7$/.test(p)) {
      const head = tipOf(st.pr.head);
      return JSON.stringify({ number: 7, state: "open", draft: false, mergeable: true, mergeable_state: "clean", user: { login: BOT, type: "Bot", id: BOT_USER_ID }, body: st.pr.body,
        head: { sha: head, ref: st.pr.head }, base: { ref: base }, merged: false });
    }
    if ((m = p.match(/compare\/([^.]+)\.\.\.(.+)$/))) { const [behind, ahead] = G(r.origin, "rev-list", "--left-right", "--count", `${m[1]}...${m[2]}`).split("\t").map(Number); return JSON.stringify({ status: ahead && !behind ? "ahead" : "diverged", behind_by: behind, ahead_by: ahead }); }
    if (method === "PUT" && /\/merge$/.test(p)) { st.merged = f; return JSON.stringify({ merged: true, sha: "m1" }); }
    throw new Error("unexpected gh call " + method + " " + p);
  };
  return st;
}
test("handoff (real git): prepare -> restore -> open across different dates publishes the prepared branch, never one named from the restored snapshot", async () => {
  const r = divergedRepo();
  try {
    // trusted checkout's tracked snapshot is 2026-12-18; the fresh measurement is MD
    assert.equal(JSON.parse(fs.readFileSync(path.join(r.work, "observatory/latest.json"), "utf8")).measuredDate, "2026-12-18");
    measureInto(r.work);
    const x = realGitDeps(r, "observatory-canary");
    const prep = await publish(x.env, x.deps, LIM);
    const branch = `observatory/${MD}-4242-1`;
    assert.equal(x.outputs.branch, branch);
    // restored: the workspace again holds the OLD snapshot
    assert.equal(JSON.parse(fs.readFileSync(path.join(r.work, "observatory/latest.json"), "utf8")).measuredDate, "2026-12-18");
    const st = sequentialGh(r, "observatory-canary");
    const deps = { ...x.deps, gh: st.gh };
    const res = await publish({ ...x.env, PUBLISH_STAGE: "open", PREPARED_HEAD: x.outputs.head, PREPARED_BASE_SHA: x.outputs["base-sha"], PREPARED_BRANCH: x.outputs.branch,
      ARTIFACT_ID: "99", ARTIFACT_DIGEST: DIG }, deps, LIM);
    assert.equal(res.published, "canary");
    assert.equal(st.pr.head, branch);
    assert.match(st.pr.body, new RegExp(`Run 4242, attempt 1, base observatory-canary, measured ${MD}\\.`));
    assert.equal(st.merged.sha, prep.head);
    assert.ok(!st.calls.some((c) => /2026-12-18-4242/.test(c)), "no lookup of a branch named from the restored snapshot");
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});
test("handoff (real git): a prepared branch naming another date is rejected before any PR (record and head disagree)", async () => {
  const r = divergedRepo();
  try {
    measureInto(r.work);
    const x = realGitDeps(r, "observatory-canary");
    await publish(x.env, x.deps, LIM);
    const st = sequentialGh(r, "observatory-canary");
    for (const pbranch of ["observatory/2026-12-18-4242-1", `observatory/${MD}-4242-2`, `observatory/${MD}-4243-1`, "", "observatory/x", undefined]) {
      await assert.rejects(publish({ ...x.env, PUBLISH_STAGE: "open", PREPARED_HEAD: x.outputs.head, PREPARED_BASE_SHA: x.outputs["base-sha"], PREPARED_BRANCH: pbranch,
        ARTIFACT_ID: "99", ARTIFACT_DIGEST: DIG }, { ...x.deps, gh: st.gh }, LIM), /NOT published/, String(pbranch));
    }
    assert.equal(st.pr, null, "no PR created");
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});
const handoffRefusals = [
  ["no prepared branch", { PREPARED_BRANCH: "" }, {}, /prepared branch "" is missing, malformed/],
  ["a malformed prepared branch", { PREPARED_BRANCH: "observatory/2026-11-09" }, {}, /missing, malformed/],
  ["a prepared branch of another run", { PREPARED_BRANCH: `observatory/${D}-4243-1` }, {}, /not of run 4242 attempt 1/],
  ["a prepared branch of another attempt", { PREPARED_BRANCH: `observatory/${D}-4242-2` }, {}, /not of run 4242 attempt 1/],
  ["a prepared branch with another date", { PREPARED_BRANCH: "observatory/2026-11-02-4242-1" }, {}, /prepared branch head|record .* missing or differs/],
  ["a prepared head whose latest.json has another date", {}, { showLatest: JSON.stringify({ measuredDate: "2026-11-02" }) }, /measuredDate "2026-11-02", not the prepared 2026-11-09/],
  ["a prepared head without a readable latest.json", {}, { showLatest: "not json" }, /measuredDate null, not the prepared/],
];
for (const [label, e, o, re] of handoffRefusals) {
  test(`handoff: open refuses ${label}: no PR`, async () => {
    const w = fakeWorld(o);
    await publish({ ...ENV, PUBLISH_STAGE: "prepare" }, w.deps, LIM);
    await assert.rejects(publish({ ...ENV, PUBLISH_STAGE: "open", PREPARED_HEAD: "h1", PREPARED_BASE_SHA: TIP, PREPARED_BRANCH: `observatory/${D}-4242-1`, ...e }, w.deps, LIM), re);
    assert.ok(!w.calls.some((c) => /^POST pulls$/.test(c)));
  });
}
test("handoff: open never reads the workspace latest.json", async () => {
  const w = fakeWorld();
  await publish({ ...ENV, PUBLISH_STAGE: "prepare" }, w.deps, LIM);
  const read = w.deps.readFile; let touched = false;
  w.deps.readFile = (p) => { if (p === "observatory/latest.json") touched = true; return read(p); };
  await publish({ ...ENV, PUBLISH_STAGE: "open", PREPARED_HEAD: "h1", PREPARED_BASE_SHA: TIP, PREPARED_BRANCH: `observatory/${D}-4242-1` }, w.deps, LIM);
  assert.equal(touched, false);
});
test("workflow: the open step receives the prepared branch from prepare", () => {
  assert.match(stepBlock(wf("observe.yml"), "Open, gate and merge the publication PR").join("\n"), /PREPARED_BRANCH: \$\{\{ steps\.prepare\.outputs\.branch \}\}$/m);
});

// =========================================================================
// 11. GM-20261219-SC-GATE-A-REMEDIATION-036: the payload is built for the
//     pinned target (run 50485471150 / PR #61 regression)
// =========================================================================
const SD = "2026-12-19";
const catAt = (date, extra) => { const c = JSON.parse(rd("catalog.json")); c.generated = date; c.datasets.find((d) => d.id === "observatory").version = date; if (extra) extra(c); return JSON.stringify(c, null, 2) + "\n"; };
const canaryOnly = (c) => { c.canaryNote = "target-specific"; c.datasets.find((d) => d.id === "observatory").description += " (canary)"; };
// The live incident shape: main already carries SD by a legacy push (#26), so
// its catalog already names SD; the canary is older and has its own catalog
// entries. The job re-measures the SAME date on main.
function sameDateRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "sd-")), seed = path.join(root, "seed"), origin = path.join(root, "origin.git"), work = path.join(root, "work");
  fs.mkdirSync(seed); G(seed, "init", "-q");
  put(seed, "observatory/latest.json", JSON.stringify({ measuredDate: "2026-12-15" }) + "\n");
  put(seed, "observatory/history/2026-12-15.json", "{}\n"); put(seed, "catalog.json", catAt("2026-12-15")); put(seed, "scripts/x.js", "1\n");
  G(seed, "add", "-A"); G(seed, "commit", "-qm", "common");
  G(seed, "checkout", "-qb", "observatory-canary");
  put(seed, "observatory/latest.json", JSON.stringify({ measuredDate: "2026-12-18", canary: true }) + "\n");
  put(seed, "observatory/history/2026-12-18.json", "{\"canary\":1}\n"); put(seed, "catalog.json", catAt("2026-12-18", canaryOnly));
  G(seed, "add", "-A"); G(seed, "commit", "-qm", "#59 canary publication");
  const canary = G(seed, "rev-parse", "HEAD");
  G(seed, "checkout", "-q", "main");
  put(seed, "observatory/latest.json", JSON.stringify({ measuredDate: SD, legacy: 1 }) + "\n");
  put(seed, `observatory/history/${SD}.json`, JSON.stringify({ measuredDate: SD, legacy: 1 }) + "\n");
  put(seed, `observatory/evidence/${SD}.json`, JSON.stringify({ measuredDate: SD, legacy: 1 }) + "\n");
  put(seed, "catalog.json", catAt(SD)); put(seed, "scripts/x.js", "2\n");
  G(seed, "add", "-A"); G(seed, "commit", "-qm", "legacy measurement SD (#26)");
  const main = G(seed, "rev-parse", "HEAD");
  G(root, "clone", "-q", "--bare", seed, origin);
  G(origin, "config", "uploadpack.allowReachableSHA1InWant", "true");
  G(root, "clone", "-q", "--depth=1", "--branch", "main", `file://${origin}`, work);
  return { root, origin, work, canary, main };
}
// re-measure SD on the main checkout: data changes, catalog.json does not
function remeasureSameDate(work) {
  for (const p of ["observatory/latest.json", `observatory/history/${SD}.json`, `observatory/evidence/${SD}.json`]) put(work, p, JSON.stringify({ measuredDate: SD, run: 27 }) + "\n");
}
const showAt = (r, ref, p) => G(r.origin, "show", `${ref}:${p}`) + "\n";

test("target payload (real git, PR #61 regression): same-date re-measure on a newer main still carries the canary's catalog to that date, keeping its own entries", async () => {
  const r = sameDateRepo();
  try {
    remeasureSameDate(r.work);
    // precondition of the incident: the measurement left catalog.json unchanged on the checkout
    assert.equal(G(r.work, "status", "--porcelain", "--", "catalog.json"), "");
    const x = realGitDeps(r, "observatory-canary");
    const res = await publish(x.env, x.deps, LIM);
    const head = res.head;
    assert.equal(G(r.origin, "rev-list", "--parents", "-n", "1", head), `${head} ${r.canary}`);
    assert.equal(G(r.origin, "diff", "--name-status", "--no-renames", r.canary, head),
      ["M\tcatalog.json", `A\tobservatory/evidence/${SD}.json`, `A\tobservatory/history/${SD}.json`, "M\tobservatory/latest.json"].join("\n"));
    // catalog: the canary's own file with only generated/observatory version moved to SD
    assert.equal(showAt(r, head, "catalog.json"), catAt(SD, canaryOnly));
    const cat = JSON.parse(showAt(r, head, "catalog.json"));
    assert.equal(cat.canaryNote, "target-specific");
    assert.equal(cat.datasets.find((d) => d.id === "observatory").version, JSON.parse(showAt(r, head, "observatory/latest.json")).measuredDate);
    // the measurement itself, not main's legacy copy, and nothing from main's code
    assert.equal(showAt(r, head, `observatory/history/${SD}.json`), JSON.stringify({ measuredDate: SD, run: 27 }) + "\n");
    assert.equal(G(r.origin, "show", `${head}:scripts/x.js`), "1");
    assert.equal(G(r.origin, "rev-parse", "refs/heads/main"), r.main);
    assert.equal(G(r.origin, "rev-parse", "refs/heads/observatory-canary"), r.canary);
    assert.equal(G(r.work, "rev-parse", "HEAD"), r.main); assert.equal(G(r.work, "status", "--porcelain"), "");

    // the trusted policy accepts it, including the catalog field rule
    const branch = `observatory/${SD}-4242-1`;
    const files = G(r.origin, "diff", "--name-status", "--no-renames", r.canary, head).split("\n").map((l) => { const [st, f] = l.split("\t"); return { filename: f, status: st === "A" ? "added" : "modified" }; });
    const at = (ref) => (p) => { try { return showAt(r, ref, p); } catch { return null; } };
    const pr = { number: 7, headRef: branch, headSha: head, headParents: [r.canary], headRepo: REPO, baseRepo: REPO, baseRef: "observatory-canary",
      authorLogin: "spamcrackers-observatory[bot]", authorType: "Bot", authorId: BOT_USER_ID, createdAt: "2026-12-19T12:08:52Z",
      body: `Run 4242, attempt 1, base observatory-canary, measured ${SD}.\n\nProvenance artifact 99.` };
    const arch = zipOf([{ name: "provenance.json", data: x.files[path.join("/prov", "provenance.json")] }]);
    const prov = genuineProv(pr, { archive: arch, art: { created_at: "2026-12-19T12:08:50Z", expires_at: "2026-12-20T12:08:49Z", workflow_run: { id: 4242, head_sha: r.main, repository_id: REPO_ID } } });
    const run = { id: 4242, head_sha: r.main, repository: { id: REPO_ID, full_name: REPO }, path: ".github/workflows/observe.yml", event: "workflow_dispatch", status: "in_progress",
      conclusion: null, head_branch: "main", run_attempt: 1, run_started_at: "2026-12-19T12:08:25Z", display_title: "observatory publish -> observatory-canary" };
    const v = evaluate(pr, files, { base: at(r.canary), head: at(head) }, run, { botLogin: "spamcrackers-observatory[bot]", defaultBranch: "main", repo: REPO,
      now: Date.parse("2026-12-19T12:09:00Z"), provenance: prov, enumeration: { complete: true, expected: files.length } });
    assert.deepEqual(v.violations, []);

    // ...and the sequential open stage publishes exactly that head
    const st = sequentialGh(r, "observatory-canary");
    const done = await publish({ ...x.env, PUBLISH_STAGE: "open", PREPARED_HEAD: x.outputs.head, PREPARED_BASE_SHA: x.outputs["base-sha"], PREPARED_BRANCH: x.outputs.branch,
      ARTIFACT_ID: "99", ARTIFACT_DIGEST: DIG }, { ...x.deps, gh: st.gh }, LIM);
    assert.equal(done.published, "canary"); assert.equal(st.merged.sha, head);
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

test("target payload (real git): a same-date production re-run is refused because the dated snapshots already exist on main (immutable); nothing pushed", async () => {
  const r = sameDateRepo();
  try {
    remeasureSameDate(r.work);
    const x = realGitDeps(r, "main");
    await assert.rejects(publish(x.env, x.deps, LIM), new RegExp(`NOT published: ${SD} does not advance main's record|observatory/history/${SD}\\.json already exists`));
    assert.equal(G(r.origin, "for-each-ref", "--format=%(refname)", "refs/heads/observatory/"), "");
    assert.equal(G(r.origin, "rev-parse", "refs/heads/main"), r.main);
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

test("target payload (real git): an existing dated snapshot on the target is never overwritten, even when latest.json is older there", async () => {
  const r = divergedRepo();
  try {
    // the canary somehow already holds MD's evidence while its latest.json is older
    const seed2 = path.join(r.root, "c2"); G(r.root, "clone", "-q", "--branch", "observatory-canary", `file://${r.origin}`, seed2);
    put(seed2, `observatory/evidence/${MD}.json`, "{\"stray\":1}\n"); G(seed2, "add", "-A"); G(seed2, "commit", "-qm", "stray"); G(seed2, "push", "-q", "origin", "observatory-canary");
    measureInto(r.work);
    const x = realGitDeps(r, "observatory-canary");
    await assert.rejects(publish(x.env, x.deps, LIM), new RegExp(`observatory/evidence/${MD}\\.json already exists on the pinned observatory-canary tip .*immutable`));
    assert.equal(G(r.origin, "for-each-ref", "--format=%(refname)", "refs/heads/observatory/"), "");
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

test("target payload (real git): normal production publishes the same catalog bytes observe.js wrote on the checkout", async () => {
  const r = divergedRepo();
  try {
    measureInto(r.work);
    const measuredCat = fs.readFileSync(path.join(r.work, "catalog.json"), "utf8");
    const x = realGitDeps(r, "main");
    const res = await publish(x.env, x.deps, LIM);
    assert.equal(showAt(r, res.head, "catalog.json"), measuredCat);
    assert.equal(G(r.origin, "diff", "--name-status", "--no-renames", r.main, res.head),
      ["M\tcatalog.json", `A\tobservatory/evidence/${MD}.json`, `A\tobservatory/history/${MD}.json`, "M\tobservatory/latest.json"].join("\n"));
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});

const payloadRefusals = [
  ["the measured evidence file is missing", { payload: { [`observatory/evidence/${D}.json`]: new Error("fatal: path does not exist") } }, /measurement payload is incomplete or malformed \(observatory\/evidence\/2026-11-09\.json/],
  ["the measured history file has another date", { payload: { [`observatory/history/${D}.json`]: JSON.stringify({ measuredDate: BASE_D }) } }, /payload is incomplete or malformed \(observatory\/history/],
  ["the measured latest.json is not JSON", { measuredLatest: "nope" }, /payload is incomplete or malformed \(observatory\/latest\.json/],
  ["the target latest.json is unreadable", { baseLatest: "x" }, /latest\.json on the pinned main tip .* no valid measuredDate/],
  ["the target already has this date", { baseLatest: JSON.stringify({ measuredDate: D }) }, /2026-11-09 does not advance main's record \(2026-11-09/],
  ["the target already has the dated history file", { lsTree: (p) => /history/.test(p) ? p + "\n" : "" }, /history\/2026-11-09\.json already exists .*immutable/],
  ["the target catalog is unreadable", { baseCatalog: new Error("fatal: path 'catalog.json' does not exist") }, /catalog\.json on the pinned main tip .* exactly one observatory dataset/],
  ["the target catalog is not JSON", { baseCatalog: "{" }, /exactly one observatory dataset/],
  ["the target catalog has no observatory dataset", { baseCatalog: JSON.stringify({ datasets: [{ id: "x" }] }) }, /exactly one observatory dataset/],
  ["the target catalog has two observatory datasets", { baseCatalog: JSON.stringify({ datasets: [{ id: "observatory" }, { id: "observatory" }] }) }, /exactly one observatory dataset/],
  ["a dated file arrives modified on the tip", { onTip: `M\tcatalog.json\nA\tobservatory/evidence/${D}.json\nM\tobservatory/history/${D}.json\nM\tobservatory/latest.json\n` }, /not exactly the measured files/],
];
for (const [name, o, re] of payloadRefusals) {
  test(`target payload: ${name} -> refused before anything is pushed or opened`, async () => {
    const w = fakeWorld(o);
    await assert.rejects(publish(ENV, w.deps, LIM), re);
    assert.equal(w.pushed, undefined, "nothing pushed"); assert.equal(w.pr, undefined, "no PR");
  });
}
test("target payload: the catalog written is the target's, with only generated and the observatory version changed", async () => {
  const w = fakeWorld({ baseCatalog: catAt(BASE_D, canaryOnly) });
  await publish({ ...ENV, PUBLISH_STAGE: "prepare" }, w.deps, LIM);
  assert.equal(w.tracked["catalog.json"], catAt(D, canaryOnly));
  assert.ok(w.gitCalls.includes("add -- catalog.json"));
});
test("target payload: a target catalog already at the date is left untouched (not part of the publication)", async () => {
  const w = fakeWorld({ baseCatalog: catAt(D) });
  await publish({ ...ENV, PUBLISH_STAGE: "prepare" }, w.deps, LIM);
  assert.equal(w.tracked, undefined);
  assert.ok(!w.gitCalls.some((c) => c === "add -- catalog.json"));
});
test("target payload: the only tracked file the CLI may rewrite is catalog.json", () => {
  assert.match(rd("scripts/publish-measurement.js"), /writeTracked: \(p, data\) => \{ if \(p !== "catalog\.json"\) throw/);
});

// =========================================================================
// 12. GM-20261219-SC-44-MERGE-038 / DOT-28: production prior-snapshot guard
// =========================================================================
// main moves after the job's checkout, by a commit of its own
function moveMain(r, mutate, msg) {
  const d = path.join(r.root, `mover-${Math.random().toString(36).slice(2)}`);
  G(r.root, "clone", "-q", "--branch", "main", `file://${r.origin}`, d);
  mutate(d); G(d, "add", "-A"); G(d, "commit", "-qm", msg); G(d, "push", "-q", "origin", "main");
  return G(r.origin, "rev-parse", "refs/heads/main");
}
test("lineage guard (real git): a same-date correction of main's prior record after the checkout -> refused before any push", async () => {
  const r = divergedRepo();
  try {
    // DOT-28's example: the checkout measured against main's 2026-12-18 record; main then corrects that record (same date)
    const moved = moveMain(r, (d) => put(d, "observatory/latest.json", JSON.stringify({ measuredDate: "2026-12-18", corrected: true }) + "\n"), "correct 2026-12-18");
    measureInto(r.work);
    const x = realGitDeps(r, "main");
    await assert.rejects(publish(x.env, x.deps, LIM), new RegExp(`main's observatory/latest\\.json changed between the measured revision ${r.main} .* and the pinned tip ${moved}`));
    assert.equal(G(r.origin, "for-each-ref", "--format=%(refname)", "refs/heads/observatory/"), "", "nothing pushed");
    assert.equal(G(r.origin, "rev-parse", "refs/heads/main"), moved);
    assert.equal(G(r.origin, "for-each-ref", "--format=%(refname)").split("\n").sort().join(" "), "refs/heads/main refs/heads/observatory-canary", "no ref written on the remote");
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});
test("lineage guard (real git): an intervening EARLIER-dated record on main (which still passes the date check) -> refused", async () => {
  const r = divergedRepo();
  try {
    moveMain(r, (d) => put(d, "observatory/latest.json", JSON.stringify({ measuredDate: "2026-12-16" }) + "\n"), "earlier record");
    measureInto(r.work);
    const x = realGitDeps(r, "main");
    await assert.rejects(publish(x.env, x.deps, LIM), /changed between the measured revision .* previous\/delta would not describe main's record/);
    assert.equal(G(r.origin, "for-each-ref", "--format=%(refname)", "refs/heads/observatory/"), "");
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});
test("lineage guard (real git): main advanced by unrelated changes, prior record identical -> published on the new tip", async () => {
  const r = divergedRepo();
  try {
    const moved = moveMain(r, (d) => put(d, "README.md", "unrelated\n"), "unrelated");
    measureInto(r.work);
    const x = realGitDeps(r, "main");
    const res = await publish(x.env, x.deps, LIM);
    assert.equal(res.baseSha, moved);
    assert.equal(G(r.origin, "rev-list", "--parents", "-n", "1", res.head), `${res.head} ${moved}`);
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});
test("lineage guard (real git): main's prior latest.json removed after the checkout -> refused (missing fails closed)", async () => {
  const r = divergedRepo();
  try {
    moveMain(r, (d) => fs.rmSync(path.join(d, "observatory/latest.json")), "remove latest");
    measureInto(r.work);
    const x = realGitDeps(r, "main");
    await assert.rejects(publish(x.env, x.deps, LIM), /prior observatory\/latest\.json could not be read .* pinned main tip .*\(unreadable\)/);
    assert.equal(G(r.origin, "for-each-ref", "--format=%(refname)", "refs/heads/observatory/"), "");
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});
test("lineage guard (real git): the canary is not checked; a diverged canary record still publishes (isolated acceptance branch)", async () => {
  const r = divergedRepo();
  try {
    assert.notEqual(G(r.origin, "rev-parse", `${r.canary}:observatory/latest.json`), G(r.origin, "rev-parse", `${r.main}:observatory/latest.json`));
    measureInto(r.work);
    const x = realGitDeps(r, "observatory-canary");
    const res = await publish(x.env, x.deps, LIM);
    assert.equal(res.baseSha, r.canary);
  } finally { fs.rmSync(r.root, { recursive: true, force: true }); }
});
test("lineage guard: normal production reads the prior blob at the workflow revision and at the pin, equal -> proceeds", async () => {
  const w = fakeWorld();
  await publish({ ...ENV, PUBLISH_STAGE: "prepare" }, w.deps, LIM);
  assert.deepEqual(w.blobReads, [WSHA, TIP]);
  assert.ok(w.pushed);
});
test("lineage guard: canary prepare never reads the prior blobs", async () => {
  const w = fakeWorld();
  await publish({ ...ENV, PUBLISH_STAGE: "prepare", PUBLISH_BASE: "observatory-canary" }, w.deps, LIM);
  assert.equal(w.blobReads, undefined);
  assert.ok(w.pushed);
});
const guardRefusals = [
  ["blobs differ", { blob: (ref) => (ref === TIP ? "c1".repeat(20) : "b0".repeat(20)) }, /changed between the measured revision .*blob b0b0.*pinned tip .*blob c1c1/],
  ["unreadable at the workflow revision", { blob: (ref) => (ref === TIP ? "b0".repeat(20) : new Error("fatal: path not in tree")) }, /could not be read at the workflow revision .*\(unreadable\) or the pinned main tip .*\(b0b0/],
  ["unreadable at the pin", { blob: (ref) => (ref === TIP ? new Error("fatal") : "b0".repeat(20)) }, /could not be read .*pinned main tip .*\(unreadable\)/],
  ["a non-hash answer", { blob: () => "main" }, /could not be read/],
];
for (const [name, o, re] of guardRefusals) {
  test(`lineage guard: ${name} -> NOT published, nothing pushed, no PR`, async () => {
    const w = fakeWorld(o);
    await assert.rejects(publish(ENV, w.deps, LIM), re);
    assert.equal(w.pushed, undefined); assert.equal(w.pr, undefined);
    assert.ok(!w.gitCalls.some((c) => c.startsWith("checkout -b")), "no attempt branch built");
  });
}

// =========================================================================
// 9. merge readiness while the publication-policy job's own check-run is
//    still running (P5 run 50607488070, PR #65; GM-072)
// =========================================================================
// The live sequence on PR #65's head: both verify check-runs succeeded, the
// bound publication-policy status was posted at 09:27:57 by the policy job,
// whose own (non-required) check-run "evaluate" was still in progress until
// 09:27:59; GitHub reports mergeable_state "unstable" while a non-required
// check has not succeeded. Modelled here in fake milliseconds: the decision
// appears at t=2000, evaluate completes at t=4000, the PR reads clean after.
const p5World = (o = {}) => {
  const decisionAt = o.decisionAt ?? 2000, evalDoneAt = o.evalDoneAt ?? 4000, cleanAt = o.cleanAt ?? evalDoneAt;
  return fakeWorld({
    checks: (sha, t) => ({ verify: [["completed", "success"], ["completed", "success"]], policy: t >= decisionAt ? "success" : null,
      ...(o.policyUrl !== undefined ? { policyUrl: o.policyUrl } : {}),
      others: o.others ? o.others(sha, t) : [t >= evalDoneAt ? evalRun(sha, "completed", o.evalConclusion || "success") : evalRun(sha, "in_progress")] }),
    mergeable: o.mergeable || ((h, t) => (t >= cleanAt ? "clean" : "unstable")),
    ...(o.world || {}),
  });
};
// no write of any kind besides opening the PR, closing it and the comment
const noWrite = (w) => {
  noMerge(w);
  const writes = w.calls.filter((c) => !c.startsWith("GET "));
  assert.deepEqual(writes.filter((c) => !["POST pulls", "PATCH pulls/7", "POST issues/7/comments"].includes(c)), [], "no other write");
};

test("P5 regression: approved status while the policy job's own evaluate check-run is still running (unstable) -> waits, then merges on clean", async () => {
  let mergedAt = null;
  const w = p5World({ world: { merge: (sha) => { mergedAt = w.t; return { merged: true, sha: "m1", _sha: sha }; } } });
  const r = await publish(ENV, w.deps, LIM);
  assert.equal(r.published, true);
  assert.deepEqual(w.merged, { sha: "h1", merge_method: "squash", commit_title: `Observatory: weekly measurement ${D} (#7)` });
  assert.ok(mergedAt >= 4000, "merged only after evaluate completed and the PR read clean");
  assert.ok(w.calls.indexOf("PUT pulls/7/merge") > w.calls.lastIndexOf("GET compare/main...h1"), "compare, then the pinned merge");
});

test("P5 regression: clean only a few reads after the policy check-run succeeded (propagation) -> merges", async () => {
  let mergedAt = null;
  const w = p5World({ cleanAt: 6000, world: { merge: (sha) => { mergedAt = w.t; return { merged: true, sha: "m1", _sha: sha }; } } });
  assert.equal((await publish(ENV, w.deps, LIM)).published, true);
  assert.ok(mergedAt >= 6000, "never merged while unstable");
});

test("P5 regression: a PR that is ready at once takes the unchanged path (no extra check reads, no wait)", async () => {
  let mergedAt = null;
  const w = fakeWorld({ merge: (sha) => { mergedAt = w.t; return { merged: true, sha: "m1", _sha: sha }; } });
  assert.equal((await publish(ENV, w.deps, LIM)).published, true);
  assert.equal(w.checkReads.h1, 2, "one read to see the checks pass, one re-confirmation before merging");
  assert.equal(mergedAt, 0, "no wait at all before merging");
});

// ---- actual failures of the policy job's own check-run ----
for (const concl of ["failure", "cancelled", "timed_out", "action_required", "neutral", "skipped", "stale"]) {
  test(`P5 regression: the policy job's check-run concludes "${concl}" while unstable -> NOT published, no write`, async () => {
    const w = p5World({ evalConclusion: concl, cleanAt: Infinity });
    await assert.rejects(publish(ENV, w.deps, LIM), new RegExp(`mergeable_state unstable\\): the publication-policy run 777 check-run "evaluate" is completed/${concl}`));
    noWrite(w);
  });
}

test("P5 regression: an unknown check-run status on the policy job -> NOT published", async () => {
  const w = p5World({ others: (sha) => [evalRun(sha, "requested")] });
  await assert.rejects(publish(ENV, w.deps, LIM), /check-run "evaluate" is requested\//);
  noWrite(w);
});

// ---- identity: missing, ambiguous, alien ----
const unstableCases = [
  ["no evaluate check-run at all", { others: () => [] }, /expected exactly one identified "evaluate" check-run of publication-policy run 777 on h1, found none/],
  ["two evaluate check-runs of the same policy run", { others: (sha) => [evalRun(sha, "in_progress"), evalRun(sha, "in_progress", null, { details_url: `${POLICY_RUN_URL}/job/889` })] }, /found "evaluate", "evaluate"/],
  ["a same-run check-run under another name", { others: (sha) => [evalRun(sha, "in_progress", null, { name: "evaluate-2" })] }, /found "evaluate-2"/],
  ["an evaluate check-run from another app", { others: (sha) => [evalRun(sha, "in_progress", null, { app: { slug: "evil-ci" } })] }, /unexpected check-run "evaluate" \(app "evil-ci"/],
  ["an evaluate check-run for another SHA", { others: () => [evalRun("old-head", "in_progress")] }, /unexpected check-run "evaluate" .*head "old-head"/],
  ["an evaluate check-run of a different Actions run (name alone)", { others: (sha) => [evalRun(sha, "in_progress", null, { details_url: `https://github.com/${REPO}/actions/runs/778/job/888` })] }, /is not the publication-policy run 777/],
  ["an evaluate check-run of another repository's run", { others: (sha) => [evalRun(sha, "in_progress", null, { details_url: `https://github.com/evil/fork/actions/runs/777/job/888` })] }, /is not the publication-policy run 777/],
  ["an evaluate check-run with no job URL", { others: (sha) => [evalRun(sha, "in_progress", null, { details_url: undefined })] }, /is not the publication-policy run 777/],
  ["a third-party check-run still pending beside the policy job", { others: (sha) => [evalRun(sha, "in_progress"), { name: "lint", status: "in_progress", conclusion: null, app: { slug: "other-ci" }, head_sha: sha }] }, /unexpected check-run "lint" \(app "other-ci"/],
  ["a decision status with no run link", { policyUrl: "" }, /does not link its GitHub Actions run \(""\)/],
  ["a decision status linking another repository", { policyUrl: "https://github.com/evil/fork/actions/runs/777" }, /does not link its GitHub Actions run/],
  ["a decision status linking another host", { policyUrl: `https://example.invalid/${REPO}/actions/runs/777` }, /does not link its GitHub Actions run/],
  ["a decision status linking a job, not a run", { policyUrl: `${POLICY_RUN_URL}/job/888` }, /does not link its GitHub Actions run/],
];
for (const [label, o, re] of unstableCases) {
  test(`P5 regression: unstable with ${label} -> NOT published, no write`, async () => {
    const w = p5World({ ...o, cleanAt: Infinity });
    await assert.rejects(publish(ENV, w.deps, LIM), re);
    noWrite(w);
  });
}

test("P5 regression: an incomplete check-run list (total_count disagrees) while unstable -> NOT published", async () => {
  const w = fakeWorld({ checks: (sha) => ({ verify: [["completed", "success"]], policy: "success", totalCount: 5, others: [evalRun(sha, "in_progress")] }), mergeable: () => "unstable" });
  await assert.rejects(publish(ENV, w.deps, LIM), /check-run list for h1 is incomplete or malformed/);
  noWrite(w);
});

// ---- timeouts and state transitions ----
test("P5 regression: the policy check-run stays in progress past readyTimeout -> NOT published (timeout)", async () => {
  const w = p5World({ evalDoneAt: Infinity });
  await assert.rejects(publish(ENV, w.deps, LIM), /PR did not become ready with the bound publication-policy check-run successful within 20s \(mergeable_state unstable wait, deadline reached\)/);
  noWrite(w);
  assert.ok(w.t <= 2000 + LIM.readyTimeout + LIM.interval, "bounded by readyTimeout");
});

test("P5 regression: unstable persists after the policy check-run succeeded -> NOT published after the settle bound", async () => {
  const w = p5World({ cleanAt: Infinity });
  await assert.rejects(publish(ENV, w.deps, LIM), /still not ready 4 reads after the publication-policy check-run succeeded/);
  noWrite(w);
  assert.ok(w.t <= 4000 + 5 * LIM.interval);
});

test("P5 regression: the policy check-run goes back to pending after succeeding -> NOT published", async () => {
  const w = p5World({ cleanAt: Infinity, others: (sha, t) => [t >= 4000 && t < 5000 ? evalRun(sha) : evalRun(sha, "in_progress")] });
  await assert.rejects(publish(ENV, w.deps, LIM), /went back to pending after it succeeded/);
  noWrite(w);
});

test("P5 regression: unstable, then unknown/blocked, then clean -> merges (other transient states unchanged)", async () => {
  const w = p5World({ mergeable: (h, t) => (t < 3000 ? "unstable" : t < 4000 ? "unknown" : t < 5000 ? "blocked" : "clean") });
  assert.equal((await publish(ENV, w.deps, LIM)).published, true);
});

test("P5 regression: unstable, then dirty -> NOT published", async () => {
  const w = p5World({ mergeable: (h, t) => (t < 3000 ? "unstable" : "dirty") });
  await assert.rejects(publish(ENV, w.deps, LIM), /PR conflicts with the base branch/);
  noWrite(w);
});

test("P5 regression: 'clean' with mergeable=false after unstable -> NOT published", async () => {
  const w = p5World({ mergeable: (h, t) => (t < 4000 ? "unstable" : { state: "clean", mergeable: false }) });
  await assert.rejects(publish(ENV, w.deps, LIM), /unexpected mergeable_state "clean" \(mergeable=false\)/);
  noWrite(w);
});

// ---- the PR, base or head move while waiting ----
test("P5 regression: the PR head moves while waiting out unstable -> NOT published", async () => {
  const w = p5World();
  const inner = w.mergeable; w.mergeable = (h, t) => { if (t >= 3000 && w.heads.length === 1) w.heads.push("h2"); return inner(h, t); };
  await assert.rejects(publish(ENV, w.deps, LIM), /PR head moved from h1 to h2 outside this job/);
  noWrite(w);
});

test("P5 regression: the PR base is changed while waiting -> NOT published", async () => {
  const w = p5World({ mergeable: (h, t) => (t < 3000 ? "unstable" : { state: "unstable", baseRef: "observatory-canary" }) });
  await assert.rejects(publish(ENV, w.deps, LIM), /PR base was changed to observatory-canary, not main/);
  noWrite(w);
});

test("P5 regression: the base moves while waiting (behind) -> not updated, NOT published", async () => {
  const w = p5World({ mergeable: (h, t) => (t < 3000 ? "unstable" : "behind") });
  await assert.rejects(publish(ENV, w.deps, LIM), /moved after the provenance was recorded/);
  assert.ok(!w.calls.includes("PUT pulls/7/update-branch"));
  noWrite(w);
});

test("P5 regression: clean after waiting but compare shows the base moved -> NOT published", async () => {
  const w = p5World({ world: { compare: () => ({ behind_by: 1 }) } });
  await assert.rejects(publish(ENV, w.deps, LIM), /moved after the provenance was recorded/);
  noWrite(w);
});

test("P5 regression: the PR is closed or made a draft by someone while waiting -> NOT published", async () => {
  for (const r of [{ state: "unstable", prState: "closed" }, { state: "unstable", draft: true }]) {
    const w = p5World({ mergeable: (h, t) => (t < 3000 ? "unstable" : r) });
    await assert.rejects(publish(ENV, w.deps, LIM), /PR is closed, not open|PR is a draft/);
    noWrite(w);
  }
});

test("P5 regression: the PR author or artifact citation no longer matches while waiting -> NOT published", async () => {
  const w = p5World({ world: { prMeta: { user: { login: "someone", type: "User", id: 1 } } } });
  await assert.rejects(publish(ENV, w.deps, LIM), /no longer matches this publication/);
  noWrite(w);
});

// ---- required checks and the exact decision are re-checked on every unstable read ----
test("P5 regression: the decision is replaced by one for another PR while waiting -> NOT published", async () => {
  const w = fakeWorld({ checks: (sha, t) => ({ verify: [["completed", "success"]], policy: "success", others: [evalRun(sha, "in_progress")],
    ...(t >= 3000 ? { decision: decisionFor({ number: 8, base: "main", artifactId: "99", digest: "ef".repeat(32) }) } : {}) }), mergeable: () => "unstable" });
  await assert.rejects(publish(ENV, w.deps, LIM), /does not approve PR #7 -> main with artifact 99/);
  noWrite(w);
});

test("P5 regression: a newer failing policy decision while waiting -> NOT published", async () => {
  const w = fakeWorld({ checks: (sha, t) => ({ verify: [["completed", "success"]], policy: t >= 3000 ? "failure" : "success", others: [evalRun(sha, "in_progress")] }), mergeable: () => "unstable" });
  await assert.rejects(publish(ENV, w.deps, LIM), /publication-policy is failure/);
  noWrite(w);
});

test("P5 regression: the decision status is re-posted by a non-Actions identity while waiting -> NOT published", async () => {
  const w = fakeWorld({ checks: (sha, t) => ({ verify: [["completed", "success"]], policy: "success", policyCreator: t >= 3000 ? "intruder" : undefined, others: [evalRun(sha, "in_progress")] }), mergeable: () => "unstable" });
  await assert.rejects(publish(ENV, w.deps, LIM), /not posted by GitHub Actions/);
  noWrite(w);
});

test("P5 regression: a verify re-run fails while waiting -> NOT published", async () => {
  const w = fakeWorld({ checks: (sha, t) => ({ verify: [["completed", t >= 3000 ? "failure" : "success"]], policy: "success", others: [evalRun(sha, "in_progress")] }), mergeable: () => "unstable" });
  await assert.rejects(publish(ENV, w.deps, LIM), /verify check concluded "failure"/);
  noWrite(w);
});

test("P5 regression: a verify re-run is pending while waiting -> NOT published (required checks must stay complete)", async () => {
  const w = fakeWorld({ checks: (sha, t) => ({ verify: [[t >= 3000 ? "in_progress" : "completed", t >= 3000 ? null : "success"]], policy: "success", others: [evalRun(sha, "in_progress")] }), mergeable: () => "unstable" });
  await assert.rejects(publish(ENV, w.deps, LIM), /verify \+ the bound publication-policy decision are no longer all successful/);
  noWrite(w);
});

test("P5 regression: the canary path waits out the same race and merges", async () => {
  const w = p5World();
  const r = await publish({ ...ENV, PUBLISH_BASE: "observatory-canary" }, w.deps, LIM);
  assert.equal(r.published, "canary");
});

// =========================================================================
// 10. once the special wait has begun, readiness alone never ends it
//     (DOT-42, GM-074): the same bound evaluate job must have succeeded,
//     re-validated right before the merge; evidence comes from the same
//     validated reads; late readiness after the deadline is refused
// =========================================================================
const trackMerge = (o = {}) => { const box = { at: null }; return { box, merge: (sha) => { box.at = box.w.t; return { merged: true, sha: "m1", _sha: sha }; } }; };
const p5Tracked = (o) => { const tm = trackMerge(); const w = p5World({ ...o, world: { ...(o.world || {}), merge: tm.merge } }); tm.box.w = w; return { w, merged: () => tm.box.at }; };

for (const ready of ["clean", "has_hooks"]) {
  test(`special wait: PR reads ${ready} while the bound evaluate job is still pending -> keeps waiting, merges only after it succeeds`, async () => {
    const { w, merged } = p5Tracked({ evalDoneAt: 6000, mergeable: (h, t) => (t < 3000 ? "unstable" : ready) });
    assert.equal((await publish(ENV, w.deps, LIM)).published, true);
    assert.ok(merged() >= 6000, `merged at ${merged()} before the bound evaluate job succeeded`);
  });
}

test("special wait: PR reads clean while the bound evaluate job stays pending until the deadline -> NOT published (timeout)", async () => {
  const w = p5World({ evalDoneAt: Infinity, mergeable: (h, t) => (t < 3000 ? "unstable" : "clean") });
  await assert.rejects(publish(ENV, w.deps, LIM), /mergeable_state unstable|stayed/);
  noWrite(w);
});

for (const [label, others] of [
  ["failed", (sha) => [evalRun(sha, "completed", "failure")]],
  ["cancelled", (sha) => [evalRun(sha, "completed", "cancelled")]],
  ["of unknown status", (sha) => [evalRun(sha, "requested")]],
  ["replaced by another job of the same run", (sha) => [evalRun(sha, "completed", "success", { id: 999, details_url: `${POLICY_RUN_URL}/job/999` })]],
  ["replaced by a job of another run", (sha) => [evalRun(sha, "completed", "success", { id: 999, details_url: `https://github.com/${REPO}/actions/runs/778/job/999` })]],
  ["gone", () => []],
  ["joined by a second check-run", (sha) => [evalRun(sha), evalRun(sha, "completed", "success", { id: 999, details_url: `${POLICY_RUN_URL}/job/999` })]],
]) {
  test(`special wait: PR reads clean while the bound evaluate job is ${label} -> NOT published, no write`, async () => {
    const w = p5World({ mergeable: (h, t) => (t < 3000 ? "unstable" : "clean"),
      others: (sha, t) => [...(t < 3000 ? [evalRun(sha, "in_progress", null, { id: 888 })] : others(sha).map((c) => ({ id: 888, ...c })))] });
    await assert.rejects(publish(ENV, w.deps, LIM), /mergeable_state unstable/);
    noWrite(w);
  });
}

test("special wait: the bound evaluate job regresses to pending after success while the PR reads clean -> NOT published", async () => {
  // t=2000 unstable + pending (wait starts); t=3000 unstable + success; t=4000 clean but pending again
  const w = p5World({ mergeable: (h, t) => (t < 4000 ? "unstable" : "clean"),
    others: (sha, t) => [t >= 3000 && t < 4000 ? evalRun(sha) : evalRun(sha, "in_progress")] });
  await assert.rejects(publish(ENV, w.deps, LIM), /went back to pending after it succeeded/);
  noWrite(w);
});

test("special wait: the decision status's run link changes after the wait began (same text) -> NOT published", async () => {
  const w = p5World({ mergeable: (h, t) => (t < 3000 ? "unstable" : "clean") });
  const inner = w.checks; w.checks = (sha, t, n, sn) => ({ ...inner(sha, t, n, sn), ...(t >= 3000 ? { policyUrl: `https://github.com/${REPO}/actions/runs/778` } : {}) });
  await assert.rejects(publish(ENV, w.deps, LIM), /mergeable_state unstable/);
  noWrite(w);
});

test("special wait: two newest decision statuses at the same time with the same text but different run links -> NOT published", async () => {
  const st = (url) => ({ context: "publication-policy", state: "success", description: null, created_at: "2026-11-09T07:05:00Z", creator: { login: "github-actions[bot]" }, target_url: url });
  const w = p5World();
  const inner = w.checks; w.checks = (sha, t, n, sn) => {
    const c = inner(sha, t, n, sn); if (t < 2000) return c;
    const cited = /Provenance artifact (\d+)\./.exec((w.pr && w.pr.body) || "");
    const d = decisionFor({ number: 7, base: "main", artifactId: cited ? cited[1] : "0", digest: "ef".repeat(32) });
    return { ...c, statuses: [{ ...st(POLICY_RUN_URL), description: d }, { ...st(`https://github.com/${REPO}/actions/runs/778`), description: d }] };
  };
  await assert.rejects(publish(ENV, w.deps, LIM), /mergeable_state unstable/);
  noWrite(w);
});

test("special wait: inconsistent status reads (a second, unvalidated read names another run) -> NOT published", async () => {
  // A statuses read that directly follows another statuses read (validate, then consume a second
  // read) returns a newest status that is NOT a valid decision for this PR but links run 999.
  // The only evaluate check-run on the head belongs to run 999; it succeeds and the PR reads clean
  // at t=4000. Binding the run from anything but the validated decision (run 777) would merge.
  const w = p5World({ mergeable: (h, t) => (t < 4000 ? "unstable" : "clean"),
    others: (sha, t) => [evalRun(sha, t >= 4000 ? "completed" : "in_progress", "success", { details_url: `https://github.com/${REPO}/actions/runs/999/job/1` })] });
  let prev = "", consec = false;
  const gh0 = w.deps.gh;
  w.deps.gh = (args, opt) => { const p = args.find((x) => String(x).startsWith("repos/")) || ""; const isSt = /\/statuses/.test(p); consec = isSt && /\/statuses/.test(prev); prev = p; return gh0(args, opt); };
  const inner = w.checks;
  w.checks = (sha, t, n, sn) => {
    const c = inner(sha, t, n, sn);
    if (!consec) return c;
    return { ...c, statuses: [{ context: "publication-policy", state: "success", description: "approved #8 -> main artifact 1 sha256:" + "00".repeat(32),
      created_at: "2026-11-09T07:06:00Z", creator: { login: "github-actions[bot]" }, target_url: `https://github.com/${REPO}/actions/runs/999` }] };
  };
  await assert.rejects(publish(ENV, w.deps, LIM), /is not the publication-policy run 777/);
  noWrite(w);
});

test("special wait: readiness that first appears at the deadline is refused (no late merge)", async () => {
  // wait starts at t=2000 (deadline 22000); evaluate succeeds and the PR reads clean exactly at 22000
  const w = p5World({ evalDoneAt: 22000, cleanAt: 22000 });
  await assert.rejects(publish(ENV, w.deps, LIM), /stayed "unstable"|deadline/);
  noWrite(w);
});

test("special wait: readiness after the settle bound is refused", async () => {
  const w = p5World({ evalDoneAt: 3000, cleanAt: 10000 });
  await assert.rejects(publish(ENV, w.deps, LIM), /still not ready 4 reads after/);
  noWrite(w);
});

test("special wait: the final pre-merge re-validation sees the bound evaluate job no longer successful -> NOT published", async () => {
  // the job reads success on the ready read, then is replaced right before the merge
  let readyAt = null;
  const w = p5World({ cleanAt: 4000, others: (sha, t) => [readyAt !== null ? evalRun(sha, "completed", "success", { id: 999, details_url: `${POLICY_RUN_URL}/job/999` }) : t >= 4000 ? evalRun(sha) : evalRun(sha, "in_progress")] });
  const innerCmp = w.deps.gh; w.deps.gh = (args, opt) => { const r = innerCmp(args, opt); if (args.some((a) => /compare\//.test(a))) readyAt = w.t; return r; };
  await assert.rejects(publish(ENV, w.deps, LIM), /mergeable_state unstable/);
  noWrite(w);
});

test("special wait: the immediately-ready path never enters the special wait (unchanged reads)", async () => {
  const w = fakeWorld({ checks: (sha) => ({ verify: [["completed", "success"]], policy: "success", others: [evalRun(sha, "in_progress")] }) });
  assert.equal((await publish(ENV, w.deps, LIM)).published, true, "a PR clean at the first read merges as before, whatever evaluate shows");
  assert.equal(w.checkReads.h1, 2);
});

// =========================================================================
// 11. the special-wait deadline also binds the synchronous reads that supply
//     the first ready evidence, the compare and the final revalidation
//     (DOT-43, GM-075). Fake API latency: the response is computed when the
//     request starts, the clock advances while it is in flight.
// =========================================================================
// The special wait starts at t=2000 (deadline 22000); evaluate succeeds and
// the PR reads clean from t=21000, the last poll before the deadline.
const latencyWorld = (match, ms = 1500, o = {}) => {
  const { w, merged } = p5Tracked({ evalDoneAt: 21000, cleanAt: 21000, ...o });
  const gh0 = w.deps.gh; let fired = false;
  w.deps.gh = (args, opt) => {
    const p = args.find((x) => String(x).startsWith("repos/")) || "";
    const method = args.includes("-X") ? args[args.indexOf("-X") + 1] : "GET";
    const r = gh0(args, opt);
    if (!fired && method === "GET" && match(p, w)) { fired = true; w.t += ms; }
    return r;
  };
  return { w, merged };
};
const after21 = (re) => (p, w) => w.t >= 21000 && re.test(p);

for (const [label, match] of [
  ["the PR read that first reports clean", after21(/\/pulls\/7$/)],
  ["the check-run read that first shows the bound evaluate job successful", after21(/\/check-runs/)],
  ["the status read of the ready evidence", after21(/\/statuses/)],
  ["the compare read", after21(/\/compare\//)],
]) {
  test(`deadline: ${label} crosses the special-wait deadline -> NOT published, no merge request`, async () => {
    const { w } = latencyWorld(match);
    await assert.rejects(publish(ENV, w.deps, LIM), /deadline reached/);
    noWrite(w);
  });
}

test("deadline: the final pre-merge revalidation crosses the special-wait deadline -> NOT published, no merge request", async () => {
  // the last statuses read before the merge is the final bound-job revalidation (after the compare)
  const { w } = latencyWorld((p, w) => w.compares.length > 0 && /\/statuses/.test(p) && w.calls.filter((c) => /statuses/.test(c)).length >= 1
    && w.calls.slice(w.calls.lastIndexOf(`GET compare/main...h1`)).filter((c) => /statuses/.test(c)).length >= 2);
  await assert.rejects(publish(ENV, w.deps, LIM), /deadline reached/);
  noWrite(w);
});

test("deadline: the same reads with latency that stays inside the deadline -> merges", async () => {
  const { w, merged } = latencyWorld(after21(/\/pulls\/7$/), 200);
  assert.equal((await publish(ENV, w.deps, LIM)).published, true);
  assert.ok(merged() < 22000, `merge initiated at ${merged()}, before the deadline`);
});

test("deadline: an immediately-ready PR is unaffected by read latency past readyTimeout (unchanged path)", async () => {
  const w = fakeWorld();
  const gh0 = w.deps.gh;
  w.deps.gh = (args, opt) => { const r = gh0(args, opt); if (/compare\//.test(args.join(" "))) w.t += LIM.readyTimeout + 5000; return r; };
  assert.equal((await publish(ENV, w.deps, LIM)).published, true);
});
