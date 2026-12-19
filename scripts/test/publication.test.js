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
  const pr = { headRef: `observatory/${D}-4242-1`, headRepo: REPO, baseRepo: REPO, baseRef: "main",
    authorLogin: "spamcrackers-observatory[bot]", authorType: "Bot", createdAt: "2026-11-09T07:00:00Z",
    body: `Automated Observatory publication from x.\n\nRun 4242, attempt 1, base main, measured ${D}.\n`, ...(over.pr || {}) };
  const run = over.run === null ? null : { path: ".github/workflows/observe.yml", event: "schedule", status: "in_progress", head_branch: "main",
    run_attempt: 1, run_started_at: "2026-11-09T06:17:00Z", display_title: "observatory publish -> main", ...(over.run || {}) };
  return evaluate(pr, files, { base: (p) => base[p] ?? null, head: (p) => head[p] ?? null }, run,
    { botLogin: "spamcrackers-observatory[bot]", defaultBranch: "main", ...(over.opts || {}), ...(over.enumeration ? { enumeration: over.enumeration } : {}) });
}
const plus = (...extra) => [
  { filename: "observatory/latest.json", status: "modified" },
  { filename: `observatory/history/${D}.json`, status: "added" },
  { filename: `observatory/evidence/${D}.json`, status: "added" },
  ...extra,
];

test("policy: genuine automated measurement PR passes", () => {
  const r = scenario();
  assert.deepEqual(r, { automated: true, ok: true, violations: [], date: D });
});

test("policy: a dispatched canary publication into observatory-canary passes", () => {
  const r = scenario({ run: { event: "workflow_dispatch", display_title: "observatory publish -> observatory-canary" },
    pr: { baseRef: "observatory-canary", body: `Run 4242, attempt 1, base observatory-canary, measured ${D}.` } });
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
  for (const n of ["Require the publication App credentials", "Mint a short-lived App installation token for this repository only", "Publish through a verified pull request"])
    assert.equal(stepBlock(y, n)[0], "        if: env.PR_MODE == 'true'", n);
  assert.match(y, /token: \$\{\{ steps\.app\.outputs\.token \|\| github\.token \}\}/);
});

test("migration: the PR-mode publisher never pushes to the base branch and uses only the App token", () => {
  const b = stepBlock(wf("observe.yml"), "Publish through a verified pull request").join("\n");
  assert.doesNotMatch(b, /git push|git commit/);
  assert.match(b, /run: node scripts\/publish-measurement\.js/);
  assert.match(b, /GH_TOKEN: \$\{\{ steps\.app\.outputs\.token \}\}/);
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
const LATEST = Buffer.from(JSON.stringify({ measuredDate: D, generated: "2026-11-09T12:00:00.000Z" }, null, 2) + "\n");
function fakeWorld(o = {}) {
  const w = {
    calls: [], gitCalls: [], heads: ["h1"], merged: null, t: 0, closed: false, comments: [], checkReads: {}, compares: [],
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
    if (method === "POST" && /\/pulls$/.test(p)) { w.pr = f; if (o.createFails) throw o.createFails; return JSON.stringify({ number: 7 }); }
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
    if (method === "GET" && /\/git\/matching-refs\/heads\//.test(p)) return JSON.stringify(o.refs || []);
    if (method === "GET" && (m = p.match(/\/git\/ref\/heads\/(.+)$/))) {
      w.tipReads = (w.tipReads || 0) + 1;
      const t = typeof o.tip === "function" ? o.tip(w.tipReads) : o.tip;
      if (t instanceof Error) throw t;
      return JSON.stringify(t && typeof t === "object" ? t : { ref: `refs/heads/${m[1]}`, object: { sha: t || "t1" } });
    }
    if (method === "GET" && (m = p.match(/\/commits\/([^/?]+)$/))) {
      const c = (o.commitFiles || {})[m[1]];
      if (c instanceof Error) throw c;
      return typeof c === "string" ? c : JSON.stringify({ sha: m[1], files: c || [] });
    }
    if ((m = p.match(/commits\/([^/]+)\/check-runs/))) {
      w.checkReads[m[1]] = (w.checkReads[m[1]] || 0) + 1;
      const c = w.checks(m[1], w.t, w.checkReads[m[1]]);
      return JSON.stringify({ check_runs: c.verify.map(([status, conclusion, app, sha]) => ({ name: "verify", status, conclusion,
        app: { slug: app || "github-actions" }, head_sha: sha || m[1] })).concat([{ name: "evaluate", status: "completed", conclusion: "success", app: { slug: "github-actions" }, head_sha: m[1] }]) });
    }
    if ((m = p.match(/commits\/([^/]+)\/statuses/))) {
      const c = w.checks(m[1], w.t, w.checkReads[m[1]] || 0);
      const list = c.statuses || (c.policy ? [{ context: "publication-policy", state: c.policy, description: "x", creator: { login: c.policyCreator || "github-actions[bot]" } }] : []);
      return JSON.stringify(list);
    }
    if (method === "GET" && /\/pulls\/7$/.test(p)) {
      const r = w.mergeable(head(), w.t);
      const st = typeof r === "string" ? r : r.state;
      const mergeable = typeof r === "object" && "mergeable" in r ? r.mergeable : st === "unknown" ? null : ["clean", "has_hooks", "unstable"].includes(st);
      if (w.readFails && w.merged) throw new Error("HTTP 502");
      const isMerged = !!(w.merged && w.mergeOk);
      if (o.rereadAfterClose && w.closed) { const x = o.rereadAfterClose; if (x instanceof Error) throw x; return JSON.stringify(x); }
      return JSON.stringify({ state: isMerged || w.closed ? "closed" : (typeof r === "object" && r.prState) || "open", draft: typeof r === "object" && !!r.draft,
        head: { sha: head() }, base: { ref: (typeof r === "object" && r.baseRef) || (w.pr && w.pr.base) }, mergeable_state: st, mergeable,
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
      if (args[0] === "status") return o.noChange ? "" : " M observatory/latest.json\n";
      if (args[0] === "rev-parse") return "h1\n";
      if (args[0] === "push" && o.pushFails) throw new Error("! [rejected] HEAD -> x (fetch first)\nerror: failed to push some refs");
      return "";
    },
    fetchBytes: async () => w.live(liveN++),
    sleep: async (ms) => { w.t += ms; },
    log: () => {},
    readFile: (p) => p === "CNAME" ? "spamcrackers.com\n" : LATEST.toString(),
    now: () => w.t,
  };
  return w;
}
const ENV = { GITHUB_REPOSITORY: REPO, GITHUB_RUN_ID: "4242", GITHUB_RUN_ATTEMPT: "1", BOT_NAME: "spamcrackers-observatory[bot]", DEFAULT_BRANCH: "main", RUN_URL: "https://example.invalid/run" };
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
  ["base keeps moving", { mergeable: () => "behind" }, /gave up after 3 updates/],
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

test("publish: behind -> update branch -> re-verify the NEW head -> merge pinned to the new head", async () => {
  const w = fakeWorld({
    mergeable: (h) => h === "h1" ? "behind" : "clean",
    checks: (sha) => ({ verify: [["completed", "success"]], policy: "success", _sha: sha }),
  });
  const r = await publish(ENV, w.deps, LIM);
  assert.equal(r.published, true); assert.equal(r.head, "h2");
  assert.equal(w.merged.sha, "h2");
  assert.ok(w.calls.includes("GET commits/h2/check-runs?per_page=100") && w.calls.includes("GET commits/h2/statuses?per_page=100"));
  assert.ok(w.calls.indexOf("GET commits/h2/statuses?per_page=100") < w.calls.indexOf("PUT pulls/7/merge"));
});

test("publish: updated head that fails policy is never merged", async () => {
  const w = fakeWorld({
    mergeable: (h) => h === "h1" ? "behind" : "clean",
    checks: (sha) => ({ verify: [["completed", "success"]], policy: sha === "h1" ? "success" : "failure" }),
  });
  await assert.rejects(publish(ENV, w.deps, LIM), /NOT published: publication-policy is failure on h2/);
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
else if (/\\/compare\\//.test(p)) out({ merge_base_commit: { sha: "mb" }, files: fx.files });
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
const genuineFixture = (files, extraHead = {}) => ({
  pull: { head: { sha: "hs", ref: `observatory/${D}-4242-1`, repo: { full_name: REPO } }, base: { sha: "bs", ref: "main", repo: { full_name: REPO, default_branch: "main" } },
    user: { login: "spamcrackers-observatory[bot]", type: "Bot" }, changed_files: files.length, created_at: "2026-11-09T07:00:00Z",
    body: `Run 4242, attempt 1, base main, measured ${D}.` },
  files,
  contents: {
    mb: { "observatory/latest.json": JSON.stringify({ measuredDate: BASE_D }), "catalog.json": JSON.stringify(baseCatalog) },
    hs: { "observatory/latest.json": JSON.stringify({ measuredDate: D }), [`observatory/history/${D}.json`]: JSON.stringify({ measuredDate: D }),
      [`observatory/evidence/${D}.json`]: JSON.stringify({ measuredDate: D }), "catalog.json": headCatalog(), ...extraHead },
  },
  run: { path: ".github/workflows/observe.yml", event: "schedule", status: "in_progress", head_branch: "main", run_attempt: 1, run_started_at: "2026-11-09T06:17:00Z", display_title: "observatory publish -> main" },
});
const statusPost = (calls) => calls.find((c) => c.includes("-X"));
const field = (call, k) => (call.find((x) => x.startsWith(k + "=")) || "").slice(k.length + 1);

test("policy CLI: genuine publication -> posts success on the exact head SHA", () => {
  const r = runPolicyCli(genuineFixture(plus({ filename: "catalog.json", status: "modified" })));
  assert.equal(r.status, 0, r.out);
  const post = statusPost(r.calls);
  assert.ok(post.includes(`repos/${REPO}/statuses/hs`));
  assert.equal(field(post, "state"), "success"); assert.equal(field(post, "context"), "publication-policy");
});

test("policy CLI: App PR replacing the policy with an always-pass version is still evaluated by the BASE policy -> failure", () => {
  const evil = "#!/usr/bin/env node\nprocess.exit(0); // always pass\n";
  const r = runPolicyCli(genuineFixture(plus({ filename: "scripts/publication-policy.js", status: "modified" }),
    { "scripts/publication-policy.js": evil }));
  assert.equal(r.status, 1, r.out);
  const post = statusPost(r.calls);
  assert.ok(post.includes(`repos/${REPO}/statuses/hs`));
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
  assert.deepEqual(writes[0].slice(0, 4), ["api", "-X", "POST", `repos/${REPO}/statuses/hs`]);
  for (const c of r.calls.filter((c) => !c.includes("-X")))
    assert.match(c.find((a) => a.startsWith("repos/")), /\/(pulls\/7|compare\/bs\.\.\.hs\?|contents\/observatory\/|contents\/catalog\.json|actions\/runs\/4242)/);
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
  ["unstable (a non-required check failing)", "unstable", /mergeable_state unstable/],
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

test("ready: mergeable_state says clean but compare shows the base moved -> update, re-verify, merge NEW head", async () => {
  const w = fakeWorld({ compare: (sha) => ({ behind_by: sha === "h1" ? 1 : 0 }) });
  const r = await publish(ENV, w.deps, LIM);
  assert.equal(r.head, "h2"); assert.equal(w.merged.sha, "h2");
  assert.ok(w.calls.includes("PUT pulls/7/update-branch"));
  assert.ok(w.calls.lastIndexOf("GET commits/h2/statuses?per_page=100") < w.calls.indexOf("PUT pulls/7/merge"));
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
    { context: "publication-policy", state: "failure", description: "rejected", creator: { login: "github-actions[bot]" } },
    { context: "publication-policy", state: "success", description: "old", creator: { login: "github-actions[bot]" } }] }) });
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
  head: { ref, repo: { full_name: REPO } }, user: { login: BOT, type: "Bot" }, ...over });
const record = (d = D) => ({ [`observatory/history/${d}.json`]: JSON.stringify({ measuredDate: d }), [`observatory/evidence/${d}.json`]: JSON.stringify({ measuredDate: d }) });
const added = (d = D) => [{ filename: `observatory/history/${d}.json`, status: "added" }, { filename: `observatory/evidence/${d}.json`, status: "added" }, { filename: "observatory/latest.json", status: "modified" }];
const published = (ref, over = {}) => ({ priorPulls: [mergedPull(59, ref)], pullDetail: { 59: detail(ref, over.detail) },
  contents: over.contents || { bfd1176: record(), t1: record() }, compare: over.compare,
  commitFiles: over.commitFiles || { bfd1176: added() }, tip: over.tip });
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
  ["authored by another account", { detail: { user: { login: "someone", type: "User" } } }, /authored by someone, not spamcrackers-observatory\[bot\]/],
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
  assert.equal(w.inventoryReads, 2, "scanned before pushing and again before opening the PR");
});

const exactPr = (over = {}) => ({ number: 7, state: "open", merged_at: null, head: { ref: `observatory/${D}-4242-1`, repo: { full_name: REPO } },
  base: { ref: "main", repo: { full_name: REPO } }, ...over });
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
  await assert.rejects(publish(ENV, w.deps, LIM), (e) => /#7 IS MERGED.*Outcome UNKNOWN/.test(e.message) && !/verified closed/.test(e.message));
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
