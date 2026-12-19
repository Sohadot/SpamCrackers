#!/usr/bin/env node
/*
 * SpamCrackers — publication policy (trusted check, Issue #44).
 *
 * Decides whether a pull request is an automated Observatory publication and,
 * if so, whether it changes ONLY the approved measurement artifacts:
 *
 *   observatory/latest.json               modified
 *   observatory/history/<D>.json          added (never modified/removed)
 *   observatory/evidence/<D>.json         added
 *   catalog.json                          optional; only `generated` and the
 *                                         observatory dataset `version` may
 *                                         change, both to <D>
 *
 * Anything else (scripts, tests, workflows, HTML, methodology, the domain
 * cohort, deletions, renames) fails the check. Human PRs are not restricted
 * here; they go through normal review and the `verify` check.
 *
 * Trust model: this file runs from the repository's DEFAULT branch via
 * .github/workflows/publication-policy.yml (`pull_request_target` always uses
 * the default branch's workflow and code, whatever the PR's base), with a
 * scoped token: read-only for contents, pull requests and actions; its only
 * write is commit statuses. PR content is only ever read as data through the REST API, never
 * checked out or executed, so an automated PR cannot weaken the policy that
 * evaluates it. Because scripts/ is not an approved path, it also guarantees
 * that the `verify` check of an automated PR runs main's own validation code.
 *
 * evaluate() is pure and deterministic; the CLI below only gathers its inputs.
 */
"use strict";
const { BOT_USER_ID, checkProvenance, attemptPrefix, decisionFor, MAX_ARCHIVE } = require("./provenance");

const BRANCH_RE = /^observatory\/(\d{4}-\d{2}-\d{2})-(\d+)-([1-9]\d*)$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const TITLE_RE = /^observatory publish -> (main|observatory-canary)$/; // observe.yml run-name
const OBSERVE_WORKFLOW = ".github/workflows/observe.yml";

/**
 * pr:    { number, headRef, headSha, headParents, headRepo, baseRepo, baseRef, authorLogin, authorType, authorId, createdAt, body }
 * files: [{ filename, status, previous_filename? }]  (compare merge-base...head)
 * read:  { base(path) -> string|null, head(path) -> string|null }
 * run:   workflow run cited by the branch name: { path, event, status, head_branch, run_attempt, run_started_at, display_title } | null
 * opts:  { botLogin, defaultBranch, repo, now,
 *          provenance: { prsForHead: { complete, list }, artifacts: { complete, list }, archive } }
 *        (see scripts/provenance.js; missing provenance evidence fails closed)
 * -> { automated, ok, violations[], date, decision? }  (decision: the exact status
 *    description the publisher requires; set only for a passing automated PR)
 */
function evaluate(pr, files, read, run, opts = {}) {
  const v = [];
  const automated = String(pr.headRef || "").startsWith("observatory/") ||
    pr.authorType === "Bot" || (!!opts.botLogin && pr.authorLogin === opts.botLogin);
  if (!automated) return { automated: false, ok: true, violations: [], date: null };

  // fail closed unless the changed-file list is provably complete
  if (opts.enumeration && (!opts.enumeration.complete || files.length !== opts.enumeration.expected))
    v.push(`changed-file list is incomplete (${files.length} enumerated, PR reports ${opts.enumeration.expected}${opts.enumeration.complete ? "" : ", enumeration truncated"})`);

  if (pr.headRepo !== pr.baseRepo) v.push(`automated publication must come from ${pr.baseRepo}, not ${pr.headRepo}`);
  // identity: an automated publication must be authored by the configured App,
  // and nothing else; an unset identity fails closed
  if (!opts.botLogin) v.push("the publisher App identity (OBSERVATORY_APP_BOT_LOGIN) is not configured");
  else if (pr.authorLogin !== opts.botLogin || pr.authorType !== "Bot")
    v.push(`automated publication must be authored by ${opts.botLogin}, not ${pr.authorLogin} (${pr.authorType})`);
  // the stable user id of the App's bot account (not the App id): a renamed
  // or recycled login cannot pass
  if (pr.authorId !== BOT_USER_ID) v.push(`automated publication must be authored by bot user id ${BOT_USER_ID}, not ${JSON.stringify(pr.authorId)}`);
  const out = {};
  const m = BRANCH_RE.exec(pr.headRef || "");
  if (!m) v.push(`branch "${pr.headRef}" is not observatory/<YYYY-MM-DD>-<run id>-<run attempt>`);
  const D = m ? m[1] : null;

  // provenance: the branch must cite a live run of the measurement workflow
  if (m) {
    if (!run) v.push(`workflow run ${m[2]} not found`);
    else {
      if (run.path !== OBSERVE_WORKFLOW) v.push(`run ${m[2]} is ${run.path}, not ${OBSERVE_WORKFLOW}`);
      if (!["schedule", "workflow_dispatch"].includes(run.event)) v.push(`run ${m[2]} was triggered by ${run.event}`);
      // the cited attempt must be running right now, consistently: exactly
      // in_progress (not queued, waiting or completed) and not yet concluded
      if (run.status !== "in_progress") v.push(`run ${m[2]} is ${JSON.stringify(run.status)}, not in_progress${run.status === "completed" ? " (has already completed)" : ""}`);
      else if (run.conclusion != null) v.push(`run ${m[2]} reports in_progress with conclusion ${JSON.stringify(run.conclusion)} (inconsistent state)`);
      if (run.head_branch !== (opts.defaultBranch || "main")) v.push(`run ${m[2]} ran on ${run.head_branch}, not ${opts.defaultBranch || "main"}`);
      if (String(run.run_attempt) !== m[3]) v.push(`branch cites attempt ${m[3]} of run ${m[2]}, but the run is on attempt ${run.run_attempt}`);
      // the PR must have been opened during the cited attempt (observatory
      // runs, attempts included, are serialized by one concurrency group)
      const started = Date.parse(run.run_started_at), created = Date.parse(pr.createdAt);
      if (!Number.isFinite(started) || !Number.isFinite(created)) v.push(`cannot bind the PR to attempt ${m[3]} of run ${m[2]} (start or creation time missing)`);
      else if (created < started) v.push(`PR was opened before attempt ${m[3]} of run ${m[2]} started`);
      // destination: a scheduled run only publishes to the default branch; a
      // dispatch may publish to the default branch or the canary
      const def = opts.defaultBranch || "main";
      const allowed = run.event === "schedule" ? [def] : [def, "observatory-canary"];
      if (!allowed.includes(pr.baseRef)) v.push(`run ${m[2]} (${run.event}) may not publish into ${pr.baseRef}`);
      // exact destination: observe.yml's run-name renders the validated base
      // input into the run's display title; it must name exactly this base
      const dm = TITLE_RE.exec(String(run.display_title == null ? "" : run.display_title));
      if (!dm) v.push(`run ${m[2]} has no valid destination title (${JSON.stringify(run.display_title)})`);
      else if (dm[1] !== pr.baseRef) v.push(`run ${m[2]} was dispatched to publish into ${dm[1]}, but this PR targets ${pr.baseRef}`);
      else if (run.event === "schedule" && dm[1] !== def) v.push(`scheduled run ${m[2]} names ${dm[1]}, not ${def}`);
      // the App wrote run, attempt, base and date into the PR body; they must agree
      const claim = `Run ${m[2]}, attempt ${m[3]}, base ${pr.baseRef}, measured ${m[1]}.`;
      if (!String(pr.body || "").includes(claim)) v.push(`PR body does not state "${claim}"`);
      // exact attempt: the run-scoped provenance artifact (scripts/provenance.js)
      const pv = opts.provenance;
      if (!pv) v.push(`provenance evidence for run ${m[2]} attempt ${m[3]} was not gathered`);
      else for (const x of checkProvenance({ repo: opts.repo || pr.baseRepo, defaultBranch: opts.defaultBranch || "main", runId: m[2], attempt: m[3],
        date: m[1], now: opts.now, pr, run, prsForHead: pv.prsForHead, artifacts: pv.artifacts, archive: pv.archive, out })) v.push(x);
    }
  }

  // exact file allowlist
  const allowed = D ? {
    "observatory/latest.json": ["modified"],
    [`observatory/history/${D}.json`]: ["added"],
    [`observatory/evidence/${D}.json`]: ["added"],
    "catalog.json": ["modified"],
  } : {};
  const required = D ? ["observatory/latest.json", `observatory/history/${D}.json`, `observatory/evidence/${D}.json`] : [];
  const seen = new Set();
  for (const f of files) {
    seen.add(f.filename);
    if (f.previous_filename) v.push(`renames are not allowed (${f.previous_filename} -> ${f.filename})`);
    const ok = allowed[f.filename];
    if (!ok) v.push(`${f.filename} (${f.status}) is not an approved measurement artifact`);
    else if (!ok.includes(f.status)) v.push(`${f.filename} must be ${ok.join("/")}, was ${f.status}`);
  }
  for (const r of required) if (!seen.has(r)) v.push(`${r} is missing from the publication`);

  // content: dates must be consistent and moving forward
  const parse = (side, p) => {
    const s = read[side](p);
    if (s == null) return null;
    try { return JSON.parse(s); } catch { v.push(`${side} ${p} is not valid JSON`); return null; }
  };
  if (D && v.length === 0) {
    const headLatest = parse("head", "observatory/latest.json");
    const baseLatest = parse("base", "observatory/latest.json");
    if (!headLatest || headLatest.measuredDate !== D) v.push(`latest.json measuredDate must be ${D}`);
    if (!baseLatest || !DATE_RE.test(String(baseLatest.measuredDate))) v.push("base observatory/latest.json is missing or unreadable; continuity cannot be checked");
    else if (!(D > baseLatest.measuredDate))
      v.push(`${D} does not advance the published record (${baseLatest.measuredDate})`);
    for (const p of [`observatory/history/${D}.json`, `observatory/evidence/${D}.json`]) {
      const j = parse("head", p);
      if (!j || j.measuredDate !== D) v.push(`${p} measuredDate must be ${D}`);
    }
    if (seen.has("catalog.json")) {
      const hb = parse("base", "catalog.json"), hh = parse("head", "catalog.json");
      if (!hb || !hh) v.push("catalog.json could not be compared");
      else {
        const strip = (c) => { const x = JSON.parse(JSON.stringify(c)); delete x.generated;
          for (const d of x.datasets || []) if (d.id === "observatory") delete d.version; return JSON.stringify(x); };
        if (strip(hb) !== strip(hh)) v.push("catalog.json changes fields other than generated / observatory version");
        const obs = (hh.datasets || []).find((d) => d.id === "observatory");
        if (hh.generated !== D || !obs || obs.version !== D) v.push(`catalog.json generated and observatory version must both be ${D}`);
      }
    }
  }
  // the affirmative decision names exactly this PR, destination and artifact
  let decision = null;
  if (v.length === 0) {
    decision = out.artifact ? decisionFor({ number: pr.number, base: pr.baseRef, artifactId: out.artifact.id, digest: out.artifact.digest }) : null;
    if (!decision) v.push(`no decision can be bound to PR #${pr.number} -> ${pr.baseRef} and its provenance artifact`);
  }
  return v.length === 0 ? { automated: true, ok: true, violations: v, date: D, decision } : { automated: true, ok: false, violations: v, date: D };
}

/* ---------------- CLI (GitHub Actions, base-branch code only) ---------------- */
function cli() {
  const { execFileSync } = require("child_process");
  const env = process.env;
  const repo = env.REPO, number = env.PR_NUMBER;
  const gh = (args, raw) => execFileSync("gh", ["api", ...(raw ? ["-H", "Accept: application/vnd.github.raw"] : []), ...args],
    { encoding: "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] });
  const ghBytes = (args) => execFileSync("gh", ["api", ...args], { encoding: "buffer", maxBuffer: MAX_ARCHIVE + 1, stdio: ["ignore", "pipe", "pipe"] });
  const pull = JSON.parse(gh([`repos/${repo}/pulls/${number}`]));
  const headSha = pull.head.sha;
  // files changed between the merge base and this exact head SHA; any sign of
  // truncation marks the enumeration incomplete (evaluate() then fails closed
  // for automated PRs), and the count must equal the PR's changed_files
  let mergeBase = null, complete = false;
  const byName = new Map();
  for (let page = 1; page <= 10; page++) {
    const p = JSON.parse(gh([`repos/${repo}/compare/${pull.base.sha}...${headSha}?per_page=100&page=${page}`]));
    mergeBase = mergeBase || (p.merge_base_commit && p.merge_base_commit.sha);
    if (!Array.isArray(p.files)) break; // files omitted: incomplete
    const before = byName.size;
    for (const f of p.files) byName.set(f.filename, { filename: f.filename, status: f.status, previous_filename: f.previous_filename });
    if (p.files.length < 100 || byName.size === before) { complete = true; break; }
  }
  const files = [...byName.values()];
  const at = (ref) => (p) => { try { return gh([`repos/${repo}/contents/${p}?ref=${ref}`], true); } catch { return null; } };
  const m = BRANCH_RE.exec(pull.head.ref);
  // the exact head commit's parents (the pinned target tip it was built on)
  let headParents = null;
  if (m) { try { const c = JSON.parse(gh([`repos/${repo}/commits/${headSha}`])); if (c && c.sha === headSha && Array.isArray(c.parents)) headParents = c.parents.map((x) => x && x.sha); } catch { headParents = null; } }
  let run = null;
  if (m) { try { run = JSON.parse(gh([`repos/${repo}/actions/runs/${m[2]}`])); } catch { run = null; } }
  // provenance evidence (scripts/provenance.js); every read fails closed
  let provenance = null;
  if (m && run) {
    const owner = repo.split("/")[0];
    const prsForHead = { complete: false, list: null };
    try {
      const l = JSON.parse(gh([`repos/${repo}/pulls?state=all&head=${encodeURIComponent(`${owner}:${pull.head.ref}`)}&per_page=100`]));
      if (Array.isArray(l) && l.length < 100) { prsForHead.complete = true; prsForHead.list = l; }
    } catch { /* incomplete */ }
    const artifacts = { complete: false, list: null };
    try {
      const all = [];
      for (let page = 1; page <= 10; page++) {
        const r = JSON.parse(gh([`repos/${repo}/actions/runs/${m[2]}/artifacts?per_page=100&page=${page}`]));
        if (!r || !Array.isArray(r.artifacts) || !Number.isInteger(r.total_count)) break;
        all.push(...r.artifacts);
        if (r.artifacts.length < 100) { if (all.length === r.total_count) { artifacts.complete = true; artifacts.list = all; } break; }
      }
    } catch { /* incomplete */ }
    let archive = null;
    const mine = artifacts.complete ? artifacts.list.filter((a) => a && typeof a.name === "string" && a.name.startsWith(attemptPrefix(m[2], m[3]))) : [];
    if (mine.length === 1 && Number.isInteger(mine[0].id) && mine[0].size_in_bytes <= MAX_ARCHIVE) {
      try { archive = ghBytes([`repos/${repo}/actions/artifacts/${mine[0].id}/zip`]); } catch { archive = null; }
    }
    provenance = { prsForHead, artifacts, archive };
  }
  const res = evaluate(
    { number: pull.number, headRef: pull.head.ref, headSha, headParents, headRepo: pull.head.repo ? pull.head.repo.full_name : null, baseRepo: pull.base.repo.full_name,
      baseRef: pull.base.ref, authorLogin: pull.user.login, authorType: pull.user.type, authorId: pull.user.id, createdAt: pull.created_at, body: pull.body },
    files, { base: at(mergeBase), head: at(headSha) }, run,
    { botLogin: env.BOT_LOGIN || "", defaultBranch: pull.base.repo.default_branch, repo, now: Date.now(), provenance,
      enumeration: { complete: complete && !!mergeBase, expected: pull.changed_files } });

  const state = res.ok ? "success" : "failure";
  const desc = !res.automated ? "Not an automated publication: normal review applies."
    : res.ok ? res.decision
    : `Rejected: ${res.violations[0]}`.slice(0, 139);
  console.log(`PR #${number} head ${headSha} automated=${res.automated} -> ${state}`);
  for (const x of res.violations) console.log("  ✗ " + x);
  execFileSync("gh", ["api", "-X", "POST", `repos/${repo}/statuses/${headSha}`, "-f", `state=${state}`,
    "-f", "context=publication-policy", "-f", `description=${desc}`, "-f", `target_url=${env.RUN_URL || ""}`], { stdio: "inherit" });
  if (!res.ok) process.exit(1);
}

module.exports = { evaluate, BRANCH_RE, TITLE_RE, OBSERVE_WORKFLOW };
if (require.main === module) cli();
