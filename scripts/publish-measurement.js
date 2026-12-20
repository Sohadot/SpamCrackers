#!/usr/bin/env node
/*
 * SpamCrackers Observatory — PR-based publication (Issue #44).
 *
 * Runs in the scheduled `observatory` job after observe.js and verify.js have
 * passed, with a GitHub App installation token (GH_TOKEN). It never pushes to
 * the base branch. Instead it:
 *
 *  0. reconciles first, read-only, over the repository's COMPLETE PR list
 *     (paginated to the end; an unreadable or over-long list stops it):
 *     - a PR of this run (either naming) that is open -> stop, untouched;
 *     - one that is merged -> "already published" ONLY if GitHub confirms all
 *       of: same repository for head and base, the expected base branch,
 *       authored by this App's bot (login, type Bot and stable user id),
 *       merged with a merge commit that the pinned base tip affirmatively
 *       contains, whose own changes ADDED the dated snapshot + evidence,
 *       byte-identical at the pinned base tip. Anything
 *       less is "conflicting evidence" -> stop. Either way nothing is written;
 *     - closed without merging -> kept as evidence; this attempt proceeds;
 *     - its own branch name already existing -> stop;
 *     It repeats the inventory after pushing and before opening the PR.
 *     Runs are serialized by the workflow's concurrency group (one
 *     observatory run, including re-run attempts, at a time); this scan is
 *     a check, not an atomic reservation;
 *  1. stage "prepare": pins the target branch's tip ONCE by SHA, builds one
 *     commit directly on that tip holding exactly the measured files (the
 *     measurement itself ran on the trusted default-branch checkout), as
 *     observatory/<date>-<run id>-<run attempt> (unique per attempt, so a
 *     rerun never collides with an earlier attempt's branch), pushes it
 *     (never forced) and writes the provenance record for that exact head
 *     and tip (scripts/provenance.js). The workflow then uploads the record as a
 *     one-day run-scoped artifact with a pinned action;
 *     stage "open": only after a confirmed upload, re-checks that the branch
 *     and record are exactly as prepared, reconciles again, and opens a PR
 *     that records the run, attempt, base, date and the artifact id;
 *  2. waits until, on that exact head SHA, every "verify" check run succeeded
 *     and the newest trusted "publication-policy" status is a success whose
 *     description is exactly the decision for this PR number, destination and
 *     uploaded artifact id/digest (provenance.decisionFor). If the base
 *     moved meanwhile it does NOT update the branch (the new head would have
 *     no provenance): the PR is closed, verified unmerged, and nothing is
 *     published;
 *  3. merges with a squash merge pinned to that verified head SHA (the ruleset
 *     on the base branch independently enforces the same requirements);
 *  4. for the production base branch, waits for the GitHub Pages build of the
 *     merge commit and requires the deployed latest.json to be byte-identical
 *     (SHA-256) to latest.json in the merge commit.
 *
 * Every failure exits nonzero and reports only what it verified. Before the
 * merge, an open PR is closed only after GitHub confirms it is not merged, and
 * the closure is re-read before it is claimed; when GitHub's state cannot be
 * read, the PR is left as found and the outcome is reported as UNKNOWN. A
 * failure after the merge states that the record is merged but its
 * deployment is unconfirmed. Success is reported only after the deployed
 * bytes match.
 *
 * All I/O goes through injectable deps so scripts/test/publication.test.js can
 * exercise every path offline and deterministically.
 */
"use strict";
const crypto = require("crypto");
const path = require("path");
const { BOT_USER_ID, artifactName, buildRecord, workflowRefFor, decisionFor, normalizeDigest, ENTRY } = require("./provenance");

const PATHS = ["observatory/latest.json", "observatory/history", "observatory/evidence", "catalog.json"];
const SHA40 = /^[0-9a-f]{40}$/;
const sha256 = (buf) => crypto.createHash("sha256").update(buf).digest("hex");

class PublishError extends Error {}

// PUBLISH_STAGE: "prepare" (reconcile, commit, push, write the provenance
// record), then the workflow uploads the record as a run-scoped artifact, then
// "open" (verify the prepared state, open the PR citing the artifact, gate and
// merge). The CLI requires one of the two; calling publish() without a stage
// runs both in one process and exists for the offline tests only.
async function publish(env, deps, limits = {}) {
  const L = { interval: 15000, checksTimeout: 20 * 60000, readyTimeout: 5 * 60000, pagesTimeout: 10 * 60000, liveTimeout: 10 * 60000, ...limits };
  const { gh, git, fetchBytes, sleep, log, readFile, now } = deps;
  const stage = env.PUBLISH_STAGE || "both";
  if (!["prepare", "open", "both"].includes(stage)) throw new PublishError(`NOT published: unknown PUBLISH_STAGE ${JSON.stringify(stage)}`);
  const R = env.GITHUB_REPOSITORY;
  const OWNER = String(R).split("/")[0];
  const base = env.PUBLISH_BASE || "main";
  const production = base === (env.DEFAULT_BRANCH || "main");
  const json = (args) => JSON.parse(gh(args));

  if (stage !== "open" && !git(["status", "--porcelain", "--", ...PATHS]).trim()) {
    log("No change in measurements — nothing to publish.");
    if (deps.setOutput) deps.setOutput("ready", "false");
    return { published: false, reason: "no-change" };
  }
  const runId = String(env.GITHUB_RUN_ID || ""), attempt = String(env.GITHUB_RUN_ATTEMPT || "");
  if (!/^\d+$/.test(runId) || !/^[1-9]\d*$/.test(attempt))
    throw new PublishError(`NOT published: GITHUB_RUN_ID / GITHUB_RUN_ATTEMPT missing or malformed (${JSON.stringify(runId)}, ${JSON.stringify(attempt)})`);
  // The measured date. prepare reads it from the fresh measurement in the
  // workspace. open runs after prepare restored the trusted checkout, whose
  // tracked latest.json is the PREVIOUS snapshot, so it must never read the
  // workspace: it takes the prepared branch from the workflow handoff and
  // accepts it only if it names this exact run and attempt (and, below, only
  // if the record and the prepared head's own latest.json agree).
  let D;
  if (stage === "open") {
    const pb = /^observatory\/(\d{4}-\d{2}-\d{2})-(\d+)-([1-9]\d*)$/.exec(String(env.PREPARED_BRANCH || ""));
    if (!pb || pb[2] !== runId || pb[3] !== attempt)
      throw new PublishError(`NOT published: prepared branch ${JSON.stringify(env.PREPARED_BRANCH)} is missing, malformed or not of run ${runId} attempt ${attempt}; no PR opened`);
    D = pb[1];
  } else {
    D = JSON.parse(readFile("observatory/latest.json")).measuredDate;
    if (!/^\d{4}-\d{2}-\d{2}$/.test(String(D))) throw new PublishError(`NOT published: measured latest.json has no valid measuredDate (${JSON.stringify(D)}); nothing written`);
  }
  const bot = String(env.BOT_NAME || "");
  if (!/^[a-z0-9][a-z0-9-]*\[bot\]$/.test(bot))
    throw new PublishError(`NOT published: the App bot identity (BOT_NAME from the token step) is missing or malformed (${JSON.stringify(bot)})`);
  const branch = `observatory/${D}-${runId}-${attempt}`;
  // provenance inputs: the workflow file and commit this job is running
  const def = env.DEFAULT_BRANCH || "main";
  const workflowRef = String(env.GITHUB_WORKFLOW_REF || ""), workflowSha = String(env.GITHUB_WORKFLOW_SHA || "");
  if (workflowRef !== workflowRefFor(R, def) || !/^[0-9a-f]{40}$/.test(workflowSha))
    throw new PublishError(`NOT published: this job is not running ${workflowRefFor(R, def)} at an exact commit (${JSON.stringify(workflowRef)}, ${JSON.stringify(workflowSha)})`);
  const provDir = String(env.PROVENANCE_DIR || "");
  if (!provDir) throw new PublishError("NOT published: PROVENANCE_DIR is not set");
  const provFile = path.join(provDir, ENTRY);
  const record = (headSha, baseSha) => buildRecord({ repo: R, run: runId, attempt, workflowRef, workflowSha, branch, base, baseSha, headSha, date: D });
  const ident = ["-c", `user.name=${bot}`, "-c", `user.email=${env.BOT_EMAIL || "observatory@spamcrackers.com"}`];
  // the publication commit must sit directly on the pinned target tip
  const parentsOf = (ref) => git(["rev-list", "--parents", "-n", "1", ref]).trim().split(/\s+/);
  const title = `Observatory: weekly measurement ${D}`;

  // ---- reconciliation (read-only) ----
  // Branches of this run: observatory/<date>-<run id>(-<attempt>)? (the
  // un-suffixed form is the pre-attempt naming, e.g. PR #59).
  const ofThisRun = new RegExp(`^observatory/(\\d{4}-\\d{2}-\\d{2})-${runId}(?:-\\d+)?$`);
  const MAX_PAGES = L.maxInventoryPages || 20;
  const inventory = () => {
    const all = [];
    for (let page = 1; ; page++) {
      if (page > MAX_PAGES) throw new PublishError(`NOT published: PR inventory incomplete (more than ${MAX_PAGES * 100} PRs); cannot prove this run was not already published`);
      let list;
      try { list = JSON.parse(gh([`repos/${R}/pulls?state=all&sort=created&direction=desc&per_page=100&page=${page}`])); }
      catch (e) { throw new PublishError(`NOT published: PR inventory unreadable (page ${page}: ${String(e.message).split("\n")[0]}); nothing written`); }
      if (!Array.isArray(list) || list.some((p) => !p || typeof p.number !== "number" || !p.head || typeof p.head.ref !== "string"))
        throw new PublishError(`NOT published: PR inventory page ${page} is malformed; nothing written`);
      all.push(...list);
      if (list.length < 100) return all.filter((p) => ofThisRun.test(p.head.ref));
    }
  };
  const readRaw = (path, ref) => { try { return Buffer.from(gh([`repos/${R}/contents/${path}?ref=${ref}`], { raw: true })); } catch { return null; } };
  // Every condition must hold for "already published"; returns the problems found.
  // All base-side reads use ONE pinned tip SHA, so a base that moves mid-check
  // cannot mix two states. The committed record must have been ADDED by the
  // merge commit itself and must be byte-identical at the pinned tip: any later
  // rewrite, removal or contradiction fails closed. Legacy history is only
  // read, never rewritten or backfilled.
  const verifyPublished = (p) => {
    const bad = [];
    let full;
    try { full = json([`repos/${R}/pulls/${p.number}`]); } catch (e) { return [`PR #${p.number} could not be re-read (${String(e.message).split("\n")[0]})`]; }
    const pd = (ofThisRun.exec(full.head && full.head.ref || "") || [])[1];
    if (!full.merged || !full.merge_commit_sha) bad.push(`PR #${p.number} is not confirmed merged with a merge commit`);
    if (!full.base || !full.base.repo || full.base.repo.full_name !== R) bad.push(`PR #${p.number} base repository is not ${R}`);
    if (!full.head || !full.head.repo || full.head.repo.full_name !== R) bad.push(`PR #${p.number} head repository is not ${R}`);
    if (!full.base || full.base.ref !== base) bad.push(`PR #${p.number} merged into ${full.base && full.base.ref}, not ${base}`);
    if (!full.user || full.user.login !== bot || full.user.type !== "Bot" || full.user.id !== BOT_USER_ID)
      bad.push(`PR #${p.number} was authored by ${full.user && full.user.login} (id ${full.user && full.user.id}), not ${bot} (id ${BOT_USER_ID})`);
    if (bad.length) return bad;
    const ms = full.merge_commit_sha;
    let tip = null;
    try { const r = json([`repos/${R}/git/ref/heads/${base}`]); tip = r && r.ref === `refs/heads/${base}` && r.object && r.object.sha; } catch { tip = null; }
    if (typeof tip !== "string" || !/^\w+$/.test(tip)) return [`tip of ${base} could not be pinned to one commit`];
    let cmp = null;
    try { cmp = json([`repos/${R}/compare/${ms}...${tip}`]); } catch (e) { bad.push(`reachability of ${ms} from ${base} tip ${tip} unreadable`); }
    // only an affirmative answer proves ancestry; null or anything else fails closed
    if (!cmp || !["ahead", "identical"].includes(cmp.status)) bad.push(`${base} tip ${tip} does not contain merge commit ${ms} (compare: ${cmp ? cmp.status : "no answer"})`);
    let files = null;
    try { const c = json([`repos/${R}/commits/${ms}`]); files = c && Array.isArray(c.files) ? c.files : null; } catch { files = null; }
    if (!files) bad.push(`files changed by merge ${ms} unreadable`);
    for (const kind of ["history", "evidence"]) {
      const path = `observatory/${kind}/${pd}.json`;
      if (files) {
        const hits = files.filter((f) => f && f.filename === path);
        if (hits.length !== 1 || hits[0].status !== "added") bad.push(`${path} was not added by merge ${ms} (${hits.map((f) => f.status).join(",") || "absent"})`);
      }
      const atMerge = readRaw(path, ms), atTip = readRaw(path, tip);
      let j = null;
      try { j = atMerge && JSON.parse(atMerge.toString("utf8")); } catch { j = null; }
      if (!j || j.measuredDate !== pd) bad.push(`${path} missing or inconsistent at merge ${ms}`);
      else if (!atTip) bad.push(`${path} missing at ${base} tip ${tip}`);
      else if (!atTip.equals(atMerge)) bad.push(`${path} at ${base} tip ${tip} differs from merge ${ms}`);
    }
    return bad;
  };
  const reconcile = (stage) => {
    const prior = inventory();
    const open = prior.find((p) => p.state === "open");
    if (open) throw new PublishError(`NOT published: PR #${open.number} (${open.head.ref}) from run ${runId} is open (${stage}); left untouched. Resolve it before retrying.`);
    const merged = prior.filter((p) => p.merged_at);
    for (const p of merged) {
      const bad = verifyPublished(p);
      if (!bad.length) throw new PublishError(`NOT published (already published): run ${runId} was already published to ${base} by PR #${p.number} (${p.head.ref}, merge ${p.merge_commit_sha}), verified by authorship, destination, merge reachability and committed record; attempt ${attempt}'s fresh measurement was discarded. Dispatch a new run to publish a new measurement.`);
      throw new PublishError(`NOT published (conflicting evidence): PR #${p.number} (${p.head.ref}) of run ${runId} is marked merged but could not be verified as this run's publication: ${bad.join("; ")}. Nothing written; needs human review.`);
    }
    return prior;
  };
  let head;
  if (stage !== "open") {
  for (const p of reconcile("before publishing")) log(`Earlier attempt of run ${runId}: PR #${p.number} (${p.head.ref}) closed without merging; kept as evidence.`);
  let existing;
  try { existing = json([`repos/${R}/git/matching-refs/heads/${branch}`]); }
  catch (e) { throw new PublishError(`NOT published: could not check whether ${branch} exists (${String(e.message).split("\n")[0]}); nothing written`); }
  if (!Array.isArray(existing)) throw new PublishError(`NOT published: branch lookup for ${branch} is malformed; nothing written`);
  existing = existing.filter((r) => r.ref === `refs/heads/${branch}`);
  if (existing.length) throw new PublishError(`NOT published: branch ${branch} already exists (at ${existing[0].object && existing[0].object.sha}); not overwriting it.`);

  // ---- build the publication commit on the pinned target tip ----
  // The measurement ran on the trusted default-branch checkout. The target
  // (main, or the canary, whose history may differ) is pinned ONCE by SHA,
  // and the commit is built directly on that tip with exactly the measured
  // files, so the head contains the target and differs from it only by the
  // measurement. Nothing from the target is merged into production and no
  // ref other than the new attempt branch is written. If the target moves
  // after this pin, the PR is behind and is closed (never updated).
  // Trusted code isolation: this job must be running from the checkout of the
  // workflow's own revision, and it returns there (detached) after building
  // the branch, so the later "open" step executes that revision's scripts,
  // never the target tip's (the canary's scripts may be older).
  const trusted = git(["rev-parse", "HEAD"]).trim();
  if (trusted !== workflowSha) throw new PublishError(`NOT published: the checkout is at ${trusted}, not the workflow revision ${workflowSha}; nothing written`);
  let baseSha = null;
  try { const r = json([`repos/${R}/git/ref/heads/${base}`]); baseSha = r && r.ref === `refs/heads/${base}` && r.object && r.object.sha; }
  catch (e) { baseSha = null; }
  if (typeof baseSha !== "string" || !SHA40.test(baseSha)) throw new PublishError(`NOT published: tip of ${base} could not be pinned to one exact commit; nothing written`);
  git(["add", "--", ...PATHS]);
  const changes = git(["diff", "--cached", "--name-status", "--no-renames", "HEAD", "--", ...PATHS]).split("\n").filter(Boolean).map((l) => l.split("\t"));
  const odd = changes.filter((c) => c.length !== 2 || !["A", "M"].includes(c[0]));
  if (!changes.length || odd.length) throw new PublishError(`NOT published: the measurement must only add or modify ${PATHS.join(", ")} (${odd.map((c) => c.join(" ")).join("; ") || "no change staged"}); nothing pushed`);
  git([...ident, "commit", "-m", title]); // local only: the measured tree on the trusted checkout
  const measured = git(["rev-parse", "HEAD"]).trim();
  try { git(["fetch", "--no-tags", "--depth=1", "origin", baseSha]); }
  catch (e) { throw new PublishError(`NOT published: could not fetch the pinned ${base} tip ${baseSha} (${String(e.message).split("\n")[0]}); nothing pushed`); }
  // Production lineage guard (GM-20261219-SC-44-MERGE-038, DOT-28): observe.js
  // derived previous / prevScore / delta from the checkout's tracked
  // observatory/latest.json (the workflow revision). If main's latest.json
  // changed between the checkout and the pin, even to a record with the same
  // or an earlier date, those fields would describe a record that is no longer
  // main's. So for the production target the prior latest.json must be the
  // very same blob at the workflow revision and at the pinned tip; unrelated
  // changes to main are fine. Missing or unreadable on either side fails
  // closed. The canary is an isolated acceptance branch and is not checked.
  if (production) {
    const P = "observatory/latest.json";
    const blob = (ref) => { try { return git(["rev-parse", "--verify", "--quiet", `${ref}:${P}`]).trim(); } catch { return ""; } };
    const atWorkflow = blob(workflowSha), atPin = blob(baseSha);
    if (!/^[0-9a-f]{40,64}$/.test(atWorkflow) || !/^[0-9a-f]{40,64}$/.test(atPin))
      throw new PublishError(`NOT published: the prior ${P} could not be read at the workflow revision ${workflowSha} (${atWorkflow || "unreadable"}) or the pinned ${base} tip ${baseSha} (${atPin || "unreadable"}); nothing pushed`);
    if (atWorkflow !== atPin)
      throw new PublishError(`NOT published: ${base}'s ${P} changed between the measured revision ${workflowSha} (blob ${atWorkflow}) and the pinned tip ${baseSha} (blob ${atPin}); previous/delta would not describe ${base}'s record. Nothing pushed; dispatch a new run.`);
  }
  // The payload is built for the pinned TARGET, not as a diff against the
  // trusted checkout (GM-20261219-SC-GATE-A-REMEDIATION-036): which files the
  // measurement changed on main says nothing about what the target needs. A
  // same-date re-measurement on a main that already carries that date leaves
  // catalog.json unchanged on main while the target's catalog still names its
  // older date (run 50485471150 / PR #61). So the publication is always the
  // complete, coherent set for date D on the target:
  //  - observatory/latest.json and the two dated files, from the measurement;
  //  - catalog.json = the TARGET's catalog with only "generated" and the
  //    observatory dataset version set to D (every other entry kept as the
  //    target has it), included whenever that changes the target's file.
  // The dated history/evidence files are immutable: if the target already has
  // either for D, nothing is written. The allowed paths are unchanged.
  const dated = [`observatory/history/${D}.json`, `observatory/evidence/${D}.json`];
  const payload = ["observatory/latest.json", ...dated];
  const readJson = (ref, p) => { try { return JSON.parse(git(["show", `${ref}:${p}`])); } catch { return null; } };
  for (const p of payload) {
    const j = readJson(measured, p);
    if (!j || j.measuredDate !== D) throw new PublishError(`NOT published: the measurement payload is incomplete or malformed (${p} is missing, unreadable or not dated ${D}); nothing pushed`);
  }
  const targetLatest = readJson(baseSha, "observatory/latest.json");
  const targetD = targetLatest && targetLatest.measuredDate;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(targetD))) throw new PublishError(`NOT published: observatory/latest.json on the pinned ${base} tip ${baseSha} is missing or has no valid measuredDate; nothing pushed`);
  if (!(D > targetD)) throw new PublishError(`NOT published: ${D} does not advance ${base}'s record (${targetD} at ${baseSha}); nothing pushed`);
  for (const p of dated)
    if (git(["ls-tree", "--name-only", baseSha, "--", p]).trim())
      throw new PublishError(`NOT published: ${p} already exists on the pinned ${base} tip ${baseSha}; dated snapshots are immutable, nothing pushed`);
  let targetCatText = null;
  try { targetCatText = git(["show", `${baseSha}:catalog.json`]); } catch { targetCatText = null; }
  let cat = null;
  try { cat = JSON.parse(targetCatText); } catch { cat = null; }
  const obsSets = cat && Array.isArray(cat.datasets) ? cat.datasets.filter((d) => d && d.id === "observatory") : [];
  if (!cat || obsSets.length !== 1) throw new PublishError(`NOT published: catalog.json on the pinned ${base} tip ${baseSha} is missing, unreadable or does not have exactly one observatory dataset; nothing pushed`);
  cat.generated = D; obsSets[0].version = D;
  const catText = JSON.stringify(cat, null, 2) + "\n";
  const files = [...payload, ...(catText !== targetCatText ? ["catalog.json"] : [])].sort();
  git(["checkout", "-b", branch, baseSha]);
  git(["checkout", measured, "--", ...payload]);
  if (files.includes("catalog.json")) { deps.writeTracked("catalog.json", catText); git(["add", "--", "catalog.json"]); }
  git([...ident, "commit", "-m", title]);
  head = git(["rev-parse", "HEAD"]).trim();
  const par = parentsOf("HEAD");
  if (par.length !== 2 || par[0] !== head || par[1] !== baseSha) throw new PublishError(`NOT published: ${branch} head ${head} is not a single commit on the pinned ${base} tip ${baseSha} (${par.join(" ")}); nothing pushed`);
  const onTip = git(["diff", "--name-status", "--no-renames", baseSha, "HEAD"]).split("\n").filter(Boolean).map((l) => l.split("\t"));
  // dated snapshots are added, latest.json and catalog.json modified: nothing else
  const want = (f) => (dated.includes(f) ? "A" : "M");
  if (onTip.some((c) => c.length !== 2 || c[0] !== want(c[1])) || onTip.map((c) => c[1]).sort().join("\n") !== files.join("\n"))
    throw new PublishError(`NOT published: on the pinned ${base} tip the commit would change ${onTip.map((c) => c.join(" ")).join("; ") || "nothing"}, not exactly the measured files; nothing pushed`);
  try { git(["push", "origin", `HEAD:refs/heads/${branch}`]); } // never forced
  catch (e) { throw new PublishError(`NOT published: push of ${branch} was rejected (${String(e.message).split("\n")[0]}); no PR opened, nothing overwritten.`); }
  git(["checkout", "-q", "--detach", workflowSha]); // back to the trusted revision for every later step
  if (git(["rev-parse", "HEAD"]).trim() !== workflowSha) throw new PublishError(`NOT published: could not return the checkout to the workflow revision ${workflowSha}; no record written, no PR opened`);
  // the inventory may have changed while we measured and pushed: check again
  // (the pushed branch is left in place as evidence; it is never deleted)
  reconcile(`after pushing ${branch}, before opening a PR`);
  deps.writeFile(provFile, record(head, baseSha));
  const name = artifactName(runId, attempt, head);
  if (deps.setOutput) { deps.setOutput("ready", "true"); deps.setOutput("artifact-name", name); deps.setOutput("head", head); deps.setOutput("base-sha", baseSha); deps.setOutput("branch", branch); deps.setOutput("provenance-file", provFile); }
  log(`Prepared ${branch} at ${head} on ${base} tip ${baseSha}; provenance record written for artifact ${name}.`);
  if (stage === "prepare") return { published: false, prepared: true, branch, head, baseSha, artifactName: name };
  } else {
    // ---- open: the prepared state must be exactly what was recorded ----
    // this step must be executing the trusted revision, not the target tip
    const running = git(["rev-parse", "HEAD"]).trim();
    if (running !== workflowSha) throw new PublishError(`NOT published: the checkout is at ${running}, not the workflow revision ${workflowSha}; refusing to open a PR from untrusted code`);
    try { head = git(["rev-parse", "--verify", `refs/heads/${branch}`]).trim(); } catch { head = ""; }
    if (String(env.PREPARED_HEAD || "") !== head) throw new PublishError(`NOT published: prepared head ${JSON.stringify(env.PREPARED_HEAD)} is not the prepared branch head ${JSON.stringify(head)}`);
    const baseSha = String(env.PREPARED_BASE_SHA || "");
    const par = SHA40.test(baseSha) ? parentsOf(head) : [];
    if (par.length !== 2 || par[0] !== head || par[1] !== baseSha) throw new PublishError(`NOT published: prepared head ${head} is not a single commit on the prepared ${base} tip ${JSON.stringify(baseSha)}`);
    let rec = null;
    try { rec = readFile(provFile); } catch { rec = null; }
    if (rec !== record(head, baseSha)) throw new PublishError(`NOT published: provenance record at ${provFile} is missing or differs from the prepared state`);
    // the prepared head itself must carry the measurement of that date
    let atHead = null;
    try { atHead = JSON.parse(git(["show", `${head}:observatory/latest.json`])).measuredDate; } catch { atHead = null; }
    if (atHead !== D) throw new PublishError(`NOT published: latest.json at prepared head ${head} has measuredDate ${JSON.stringify(atHead)}, not the prepared ${D}; no PR opened`);
  }
  // the uploaded artifact (upload step outputs); no artifact, no PR
  const artifactId = String(env.ARTIFACT_ID || ""), artifactDigest = String(env.ARTIFACT_DIGEST || "");
  if (!/^[1-9]\d*$/.test(artifactId) || !normalizeDigest(artifactDigest))
    throw new PublishError(`NOT published: provenance artifact upload not confirmed (id ${JSON.stringify(artifactId)}, digest ${JSON.stringify(artifactDigest)}); no PR opened. Branch kept.`);
  let remote;
  try { remote = json([`repos/${R}/git/matching-refs/heads/${branch}`]); }
  catch (e) { throw new PublishError(`NOT published: could not re-read ${branch} (${String(e.message).split("\n")[0]}); no PR opened`); }
  remote = Array.isArray(remote) ? remote.filter((r) => r.ref === `refs/heads/${branch}`) : null;
  if (!remote || remote.length !== 1 || !remote[0].object || remote[0].object.sha !== head)
    throw new PublishError(`NOT published: ${branch} is not exactly at the recorded head ${head}; no PR opened`);
  reconcile("before opening a PR");

  let pr;
  try {
    pr = json(["-X", "POST", `repos/${R}/pulls`, "-f", `title=${title}`, "-f", `head=${branch}`, "-f", `base=${base}`,
      "-f", `body=Automated Observatory publication from ${env.RUN_URL || "the observatory workflow"}.\n\nRun ${runId}, attempt ${attempt}, base ${base}, measured ${D}.\n\nProvenance artifact ${artifactId}.\n\nMerged only after \`verify\` and \`publication-policy\` pass on the exact head SHA.`]).number;
    if (typeof pr !== "number") throw new Error("response has no PR number");
  } catch (e) {
    // the create may or may not have happened: find out before saying anything
    let found;
    try { found = json([`repos/${R}/pulls?state=all&head=${encodeURIComponent(`${OWNER}:${branch}`)}&per_page=100`]); }
    catch (e2) { throw new PublishError(`NOT published: opening the PR failed (${String(e.message).split("\n")[0]}) and whether one exists for ${branch} is UNKNOWN (${String(e2.message).split("\n")[0]}); needs human review.`); }
    const why = String(e.message).split("\n")[0];
    const unknown = (detail) => new PublishError(`NOT published: opening the PR failed (${why}) and the state of ${branch} is UNKNOWN (${detail}); nothing closed or merged by this step; needs human review.`);
    // the answer must be complete and every entry must be exactly this PR:
    // same head ref and repository, same base ref and repository
    if (!Array.isArray(found) || found.length >= 100) throw unknown("PR lookup response incomplete or malformed");
    if (found.some((p) => !p || typeof p.number !== "number" || !p.head || p.head.ref !== branch || !p.head.repo || p.head.repo.full_name !== R
      || !p.base || p.base.ref !== base || !p.base.repo || p.base.repo.full_name !== R))
      throw unknown("PR lookup returned an entry that is not exactly this branch -> base");
    if (!found.length) throw new PublishError(`NOT published: opening the PR failed (${why}); verified that no PR exists for ${branch}. Branch kept.`);
    // authenticate before touching anything: the exact pushed head, the App's bot
    if (found.some((p) => !p.head || p.head.sha !== head || !p.user || p.user.login !== bot || p.user.type !== "Bot" || p.user.id !== BOT_USER_ID))
      throw unknown(`a PR for ${branch} is not at head ${head} or not authored by ${bot} (id ${BOT_USER_ID})`);
    const outcome = [];
    for (const p of found) {
      if (p.state === "open" && !p.merged_at) { try { gh(["-X", "PATCH", `repos/${R}/pulls/${p.number}`, "-f", "state=closed"]); } catch (e3) { log(`warning: close of PR #${p.number} reported: ${e3.message}`); } }
      let now = null;
      try { now = json([`repos/${R}/pulls/${p.number}`]); } catch { now = null; }
      if (now && now.state === "closed" && now.merged === false) outcome.push(`#${p.number} verified closed unmerged`);
      else if (now && now.merged === true) outcome.push(`#${p.number} IS MERGED`);
      else outcome.push(`#${p.number} state UNKNOWN`);
    }
    const merged = outcome.filter((x) => /IS MERGED$/.test(x)), unknownState = outcome.filter((x) => /UNKNOWN$/.test(x));
    if (merged.length) throw new PublishError(`opening the PR reported an error (${why}) but PR(s) exist for ${branch}: ${outcome.join("; ")}. A PR IS MERGED (verified); deployment NOT confirmed. Needs human review.`);
    throw new PublishError(`NOT published: opening the PR reported an error (${why}) but PR(s) exist for ${branch}: ${outcome.join("; ")}.${unknownState.length ? " Outcome UNKNOWN for at least one PR; left as found." : ""} Needs human review.`);
  }
  log(`Opened PR #${pr} (${branch} -> ${base}) at ${head}`);
  const decision = decisionFor({ number: pr, base, artifactId, digest: artifactDigest });
  if (!decision) throw new PublishError(`NOT published: no policy decision can be bound to PR #${pr} -> ${base} and artifact ${artifactId}`);

  // A result only counts if GitHub Actions produced it for this exact SHA. A
  // "verify" check from any other app, or a publication-policy status posted
  // by anyone but GitHub Actions, is treated as tampering: fail closed.
  // readChecks returns the objects it validated (the same two reads), so a
  // caller never consumes a second, unvalidated read of either list.
  const readChecks = (sha) => {
    const cr = json([`repos/${R}/commits/${sha}/check-runs?per_page=100`]);
    const all = cr.check_runs;
    const runs = all.filter((c) => c.name === "verify");
    const alien = runs.find((c) => !c.app || c.app.slug !== "github-actions" || c.head_sha !== sha);
    if (alien) throw new PublishError(`a "verify" check on ${sha} was not produced by GitHub Actions for that SHA`);
    const pols = json([`repos/${R}/commits/${sha}/statuses?per_page=100`]).filter((x) => x.context === "publication-policy"); // newest first
    const pol = pols[0] || null;
    if (pol && (!pol.creator || pol.creator.login !== "github-actions[bot]"))
      throw new PublishError(`the latest publication-policy status on ${sha} was not posted by GitHub Actions`);
    // ambiguity: the newest decision must be unique at its timestamp
    if (pol && (typeof pol.created_at !== "string" || pols.some((x) => x !== pol && x.created_at === pol.created_at
      && (x.state !== pol.state || x.description !== pol.description || !x.creator || x.creator.login !== pol.creator.login))))
      throw new PublishError(`the newest publication-policy decision on ${sha} is ambiguous (missing time or conflicting statuses at the same time)`);
    const bad = runs.find((c) => c.status === "completed" && c.conclusion !== "success");
    if (bad) throw new PublishError(`verify check concluded "${bad.conclusion}" on ${sha}`);
    if (pol && (pol.state === "failure" || pol.state === "error")) throw new PublishError(`publication-policy is ${pol.state} on ${sha}: ${pol.description || ""}`);
    // an affirmative decision counts only if it names exactly this PR, this
    // destination and the uploaded artifact (id and digest)
    if (pol && pol.state === "success" && pol.description !== decision)
      throw new PublishError(`publication-policy success on ${sha} does not approve PR #${pr} -> ${base} with artifact ${artifactId} (decision ${JSON.stringify(pol.description)}; stale, other PR, other destination or other artifact)`);
    return { ok: runs.length > 0 && runs.every((c) => c.status === "completed") && !!pol && pol.state === "success", all, total: cr.total_count, pol, pols };
  };
  const checksFor = (sha) => readChecks(sha).ok;
  const waitForChecks = async (sha) => {
    const deadline = now() + L.checksTimeout;
    while (!checksFor(sha)) {
      if (now() >= deadline) throw new PublishError(`timed out waiting for verify + publication-policy on ${sha}`);
      await sleep(L.interval);
    }
  };

  // Merge readiness. GitHub computes mergeability asynchronously, so "unknown"
  // and a briefly "blocked" PR are polled for a bounded time; every other
  // non-ready state fails closed. "ready" additionally requires the branch to
  // contain the base tip (behind_by 0): then the squash result is exactly the
  // head tree, so the head-SHA checks ARE the checks of what gets merged (not
  // a stale test-merge commit against an older base).
  const READY = new Set(["clean", "has_hooks"]);
  const TRANSIENT = new Set(["unknown", "blocked"]);
  // "unstable" is GitHub's state while a NON-required check on the head has
  // not succeeded, pending included. The publication-policy job posts its
  // decision before its own check-run finishes, so for a few seconds after
  // the decision that check-run is the one non-required check still running
  // (P5 run 50607488070, PR #65). The first "unstable" read starts a special
  // wait that binds, from ONE validated read of the statuses and check-runs
  // (readChecks), the run the bound decision links to and that run's single
  // "evaluate" check-run (GitHub Actions, this exact head, job URL inside that
  // run, id). Every later read re-validates the required checks and the exact
  // decision and requires the same run link and the same check-run; a changed,
  // ambiguous or replaced link, another check-run, an incomplete list or an
  // unsuccessful job fails closed. Once in the special wait the PR leaves it
  // for a merge only when that same job has succeeded AND the PR is ready on
  // its own terms; "clean"/"has_hooks" while the job is pending keeps waiting.
  // After the job succeeds the PR gets at most UNSTABLE_SETTLE_POLLS more
  // non-ready reads; a read at or after the deadline is refused, so readiness
  // that arrives late never merges. Right before the merge the same job is
  // confirmed again. The reads are separate API calls, not one atomic view.
  // A PR ready at its first read never enters this path (unchanged).
  const UNSTABLE_SETTLE_POLLS = 4;
  const SERVER = String(env.GITHUB_SERVER_URL || "https://github.com");
  const esc = (x) => String(x).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const unstable = (why) => new PublishError(`a non-required check is failing or unidentified on the PR (mergeable_state unstable): ${why}`);
  let bound = null; // { url, runId, jobId, jobUrl } once the special wait has begun
  let specialDeadline = null; // waitForMergeable's own deadline, fixed when the special wait begins
  // In the special wait the deadline binds every synchronous read that leads
  // to a merge (ready evidence, compare, final revalidation), not only polls:
  // a read that starts before it and returns after it ends the attempt.
  const withinSpecialDeadline = (where) => {
    if (bound && now() >= specialDeadline)
      throw new PublishError(`PR did not become ready with the bound publication-policy check-run successful within ${L.readyTimeout / 1000}s (mergeable_state unstable wait, deadline reached ${where})`);
  };
  const boundJobState = (sha) => {
    const c = readChecks(sha);
    // the required checks and the exact bound decision must still hold
    if (!c.ok) throw unstable(`verify + the bound publication-policy decision are no longer all successful on ${sha}`);
    const url = String(c.pol.target_url || "");
    const run = new RegExp(`^${esc(SERVER)}/${esc(R)}/actions/runs/(\\d+)$`).exec(url);
    if (!run) throw unstable(`the publication-policy decision on ${sha} does not link its GitHub Actions run (${JSON.stringify(c.pol.target_url)})`);
    if (c.pols.some((x) => x !== c.pol && x.created_at === c.pol.created_at && String(x.target_url || "") !== url))
      throw unstable(`the newest publication-policy decisions on ${sha} link different runs at the same time`);
    if (bound && url !== bound.url) throw unstable(`the publication-policy decision on ${sha} now links ${url}, not the bound ${bound.url}`);
    const all = Array.isArray(c.all) ? c.all : null;
    if (!all || all.length >= 100 || (typeof c.total === "number" && c.total !== all.length))
      throw unstable(`the check-run list for ${sha} is incomplete or malformed`);
    const job = new RegExp(`^${esc(SERVER)}/${esc(R)}/actions/runs/${run[1]}/job/\\d+$`);
    const others = all.filter((c2) => c2.name !== "verify"); // verify: validated by readChecks
    const alien = others.find((x) => !x || x.head_sha !== sha || !x.app || x.app.slug !== "github-actions" || !job.test(String(x.details_url || "")));
    if (alien) throw unstable(`unexpected check-run ${JSON.stringify(alien && alien.name)} (app ${JSON.stringify(alien && alien.app && alien.app.slug)}, head ${JSON.stringify(alien && alien.head_sha)}) is not the publication-policy run ${run[1]} on ${sha}`);
    if (others.length !== 1 || others[0].name !== "evaluate" || typeof others[0].id !== "number")
      throw unstable(`expected exactly one identified "evaluate" check-run of publication-policy run ${run[1]} on ${sha}, found ${others.length ? others.map((x) => JSON.stringify(x.name)).join(", ") : "none"}`);
    const e = others[0];
    if (!bound) bound = { url, runId: run[1], jobId: e.id, jobUrl: e.details_url };
    else if (e.id !== bound.jobId || e.details_url !== bound.jobUrl)
      throw unstable(`the bound "evaluate" check-run ${bound.jobId} of run ${bound.runId} was replaced by ${e.id} (${e.details_url}) on ${sha}`);
    if (e.status === "queued" || e.status === "in_progress") return "pending";
    if (e.status === "completed" && e.conclusion === "success") return "success";
    throw unstable(`the publication-policy run ${run[1]} check-run "evaluate" is ${e.status}/${e.conclusion}`);
  };
  const waitForMergeable = async (sha) => {
    const deadline = now() + L.readyTimeout;
    let settle = null; // reads left after the policy job's check-run succeeded
    for (;;) {
      const pull = json([`repos/${R}/pulls/${pr}`]);
      const st = pull.mergeable_state;
      if (pull.state !== "open") throw new PublishError(`PR is ${pull.state}, not open`);
      if (pull.head.sha !== sha) throw new PublishError(`PR head moved from ${sha} to ${pull.head.sha} outside this job`);
      if (!pull.base || pull.base.ref !== base) throw new PublishError(`PR base was changed to ${pull.base.ref}, not ${base}`);
      if (pull.number !== pr || !pull.head || pull.head.ref !== branch || !pull.user || pull.user.id !== BOT_USER_ID || pull.user.type !== "Bot"
        || !String(pull.body || "").includes(`Provenance artifact ${artifactId}.`))
        throw new PublishError(`PR #${pr} no longer matches this publication (number, branch ${branch}, author ${BOT_USER_ID} or artifact ${artifactId} citation)`);
      if (pull.draft) throw new PublishError("PR is a draft");
      if (st === "dirty") throw new PublishError("PR conflicts with the base branch");
      if (st === "behind") return "behind";
      if (st === "unstable" || bound) {
        const job = boundJobState(sha); // binds on the first unstable read
        if (specialDeadline === null) specialDeadline = deadline;
        withinSpecialDeadline("after reading the PR and the bound evidence");
        if (job === "pending" && settle !== null) throw unstable(`the publication-policy check-run on ${sha} went back to pending after it succeeded`);
        if (job === "success" && settle === null) settle = UNSTABLE_SETTLE_POLLS;
        const ready = READY.has(st) && pull.mergeable === true;
        if (!(job === "success" && ready)) {
          if (!ready && st !== "unstable" && !TRANSIENT.has(st) && !(READY.has(st) && pull.mergeable === null))
            throw new PublishError(`unexpected mergeable_state "${st}" (mergeable=${pull.mergeable})`);
          if (job === "success" && settle-- <= 0) throw unstable(`still not ready ${UNSTABLE_SETTLE_POLLS} reads after the publication-policy check-run succeeded (last "${st}")`);
          if (now() >= deadline) throw new PublishError(`PR did not become ready with the bound publication-policy check-run successful within ${L.readyTimeout / 1000}s (mergeable_state unstable wait, deadline reached)`);
          await sleep(L.interval);
          if (now() >= deadline) throw new PublishError(`PR did not become ready with the bound publication-policy check-run successful within ${L.readyTimeout / 1000}s (mergeable_state unstable wait, deadline reached)`);
          continue;
        }
        // the same bound job succeeded and the PR is ready: the checks below still apply
      }
      if (READY.has(st) && pull.mergeable === true) {
        const cmp = json([`repos/${R}/compare/${base}...${sha}`]);
        withinSpecialDeadline("after the compare read");
        if (cmp.behind_by !== 0) return "behind";
        if (cmp.status !== "ahead") throw new PublishError(`unexpected comparison with ${base}: ${cmp.status}`);
        return "ready";
      }
      if (!TRANSIENT.has(st) && !(READY.has(st) && pull.mergeable === null))
        throw new PublishError(`unexpected mergeable_state "${st}" (mergeable=${pull.mergeable})`);
      if (now() >= deadline) throw new PublishError(`PR stayed "${st}" for ${L.readyTimeout / 1000}s after its checks passed`);
      await sleep(L.interval);
    }
  };

  let mergeSha;
  try {
    await waitForChecks(head);
    // The provenance artifact names this exact head SHA. Updating the branch
    // would create a head no artifact attests, so a base that moved is not
    // merged: the PR is closed (verified) and the next run publishes.
    if ((await waitForMergeable(head)) !== "ready") throw new PublishError(`${base} moved after the provenance was recorded for ${head}; not updating the branch (a new head would have no provenance)`);
    if (!checksFor(head)) throw new PublishError(`checks on ${head} are no longer all successful`); // re-confirm right before merging
    if (bound && boundJobState(head) !== "success") throw unstable(`the bound publication-policy check-run on ${head} is no longer successful right before the merge`);
    withinSpecialDeadline("after the final revalidation, before the merge request");
    const m = json(["-X", "PUT", `repos/${R}/pulls/${pr}/merge`, "-f", `sha=${head}`, "-f", "merge_method=squash",
      "-f", `commit_title=${title} (#${pr})`]);
    if (!m.merged || !m.sha) throw new PublishError(`merge refused: ${m.message || "unknown"}`);
    mergeSha = m.sha;
  } catch (e) {
    // Before claiming anything, read the PR's actual state: an error during or
    // after the merge request does not prove the merge did not happen.
    let now_;
    try { now_ = json([`repos/${R}/pulls/${pr}`]); } catch (readErr) { now_ = null; }
    if (now_ && now_.merged === true)
      throw new PublishError(`merge outcome reconciled after an error (${e.message}): PR #${pr} IS merged as ${now_.merge_commit_sha}; deployment NOT confirmed. Needs human review.`);
    if (!now_ || typeof now_.merged !== "boolean")
      throw new PublishError(`NOT confirmed: ${e.message}; and the merge state of PR #${pr} is UNKNOWN (could not be re-read). PR left as is; needs human review.`);
    // verified not merged: close first; the explanatory comment is best-effort and independent
    try { gh(["-X", "PATCH", `repos/${R}/pulls/${pr}`, "-f", "state=closed"]); }
    catch (closeErr) { log(`warning: could not close PR #${pr}: ${closeErr.message}`); }
    try { gh(["-X", "POST", `repos/${R}/issues/${pr}/comments`, "-f", `body=Publication aborted; verified not merged: ${e.message}`]); }
    catch (commentErr) { log(`warning: could not comment on PR #${pr}: ${commentErr.message}`); }
    throw new PublishError(`NOT published: ${e.message}`);
  }
  log(`Merged PR #${pr} at verified head ${head} -> ${mergeSha}`);

  if (!production) {
    log(`Canary base "${base}": merge verified; Pages deployment check skipped (Pages serves the default branch only).`);
    return { published: "canary", pr, head, mergeSha };
  }

  // the deployed record must be byte-identical to the merged one
  const expected = Buffer.from(gh([`repos/${R}/contents/observatory/latest.json?ref=${mergeSha}`], { raw: true }));
  const want = sha256(expected);
  let deadline = now() + L.pagesTimeout;
  for (;;) {
    const b = json([`repos/${R}/pages/builds/latest`]);
    if (b.commit === mergeSha && b.status === "built") break;
    if (b.commit === mergeSha && b.status === "errored") throw new PublishError(`merged as ${mergeSha} but the Pages build errored; deployment NOT confirmed`);
    if (now() >= deadline) throw new PublishError(`merged as ${mergeSha} but no completed Pages build for it; deployment NOT confirmed`);
    await sleep(L.interval);
  }
  const host = readFile("CNAME").trim();
  const url = `https://${host}/observatory/latest.json?v=${mergeSha}`;
  deadline = now() + L.liveTimeout;
  let got = null;
  for (;;) {
    try { got = sha256(await fetchBytes(url)); } catch (e) { got = `error: ${e.message}`; }
    if (got === want) break;
    if (now() >= deadline) throw new PublishError(`merged as ${mergeSha} but deployed latest.json sha256 ${got} != ${want}; deployment NOT confirmed`);
    await sleep(L.interval);
  }
  log(`Published: PR #${pr}, merge ${mergeSha}, deployed latest.json sha256 ${want} matches.`);
  return { published: true, pr, head, mergeSha, sha256: want };
}

/* ---------------- CLI (observatory workflow) ---------------- */
function realDeps() {
  const { execFileSync } = require("child_process");
  const fs = require("fs");
  const https = require("https");
  return {
    gh: (args, o = {}) => execFileSync("gh", ["api", ...(o.raw ? ["-H", "Accept: application/vnd.github.raw"] : []), ...args],
      { encoding: o.raw ? "buffer" : "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "inherit"] }),
    git: (args) => execFileSync("git", args, { encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] }),
    fetchBytes: (url) => new Promise((resolve, reject) => {
      https.get(url, { headers: { "cache-control": "no-cache", "user-agent": "spamcrackers-observatory-publisher" }, timeout: 15000 }, (r) => {
        if (r.statusCode !== 200) { r.resume(); return reject(new Error(`HTTP ${r.statusCode}`)); }
        const parts = []; r.on("data", (c) => parts.push(c)); r.on("end", () => resolve(Buffer.concat(parts))); r.on("error", reject);
      }).on("timeout", function () { this.destroy(new Error("timeout")); }).on("error", reject);
    }),
    sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
    log: (s) => console.log(s),
    readFile: (p) => fs.readFileSync(p, "utf8"),
    writeFile: (p, data) => { fs.mkdirSync(require("path").dirname(p), { recursive: true }); fs.writeFileSync(p, data, { flag: "wx" }); }, // never overwrites
    // the one tracked file prepare rewrites on the attempt branch (target catalog, GM-036)
    writeTracked: (p, data) => { if (p !== "catalog.json") throw new PublishError(`refusing to write ${p}`); fs.writeFileSync(p, data); },
    setOutput: (k, v) => { if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, `${k}=${v}\n`); },
    now: () => Date.now(),
  };
}

module.exports = { publish, PublishError, PATHS };
if (require.main === module) {
  if (!["prepare", "open"].includes(process.env.PUBLISH_STAGE)) { console.error("::error::PUBLISH_STAGE must be prepare or open"); process.exit(1); }
  publish(process.env, realDeps()).then((r) => {
    if (process.env.GITHUB_STEP_SUMMARY) require("fs").appendFileSync(process.env.GITHUB_STEP_SUMMARY, "```\n" + JSON.stringify(r, null, 2) + "\n```\n");
  }, (e) => { console.error(`::error::${e.message}`); process.exit(1); });
}
