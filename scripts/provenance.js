/*
 * Exact-attempt provenance for automated Observatory publication (Issue #44,
 * GM-20261219-SC-44-DESIGN-014, option A: run-scoped artifact).
 *
 * The measurement job (observe.yml, PR mode) runs in three steps:
 *   1. publish-measurement.js PUBLISH_STAGE=prepare: reconcile, commit, push
 *      the attempt branch, and write provenance.json for the pushed head SHA;
 *   2. actions/upload-artifact (pinned) uploads it as a one-day artifact named
 *      artifactName(run, attempt, headSha), only if step 1 succeeded;
 *   3. publish-measurement.js PUBLISH_STAGE=open: opens the PR, citing the
 *      uploaded artifact id, only if step 2 succeeded.
 * publication-policy.js then requires exactly one such artifact on the cited
 * run, checks its API metadata, downloads it and requires every field to equal
 * the PR.
 *
 * What this proves, and what it does not:
 *  - Only steps of run R can write run R's artifacts (the job's runtime
 *    token). Those steps run observe.yml and scripts/ at the run's head_sha,
 *    which must be the default branch. Trust therefore rests on that pinned
 *    workflow revision and on GitHub's artifact service.
 *  - The artifact API reports the run, not the attempt. The attempt is bound
 *    by the artifact name and contents, which trusted code writes from
 *    GITHUB_RUN_ATTEMPT; it is not an independent API attestation.
 *  - The artifact is made before the PR exists, so it cannot name the PR
 *    number. The PR is bound by: the artifact must predate the PR and name
 *    its exact head SHA, branch and base; the PR body must cite the artifact
 *    id; the cited run attempt must be exactly in_progress; and the head branch
 *    must have exactly one PR, ever, at that exact head. A same-head duplicate
 *    or a reopened PR after the run finished therefore fails.
 *  - Target pinning (GM-20261219-SC-44-CLOSURE-016): the job measures on the
 *    trusted default-branch checkout, then builds the publication commit on
 *    the target branch's tip as pinned by SHA (baseSha) before attestation.
 *    The record names that tip, and the policy requires the PR head's only
 *    parent to be it. A target that moves after the pin is never followed:
 *    the PR is behind, closed verified unmerged, and nothing is published.
 *  - Decision binding: a passing policy posts the exact decision text
 *    decisionFor({ number, base, artifactId, digest }) as its status
 *    description, on the exact head SHA. The publisher merges only on a
 *    success whose text equals the decision for ITS PR number, destination
 *    and uploaded artifact id/digest; any other text (stale, another PR,
 *    another destination, another artifact) or an ambiguous newest status
 *    fails closed.
 *
 * Residual risk, stated, not overclaimed: this is operational content
 * authorization under a single trusted publisher model (the default-branch
 * revision of observe.yml, publication-policy.yml and scripts/, the App's bot
 * account, GitHub Actions statuses and the artifact service). The record
 * authorizes the prepared content, branch, target tip, destination and
 * intended attempt. It is NOT independent cryptographic attestation of which
 * process created the PR; the PR is bound by the stable App author, the one
 * PR ever for its attempt branch, the artifact citation and timing, and the
 * bound policy decision. A status description is writable by anyone holding
 * statuses: write on the repository with the github-actions identity; that
 * boundary is the existing one and is not widened here.
 *
 * Pure functions only; no network, no filesystem.
 */
"use strict";
const crypto = require("crypto");
const zlib = require("zlib");

const SCHEMA = 1;
// Stable GitHub user id of the App's bot account
// (sohadot-observatory-publisher[bot]), NOT the App id. Logins can change;
// this id does not.
const BOT_USER_ID = 370810148;
const ENTRY = "provenance.json";
const MAX_ARCHIVE = 4096;   // bytes, the whole zip
const MAX_ENTRY = 2048;     // bytes, provenance.json uncompressed
const RETENTION_MS = 24 * 3600e3;
const SHA_RE = /^[0-9a-f]{40}$/;
const KEYS = ["schema", "repo", "run", "attempt", "workflowRef", "workflowSha", "branch", "base", "baseSha", "headSha", "date"];
const MAX_STATUS_DESCRIPTION = 140; // GitHub commit status description limit

const artifactName = (run, attempt, headSha) => `observatory-provenance-${run}-${attempt}-${headSha}`;
const attemptPrefix = (run, attempt) => `observatory-provenance-${run}-${attempt}-`;
const workflowRefFor = (repo, branch) => `${repo}/.github/workflows/observe.yml@refs/heads/${branch}`;
const normalizeDigest = (d) => { const m = /^(?:sha256:)?([0-9a-f]{64})$/.exec(String(d || "")); return m ? `sha256:${m[1]}` : null; };
// The one affirmative decision text: posted by the policy, required verbatim by
// the publisher. Returns null when any part is malformed or the text would not
// fit GitHub's status description (then nothing can be approved).
function decisionFor({ number, base, artifactId, digest }) {
  const d = normalizeDigest(digest);
  if (!Number.isInteger(number) || number <= 0 || !/^[A-Za-z0-9._/-]+$/.test(String(base || "")) || !/^[1-9]\d*$/.test(String(artifactId)) || !d) return null;
  const s = `approved #${number} -> ${base} artifact ${artifactId} ${d}`;
  return s.length <= MAX_STATUS_DESCRIPTION ? s : null;
}

// canonical bytes: fixed key order, no whitespace, trailing newline
function buildRecord(f) {
  const o = { schema: SCHEMA };
  for (const k of KEYS.slice(1)) o[k] = String(f[k]);
  return JSON.stringify(o) + "\n";
}

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; }
  return t;
})();
function crc32(buf) { let c = 0xffffffff; for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; }

/**
 * Reads the single entry of a small zip, in memory only. Rejects anything but
 * exactly one regular, unencrypted, stored or deflated entry named
 * provenance.json within the size limits, with consistent local and central
 * headers and a matching CRC. Never touches the filesystem, so there is no
 * extraction path to abuse. Returns { ok, data?, error? }.
 */
function readSingleEntryZip(buf) {
  const fail = (error) => ({ ok: false, error });
  if (!Buffer.isBuffer(buf)) return fail("archive missing");
  if (buf.length < 22 || buf.length > MAX_ARCHIVE) return fail(`archive size ${buf.length} outside 22..${MAX_ARCHIVE} bytes`);
  let e = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 22 - 0xffff); i--) if (buf.readUInt32LE(i) === 0x06054b50) { e = i; break; }
  if (e < 0) return fail("no end-of-central-directory record");
  if (buf.readUInt16LE(e + 4) !== 0 || buf.readUInt16LE(e + 6) !== 0) return fail("multi-disk archive");
  const nThis = buf.readUInt16LE(e + 8), nAll = buf.readUInt16LE(e + 10);
  if (nThis !== 1 || nAll !== 1) return fail(`archive holds ${nAll} entries, not exactly 1`);
  const cdSize = buf.readUInt32LE(e + 12), cdOff = buf.readUInt32LE(e + 16);
  if (cdOff + cdSize !== e) return fail("central directory is not contiguous with its end record");
  if (buf.readUInt16LE(e + 20) !== buf.length - e - 22) return fail("trailing or truncated archive comment");
  if (cdSize < 46 || buf.readUInt32LE(cdOff) !== 0x02014b50) return fail("bad central directory header");
  const flags = buf.readUInt16LE(cdOff + 8), method = buf.readUInt16LE(cdOff + 10);
  const crc = buf.readUInt32LE(cdOff + 16), csize = buf.readUInt32LE(cdOff + 20), usize = buf.readUInt32LE(cdOff + 24);
  const nlen = buf.readUInt16LE(cdOff + 28), xlen = buf.readUInt16LE(cdOff + 30), clen = buf.readUInt16LE(cdOff + 32);
  const lho = buf.readUInt32LE(cdOff + 42);
  if (46 + nlen + xlen + clen !== cdSize) return fail("central directory size mismatch");
  if (flags & 0x0041) return fail("encrypted entry");
  if (method !== 0 && method !== 8) return fail(`unsupported compression method ${method}`);
  const name = buf.toString("utf8", cdOff + 46, cdOff + 46 + nlen);
  if (name !== ENTRY) return fail(`entry is ${JSON.stringify(name)}, not ${ENTRY}`);
  if (usize > MAX_ENTRY || csize > MAX_ARCHIVE) return fail(`entry size ${usize} exceeds ${MAX_ENTRY} bytes`);
  if (lho + 30 > cdOff || buf.readUInt32LE(lho) !== 0x04034b50) return fail("bad local header");
  const lmethod = buf.readUInt16LE(lho + 8), lnlen = buf.readUInt16LE(lho + 26), lxlen = buf.readUInt16LE(lho + 28);
  if (lmethod !== method || buf.toString("utf8", lho + 30, lho + 30 + lnlen) !== name) return fail("local and central headers disagree");
  const start = lho + 30 + lnlen + lxlen;
  if (start + csize > cdOff) return fail("entry data overruns the central directory");
  const raw = buf.subarray(start, start + csize);
  let data;
  try { data = method === 0 ? Buffer.from(raw) : zlib.inflateRawSync(raw, { maxOutputLength: MAX_ENTRY }); }
  catch (err) { return fail(`entry does not decompress (${err.code || err.message})`); }
  if (data.length !== usize) return fail(`entry is ${data.length} bytes, header says ${usize}`);
  if (crc32(data) !== crc) return fail("entry CRC mismatch");
  return { ok: true, data };
}

/**
 * Checks the provenance evidence for one automated PR. All inputs are data
 * the caller fetched; returns the list of violations (empty = proven as far
 * as this design can prove it; see the header for the limits).
 *
 * ctx: { repo, defaultBranch, runId, attempt, date, now,
 *        pr:   { number, headRef, headSha, headParents, baseRef, createdAt, body },
 *        run:  { id, head_sha, run_started_at, repository: { id, full_name } },
 *        prsForHead: { complete, list }   (every PR ever opened from headRef)
 *        artifacts:  { complete, list }   (every artifact of the run)
 *        archive: Buffer | null }         (download of the selected artifact)
 */
function checkProvenance(ctx) {
  const v = [];
  const { repo, runId, attempt, date, pr, run } = ctx;
  const def = ctx.defaultBranch || "main";
  const now = Number.isFinite(ctx.now) ? ctx.now : Date.now();

  // the trusted revision the run executed
  if (!run || String(run.id) !== String(runId)) v.push(`run record does not match run ${runId}`);
  if (!run || !SHA_RE.test(String(run.head_sha))) v.push(`run ${runId} has no exact workflow commit SHA`);
  if (!run || !run.repository || run.repository.full_name !== repo || !Number.isInteger(run.repository.id)) v.push(`run ${runId} does not belong to ${repo}`);
  if (!SHA_RE.test(String(pr.headSha))) v.push("PR head SHA is missing or malformed");

  // exact PR identity: one PR, ever, from this attempt branch
  const P = ctx.prsForHead;
  if (!P || !P.complete || !Array.isArray(P.list)) v.push(`PR list for ${pr.headRef} is incomplete or unreadable`);
  else if (P.list.length !== 1) v.push(`${P.list.length} PRs exist for ${pr.headRef}; exactly one is allowed (duplicate or replayed PR)`);
  else {
    const x = P.list[0];
    if (!x || x.number !== pr.number) v.push(`the PR for ${pr.headRef} is #${x && x.number}, not #${pr.number}`);
    else if (!x.head || x.head.ref !== pr.headRef || x.head.sha !== pr.headSha || !x.head.repo || x.head.repo.full_name !== repo
      || !x.base || x.base.ref !== pr.baseRef || !x.base.repo || x.base.repo.full_name !== repo)
      v.push(`the PR for ${pr.headRef} does not match this head SHA/branch/base exactly`);
    else if (!x.user || x.user.id !== BOT_USER_ID || x.user.type !== "Bot") v.push(`the PR for ${pr.headRef} is not authored by bot user ${BOT_USER_ID}`);
  }

  // complete artifact inventory; exactly one provenance artifact for this attempt
  const A = ctx.artifacts;
  const want = artifactName(runId, attempt, pr.headSha);
  let art = null;
  if (!A || !A.complete || !Array.isArray(A.list)) v.push(`artifact inventory of run ${runId} is incomplete or unreadable`);
  else {
    const mine = A.list.filter((a) => a && typeof a.name === "string" && a.name.startsWith(attemptPrefix(runId, attempt)));
    if (mine.length === 0) v.push(`no provenance artifact for run ${runId} attempt ${attempt}`);
    else if (mine.length > 1) v.push(`${mine.length} provenance artifacts for run ${runId} attempt ${attempt}; exactly one is allowed`);
    else if (mine[0].name !== want) v.push(`provenance artifact ${mine[0].name} does not name head ${pr.headSha}`);
    else art = mine[0];
  }
  if (art) {
    const created = Date.parse(art.created_at), expires = Date.parse(art.expires_at);
    const started = run ? Date.parse(run.run_started_at) : NaN, prCreated = Date.parse(pr.createdAt);
    if (!Number.isInteger(art.id) || art.id <= 0) v.push("provenance artifact id is missing");
    if (art.expired !== false) v.push("provenance artifact is expired or its expiry is unknown");
    if (!art.workflow_run || String(art.workflow_run.id) !== String(runId)) v.push(`provenance artifact does not belong to run ${runId}`);
    else {
      if (!run || art.workflow_run.head_sha !== run.head_sha) v.push("provenance artifact was not made at the run's workflow commit");
      if (!run || !run.repository || art.workflow_run.repository_id !== run.repository.id) v.push("provenance artifact belongs to another repository");
    }
    if (!Number.isInteger(art.size_in_bytes) || art.size_in_bytes < 22 || art.size_in_bytes > MAX_ARCHIVE) v.push(`provenance artifact size ${art.size_in_bytes} outside 22..${MAX_ARCHIVE} bytes`);
    if (!Number.isFinite(created) || !Number.isFinite(expires) || !Number.isFinite(started) || !Number.isFinite(prCreated)) v.push("provenance artifact or PR timestamps are missing");
    else {
      if (created < started) v.push(`provenance artifact predates attempt ${attempt} of run ${runId}`);
      if (created > prCreated) v.push("provenance artifact was made after the PR was opened");
      if (expires - created > RETENTION_MS + 3600e3) v.push("provenance artifact retention exceeds one day");
      if (expires <= now) v.push("provenance artifact has expired");
    }
    const dm = /^sha256:([0-9a-f]{64})$/.exec(String(art.digest || ""));
    if (!dm) v.push("provenance artifact has no sha256 digest");
    if (!String(pr.body || "").includes(`Provenance artifact ${art.id}.`)) v.push(`PR body does not cite provenance artifact ${art.id}`);
    const buf = ctx.archive;
    if (!Buffer.isBuffer(buf)) v.push("provenance artifact could not be downloaded");
    else {
      if (buf.length !== art.size_in_bytes) v.push(`downloaded archive is ${buf.length} bytes, API says ${art.size_in_bytes}`);
      if (dm && crypto.createHash("sha256").update(buf).digest("hex") !== dm[1]) v.push("downloaded archive does not match the artifact digest");
      const z = readSingleEntryZip(buf);
      if (!z.ok) v.push(`provenance archive rejected: ${z.error}`);
      else {
        let rec = null;
        try { rec = JSON.parse(z.data.toString("utf8")); } catch { rec = null; }
        if (!rec || typeof rec !== "object" || Array.isArray(rec)) v.push("provenance record is not a JSON object");
        else {
          const keys = Object.keys(rec).sort().join(","), wantKeys = [...KEYS].sort().join(",");
          if (keys !== wantKeys) v.push(`provenance record fields are ${keys}, not ${wantKeys}`);
          // the publication commit was built on the pinned target tip: its only parent
          const parents = Array.isArray(pr.headParents) ? pr.headParents : null;
          if (!parents || parents.length !== 1 || !SHA_RE.test(String(parents[0])))
            v.push(`PR head ${pr.headSha} does not have exactly one known parent (${parents ? parents.length : "unreadable"})`);
          const expect = { schema: SCHEMA, repo, run: String(runId), attempt: String(attempt), workflowRef: workflowRefFor(repo, def),
            workflowSha: run && run.head_sha, branch: pr.headRef, base: pr.baseRef, baseSha: parents && parents.length === 1 ? parents[0] : null, headSha: pr.headSha, date };
          for (const k of KEYS) if (rec[k] !== expect[k]) v.push(`provenance ${k} is ${JSON.stringify(rec[k])}, expected ${JSON.stringify(expect[k])}`);
          if (!SHA_RE.test(String(rec.baseSha))) v.push("provenance baseSha is not an exact commit SHA");
        }
      }
    }
  }
  if (ctx.out && art && !v.length) ctx.out.artifact = { id: art.id, digest: art.digest };
  return v;
}

module.exports = { SCHEMA, BOT_USER_ID, ENTRY, MAX_ARCHIVE, MAX_ENTRY, MAX_STATUS_DESCRIPTION, KEYS, artifactName, attemptPrefix, workflowRefFor,
  normalizeDigest, decisionFor, buildRecord, readSingleEntryZip, crc32, checkProvenance };
