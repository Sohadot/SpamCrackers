/*
 * SpamCrackers tool core: the decision logic behind the homepage tool, kept
 * free of the DOM so it can be tested offline (scripts/test/tool-core.test.js).
 *
 * Principles (SC-PSI-001, Phase 1):
 *  - A grade is only given when DNS actually answered every question it rests
 *    on. A transport failure, SERVFAIL, REFUSED, a nonexistent domain or a
 *    partial answer yields an explicit non-verdict state, never a sample
 *    result and never a score.
 *  - The message heuristic can raise warnings, but it never says a message is
 *    clean or safe because nothing matched.
 */
(function (root, factory) {
  var api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.SCTool = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  /* ---------- DNS evidence ---------- */

  // RCODEs as returned in the "Status" field of DNS-over-HTTPS JSON answers.
  var RCODE = { NOERROR: 0, SERVFAIL: 2, NXDOMAIN: 3, REFUSED: 5 };

  // One DoH response -> "ok" | "nxdomain" | "error".
  // A transport failure (fetch threw, non-2xx, bad JSON) must be passed as null.
  // A truncated answer (TC) or one whose shape is not the DoH JSON format is
  // unusable evidence, so it counts as an error.
  function dnsOutcome(json) {
    if (!json || typeof json !== "object" || Array.isArray(json)) return "error";
    if (typeof json.Status !== "number") return "error";
    if (json.TC === true) return "error";
    if (json.Answer !== undefined) {
      if (!Array.isArray(json.Answer)) return "error";
      for (var i = 0; i < json.Answer.length; i++) {
        var a = json.Answer[i];
        if (!a || typeof a !== "object" || typeof a.type !== "number" || typeof a.data !== "string") return "error";
      }
    }
    if (json.Status === RCODE.NOERROR) return "ok";
    if (json.Status === RCODE.NXDOMAIN) return "nxdomain";
    return "error";
  }

  // Bind a DoH answer to the question that was asked, as the weekly
  // measurement does (scripts/observatory-core.js classify()). Returns the
  // answer unchanged when it is consistent, otherwise an {invalid} marker that
  // dnsOutcome treats as an error. Non-objects pass through to dnsOutcome.
  //  - a Question section, when present, must name the queried name and type;
  //  - NXDOMAIN must not carry records of the queried type.
  var TYPE = { TXT: 16, MX: 15 };
  function normName(s) { return String(s).toLowerCase().replace(/\.$/, ""); }
  function checkAnswer(json, name, type) {
    if (!json || typeof json !== "object" || Array.isArray(json)) return json;
    var t = typeof type === "number" ? type : TYPE[type];
    if (json.Question !== undefined) {
      var q = Array.isArray(json.Question) ? json.Question[0] : null;
      if (!q || typeof q !== "object" || normName(q.name) !== normName(name) || q.type !== t)
        return { invalid: "answer for a different question" };
    }
    if (json.Status === RCODE.NXDOMAIN && Array.isArray(json.Answer) &&
        json.Answer.some(function (a) { return a && a.type === t; }))
      return { invalid: "NXDOMAIN answer carrying records" };
    return json;
  }

  // Records of one type from a usable NOERROR answer; [] for anything else.
  function answers(json, type) {
    if (dnsOutcome(json) !== "ok") return [];
    // A NOERROR answer with no records (NODATA) legitimately omits Answer.
    return (json.Answer || []).filter(function (a) { return a && a.type === type; });
  }

  function txtRecords(json) {
    return answers(json, 16).map(function (a) {
      return String(a.data).replace(/^"|"$/g, "").replace(/" +"/g, "");
    });
  }

  // Decide whether the collected DNS evidence supports a verdict.
  //   ev.root  : TXT answer for the domain (null on transport failure)
  //   ev.dmarc : TXT answer for _dmarc.<domain>
  //   ev.mx    : MX answer for the domain
  //   ev.dkim  : array of TXT answers for <selector>._domainkey.<domain>
  //              (omit for the lite, DKIM-free grading)
  // Returns {state:"complete"} or {state:"nxdomain"|"unavailable"|"incomplete", reason}.
  function assessEvidence(ev) {
    var rootO = dnsOutcome(ev.root);
    if (ev.root == null) return { state: "unavailable", reason: "The DNS resolver could not be reached, so no records were read." };
    if (rootO === "nxdomain") {
      // Corroborate with the MX query when it answered.
      var mxO = ev.mx == null ? "error" : dnsOutcome(ev.mx);
      if (mxO === "ok") return { state: "incomplete", reason: "DNS gave contradictory answers about whether this domain exists." };
      return { state: "nxdomain", reason: "This domain does not exist in DNS (NXDOMAIN). There is nothing to grade." };
    }
    if (rootO !== "ok") return { state: "incomplete", reason: "DNS did not return a usable answer for the domain's TXT records (" + statusOf(ev.root) + ")." };

    if (ev.mx == null || dnsOutcome(ev.mx) !== "ok")
      return { state: "incomplete", reason: "The MX lookup did not return a usable answer" + suffix(ev.mx) + "." };

    // _dmarc.<domain> not existing is normal: it means "no DMARC record".
    var dO = ev.dmarc == null ? "error" : dnsOutcome(ev.dmarc);
    if (dO === "error") return { state: "incomplete", reason: "The DMARC lookup did not return a usable answer" + suffix(ev.dmarc) + "." };

    if (Array.isArray(ev.dkim)) {
      var hit = findDkim(ev.dkim);
      if (!hit) {
        var failed = ev.dkim.filter(function (j) { return j == null || dnsOutcome(j) === "error"; }).length;
        if (failed > 0) return { state: "incomplete", reason: failed + " of " + ev.dkim.length + " DKIM selector lookups failed, so a missing DKIM key cannot be concluded." };
      }
    }
    return { state: "complete" };
  }

  // Human-readable cause of an unusable answer.
  function statusOf(j) {
    if (j == null) return "no response";
    if (typeof j === "object" && typeof j.invalid === "string") return j.invalid;
    if (typeof j !== "object" || typeof j.Status !== "number") return "malformed answer";
    if (j.TC === true) return "truncated answer";
    var names = { 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED" };
    if (j.Status === 0) return "malformed answer";
    return "status " + j.Status + (names[j.Status] ? " " + names[j.Status] : "");
  }
  function suffix(j) { return " (" + statusOf(j) + ")"; }

  function findDkim(list, selectors) {
    for (var i = 0; i < list.length; i++) {
      if (dnsOutcome(list[i]) !== "ok") continue; // unusable answers prove nothing
      var recs = txtRecords(list[i]);
      var hit = recs.find(function (r) { return /v=DKIM1/i.test(r) && /(^|;)\s*p=\s*[A-Za-z0-9+/]/.test(r); }) ||
        recs.find(function (r) { return /(^|;)\s*p=[A-Za-z0-9+/]{20,}/.test(r); });
      if (hit) return { sel: selectors ? selectors[i] : i, rec: hit };
    }
    return null;
  }

  /* ---------- bounded DNS lookup (browser) ---------- */

  // The only DNS endpoint the pages use (Google Public DNS, JSON API).
  var DOH_URL = "https://dns.google/resolve";
  // A lookup that has not fully answered (headers AND body) within this time
  // is abandoned and counts as a transport failure: no grade rests on it.
  // Same bound as the weekly measurement (scripts/observatory-core.js).
  var DNS_TIMEOUT_MS = 8000;

  // One DoH lookup. Resolves with the checked answer (checkAnswer) or rejects
  // on a transport failure, a non-2xx status, bad JSON or the time limit.
  // opts: {fetch, timeoutMs, setTimeout, clearTimeout, AbortController}
  // (injectable so a hung request can be tested offline).
  function dohQuery(name, type, opts) {
    opts = opts || {};
    var fetchFn = opts.fetch || (typeof fetch === "function" ? fetch : null);
    var setT = opts.setTimeout || setTimeout, clearT = opts.clearTimeout || clearTimeout;
    var AC = opts.AbortController !== undefined ? opts.AbortController : (typeof AbortController === "function" ? AbortController : null);
    var ms = opts.timeoutMs == null ? DNS_TIMEOUT_MS : opts.timeoutMs;
    return new Promise(function (resolve, reject) {
      if (!fetchFn) { reject(new Error("no fetch")); return; }
      var settled = false, ctrl = AC ? new AC() : null;
      var timer = setT(function () {
        if (settled) return;
        settled = true;
        if (ctrl) { try { ctrl.abort(); } catch (_) {} }
        reject(new Error("dns timeout after " + ms + "ms"));
      }, ms);
      function finish(fn, v) { if (settled) return; settled = true; clearT(timer); fn(v); }
      var init = { headers: { accept: "application/dns-json" } };
      if (ctrl) init.signal = ctrl.signal;
      var p;
      try { p = fetchFn(DOH_URL + "?name=" + encodeURIComponent(name) + "&type=" + type, init); }
      catch (e) { finish(reject, e); return; }
      Promise.resolve(p)
        .then(function (r) { if (!r || !r.ok) throw new Error("dns " + (r && r.status)); return r.json(); })
        .then(function (j) { finish(resolve, checkAnswer(j, name, type)); },
              function (e) { finish(reject, e); });
    });
  }

  // A deep link (?scan= or #scan=) schedules a check a moment after load.
  // It may only run if the visitor has done nothing since: no other check
  // started (run sequence unchanged), no edit to the domain field and no tab
  // change by the visitor (intent revision unchanged; an edit that is undone
  // or a tab round-trip still counts), and, as a backstop, the field still
  // holds the linked domain and the domain tab is shown.
  function deepLinkMayRun(scheduled, now) {
    return !!scheduled && !!now && now.seq === scheduled.seq &&
      typeof now.rev === "number" && now.rev === scheduled.rev &&
      now.value === scheduled.value && now.mode === "domain";
  }

  /* ---------- SPF policy (RFC 7208), shared by every grade ---------- */

  // One SPF record is "v=spf1" followed by a space or the end of the string
  // ("v=spf10" is not SPF). Everything else in the TXT set is ignored.
  function isSpfRecord(t) { return /^v=spf1( |$)/i.test(String(t)); }

  var SPF_MECH = /^([+\-~?]?)(all|include|a|mx|ptr|ip4|ip6|exists)(?=$|[:\/])(.*)$/i;
  var SPF_MOD = /^([a-z][a-z0-9_.\-]*)=(.*)$/i;

  // ----- RFC 7208 §12 grammar for the text after a mechanism's name -----
  // IPv4: four decimal octets 0-255 without leading zeros (qnum).
  function spfIp4(t) {
    var p = t.split(".");
    return p.length === 4 && p.every(function (o) { return /^(0|[1-9]\d{0,2})$/.test(o) && +o <= 255; });
  }
  // IPv6 (RFC 4291 text form): 8 groups of 1-4 hex digits, at most one "::",
  // optionally ending in an IPv4 address that stands for the last two groups.
  function spfIp6(t) {
    if (!/^[0-9a-f:.]+$/i.test(t)) return false;
    var halves = t.split("::");
    if (halves.length > 2) return false;
    var groups = 0;
    for (var h = 0; h < halves.length; h++) {
      if (halves[h] === "") continue;
      var g = halves[h].split(":");
      for (var k = 0; k < g.length; k++) {
        if (k === g.length - 1 && h === halves.length - 1 && g[k].indexOf(".") > -1) {
          if (!spfIp4(g[k])) return false;
          groups += 2;
        } else if (/^[0-9a-f]{1,4}$/i.test(g[k])) groups += 1;
        else return false;
      }
    }
    return halves.length === 2 ? groups <= 7 : groups === 8;
  }
  function spfCidr(t, max) { return /^(0|[1-9]\d{0,2})$/.test(t) && +t <= max; }
  // macro-string: literals %x21-24 / %x26-7E and macro-expands. A macro letter
  // in a domain-spec is one of s l o d i p h v (c r t are only allowed in exp
  // text); transformers are digits and an optional "r"; delimiters are
  // . - + , / _ =  (RFC 7208 §7.1). Returns the tokens, or null if invalid.
  function spfMacroTokens(t) {
    var out = [], i = 0;
    while (i < t.length) {
      if (t.charAt(i) === "%") {
        // transformers: digits (if any) must not be all zeros (RFC 7208 §7.3)
        var m = /^%\{[slodiphv](\d*)r?[.\-+,\/_=]*\}/i.exec(t.slice(i));
        if (m && !/^0+$/.test(m[1])) { out.push({ macro: true, text: m[0] }); i += m[0].length; continue; }
        if (/^%[%_\-]/.test(t.slice(i, i + 2))) { out.push({ macro: true, text: t.slice(i, i + 2) }); i += 2; continue; }
        return null;
      }
      var c = t.charCodeAt(i);
      if (c < 0x21 || c > 0x7e) return null;
      out.push({ macro: false, text: t.charAt(i) }); i++;
    }
    return out;
  }
  // domain-spec = macro-string domain-end; domain-end = "." toplabel ["."] / macro-expand
  var SPF_TOPLABEL = /\.([A-Za-z0-9]*[A-Za-z][A-Za-z0-9]*|[A-Za-z0-9]+-[A-Za-z0-9\-]*[A-Za-z0-9])\.?$/;
  function spfDomainSpec(t) {
    var tok = spfMacroTokens(t);
    if (!tok || !tok.length) return false;
    if (tok[tok.length - 1].macro) return true;
    var lit = "";
    for (var i = tok.length - 1; i >= 0 && !tok[i].macro; i--) lit = tok[i].text + lit;
    return SPF_TOPLABEL.test(lit);
  }
  // [":" domain-spec] [ip4-cidr] ["//" ip6-cidr], as for a and mx.
  function spfDualCidr(rest) {
    var m = /^(.*?)(?:\/(\d+))?(?:\/\/(\d+))?$/.exec(rest);
    var dom = m[1], c4 = m[2], c6 = m[3];
    if (c4 !== undefined && !spfCidr(c4, 32)) return false;
    if (c6 !== undefined && !spfCidr(c6, 128)) return false;
    return dom === "" || (dom.charAt(0) === ":" && spfDomainSpec(dom.slice(1)));
  }
  function spfArgOk(name, rest) {
    var m;
    switch (name) {
      case "all": return rest === "";
      case "include": case "exists": return rest.charAt(0) === ":" && spfDomainSpec(rest.slice(1));
      case "ptr": return rest === "" || (rest.charAt(0) === ":" && spfDomainSpec(rest.slice(1)));
      case "a": case "mx": return spfDualCidr(rest);
      case "ip4":
        m = /^:([^\/]+)(?:\/(\d+))?$/.exec(rest);
        return !!m && spfIp4(m[1]) && (m[2] === undefined || spfCidr(m[2], 32));
      case "ip6":
        m = /^:([^\/]+)(?:\/(\d+))?$/.exec(rest);
        return !!m && spfIp6(m[1]) && (m[2] === undefined || spfCidr(m[2], 128));
    }
    return false;
  }

  // The SPF policy a domain publishes, from all the TXT strings at its root.
  // Returns {kind, record, qualifier?, reason?}. kind is one of:
  //   "none"      no SPF record
  //   "multiple"  more than one SPF record (RFC 7208 §4.5: permerror)
  //   "malformed" a term the grammar does not allow (§4.6: permerror)
  //   "hardfail" | "softfail" | "neutral" | "pass"
  //               the qualifier of the FIRST "all" mechanism: the fallback
  //               result for a sender that no earlier mechanism matched, if
  //               evaluation reaches it (an earlier include can end it with an
  //               error). Terms after it are never reached, and redirect= is
  //               ignored (§5.1, §6.1). Not a guaranteed result for any message.
  //   "redirect"  no "all"; the policy is delegated with redirect= (not followed)
  //   "no-all"    no "all" and no redirect= (default result: neutral)
  // Mechanisms are read as whole terms, so "include:spf-all.example" is not
  // "-all". Each term is checked against the RFC 7208 §12 grammar: IPv4/IPv6
  // literals and prefix lengths within bounds, and domain-specs with valid
  // macro syntax. Whether names exist is not checked: DNS lookups inside the
  // policy (include, a, mx, redirect...) are not made.
  function parseSpf(txts) {
    var recs = (txts || []).filter(isSpfRecord);
    if (!recs.length) return { kind: "none", record: null };
    if (recs.length > 1) return { kind: "multiple", record: recs[0], count: recs.length, reason: recs.length + " SPF records published" };
    var rec = recs[0];
    // An SPF record is printable ASCII: a control character (CR, LF, tab...)
    // or a non-ASCII character anywhere makes it a syntax error.
    if (!/^[\x20-\x7e]*$/.test(rec)) return { kind: "malformed", record: rec, reason: "a character outside printable ASCII" };
    var terms = rec.split(/ +/).slice(1).filter(function (t) { return t !== ""; });
    var first = null, redirect = 0, exp = 0;
    for (var i = 0; i < terms.length; i++) {
      var t = terms[i], m = SPF_MECH.exec(t);
      if (m) {
        var name = m[2].toLowerCase();
        if (!spfArgOk(name, m[3])) return { kind: "malformed", record: rec, reason: "invalid term \u201c" + t + "\u201d" };
        if (name === "all" && !first) first = m[1] || "+";
        continue;
      }
      var md = SPF_MOD.exec(t);
      if (!md) return { kind: "malformed", record: rec, reason: "invalid term \u201c" + t + "\u201d" };
      var mod = md[1].toLowerCase();
      if (mod === "redirect" || mod === "exp") {
        if (!spfDomainSpec(md[2])) return { kind: "malformed", record: rec, reason: "invalid term \u201c" + t + "\u201d" };
        if (mod === "redirect" ? ++redirect > 1 : ++exp > 1) return { kind: "malformed", record: rec, reason: "more than one " + mod + "=" };
      } else if (!spfMacroTokens(md[2])) return { kind: "malformed", record: rec, reason: "invalid term \u201c" + t + "\u201d" };
    }
    if (first) {
      var kind = { "-": "hardfail", "~": "softfail", "?": "neutral", "+": "pass" }[first];
      return { kind: kind, record: rec, qualifier: first + "all" };
    }
    return { kind: redirect ? "redirect" : "no-all", record: rec };
  }

  // The published weights, unchanged: an effective "-all" earns 25, an
  // effective "~all" 18, any other published SPF record 10, none 0.
  // bucket is the value the Observatory publishes: "-all" | "~all" | "soft" | "none".
  function spfBucket(p) {
    if (p.kind === "none") return { bucket: "none", points: 0 };
    if (p.kind === "hardfail") return { bucket: "-all", points: 25 };
    if (p.kind === "softfail") return { bucket: "~all", points: 18 };
    return { bucket: "soft", points: 10 };
  }

  /* ---------- Observatory lite grade (SPF · DMARC · MX) ---------- */

  // The live Observatory grade for one domain, from its three DoH answers
  // (null = transport failure). Evidence is checked first with assessEvidence,
  // so a nonexistent domain, a resolver failure or a partial answer yields
  // {state, reason} and no score. Only {state:"complete"} carries a score.
  // The arithmetic is the published Observatory rubric, and SPF is read by the
  // same parseSpf as scripts/observatory-core.js derive() (parity is tested).
  function liteAssess(root, dmarc, mx) {
    var a = assessEvidence({ root: root, dmarc: dmarc, mx: mx });
    if (a.state !== "complete") return a;
    var spf = spfBucket(parseSpf(txtRecords(root)));
    var dmarcRec = txtRecords(dmarc).filter(function (t) { return /v=DMARC1/i.test(t); })[0];
    var mxCount = answers(mx, 15).filter(function (r) {
      return String(r.data).replace(/^\d+\s+/, "").replace(/\.$/, "") !== ""; // null MX (RFC 7505) not counted
    }).length;
    var s = 0, p = "none";
    s += spf.points;
    if (dmarcRec) { p = ((dmarcRec.match(/p=([a-z]+)/i) || [])[1] || "none").toLowerCase(); s += p === "reject" ? 25 : (p === "quarantine" ? 20 : 10); }
    if (mxCount) s += 25;
    var score = Math.round((s / 75) * 100);
    return { state: "complete", score: score, grade: liteGradeOf(score), dmarc: dmarcRec ? p : "none", spf: spf.bucket };
  }
  function liteGradeOf(score) {
    if (score >= 95) return "A+";
    if (score >= 85) return "A";
    if (score >= 70) return "B";
    if (score >= 50) return "C";
    if (score >= 30) return "D";
    return "F";
  }

  /* ---------- domain input ---------- */

  // Returns {ok:true, domain} or {ok:false, reason}.
  function normalizeDomain(raw) {
    var v = String(raw == null ? "" : raw).trim().toLowerCase()
      .replace(/^https?:\/\//, "").replace(/[\/?#].*$/, "").replace(/^www\./, "").replace(/\.$/, "");
    if (!v) return { ok: false, reason: "Enter a domain, e.g. yourcompany.com" };
    // Non-ASCII input used to be stripped silently (an Arabic IDN became ".").
    if (/[^\x00-\x7f]/.test(v)) return { ok: false, reason: "Internationalized domain names are not supported yet. Enter the punycode form (xn--…) instead." };
    var labels = v.split(".");
    if (labels.length < 2 || v.length > 253) return { ok: false, reason: "Enter a valid domain, e.g. yourcompany.com" };
    for (var i = 0; i < labels.length; i++) {
      if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(labels[i])) return { ok: false, reason: "Enter a valid domain, e.g. yourcompany.com" };
    }
    if (!/^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(labels[labels.length - 1])) return { ok: false, reason: "Enter a valid domain, e.g. yourcompany.com" };
    return { ok: true, domain: v };
  }

  /* ---------- message heuristic ---------- */

  // Six English keyword rules. Matches are warnings; the absence of matches is
  // not evidence that a message is safe.
  function analyzeMessage(text) {
    var t = String(text == null ? "" : text).trim();
    if (t.length === 0) return null;
    var lower = t.toLowerCase();
    var factors = [], score = 0;
    function add(cond, pts, hitMsg, noMatchMsg) {
      if (cond) { score += pts; factors.push({ hit: true, label: hitMsg, pts: pts }); }
      else if (noMatchMsg) factors.push({ hit: false, label: noMatchMsg, pts: 0 });
    }
    var letters = (t.match(/[A-Za-z]/g) || []).length;
    var allLetters = (t.match(/\p{L}/gu) || []).length;
    var caps = (t.match(/[A-Z]/g) || []).length;
    var capsRatio = letters ? caps / letters : 0;
    var exclaims = (t.match(/!/g) || []).length;
    var links = (t.match(/https?:\/\/[^\s]+/gi) || []);
    var shady = /(bit\.ly|tinyurl|\.ru\/|\.xyz\/|verify|login|account-|secure-)/i.test(t);
    var money = /(\$|€|£)\s?\d|gift card|prize|winner|won|lottery|free\b/i.test(lower);
    var urgency = /(urgent|immediately|act fast|expires?|within 24|suspend|limited time|now!!|before it)/i.test(lower);
    var creds = /(password|banking details|credit card|social security|verify your (identity|account)|confirm your)/i.test(lower);

    add(capsRatio > 0.35 && letters > 20, 22, "Shouting — " + Math.round(capsRatio * 100) + "% of letters are CAPS", "Shouting: no match");
    add(exclaims >= 3, 16, exclaims + " exclamation marks — manufactured excitement", "Excess punctuation: no match");
    add(urgency, 20, "Manufactured urgency / deadline pressure", "Urgency keywords: no match");
    add(money, 18, "Prize / money bait detected", null);
    add(creds, 24, "Asks for credentials or financial details", "Credential keywords: no match");
    add(shady && links.length > 0, 20, "Suspicious link (shortener / spoofed domain)", null);
    if (links.length > 0 && !(shady)) factors.push({ hit: false, label: links.length + " link(s) not matched by the link rules — links are not checked for reputation", pts: 0 });

    // Mostly non-Latin text: the English rules cannot read it.
    var nonEnglish = allLetters > 20 && letters / allLetters < 0.5;
    score = Math.max(0, Math.min(100, score));
    return { score: score, factors: factors, nonEnglish: nonEnglish, verdict: messageVerdict(score, factors, nonEnglish) };
  }

  function messageVerdict(score, factors, nonEnglish) {
    var hits = factors.filter(function (f) { return f.hit; }).length;
    if (score >= 60) return { key: "noise", label: "NOISE", desc: "strong warning signs — treat as spam or phishing" };
    if (score >= 30) return { key: "suspect", label: "SUSPECT", desc: "warning signs found — verify before acting" };
    var note = nonEnglish
      ? "the rules are written for English and are not validated for other languages; most of this text is outside the Latin alphabet, so they could not assess it"
      : "the keyword rules (written for English) found too little to judge — this is not a sign that the message is safe";
    return { key: "inconclusive", label: hits ? "WEAK SIGNALS" : "INCONCLUSIVE", desc: note };
  }

  return {
    RCODE: RCODE,
    dnsOutcome: dnsOutcome,
    checkAnswer: checkAnswer,
    DOH_URL: DOH_URL,
    DNS_TIMEOUT_MS: DNS_TIMEOUT_MS,
    dohQuery: dohQuery,
    deepLinkMayRun: deepLinkMayRun,
    txtRecords: txtRecords,
    answers: answers,
    assessEvidence: assessEvidence,
    findDkim: findDkim,
    liteAssess: liteAssess,
    isSpfRecord: isSpfRecord,
    parseSpf: parseSpf,
    spfBucket: spfBucket,
    normalizeDomain: normalizeDomain,
    analyzeMessage: analyzeMessage,
    messageVerdict: messageVerdict
  };
});
