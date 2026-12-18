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

  /* ---------- Observatory lite grade (SPF · DMARC · MX) ---------- */

  // The live Observatory grade for one domain, from its three DoH answers
  // (null = transport failure). Evidence is checked first with assessEvidence,
  // so a nonexistent domain, a resolver failure or a partial answer yields
  // {state, reason} and no score. Only {state:"complete"} carries a score.
  // The arithmetic is the published Observatory rubric, character for
  // character (scripts/observatory-core.js derive(); parity is tested).
  function liteAssess(root, dmarc, mx) {
    var a = assessEvidence({ root: root, dmarc: dmarc, mx: mx });
    if (a.state !== "complete") return a;
    var spf = txtRecords(root).filter(function (t) { return /^v=spf1/i.test(t); })[0];
    var dmarcRec = txtRecords(dmarc).filter(function (t) { return /v=DMARC1/i.test(t); })[0];
    var mxCount = answers(mx, 15).filter(function (r) {
      return String(r.data).replace(/^\d+\s+/, "").replace(/\.$/, "") !== ""; // null MX (RFC 7505) not counted
    }).length;
    var s = 0, p = "none";
    if (spf) s += spf.indexOf("-all") > -1 ? 25 : (spf.indexOf("~all") > -1 ? 18 : 10);
    if (dmarcRec) { p = ((dmarcRec.match(/p=([a-z]+)/i) || [])[1] || "none").toLowerCase(); s += p === "reject" ? 25 : (p === "quarantine" ? 20 : 10); }
    if (mxCount) s += 25;
    var score = Math.round((s / 75) * 100);
    return { state: "complete", score: score, grade: liteGradeOf(score), dmarc: dmarcRec ? p : "none" };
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
    txtRecords: txtRecords,
    answers: answers,
    assessEvidence: assessEvidence,
    findDkim: findDkim,
    liteAssess: liteAssess,
    normalizeDomain: normalizeDomain,
    analyzeMessage: analyzeMessage,
    messageVerdict: messageVerdict
  };
});
