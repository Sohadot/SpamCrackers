# SpamCrackers

**The reference layer for Email Abuse Intelligence, and a transparent standard for email authentication.**

[![verify](https://github.com/Sohadot/SpamCrackers/actions/workflows/verify.yml/badge.svg)](https://github.com/Sohadot/SpamCrackers/actions/workflows/verify.yml)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.21395837.svg)](https://doi.org/10.5281/zenodo.21395837)

Live: **[spamcrackers.com](https://spamcrackers.com/)**

SpamCrackers is a static, privacy-first site with two halves that reinforce each other:

1. **A tool** — grade any domain's email authentication (SPF, DKIM, DMARC, MX) live in the browser, against the transparent **SpamCrackers Standard** (A+ to F). This is the *full grade*; the Observatory and the homepage registry show a separate *index grade* from SPF, DMARC and MX only. No server of our own in the loop: the browser reads public DNS from Google Public DNS (`dns.google`), and pasted messages never leave the browser. Full data-flow disclosure: [/methodology/#data-flows](https://spamcrackers.com/methodology/#data-flows).
2. **A reference** — the **Email Abuse Intelligence Reference Model**: a defensive, analytical classification of how email abuse works, across six pillars and 163 techniques, each with a stable identifier.

The loop is the point: **Tool → Diagnosis → Reference → Remediation → Recheck.**

## Site map

| Path | What it is |
| --- | --- |
| `/` | The domain-check tool, the Standard section, the live registry, FAQ, waitlist |
| `/map/` | Orientation — the operational loop and the governance spine, with start-here paths |
| `/standard/` | The SpamCrackers Standard for Email Authentication (canonical, citable) |
| `/methodology/` | Methodology & Limitations — data acquisition, scoring, scope, threats to validity (citable) |
| `/observatory/` | Dated, weekly-measured record of how well-known domains score against the Standard (+ `latest.json`, `history/`) |
| `/playbook/` | Step-by-step remediation for SPF, DKIM, DMARC and MX (HowTo) |
| `/glossary/` | 40 cross-linked email-abuse and authentication terms |
| `/intelligence/` | The umbrella: six pillars of the reference model |
| `/intelligence/{phishing,bec,mal,scam,spoofing}/` | The individual pillars |
| `/intelligence/techniques/` | Searchable index of all 163 techniques |
| `/intelligence/evidence/` | Evidence & Confidence Model — 5 evidence classes, 4 confidence tiers (+ `evidence.json`) |
| `/intelligence/patterns/` | Patterns Library — campaign archetypes composed from the techniques (+ `patterns.json`) |
| `/intelligence/governance/` | Identifier scheme, versioning, changelog, citation, licensing |
| `/decisions/` | Architecture Decision Record — the reasoning behind key choices (+ `decisions.json`) |
| `/intelligence/model.json` | The complete model as machine-readable JSON (+ `model.schema.json`) |
| `/intelligence/taxonomy.json` | The campaign taxonomy (24 axes, 128 classes) as machine-readable JSON |
| `/cite/` | Cite & Reproduce hub — citations, reproduction steps, and `catalog.json` (machine-readable dataset catalog) |

## The reference model

Email Abuse Intelligence Reference Model **v1.0** — six active pillars, all defensive and classification-level (no operational content):

| Code | Pillar | Techniques |
| --- | --- | ---: |
| `SPM` | Spam Campaign Intelligence | 28 |
| `PHI` | Phishing Intelligence | 30 |
| `BEC` | Business Email Compromise | 27 |
| `MAL` | Malware Delivery | 29 |
| `SCM` | Scam & Fraud | 25 |
| `SPO` | Spoofing & Impersonation | 24 |
| | **Total** | **163** |

Every element carries a stable identifier in the `EAI` namespace (e.g. `SPO-AU-03`). The model is published as JSON under **CC BY 4.0** and is machine-verifiable against `intelligence/model.schema.json`.

## Quality gate

All checks are consolidated into one deterministic script:

```sh
node scripts/verify.js
```

It verifies, per page and site-wide: document metadata, a single `h1`, a Content-Security-Policy meta, no duplicate ids, balanced markup, inline-JS syntax, JSON-LD (required fields, a consistent Organization entity, resolvable breadcrumb and DefinedTerm URLs), the internal-link graph (zero broken), sitemap and feed integrity, `model.json` conformance, the pattern↔technique backlink invariant, and Observatory-record consistency (page ↔ `domains.json` ↔ `latest.json`). It exits non-zero on any failure and runs in CI on every push and pull request (`.github/workflows/verify.yml`).

## Data pipeline

The Observatory is a **dated record**, not just a live view. `scripts/observe.js` measures the canonical domain set (`observatory/domains.json`) against the Standard over public DNS (SPF, DMARC, MX — DKIM excluded, per the honest caveat) and writes `observatory/latest.json` plus an immutable weekly archive under `observatory/history/`. A scheduled workflow (`.github/workflows/observe.yml`, Mondays) re-measures, re-runs the gate, and commits the refreshed record — so history accrues in git itself. The page renders from `latest.json` (with per-domain trend deltas) and re-checks any single domain live in the browser.

## Principles

- **Static & private** — no server-side code, no accounts, no analytics or tracking scripts of our own. Domain checks run in-browser over DNS-over-HTTPS via Google Public DNS, which receives the names queried; recent scans are kept only in the browser's local storage until cleared.
- **Defensive by definition** — the model classifies and defends; it never provides operational attack content. See [governance](https://spamcrackers.com/intelligence/governance/).
- **Deterministic** — the same input always maps to the same identifier and grade; the rubric is public.
- **Accessible** — WCAG AA contrast, reduced-motion aware, keyboard-focus states, both light and dark themes.

## Citation & license

The reference model content (taxonomy, technique descriptions, identifiers) is licensed **CC BY 4.0** (see [`LICENSE`](./LICENSE)). The work is archived on Zenodo with a permanent DOI — cite the concept DOI to always resolve to the latest version, or the version DOI to cite `v1.0.0` specifically:

> SpamCrackers. *Email Abuse Intelligence — Reference Model & Standard*. Zenodo. https://doi.org/10.5281/zenodo.21395837 (v1.0.0: https://doi.org/10.5281/zenodo.21395838)

Machine-readable citation metadata: [`CITATION.cff`](./CITATION.cff). Contributions and change rules: see [`CONTRIBUTING.md`](./CONTRIBUTING.md). Security posture: see [`SECURITY.md`](./SECURITY.md).
