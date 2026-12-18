#!/usr/bin/env node
/*
 * Social preview cards (SC-08): renders the 15 cards in scripts/og/cards.json
 * to PNG at exactly 1200x630 with a headless browser.
 *
 *   node scripts/og/generate.js            # render all, validate all, then replace
 *   node scripts/og/generate.js --check    # render all and compare bytes; write nothing
 *
 * Needs Playwright with Chromium and the DejaVu Sans / DejaVu Sans Mono fonts
 * (fonts-dejavu on Debian/Ubuntu). The PNGs are committed; this script is not
 * run in CI. The exact renderer (Playwright and Chromium versions) and font
 * files (version and SHA-256) used for the committed PNGs are recorded in
 * scripts/og/renderer.json. --check compares bytes only in that same
 * environment: with any other renderer or font it exits 2 without comparing,
 * because PNG bytes are only reproducible with the same renderer and fonts.
 *
 * Exit codes: 0 ok; 1 a layout problem, a render error or (with --check) a
 * PNG that differs from the committed one; 2 (--check) different renderer.
 * What is guaranteed: every card is rendered and validated in a temporary
 * directory first, so a render error, a layout problem or an unknown font
 * environment leaves the tracked files unchanged. Replacement is then atomic
 * per PNG (copy to <file>.part, then rename); it is not a multi-file
 * transaction, so an I/O failure while publishing can leave some cards
 * replaced and others not (no rollback; rerun the script). A .part file is
 * removed on a handled failure, and the temporary directory and the browser
 * are cleaned up on every path.
 *
 * Every card is laid out inside a safe area (64 px from the left and
 * right edges, 60 px from the top and bottom), which also keeps all text inside
 * the 2:1 centre crop X uses for large cards (1200x600) and the 1.91:1 crop
 * other platforms use. The script measures every text box and fails if any
 * falls outside the safe area or overflows its line.
 */
"use strict";
const fs = require("fs");
const os = require("os");
const path = require("path");

const ROOT = path.join(__dirname, "..", "..");
const W = 1200, H = 630;
const SAFE = { left: 64, right: W - 64, top: 60, bottom: H - 60 };

const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);

function html(card) {
  const brand = card.kind === "brand";
  const head = brand
    ? `<div class="word" data-box><span class="w1">SPAM</span><span class="sl">/</span><span class="w2">CRACKERS</span></div>`
    : `<h1 data-box>${esc(card.title)}</h1>`;
  return `<!doctype html><html><head><meta charset="utf-8"><style>
  *{margin:0;padding:0;box-sizing:border-box}
  html,body{width:${W}px;height:${H}px;overflow:hidden}
  body{background:#08090D;color:#D9DEE6;font-family:"DejaVu Sans",sans-serif;position:relative}
  .bg{position:absolute;inset:0;
    background:
      radial-gradient(640px 420px at 1080px 40px, rgba(200,30,76,.20), transparent 70%),
      radial-gradient(560px 360px at 40px 640px, rgba(47,227,155,.12), transparent 70%),
      linear-gradient(rgba(217,222,230,.035) 1px, transparent 1px) 0 0/40px 40px,
      linear-gradient(90deg, rgba(217,222,230,.035) 1px, transparent 1px) 0 0/40px 40px;}
  .card{position:absolute;left:${SAFE.left}px;right:${W - SAFE.right}px;top:${SAFE.top}px;bottom:${H - SAFE.bottom}px;
    display:flex;flex-direction:column;justify-content:space-between}
  .mono{font-family:"DejaVu Sans Mono",monospace}
  .top{display:flex;align-items:center;gap:12px;font-size:18px;letter-spacing:.14em;color:#2FE39B}
  .top.up{text-transform:uppercase}
  .dot{width:12px;height:12px;border-radius:50%;background:#2FE39B;box-shadow:0 0 14px #2FE39B}
  .site{color:#D9DEE6;font-weight:bold;letter-spacing:.1em}
  .site i{font-style:normal;color:#737D8B;font-weight:normal}
  .eyebrow{margin-top:22px;font-size:20px;letter-spacing:.16em;text-transform:uppercase;color:#2FE39B}
  .eyebrow:before{content:"— "}
  h1{font-size:${card.title.length > 24 ? 80 : 88}px;line-height:1.05;font-weight:bold;color:#F3F5F8;letter-spacing:-.01em;text-wrap:balance}
  .word{font-size:100px;line-height:1;font-weight:bold;letter-spacing:-.01em;white-space:nowrap}
  .w1{color:#F3F5F8}.sl{color:#5E6773;margin:0 6px}.w2{color:#2FE39B}
  .sub{margin-top:24px;font-size:${brand ? 40 : 34}px;line-height:1.3;color:#9AA3B0;max-width:${brand ? 900 : 940}px;text-wrap:balance}
  .foot{display:flex;align-items:center;justify-content:space-between;gap:24px}
  .url{font-size:22px;color:#D9DEE6;font-weight:bold;white-space:nowrap}
  .url i{font-style:normal;font-weight:normal;color:#9AA3B0}
  .chip{font-size:18px;letter-spacing:.12em;text-transform:uppercase;color:#2FE39B;border:1.5px solid rgba(47,227,155,.55);
    border-radius:999px;padding:9px 18px;white-space:nowrap;background:rgba(47,227,155,.06)}
  </style></head><body><div class="bg"></div><div class="card">
  <div>
    ${brand
      ? `<div class="top up mono" data-box><span class="dot"></span>${esc(card.eyebrow)}</div>`
      : `<div class="top mono" data-box><span class="dot"></span><span class="site">SPAMCRACKERS<i>.com</i></span></div>
         <div class="eyebrow mono" data-box>${esc(card.eyebrow)}</div>`}
  </div>
  <div>
    ${head}
    <p class="sub" data-box>${esc(card.sub)}</p>
  </div>
  <div class="foot">
    <div class="url mono" data-box>spamcrackers.com<i>${esc(card.path)}</i>${brand ? `<i> — signal, not noise</i>` : ""}</div>
    <div class="chip mono" data-box>${esc(card.chip)}</div>
  </div></div></body></html>`;
}

const sha256 = (buf) => require("crypto").createHash("sha256").update(buf).digest("hex");
const sameEnv = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// Render, validate and (write mode) replace, or (check mode) compare.
// renderer: { env(): Promise<object>, render(card): Promise<{png: Buffer, problems: string[]}>, close() }
// Returns { code, problems, mismatches, env }. Writes no tracked file unless
// every card rendered and validated; never writes one in check mode. Each PNG
// is replaced atomically, but the set is not: see the header.
async function run({ mode, root = ROOT, cards, renderer, recorded, tmpBase = os.tmpdir(), log = () => {} }) {
  const tmp = fs.mkdtempSync(path.join(tmpBase, "og-"));
  try {
    const env = await renderer.env();
    if (mode === "check" && !sameEnv(env, recorded))
      return { code: 2, env, problems: ["renderer or fonts differ from scripts/og/renderer.json; byte comparison is only meaningful in the recorded environment"], mismatches: [] };
    const problems = [];
    for (const card of cards) {
      const { png, problems: p } = await renderer.render(card);
      problems.push(...p);
      const dest = path.join(tmp, card.file);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, png);
      log("rendered " + card.file);
    }
    if (problems.length) return { code: 1, env, problems, mismatches: [] };
    if (mode === "check") {
      const mismatches = cards.map((c) => c.file).filter((f) => {
        const committed = path.join(root, f);
        return !fs.existsSync(committed) || sha256(fs.readFileSync(committed)) !== sha256(fs.readFileSync(path.join(tmp, f)));
      });
      return { code: mismatches.length ? 1 : 0, env, problems: [], mismatches };
    }
    for (const card of cards) {          // all valid: replace each PNG via rename (atomic per file only)
      const dest = path.join(root, card.file), part = dest + ".part";
      try {
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        fs.copyFileSync(path.join(tmp, card.file), part);
        fs.renameSync(part, dest);
      } catch (e) {
        fs.rmSync(part, { force: true });
        e.message = `publishing ${card.file} failed; cards before it may already be replaced (no rollback): ${e.message}`;
        throw e;
      }
    }
    fs.writeFileSync(path.join(root, "scripts/og/renderer.json"), JSON.stringify(env, null, 2) + "\n");
    return { code: 0, env, problems: [], mismatches: [] };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
    try { await renderer.close(); } catch (_) {}
  }
}

// Fails closed: an unknown font environment is an error, never a record.
function fontRecord(spec, exec = require("child_process").execFileSync) {
  try {
    const file = String(exec("fc-match", ["-f", "%{file}", spec], { encoding: "utf8" })).trim();
    const version = String(exec("fc-query", ["-f", "%{fontversion}", file], { encoding: "utf8" })).trim();
    if (!file || !/^\d+$/.test(version)) throw new Error("no font file or version");
    return { spec, file: path.basename(file), fontversion: version, sha256: sha256(fs.readFileSync(file)) };
  } catch (e) {
    throw new Error(`cannot identify font "${spec}" (${e.message}); refusing to render or record an unknown font environment`);
  }
}

function playwrightRenderer() {
  let browser = null, page = null;
  return {
    async env() {
      const { chromium } = require("playwright");
      browser = await chromium.launch();
      page = await browser.newPage({ viewport: { width: W, height: H }, deviceScaleFactor: 1 });
      return {
        playwright: require("playwright/package.json").version,
        chromium: browser.version(),
        viewport: `${W}x${H}@1x`,
        fonts: ["DejaVu Sans:style=Book", "DejaVu Sans:style=Bold", "DejaVu Sans Mono:style=Book", "DejaVu Sans Mono:style=Bold"].map((spec) => fontRecord(spec)),
      };
    },
    async render(card) {
      await page.setContent(html(card), { waitUntil: "load" });
      await page.evaluate(() => document.fonts.ready);
      const boxes = await page.$$eval("[data-box]", (els) => els.map((e) => {
        const r = e.getBoundingClientRect();
        return { text: e.textContent.trim().slice(0, 40), l: r.left, r: r.right, t: r.top, b: r.bottom, over: e.scrollWidth > e.clientWidth + 1 };
      }));
      const problems = [];
      for (const b of boxes) {
        if (b.l < SAFE.left - 0.5 || b.r > SAFE.right + 0.5 || b.t < SAFE.top - 0.5 || b.b > SAFE.bottom + 0.5)
          problems.push(`${card.file}: "${b.text}" outside the safe area (${Math.round(b.l)},${Math.round(b.t)})-(${Math.round(b.r)},${Math.round(b.b)})`);
        if (b.over) problems.push(`${card.file}: "${b.text}" overflows its box`);
      }
      const png = await page.screenshot({ clip: { x: 0, y: 0, width: W, height: H } });
      return { png, problems };
    },
    async close() { if (browser) await browser.close(); },
  };
}

async function main() {
  const mode = process.argv.includes("--check") ? "check" : "write";
  const { cards } = JSON.parse(fs.readFileSync(path.join(__dirname, "cards.json"), "utf8"));
  const recPath = path.join(__dirname, "renderer.json");
  const recorded = fs.existsSync(recPath) ? JSON.parse(fs.readFileSync(recPath, "utf8")) : null;
  const r = await run({ mode, cards, renderer: playwrightRenderer(), recorded, log: (m) => console.log(m) });
  for (const p of r.problems) console.error(p);
  for (const f of r.mismatches) console.error("differs from the committed file: " + f);
  if (r.code === 2) console.error("this environment: " + JSON.stringify(r.env));
  if (r.code === 0) console.log(mode === "check" ? `all ${cards.length} cards match the committed PNGs byte for byte` : `wrote ${cards.length} cards and scripts/og/renderer.json`);
  else console.error(mode === "write" ? "no tracked file was written" : "check failed; nothing was written");
  process.exit(r.code);
}

if (require.main === module) main().catch((e) => { console.error(e); process.exit(1); });
module.exports = { html, run, sameEnv, fontRecord, W, H, SAFE };
