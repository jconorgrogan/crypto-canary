// Offline migration UI tests using the same lightweight DOM approach as the other UI suites.
"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");

const root = path.resolve(__dirname, "..");
const read = (file) => fs.readFileSync(path.join(root, file), "utf8");
const app = read("frontend/app.js");
const html = read("frontend/index.html");
const source = app.slice(0, app.lastIndexOf("\nrouteHash();"));
const sat = 100_000_000;
const rumor = "2026-12-04T00:00:00Z";
const headline = "2026-12-05T14:00:00Z";
const counters = ["converted_sats", "newly_exposed_sats", "net_sats", "from_reused_sats", "from_p2tr_sats",
  "from_p2pk_sats", "to_p2tr_sats", "to_reuse_sats", "tx_count_ge1btc"];
const block = (time, height, reused, taproot, p2pk, intoTaproot, intoReuse) => ({
  hour_utc: time, blocks: 6, first_height: height, last_height: height + 5,
  converted_sats: (reused + taproot + p2pk) * sat,
  newly_exposed_sats: (intoTaproot + intoReuse) * sat,
  net_sats: (reused + taproot + p2pk - intoTaproot - intoReuse) * sat,
  from_reused_sats: reused * sat, from_p2tr_sats: taproot * sat, from_p2pk_sats: p2pk * sat,
  to_p2tr_sats: intoTaproot * sat, to_reuse_sats: intoReuse * sat, tx_count_ge1btc: 3
});
const rollup = (rows) => {
  const out = { hours: rows.length, blocks: rows.reduce((n, row) => n + row.blocks, 0) };
  for (const key of counters) {
    const sum = rows.reduce((n, row) => n + row[key], 0);
    out[key.replace("_sats", "_btc")] = key.endsWith("_sats") ? sum / sat : sum;
  }
  out.converted_btc_per_hour = rows.length ? out.converted_btc / rows.length : 0;
  out.net_btc_per_hour = rows.length ? out.net_btc / rows.length : 0;
  out.pct_of_exposed = out.net_btc / 7222124.85 * 100;
  return out;
};
const hash = (height) => height.toString(16).padStart(64, "0");
const top = (row, btc, txid, fresh = true) => ({
  txid, block_height: row.first_height, block_hash: hash(row.first_height), block_time_utc: row.hour_utc,
  amount_btc: btc, source_type: "Reused", dest_address: "bc1q" + "a".repeat(38), dest_script_type: "P2WPKH",
  dest_verified_fresh: fresh, tx_url: "https://mempool.space/tx/" + txid,
  block_url: "https://mempool.space/block/" + hash(row.first_height)
});

function fixture(empty = false) {
  const hourly = empty ? [] : [
    block("2026-12-03T23:00:00Z", 978400, 20, 5, 5, 4, 6),
    block(rumor, 978406, 50, 20, 10, 80, 40),
    block("2026-12-04T01:00:00Z", 978412, 100, 20, 10, 10, 10),
    block(headline, 978418, 20, 40, 10, 50, 40),
    block("2026-12-05T15:00:00Z", 978424, 170, 20, 10, 10, 20)
  ];
  const recent = hourly.flatMap((row) => Array.from({ length: row.blocks }, (_, i) => {
    const height = row.first_height + i;
    const timestamp = Date.parse(row.hour_utc) / 1000 + i * 600;
    return { height, hash: hash(height), timestamp, hour_utc: row.hour_utc,
      time_utc: new Date(timestamp * 1000).toISOString().replace(".000Z", "Z"),
      ...Object.fromEntries(counters.map((key) => [key, i === 0 ? row[key] : 0])) };
  })).slice(-24);
  const last = recent.at(-1);
  return {
    schema_version: 1, generated_utc: "2026-12-05T16:00:00Z", baseline_snapshot_block: 978177,
    baseline_exposed_btc: 7222124.85, baseline_circulating_btc: 20119256.25,
    start_height: hourly[0]?.first_height ?? null, start_utc: hourly[0]?.hour_utc ?? null,
    last_height: last?.height ?? null, last_utc: last?.time_utc ?? null,
    last_hash: last?.hash ?? null, blocks_scanned: hourly.length * 6,
    hourly, recent_blocks: recent,
    milestones: [
      { id: "rumor_start", label: "Initial ECC rumor", time_utc: rumor },
      { id: "headline_25m", label: "$25M headline & AI lab statements", time_utc: "2026-12-05T14:57:00Z" }
    ],
    top_migrations: empty ? [] : [top(hourly[4], 150, "c".repeat(64)), top(hourly[1], 40, "b".repeat(64), null),
      top(hourly[0], 20, "d".repeat(64))],
    summary: {
      since_rumor: rollup(hourly.filter((row) => row.hour_utc >= rumor)),
      since_headline: rollup(hourly.filter((row) => row.hour_utc >= headline)),
      pre_rumor_baseline: rollup(hourly.filter((row) => row.hour_utc < rumor)),
      all_tracked: rollup(hourly)
    }
  };
}

class Element {
  constructor(tag = "div") {
    this.tagName = tag.toUpperCase();
    this.children = [];
    this.attributes = {};
    this.dataset = {};
    this.style = { setProperty() {} };
    this.listeners = {};
    this.className = "";
    this.hidden = false;
    this.classList = { contains: (name) => this.className.split(" ").includes(name) };
  }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; this._text = ""; }
  set textContent(value) { this._text = String(value); this.children = []; }
  get textContent() { return (this._text ?? "") + this.children.map((child) => child.textContent ?? child).join(""); }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  getAttribute(name) { return this.attributes[name]; }
  getBoundingClientRect() { return { left: Number(this.attributes.x), width: Number(this.attributes.width) }; }
  addEventListener(type, fn) { this.listeners[type] = fn; }
  focus() { this.focused = true; }
  querySelectorAll() { return []; }
  closest() { return null; }
  get cells() { return this.children; }
}
const descendants = (node) => [node, ...node.children.flatMap(descendants)];

function client({ width = 1200, data = fixture(), staticMode = true } = {}) {
  const ids = new Map(), copied = [], timers = [], requests = [], windowListeners = {};
  const get = (id) => {
    if (!ids.has(id)) ids.set(id, new Element());
    return ids.get(id);
  };
  get("live-heartbeat-seed").textContent = JSON.stringify({ btc_usd_live: 43000 });
  get("migration-chart").clientWidth = width;
  const controls = (id, prop) => {
    const markup = html.split('id="' + id + '"')[1].split("</div>")[0];
    const buttons = Array.from(markup.matchAll(/<button [^>]*data-(?:window|mode|filter)="([^"]+)" aria-pressed="([^"]+)">([^<]+)<\/button>/g),
      ([, value, pressed, label]) => {
        const control = new Element("button");
        control.dataset[prop] = value;
        control.setAttribute("aria-pressed", pressed);
        control.textContent = label;
        return control;
      });
    get(id).querySelectorAll = () => buttons;
    return (value) => get(id).listeners.click({ target: { closest: () => buttons.find((button) => button.dataset[prop] === value) } });
  };
  const pickWindow = controls("migration-windows", "window"), pickMode = controls("migration-modes", "mode");
  const pickRisk = controls("at-risk-filters", "filter");
  const document = {
    getElementById: get, createElement: (tag) => new Element(tag), createElementNS: (_, tag) => new Element(tag),
    querySelectorAll: () => [], querySelector: () => new Element(), documentElement: new Element(), addEventListener() {}
  };
  const context = vm.createContext({
    window: { __CANARY_STATIC__: staticMode, addEventListener(type, fn) { windowListeners[type] = fn; } },
    document, navigator: { clipboard: { writeText: async (value) => copied.push(value) } },
    setTimeout: (fn, delay) => { const timer = { fn, delay, canceled: false }; timers.push(timer); return timer; },
    clearTimeout: (timer) => { if (timer) timer.canceled = true; }, setInterval: () => 1, clearInterval() {},
    AbortController, URL, URLSearchParams, console,
    fetch: async (url, options) => {
      requests.push({ url, options });
      const payload = await (url.startsWith("https://") ? context.remote : context.local);
      if (payload instanceof Error || !payload) throw new Error("Offline fixture");
      return { ok: true, status: 200, json: async () => structuredClone(payload) };
    }
  });
  vm.runInContext(source, context);
  const run = (code) => vm.runInContext(code, context);
  context.data = data;
  context.local = data;
  if (data) run("state.migration = data; renderMigration()");
  const chart = () => get("migration-chart").children[0];
  const slider = () => get("migration-chart").migrationTarget;
  const key = (name) => slider().onkeydown({ key: name, preventDefault() {} });
  const milestones = () => descendants(chart()).filter((node) => node.getAttribute("data-milestone")).map((node) => node.getAttribute("data-milestone"));
  return { get, run, context, pickWindow, pickMode, pickRisk, chart, slider, key, milestones, copied, timers, requests, windowListeners };
}

test("window selection uses the exact backend summary and source/destination amounts", () => {
  const { get, pickWindow, milestones } = client();
  assert.equal(get("migration-primary").textContent, "+220 BTC");
  assert.equal(get("migration-gross").textContent, "480.00 BTC");
  assert.equal(get("migration-exposed").textContent, "260.00 BTC");
  assert.match(get("migration-primary-sub").textContent, /of 7\.22M exposed supply · \$9,460,000 \(last hourly price\)/);
  assert.match(get("migration-gross-sub").textContent, /12 moves ≥ 1 BTC/);
  assert.match(get("migration-sources").textContent, /Reused addresses.*340 BTC · 70\.83%/);
  assert.match(get("migration-destinations").textContent, /Into Taproot P2TR150 BTC/);
  assert.equal(get("migration-pace").textContent, "4.00x");
  assert.match(get("migration-comparison").textContent, /Dec 3 baseline.*30\.00 BTC\/hr.*\+20 BTC\/hr/);
  assert.match(get("migration-takeaway").textContent, /4\.00x.*does not establish causation/);
  assert.deepEqual(milestones(), ["rumor_start", "headline_25m"]);

  pickWindow("since_headline");
  assert.equal(get("migration-primary").textContent, "+150 BTC");
  assert.equal(get("migration-gross").textContent, "270.00 BTC");
  assert.equal(get("migration-exposed").textContent, "120.00 BTC");
  assert.equal(get("migration-pace").textContent, "4.50x");
  assert.match(get("migration-sources").textContent, /190 BTC · 70\.37%/);
  assert.deepEqual(milestones(), ["headline_25m"]);
  assert.doesNotMatch(get("migration-top").textContent, /40 BTC/);

  pickWindow("all_tracked");
  assert.equal(get("migration-primary").textContent, "+240 BTC");
  assert.equal(get("migration-gross").textContent, "510.00 BTC");
  assert.equal(get("migration-exposed").textContent, "270.00 BTC");
  assert.equal(get("migration-pace").textContent, "3.40x");
  assert.match(get("migration-sources").textContent, /360 BTC · 70\.59%/);
  assert.match(get("migration-top").textContent, /20 BTC/);
  assert.deepEqual(milestones(), ["rumor_start", "headline_25m"]);
});

test("all chart modes have finite SVG geometry and correctly scoped milestones on desktop and mobile", () => {
  for (const width of [1340, 346]) {
    const { get, pickMode, pickWindow, chart, milestones } = client({ width });
    for (const window of ["since_rumor", "since_headline", "all_tracked"]) {
      pickWindow(window);
      for (const mode of ["net", "gross", "hourly"]) {
        pickMode(mode);
        const nodes = descendants(chart());
        assert.equal(chart().tagName, "SVG");
        assert.equal(Number(chart().getAttribute("height")), width < 500 ? 220 : 310);
        for (const node of nodes) {
          assert.doesNotMatch(Object.values(node.attributes).join(" "), /NaN|Infinity|undefined/);
        }
        assert.deepEqual(milestones(), window === "since_headline" ? ["headline_25m"] : ["rumor_start", "headline_25m"]);
        assert.ok(nodes.some((node) => node.getAttribute("class") === "migration-zero"));
        const labels = nodes.filter((node) => node.tagName === "TEXT" && Number(node.getAttribute("y")) > Number(chart().getAttribute("height")) - 20);
        let lastRight = 0;
        for (const label of labels) {
          const anchor = label.getAttribute("text-anchor");
          const x = Number(label.getAttribute("x"));
          const labelWidth = label.textContent.length * 6.6;
          const left = anchor === "end" ? x - labelWidth : anchor === "middle" ? x - labelWidth / 2 : x;
          assert.ok(left >= lastRight, "Axis labels overlap");
          lastRight = left + labelWidth;
          assert.ok(lastRight <= width, "Axis label exceeds SVG bounds");
        }
        if (mode === "gross") {
          assert.equal(get("migration-primary-label").textContent, "Gross Converted");
          assert.equal(get("migration-primary").textContent, (window === "all_tracked" ? "+510" : window === "since_headline" ? "+270" : "+480") + " BTC");
          assert.equal(nodes.filter((node) => node.getAttribute("class") === "migration-gross-layer").length, 3);
        } else {
          assert.equal(get("migration-primary-label").textContent, "Net Converted");
        }
        if (mode === "net") assert.ok(nodes.some((node) => node.getAttribute("clip-path") === "url(#migration-clip-negative)"));
        if (mode === "hourly") assert.ok(nodes.some((node) => node.tagName === "RECT" && node.getAttribute("fill") === "#d97706"));
      }
    }
  }
});

test("scrubber previews, pins and keyboard-selects the exact cumulative and hourly figures", () => {
  const { get, run, slider, key, pickMode, windowListeners } = client({ width: 346 });
  const readout = () => get("migration-scrubber-readout").textContent;
  assert.match(readout(), /Total net\+220 BTC/);
  key("Home");
  assert.match(readout(), /Cumulative net-40 BTCCumulative gross80\.00 BTCHourly converted80\.00 BTCHourly newly exposed120\.00 BTC/);
  key("ArrowRight");
  assert.match(readout(), /Cumulative net\+70 BTC/);
  key("End");
  assert.match(readout(), /Cumulative net\+220 BTC/);
  const target = slider(), bounds = target.getBoundingClientRect();
  target.onpointermove({ clientX: bounds.left });
  assert.match(readout(), /Cumulative net-40 BTC/);
  target.onpointerleave();
  assert.match(readout(), /Cumulative net\+220 BTC/);
  target.onclick({ clientX: bounds.left });
  assert.equal(run("state.migrationSelectedHour"), rumor);
  pickMode("gross");
  assert.match(readout(), /Cumulative net-40 BTC/);
  // The existing resize fallback re-renders without changing the pinned hour.
  get("migration-chart").clientWidth = 1340;
  windowListeners.resize();
  assert.equal(run("state.migrationSelectedHour"), rumor);
  key("Escape");
  assert.match(readout(), /Total net\+220 BTC/);
});

test("empty or not-yet-reached windows display an honest empty state", () => {
  const { get, chart, pickWindow, pickMode } = client({ data: fixture(true) });
  for (const window of ["since_rumor", "since_headline", "all_tracked", "last_24h"]) {
    pickWindow(window);
    pickMode("hourly");
    assert.match(chart().textContent, /No scanned block hours/);
    assert.match(get("migration-status").textContent, /No scanned blocks/);
    assert.equal(get("migration-primary").textContent, "–");
    assert.match(get("migration-top").textContent, /No entries from the published top 25/);
    assert.doesNotMatch(get("migration-comparison").textContent, /NaN|Infinity/);
  }
});

test("zero-flow observed hours and negative-only windows retain valid axes and signs", () => {
  for (const negative of [false, true]) {
    const data = fixture(true);
    const row = block(rumor, 978406, 0, 0, 0, negative ? 12 : 0, 0);
    data.hourly = [row];
    data.blocks_scanned = row.blocks;
    data.start_height = row.first_height;
    data.last_height = row.last_height;
    data.last_utc = row.hour_utc;
    data.summary.since_rumor = data.summary.all_tracked = rollup([row]);
    const { get, pickMode, chart, key, milestones } = client({ data, width: 346 });
    assert.equal(get("migration-primary").textContent, negative ? "-12 BTC" : "+0 BTC");
    assert.deepEqual(milestones(), ["rumor_start"]);
    for (const mode of ["net", "gross", "hourly"]) {
      pickMode(mode);
      key("Home");
      for (const node of descendants(chart())) {
        assert.doesNotMatch(Object.values(node.attributes).join(" "), /NaN|Infinity|undefined/);
      }
      assert.match(get("migration-scrubber-readout").textContent, /Cumulative gross0\.00 BTC/);
    }
  }
});

test("verified freshness is explicit and Share copies a one-line canonical transaction citation", async () => {
  const { get, copied } = client();
  const table = get("migration-top").children[0];
  const rows = table.children[1].children;
  assert.match(rows[0].textContent, /Verified fresh/);
  assert.match(rows[1].textContent, /Freshness unverified/);
  const share = rows[0].children[5].children[0];
  await share.listeners.click({ currentTarget: share });
  assert.match(copied[0], /^150 BTC converted in this transaction \(Block #[\d,]+\)\. Largest destination: P2WPKH \(Verified fresh\)/);
  assert.ok(copied[0].endsWith("https://mempool.space/tx/" + "c".repeat(64)));
  assert.ok(!copied[0].includes(String.fromCharCode(0x2014)));
  assert.doesNotMatch(copied[0], /[\r\n]/);
  assert.equal(share.textContent, "Copied");
});

test("static fetching selects greater height, then generation, and falls back silently", async () => {
  const { context, run, requests, get } = client({ data: null });
  context.local = fixture();
  context.remote = { ...fixture(), last_height: 978430, generated_utc: "2026-12-05T16:01:00Z" };
  await run("loadMigration()");
  assert.equal(run("state.migration.last_height"), 978430);
  assert.deepEqual(requests.map((row) => row.url), ["./api/migration-tracker.json", "https://crypto-canary.onrender.com/api/migration"]);
  assert.ok(requests.every((row) => row.options.credentials === "omit" && row.options.referrerPolicy === "no-referrer"));
  context.remote = new Error("CORS unavailable");
  context.local = { ...fixture(), last_height: 978431 };
  await run("loadMigration()");
  assert.equal(run("state.migration.last_height"), 978431);
  context.remote = { ...context.local, generated_utc: "2026-12-05T16:02:00Z" };
  await run("loadMigration()");
  assert.equal(run("state.migration.generated_utc"), context.remote.generated_utc);
  context.remote = { ...fixture(), last_height: 999999, top_migrations: [{ txid: "invalid" }] };
  await run("loadMigration()");
  assert.equal(run("state.migration.last_height"), 978431);
  context.remote = new Error("Unavailable");
  context.local = new Error("Unavailable");
  await run("loadMigration()");
  assert.match(get("migration-status").textContent, /Showing the last loaded tracker/);
});

test("new heartbeat heights coalesce and in-flight loads share a single request", async () => {
  const { context, run, timers, requests } = client({ staticMode: false });
  context.local = { ...fixture(), last_height: 978430 };
  run("refreshMigrationForHeight(978429); refreshMigrationForHeight(978430); refreshMigrationForHeight(978430)");
  const scheduled = timers.filter((timer) => timer.delay === 250);
  assert.equal(scheduled.length, 1);
  scheduled[0].fn();
  await Promise.resolve();
  const first = run("loadMigration()");
  assert.equal(first, run("loadMigration()"));
  await first;
  assert.equal(run("state.migration.last_height"), 978430);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].url, "/api/migration");
  run("refreshMigrationForHeight(978430)");
  assert.equal(timers.filter((timer) => timer.delay === 250).length, 1);
});

test("static snapshot paints immediately; unchanged revisions preserve Copy feedback", async () => {
  const { context, run, get } = client({ data: null });
  let release;
  context.local = fixture();
  context.remote = new Promise((resolve) => { release = resolve; });
  const pending = run("loadMigration()");
  await new Promise(setImmediate);
  assert.equal(run("state.migration.last_height"), 978429);
  const table = get("migration-top").children[0];
  const share = table.children[1].children[0].children[5].children[0];
  await share.listeners.click({ currentTarget: share });
  release({ ...fixture(), generated_utc: "2026-12-05T16:02:00Z" });
  await pending;
  assert.equal(get("migration-top").children[0], table);
  assert.equal(share.textContent, "Copied");
});

test("same-height heartbeat hash revision refreshes and hourly slider announces hourly values", async () => {
  const { context, run, timers, pickMode, key, slider } = client({ staticMode: false });
  context.local = { ...fixture(), last_hash: "e".repeat(64) };
  run("refreshMigrationForHeight(978429, '" + context.local.last_hash + "')");
  timers.find((timer) => timer.delay === 250).fn();
  await Promise.resolve();
  await run("loadMigration()");
  assert.equal(run("state.migration.last_hash"), context.local.last_hash);
  pickMode("hourly");
  key("End");
  assert.match(slider().getAttribute("aria-valuetext"), /hourly converted 200.00 BTC, newly exposed 30.00 BTC, net \+170 BTC/);
});

test("referrer allowlist never transmits arbitrary hostnames", () => {
  const { context, run } = client();
  for (const [referrer, expected] of [
    ["", "direct"], ["https://old.mobile.reddit.com/r/public", "reddit.com"],
    ["https://tenant.github.com/page", "other"], ["https://internal.example/path", "other"],
    ["https://www.twitter.com", "x.com"]
  ]) {
    context.document.referrer = referrer;
    assert.equal(run("safeReferrerHost()"), expected);
  }
});

test("migration DOM order, closed methodology and forbidden content checks", () => {
  assert.match(html, /id="tab-overview"[^>]*>Overview<\/button>\s*<button[^>]*id="tab-migration"/);
  assert.match(html, /<div id="migration" class="view" role="tabpanel" aria-labelledby="tab-migration" tabindex="0" hidden>/);
  assert.match(html, /<details class="methodology migration-methodology">/);
  assert.match(html, /160,476 addresses/);
  for (const file of ["frontend/app.js", "frontend/index.html", "frontend/styles.css", "tests/test_migration_ui.js"]) {
    const content = read(file);
    assert.ok(!content.includes("inner" + "HTML"), file);
    assert.ok(!content.includes(String.fromCharCode(0x2014)), file);
  }
});

function migrationAxisMax(chart) {
  return Math.max(...descendants(chart()).filter((node) => node.tagName === "TEXT"
    && node.getAttribute("text-anchor") === "end" && Number(node.getAttribute("x")) < 75)
    .map((node) => Number(node.textContent)));
}

function clickSource(get, panel, key) {
  const control = descendants(get(panel)).find((node) => node.dataset.source === key);
  assert.ok(control, key);
  control.listeners.click({ currentTarget: control });
}

test("gross key toggles rescale from 480 to 140 to 40 and synchronize the scrubber and KPI", () => {
  for (const width of [1340, 346]) {
    const { get, pickMode, chart, key, slider } = client({ width });
    const layers = () => descendants(chart()).filter((node) => node.getAttribute("class") === "migration-gross-layer");
    const click = (source) => clickSource(get, "migration-legend", source);
    pickMode("gross");
    assert.equal(migrationAxisMax(chart), 480);
    click("from_reused_btc");
    assert.equal(migrationAxisMax(chart), 140);
    assert.equal(layers().length, 2);
    assert.ok(layers().every((node) => node.getAttribute("data-source") !== "from_reused_btc"));
    click("from_p2tr_btc");
    assert.equal(migrationAxisMax(chart), 40);
    assert.equal(layers().length, 1);
    assert.match(get("migration-status").textContent, /Chart: Early P2PK/);
    assert.equal(get("migration-primary-label").textContent, "Gross Converted (Early P2PK)");
    assert.equal(get("migration-primary").textContent, "+40 BTC");
    assert.match(get("migration-primary-sub").textContent, /of 1\.71M P2PK supply/);
    key("End");
    assert.match(get("migration-scrubber-readout").textContent, /Early P2PK cumulative40 BTCEarly P2PK hourly10 BTCAll-source gross480 BTC/);
    assert.match(slider().getAttribute("aria-valuetext"), /Early P2PK cumulative 40 BTC, Early P2PK hourly 10 BTC, All-source gross 480 BTC/);
    click("from_p2pk_btc");
    assert.equal(migrationAxisMax(chart), 480);
    assert.equal(layers().length, 3);
    click("from_reused_btc");
    get("migration-legend").children.find((node) => node.className === "migration-legend-reset").listeners.click();
    assert.equal(migrationAxisMax(chart), 480);
  }
});

test("breakdown buttons solo and restore sources, net legend exposes filtering", () => {
  const { get, run, chart, pickMode } = client();
  const click = () => clickSource(get, "migration-sources", "from_p2pk_btc");
  assert.equal(run("state.migrationMode"), "net");
  click();
  assert.equal(run("state.migrationMode"), "gross");
  assert.equal(migrationAxisMax(chart), 40);
  assert.equal(get("migration-modes").querySelectorAll().find((node) => node.dataset.mode === "gross").getAttribute("aria-pressed"), "true");
  click();
  assert.equal(migrationAxisMax(chart), 480);
  pickMode("net");
  get("migration-legend").children.find((node) => node.className === "migration-legend-action").listeners.click();
  assert.equal(run("state.migrationMode"), "gross");
});

test("filtered hourly bars rescale and Taproot solo shows inflows and net outflow", () => {
  const { get, chart, pickMode, key, slider } = client();
  const click = (source) => clickSource(get, "migration-legend", source);
  pickMode("hourly");
  assert.equal(migrationAxisMax(chart), 200);
  click("from_reused_btc");
  assert.equal(migrationAxisMax(chart), 50);
  click("from_p2pk_btc");
  assert.equal(migrationAxisMax(chart), 40);
  const nodes = descendants(chart());
  assert.ok(nodes.some((node) => node.getAttribute("data-source") === "from_p2tr_btc" && Number(node.getAttribute("height")) > 0));
  assert.ok(nodes.some((node) => node.getAttribute("data-source") === "to_p2tr_btc" && Number(node.getAttribute("height")) > 0));
  key("Home");
  assert.match(slider().getAttribute("aria-valuetext"), /Taproot P2TR hourly 20 BTC.*entering Taproot 80 BTC, net Taproot outflow -60 BTC/);
  assert.match(get("migration-scrubber-readout").textContent, /Net Taproot outflow-60 BTC/);
});

test("Last 24h uses inclusive trailing UTC cutoff and client rollup without an extra backend summary", () => {
  const data = fixture();
  const { get, run, pickWindow, chart } = client({ data });
  assert.equal(run("validMigration(data)"), true);
  assert.equal(run("migrationSummary('last_24h').hours"), 2);
  assert.deepEqual(JSON.parse(run("JSON.stringify(migrationSummary('last_24h'))")), rollup(data.hourly.slice(-2)));
  pickWindow("last_24h");
  assert.equal(get("migration-primary").textContent, "+150 BTC");
  assert.match(get("migration-comparison").textContent, /Last 24h2 observed hours/);
  assert.match(get("migration-takeaway").textContent, /Over the last 24h.*4\.50x/);
  assert.match(get("migration-top").textContent, /150 BTC/);
  assert.doesNotMatch(get("migration-top").textContent, /40 BTC|20 BTC/);
  for (const node of descendants(chart())) assert.doesNotMatch(Object.values(node.attributes).join(" "), /NaN|Infinity/);
  // The exact cutoff hour is included, one hour earlier is not.
  run("state.migration.hourly = [data.hourly[0], {...data.hourly[1], hour_utc: '2026-12-04T15:00:00Z'}, {...data.hourly[2], hour_utc: '2026-12-04T16:00:00Z'}, ...data.hourly.slice(-2)]");
  assert.equal(run("migrationRows('last_24h').length"), 3);
});

test("cohort progress uses verified fallbacks and loaded exposure heatmap values", () => {
  const { get, run } = client();
  const sources = () => get("migration-sources").textContent;
  assert.match(sources(), /0\.00643% of 5\.29M exposed reused/);
  assert.match(sources(), /0\.05% of 217k Taproot · net -50 BTC vs 150 BTC entering Taproot/);
  assert.match(sources(), /0\.00233% of 1\.71M P2PK/);
  assert.match(get("migration-primary-sub").textContent, /of 5\.21M migratable/);
  run("state.exposure = {script_heatmap: [{script_type: 'P2PK', exposed_btc: 2000000}]}; renderMigrationBreakdown()");
  assert.match(sources(), /0\.002% of 2M P2PK/);
  assert.doesNotMatch(sources(), /NaN|Infinity/);
});

test("public wallet table renders all targets with prices, scripts, BCH signal, dossiers and safe links", () => {
  const { get, run } = client();
  run("renderControl()");
  const rows = () => get("at-risk-table-wrap").children[0].children[1].children;
  assert.equal(rows().length, 20);
  assert.match(get("at-risk-summary").textContent, /20 public targets.*snapshot verified Dec 9, 2026/);
  const balances = [183083.27, 157010.08, 140849.99, 96932.41, 91850.12, 86862.18, 68200.01,
    60657.51, 31000.08, 20008.00, 15745.56, 12583.50, 7941.07, 3350.00, 3233.17, 3081.59,
    875.00, 847.65, 57.80, 18.44].sort((a, b) => b - a);
  let dossierCount = 0;
  let untouchedCount = 0;
  rows().forEach((row, i) => {
    assert.match(row.cells[1].textContent, /BTC.*\$/);
    assert.equal(row.cells[1].children[0].textContent, balances[i].toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 }) + " BTC");
    assert.match(row.cells[2].textContent, /P2.*key/);
    const forkPill = row.cells[3].children[0];
    assert.match(forkPill.className, /^fork-signal (untouched|na)$/);
    if (forkPill.className.includes("untouched")) untouchedCount++;
    assert.ok(row.cells[4].textContent.length > 30);
    if (row.cells[4].children.some((node) => node.tagName === "DETAILS" && node.className === "at-risk-dossier")) {
      dossierCount++;
    }
    const link = descendants(row).find((node) => node.tagName === "A");
    assert.equal(link.href, "https://mempool.space/address/" + link.title);
    assert.equal(link.target, "_blank");
    assert.equal(link.rel, "noopener noreferrer");
    assert.notEqual(link.title, "bc1pwcvv84zd3736ukd44p7drhgf79qlmk2tlxrqcytmx30a9asezuzqg84xy9");
  });
  assert.equal(dossierCount, 10);
  assert.equal(untouchedCount, 9);
  assert.match(get("at-risk-table-wrap").textContent, /57.80 BTC spendable · 107.80 BTC total/);
  assert.match(get("at-risk-table-wrap").textContent, /1EgH7EUfgjr8/);
  run("state.liveBtcUsd = 50000; renderEconomicRisk()");
  assert.match(get("at-risk-summary").textContent, /live price/);
  assert.match(rows()[0].cells[1].textContent, /\$9,154,163,500/);
  assert.doesNotMatch(get("at-risk-table-wrap").textContent, /NaN|Infinity/);
  const section = html.slice(html.indexOf('<section id="at-risk-wallets-section"'), html.indexOf('<section id="complexity-ladder-section"'));
  assert.ok(section.includes("Why Satoshi is not target #1 economically"));
  assert.ok(section.includes("Why famous confirmed-lost wallets are not listed above"));
  assert.ok(section.includes("Why Bitcoin Cash (BCH) movement matters"));
  assert.ok(section.includes("18eY9oWL..."));
  assert.doesNotMatch(section + run("JSON.stringify(atRiskWallets)"), new RegExp("4" + "B|stealth|private cohort", "i"));
});

test("public wallet filters update counts, totals and pressed state; inspection fills the checker", () => {
  const { get, run, context, pickRisk } = client();
  const expected = {single_mega: [5, 539652.96], dormant_lost: [6, 81126.30],
    p2pk: [4, 4184.41], taproot: [2, 13431.15], multisig: [3, 345792.61], all: [20, 984187.43]};
  for (const [filter, [count, btc]] of Object.entries(expected)) {
    pickRisk(filter);
    const rows = get("at-risk-table-wrap").children[0].children[1].children;
    assert.equal(rows.length, count);
    assert.ok(get("at-risk-summary").textContent.includes(btc.toLocaleString("en-US", {minimumFractionDigits: 2, maximumFractionDigits: 2}) + " BTC"));
    for (const control of get("at-risk-filters").querySelectorAll()) {
      assert.equal(control.getAttribute("aria-pressed"), String(control.dataset.filter === filter));
    }
    if (filter === "multisig") {
      for (const row of rows) assert.match(row.cells[1].textContent, /~[\d,]+ BTC \/ key/);
    }
  }
  // Capture navigation independently of the minimal DOM's absent tab strip.
  context.navigate = [];
  run("switchTab = (name) => navigate.push(name)");
  const first = get("at-risk-table-wrap").children[0].children[1].children[0];
  first.cells[5].children[0].listeners.click();
  assert.equal(context.navigate[0], "wallet");
  assert.equal(get("wallet-address").value, "3M219KR5vEneNb47ewrPfWyb5jQ2DjxRP6");
  assert.equal(get("wallet-submit").focused, true);
});

test("cryptographic complexity ladder renders all 9 rungs below at-risk wallets with live puzzle statuses", async () => {
  const atRiskIdx = html.indexOf('<section id="at-risk-wallets-section"');
  const ladderIdx = html.indexOf('<section id="complexity-ladder-section"');
  const verdictsIdx = html.indexOf('<section id="verdicts-section"');
  const registryIdx = html.indexOf('<section id="registry-section"');
  assert.ok(atRiskIdx > 0 && ladderIdx > atRiskIdx && verdictsIdx > ladderIdx && registryIdx > verdictsIdx);
  const ladderHtml = html.slice(ladderIdx, verdictsIdx);
  assert.ok(ladderHtml.includes("Cryptographic Complexity Ladder"));
  assert.ok(ladderHtml.includes("How to read the bobber:"));
  assert.doesNotMatch(ladderHtml, new RegExp("4" + "B|stealth|private cohort", "i"));

  const { get, context, run } = client({ staticMode: false });
  context.local = { items: [
    { number: 71, bits: 71, address: "1PWo3JeB9jrGwfHDNpdGK54CRas7fsVzXU", bounty_btc: null, status: "INTACT" },
    { number: 135, bits: 135, address: "16RGFo6hjq9ym6Pj7N5H7L1NR1rVPJyw2v", bounty_btc: null, status: "SOLVED" },
    { number: 140, bits: 140, address: "1QKBaU6WAeycb3DbKbLBkX7vJiaS8r42Xo", bounty_btc: 14.0000288, status: "INTACT" },
    { number: 145, bits: 145, address: "19GpszRNUej5yYqxXoLnbZWKew3KdVLkXg", bounty_btc: 14.500006, status: "INTACT" },
    { number: 150, bits: 150, address: "1MUJSJYtGPVGkBCTqGspnxyHahpt5Te8jy", bounty_btc: 15.000016, status: "INTACT" },
    { number: 155, bits: 155, address: "1AoeP37TmHdFh8uN72fu9AqgtLrUwcv2wJ", bounty_btc: 15.500116, status: "INTACT" },
    { number: 160, bits: 160, address: "1NBC8uXJy1GiJ6drkiZa1WuKn51ps7EPTv", bounty_btc: 16.00123082, status: "INTACT" }
  ] };
  await run("loadPuzzles()");
  const rows = () => get("puzzle-rows").children;
  assert.equal(rows().length, 9);
  assert.match(rows()[0].cells[0].textContent, /Rung 1 · Weak RNG & Brainwallets/);
  assert.match(rows()[0].cells[4].textContent, /BROKEN \(Baseline\)/);
  assert.match(rows()[1].cells[0].textContent, /Rung 2 · Bitcoin Puzzle #71/);
  assert.match(rows()[1].cells[3].textContent, /7\.10 BTC/);
  assert.match(rows()[1].cells[4].textContent, /^INTACT/);
  assert.match(rows()[2].cells[0].textContent, /Rung 3 · Bitcoin Puzzle #135/);
  assert.match(rows()[2].cells[3].textContent, /13\.50 BTC \(claimed\)/);
  assert.match(rows()[2].cells[4].textContent, /^SOLVED/);
  assert.match(rows()[3].cells[0].textContent, /Rung 4 · Bitcoin Puzzle #140/);
  assert.match(rows()[3].cells[3].textContent, /14\.00 BTC/);
  assert.match(rows()[4].cells[0].textContent, /Rung 5 · Bitcoin Puzzle #145/);
  assert.match(rows()[5].cells[0].textContent, /Rung 6 · Bitcoin Puzzle #150/);
  assert.match(rows()[6].cells[0].textContent, /Rung 7 · Bitcoin Puzzles #155 & #160/);
  assert.match(rows()[6].cells[3].textContent, /31\.50 BTC combined \(15\.5 \+ 16\.0\)/);
  assert.match(rows()[7].cells[0].textContent, /Rung 8 · Full 256-bit Exposed Keys & BIP-341 NUMS Vault/);
  assert.match(rows()[7].cells[3].textContent, /847\.65 BTC NUMS · 6\.70M BTC/);
  assert.match(rows()[8].cells[0].textContent, /Rung 9 · Hash-Locked HASH160 Burns/);
  assert.match(rows()[8].cells[3].textContent, /2,954\+ BTC burns · 12\.90M BTC hidden/);
  assert.equal(descendants(rows()[8]).filter((node) => node.tagName === "A").length, 3);
  assert.match(get("bobber-summary").textContent, /Classical ceiling: Puzzle #135 \(solved\) · First intact ECDLP bobber: Puzzle #140/);

  run("state.liveBtcUsd = 100000; renderEconomicRisk()");
  assert.match(rows()[3].cells[3].textContent, /\$1,400,003/);
  assert.match(get("bobber-summary").textContent, /\$1\.4M/);

  context.local.items[2].status = "SOLVED";
  await run("loadPuzzles()");
  assert.match(rows()[3].cells[4].textContent, /^SOLVED/);
  assert.match(get("bobber-summary").textContent, /First intact ECDLP bobber: Puzzle #145/);
});

test("bobber SVG chart renders finite geometry on desktop and mobile with live bounties and readout", async () => {
  assert.ok(html.includes('id="overview-bobber-link"'));
  assert.ok(html.includes('id="bobber-visual-wrap"'));
  assert.ok(html.includes('id="bobber-chart-readout"'));
  assert.ok(html.includes('id="bobber-chart"'));
  assert.ok(html.indexOf('id="bobber-visual-wrap"') > html.indexOf('id="bobber-summary"'));
  assert.ok(html.indexOf('id="bobber-visual-wrap"') < html.indexOf('<table class="puzzle-table ladder-table"'));

  const puzzles = [
    { number: 71, bits: 71, address: "1PWo3JeB9jrGwfHDNpdGK54CRas7fsVzXU", bounty_btc: null, status: "INTACT" },
    { number: 135, bits: 135, address: "16RGFo6hjq9ym6Pj7N5H7L1NR1rVPJyw2v", bounty_btc: null, status: "SOLVED" },
    { number: 140, bits: 140, address: "1QKBaU6WAeycb3DbKbLBkX7vJiaS8r42Xo", bounty_btc: 14.0000288, est_gpu_cost_usd: 1406250, status: "INTACT" },
    { number: 145, bits: 145, address: "19GpszRNUej5yYqxXoLnbZWKew3KdVLkXg", bounty_btc: 14.500006, est_gpu_cost_usd: 7954951, status: "INTACT" },
    { number: 150, bits: 150, address: "1MUJSJYtGPVGkBCTqGspnxyHahpt5Te8jy", bounty_btc: 15.000016, est_gpu_cost_usd: 45000000, status: "INTACT" },
    { number: 155, bits: 155, address: "1AoeP37TmHdFh8uN72fu9AqgtLrUwcv2wJ", bounty_btc: 15.500116, est_gpu_cost_usd: 254558441, status: "INTACT" },
    { number: 160, bits: 160, address: "1NBC8uXJy1GiJ6drkiZa1WuKn51ps7EPTv", bounty_btc: 16.00123082, est_gpu_cost_usd: 1440000000, status: "INTACT" }
  ];

  for (const width of [1200, 346]) {
    const { get, context, run } = client({ width, staticMode: false });
    get("bobber-chart").clientWidth = width;
    context.local = { items: structuredClone(puzzles) };
    await run("loadPuzzles()");

    const svgNode = get("bobber-chart").children[0];
    assert.equal(svgNode.tagName, "SVG");
    const [, , vbW, vbH] = svgNode.getAttribute("viewBox").split(" ").map(Number);
    assert.equal(vbW, width);
    assert.ok(Number.isFinite(vbH) && vbH > 200);

    const allNodes = descendants(svgNode);
    for (const node of allNodes) {
      for (const attr of ["x", "y", "width", "height", "x1", "x2", "y1", "y2", "cx", "cy"]) {
        if (node.attributes[attr] !== undefined) {
          assert.ok(Number.isFinite(Number(node.attributes[attr])), `${attr} must be finite on ${node.tagName} (${node.attributes[attr]})`);
        }
      }
      if (node.attributes.points !== undefined) {
        const coords = node.attributes.points.split(/[\s,]+/).map(Number);
        assert.ok(coords.length === 8 && coords.every(Number.isFinite), "diamond points must be finite");
      }
    }

    const groups = allNodes.filter((node) => node.getAttribute("data-milestone-id"));
    assert.deepEqual(
      groups.map((node) => node.getAttribute("data-milestone-id")),
      ["weak_rng", "120", "125", "130", "135", "140", "145", "150", "155", "160", "ecc256", "hash160"]
    );
    assert.ok(svgNode.textContent.includes("PROVEN CEILING"));
    assert.ok(allNodes.some((node) => node.getAttribute("data-frontier") === "135"));

    const bountyMarkers = allNodes.filter((node) => node.getAttribute("data-bounty-marker"));
    assert.deepEqual(
      bountyMarkers.map((node) => node.getAttribute("data-bounty-marker")),
      ["120", "125", "130", "135", "140", "145", "150", "155", "160"]
    );

    assert.match(get("bobber-chart-readout").textContent, /Puzzle #135.*~\$250K.*SOLVED/);
    groups[5].listeners.click();
    assert.match(get("bobber-chart-readout").textContent, /Puzzle #140.*~\$1\.41M.*INTACT/);
    groups[10].listeners.keydown({ key: "ArrowRight", preventDefault() {} });
    assert.match(get("bobber-chart-readout").textContent, /HASH160 Burns.*2,954\+ BTC/);
    assert.doesNotMatch(svgNode.textContent + get("bobber-chart-readout").textContent, /NaN|Infinity/);
  }

  for (const file of ["frontend/index.html", "frontend/app.js", "frontend/styles.css"]) {
    const content = read(file);
    assert.ok(!content.includes("inner" + "HTML"), file);
    assert.ok(!content.includes(String.fromCharCode(0x2014)), file);
  }
  const ladderSection = html.slice(html.indexOf('<section id="complexity-ladder-section"'), html.indexOf('<section id="verdicts-section"'));
  assert.doesNotMatch(ladderSection, new RegExp("\\b4" + "B\\b", "i"));
});
