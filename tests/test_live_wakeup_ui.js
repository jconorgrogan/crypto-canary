// Offline client regression tests. Run with node --test tests/test_live_wakeup_ui.js.
"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");

const app = fs.readFileSync(path.join(__dirname, "../frontend/app.js"), "utf8");
const html = fs.readFileSync(path.join(__dirname, "../frontend/index.html"), "utf8");
const source = app.slice(0, app.lastIndexOf("\nrouteHash();"));
const now = Date.now();
const at = (minutes) => new Date(now - minutes * 60000).toISOString();
const hash = (value) => value.toString(16).padStart(64, "0");
const address = "16pLdM4y" + "a".repeat(26);
const makeBlocks = (tip) => Array.from({ length: 15 }, (_, i) => ({
  height: tip - 14 + i, hash: hash(tip - 14 + i), timestamp: Math.floor(now / 1000) - (14 - i) * 600,
  tx_count: 3000, activations: 0, wakeups: 0
}));
const makeWakeup = (i, concern, tier) => ({
  id: "BTC:" + hash(i) + ":" + address, chain: "BTC", txid: hash(i), address, tier, concern,
  label: "Block 30178 coinbase", classification: (concern === "low" ? "Low concern" : concern) + " · Classification",
  description: "Forensic <evidence> stays literal.", block_height: 978880 + i, block_time_utc: at(20 - i),
  amount_btc: 50, rule_score: .0004, nonce_lsb: 0, dest_script_type: "P2WSH",
  tags: ["Evidence A", "Evidence B", "Evidence C", "Evidence D"],
  block_url: "https://mempool.space/block/" + hash(978880 + i),
  tx_url: "https://mempool.space/tx/" + hash(i), address_url: "https://mempool.space/address/" + address
});
const heartbeat = (minutes = 1, wakeups = []) => ({
  generated_utc: at(minutes), source: "live_scan", btc_tip_height: 978890, block_scan_watches: 43109,
  btc_watches: 127, eth_watches: 8, last_scanned_btc_height: 978890, hourly: [],
  activated_moves: [], new_activations_24h: 0, recent_verified_moves: [], blocks: makeBlocks(978890), btc_usd_live: 44000,
  wakeups_24h: wakeups.length, flagged_wakeups_24h: wakeups.filter((w) => ["high", "critical"].includes(w.concern)).length,
  recent_wakeups: wakeups
});

class Element {
  constructor(tagName = "div") {
    this.tagName = tagName.toUpperCase();
    this.children = [];
    this.attributes = {};
    this.dataset = {};
    this.className = "";
    this.hidden = false;
    this.style = { setProperty() {} };
    this.listeners = {};
    this.classList = {
      add: (name) => { this.className += " " + name; },
      toggle: (name, active) => {
        const names = new Set(this.className.split(/\s+/).filter(Boolean));
        if (active) names.add(name); else names.delete(name);
        this.className = [...names].join(" ");
      },
      contains: (name) => this.className.split(/\s+/).includes(name)
    };
  }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; this._text = ""; }
  set textContent(value) { this._text = String(value); this.children = []; }
  get textContent() { return (this._text ?? "") + this.children.map((item) => typeof item === "string" ? item : item.textContent).join(""); }
  setAttribute(key, value) { this.attributes[key] = String(value); }
  getAttribute(key) { return this.attributes[key]; }
  addEventListener(name, fn) { this.listeners[name] = fn; }
  closest() { return null; }
  querySelectorAll() { return []; }
  get cells() { return this.children; }
  get lastElementChild() { return this.children.at(-1); }
}

function client(staticMode = true) {
  const ids = new Map();
  const get = (id) => {
    if (!ids.has(id)) ids.set(id, new Element());
    return ids.get(id);
  };
  get("live-heartbeat-seed").textContent = JSON.stringify(heartbeat(50));
  get("stream-status").append(new Element("i"), new Element("span"));
  const filters = ["all", "flagged", "early", "proof"].map((filter) => {
    const control = new Element("button"); control.dataset.filter = filter; return control;
  });
  get("wakeup-filters").querySelectorAll = () => filters;
  const windowListeners = {};
  const context = vm.createContext({
    window: { __CANARY_STATIC__: staticMode, addEventListener(name, fn) { windowListeners[name] = fn; } },
    document: { getElementById: get, createElement: (tag) => new Element(tag), createElementNS: (_, tag) => new Element(tag), querySelectorAll: () => [],
      querySelector: () => new Element(), documentElement: new Element(), addEventListener() {} },
    setTimeout: () => 1, clearTimeout() {}, setInterval: () => 1, clearInterval() {},
    AbortController, URL, console, fetch: async () => { throw new Error("No network in tests"); }
  });
  vm.runInContext(source, context);
  // Other dashboard panels are covered by the existing backend/static tests.
  vm.runInContext("renderPulse = () => {}; renderEconomicRisk = () => {}; renderEvents = () => {};", context);
  const run = (code) => vm.runInContext(code, context);
  return { get, context, run, filters, windowListeners };
}

test("the hero reports the same snapshot as its three supply segments", () => {
  const { get, context, run } = client();
  context.snapshot = { snapshot_block: 978177, global_summary: {
    exposed_pct: 35.9, exposed_btc: 7222124.85, secure_pct: 64.1, secure_btc: 12897131.4,
    exposed_reuse_pct: 26.3, exposed_reuse_btc: 5290032.47, exposed_structural_pct: 9.6, exposed_structural_btc: 1932092.38
  } };
  run("renderSupply(snapshot)");
  assert.equal(get("synthesis-exposed-total").textContent, "35.90% exposed · 7.22M BTC");
  assert.equal(get("exposure-snapshot").textContent, "Snapshot #978,177");
  const [bar, legend] = get("supply-map").children;
  assert.deepEqual(bar.children.map((segment) => segment.style.flexGrow), [64.1, 26.3, 9.6]);
  assert.deepEqual(legend.children.map((column) => column.children.map((item) => item.textContent)), [
    ["Hidden at rest", "64.10%", "12.90M BTC"], ["Reused address", "26.30%", "5.29M BTC"],
    ["Visible when funded", "9.60%", "1.93M BTC"]
  ]);
});

test("the hero splits exposed supply into > 20 BTC viable vs <= 20 BTC uneconomical segments when present", () => {
  const { get, context, run } = client();
  context.snapshot = { snapshot_block: 978177, global_summary: {
    exposed_pct: 35.9, exposed_btc: 7222124.85, secure_pct: 64.1, secure_btc: 12897131.4,
    exposed_reuse_pct: 26.3, exposed_reuse_btc: 5290032.47, exposed_structural_pct: 9.6, exposed_structural_btc: 1932092.38,
    exposed_viable_reuse_btc: 4842897.43, exposed_viable_reuse_pct: 24.07,
    exposed_viable_structural_btc: 1860045.06, exposed_viable_structural_pct: 9.25,
    exposed_viable_btc: 6702942.49, exposed_viable_pct: 33.32, exposed_viable_addresses: 45715,
    exposed_uneconomical_btc: 519182.36, exposed_uneconomical_pct: 2.58, exposed_uneconomical_addresses: 18788132,
    exposed_uneconomical_threshold_btc: 20
  } };
  run("renderSupply(snapshot)");
  assert.equal(get("synthesis-exposed-total").textContent, "35.90% exposed · 7.22M BTC");
  const [bar, legend, note] = get("supply-map").children;
  assert.deepEqual(bar.children.map((segment) => segment.style.flexGrow), [64.1, 24.07, 9.25, 2.58]);
  assert.equal(bar.children[3].className, "swatch uneconomical");
  assert.equal(legend.className, "supply-legend is-four");
  assert.deepEqual(legend.children.map((column) => column.children.map((item) => item.textContent)), [
    ["Hidden at rest", "64.10%", "12.90M BTC"],
    ["Reused (> 20 BTC)", "24.07%", "4.84M BTC"],
    ["Visible when funded (> 20 BTC)", "9.25%", "1.86M BTC"],
    ["Small keys (≤ 20 BTC)", "2.58%", "519.18K BTC", "Likely uneconomical to crack individually"]
  ]);
  assert.equal(note.className, "supply-viability-note");
  assert.equal(note.textContent,
    "33.32% (6.70M BTC) sits in 45,715 keys above 20 BTC; 2.58% (519k BTC) sits across 18.79M small keys (≤ 20 BTC), unlikely economical to crack one by one.");
});

test("history links reveal the chart before scrolling and both table modes restore their columns", () => {
  const { get, context, run } = client();
  context.location = { hash: "" };
  context.history = { replaceState: (_, __, hash) => { context.location.hash = hash; } };
  context.exposure = JSON.parse(fs.readFileSync(path.join(__dirname, "../docs/api/exposure.json"), "utf8"));
  const group = get("heatmap-modes");
  const controls = ["wealth", "script", "history"].map((mode) => {
    const button = mode === "history" ? get("history-disclosure-summary") : new Element("button");
    button.dataset.mode = mode;
    button.setAttribute("aria-pressed", String(mode === "wealth"));
    button.click = () => group.listeners.click({ target: { closest: () => button } });
    return button;
  });
  group.querySelectorAll = () => controls;
  get("supply-history").clientWidth = 350;
  const table = get("heatmap-table");
  const historyBody = get("history-panel-body");
  const headerCells = () => table.children[0].children[0].children[0].children.length;
  run("state.exposure = exposure; renderHeatmap()");
  assert.equal(headerCells(), 6);
  for (const id of ["history-panel", "supply-history-title"]) {
    const target = get(id);
    target.closest = (selector) => {
      if (selector.includes("history-panel-body")) return historyBody;
      if (selector.includes("tabpanel")) return get("overview");
      return null;
    };
    target.focus = () => assert.equal(historyBody.hidden, false);
    let scrolled = false;
    target.scrollIntoView = () => {
      assert.equal(get("supply-history").children[0].tagName, "SVG");
      scrolled = true;
    };
    context.location.hash = "#" + id;
    run("routeHash()");
    assert.equal(scrolled, true);
    assert.equal(table.hidden, true);
    assert.equal(controls[2].getAttribute("aria-pressed"), "true");
    controls[1].click();
    assert.equal(context.location.hash, "#exposure-panel");
    assert.equal(historyBody.hidden, true);
    assert.equal(table.hidden, false);
    assert.equal(headerCells(), 5);
    controls[0].click();
    assert.equal(headerCells(), 6);
  }
});

test("wakeups render newest five, filter, expand, display evidence literally, and deduplicate sweeps", () => {
  const { get, context, run, filters } = client();
  const wakes = Array.from({ length: 8 }, (_, i) => makeWakeup(i, i === 7 ? "critical" : i === 6 ? "review" : "low", i < 4 ? "3B" : "6A"));
  context.payload = heartbeat(1, wakes);
  context.payload.activated_moves = [
    { ...wakes[7], observed_at_utc: at(1) },
    { ...wakes[0], observed_at_utc: at(1) },
    { id: "eth-move", chain: "ETH", address: "0x" + "a".repeat(40), tier: "ETH-1", label: "Ethereum watch",
      observed_at_utc: at(1), delta_eth: 8 }
  ];
  assert.equal(run("applyLiveHeartbeat(payload)"), true);
  assert.equal(get("live-wakeups-count").textContent, "8");
  assert.equal(get("live-activations-count").textContent, "1");
  assert.equal(get("confidence-label").textContent, "High alert");
  assert.equal(get("live-activated-moves").children.length, 1);
  assert.match(get("live-activated-moves").textContent, /Ethereum watch/);
  const rows = get("live-wakeup-stream");
  assert.equal(rows.children.length, 5);
  const [head, reason] = rows.children[0].children;
  const [pill, amount, cohort, links] = head.children;
  assert.match(pill.className, /break/);
  assert.equal(pill.textContent, "Critical");
  assert.equal(amount.textContent, "50.00 BTC");
  assert.equal(cohort.textContent, "Taproot NUMS vault");
  assert.equal(reason.textContent, wakes[7].description);
  assert.equal(reason.children.length, 0);
  assert.equal(links.children.length, 4);
  const [time, tx, block, copy] = links.children;
  assert.equal(copy.textContent, "Copy");
  assert.equal(copy.getAttribute("aria-live"), "polite");
  assert.equal(time.title, wakes[7].block_time_utc);
  assert.equal(tx.href, wakes[7].tx_url);
  assert.equal(block.href, wakes[7].block_url);
  assert.doesNotMatch(rows.children[0].textContent, /rule score|Nonce byte|Evidence [A-D]|->/);
  assert.equal(get("wakeup-expand").textContent, "Show all 8");
  get("wakeup-expand").listeners.click();
  assert.equal(rows.children.length, 8);
  get("wakeup-filters").listeners.click({ target: { closest: () => filters[1] } });
  assert.equal(rows.children.length, 1);
  assert.equal(filters[1].getAttribute("aria-pressed"), "true");
  get("wakeup-filters").listeners.click({ target: { closest: () => filters[2] } });
  assert.equal(rows.children.length, 4);
  get("wakeup-filters").listeners.click({ target: { closest: () => filters[3] } });
  assert.equal(rows.children.length, 4);
  assert.doesNotMatch(html, /id="live-recent-spends"/);
});

test("hero distinguishes routine moves, scan gaps, review and elevated assessments", () => {
  const { get, context, run } = client();
  context.payload = heartbeat(1);
  run("state.assessment = { level: 0 }; applyLiveHeartbeat(payload)");
  assert.equal(get("confidence-label").textContent, "No credible key-break signal");
  assert.match(get("confidence-summary").textContent, /0 break alerts across 43,109 Bitcoin and 8 Ethereum watches/);
  const moves = Array.from({ length: 20 }, (_, i) => ({
    ...makeWakeup(i, "low", "5A"), address: address + (i % 19), verdict: "OWNER"
  }));
  context.payload = heartbeat(1, moves);
  run("applyLiveHeartbeat(payload)");
  assert.equal(get("live-wakeups-count").textContent, "20");
  assert.equal(get("wakeup-expand").textContent, "Show all 20");
  const ending = " in the last 24h, with signs of routine owner or vault activity and 0 break alerts.";
  assert.equal(get("confidence-summary").textContent, "20 moves across 19 old Bitcoin wallets" + ending);
  context.payload = heartbeat(1, [moves[0]]);
  run("applyLiveHeartbeat(payload)");
  assert.equal(get("confidence-summary").textContent, "1 old Bitcoin wallet moved" + ending);
  for (const [concern, headline] of [["review", "Watch"], ["high", "Elevated alert"]]) {
    context.payload = heartbeat(1, [makeWakeup(3, concern, "3B")]);
    run("applyLiveHeartbeat(payload)");
    assert.equal(get("confidence-label").textContent, headline);
    assert.doesNotMatch(get("confidence-summary").textContent, /routine/);
  }
  run('state.assessment = {level: 3, summary: "Registered burn moved."}; renderConfidenceVerdict()');
  assert.equal(get("confidence-summary").textContent, "Registered burn moved.");
  context.payload = { ...heartbeat(1), last_scanned_btc_height: null };
  run("state.assessment = { level: 0 }; applyLiveHeartbeat(payload)");
  assert.match(get("confidence-summary").textContent, /Awaiting verified block scans/);
  assert.equal(get("live-wakeups-count").textContent, "–");
});

test("wakeup copy shares a canonical row link and handles unavailable clipboard", async () => {
  const { get, context, run } = client();
  const wake = { ...makeWakeup(1, "low", "5A"), txid: "ABCDEF123456" + "0".repeat(52) };
  wake.description = "Forensic evidence " + String.fromCharCode(0x2014) + " routine move.\n";
  context.payload = heartbeat(1, [wake]);
  const copied = [];
  const timers = [];
  context.navigator = { clipboard: { writeText: async (value) => copied.push(value) } };
  context.setTimeout = (callback, delay) => { timers.push({ callback, delay }); return timers.length; };
  context.window.location = { origin: "https://example.test", pathname: "/canary/", hash: "" };
  run("applyLiveHeartbeat(payload)");
  const row = get("live-wakeup-stream").children[0];
  assert.equal(row.id, "wakeup-abcdef123456");
  const button = row.children[0].children[3].children.at(-1);
  assert.equal(button.type, "button");
  assert.equal(button.textContent, "Copy");
  const expected = "Low concern (Block #978,881): 50.00 BTC from 2009-2010 coin. Forensic evidence - routine move. UTC block time: " + wake.block_time_utc + ". " + wake.tx_url + " ";
  await button.listeners.click();
  assert.equal(copied[0], expected + "https://example.test/canary/#" + row.id);
  assert.equal(button.textContent, "Copied");
  assert.equal(button.dataset.copied, "true");
  assert.equal(timers.at(-1).delay, 1800);
  timers.at(-1).callback();
  assert.equal(button.textContent, "Copy");
  assert.equal(button.dataset.copied, undefined);
  context.window.location = { origin: "null", pathname: "/local.html", hash: "" };
  delete context.navigator;
  let promptValue;
  context.window.prompt = (_, value) => { promptValue = value; };
  await button.listeners.click();
  assert.equal(promptValue, expected + "https://jconorgrogan.github.io/crypto-canary/#" + row.id);
  delete context.window.prompt;
  await button.listeners.click();
});

test("wakeup hashes reveal collapsed and filtered rows, including duplicate prefixes", () => {
  const { get, context, run, filters, windowListeners } = client();
  run('let routedTab; switchTab = (name, updateHistory) => { routedTab = [name, updateHistory]; }');
  const moves = Array.from({ length: 8 }, (_, i) => makeWakeup(i, "low", i > 3 ? "5A" : "6A"));
  context.payload = heartbeat(1, moves);
  context.window.location = { origin: "https://example.test", pathname: "/", hash: "" };
  run("applyLiveHeartbeat(payload)");
  const rows = get("live-wakeup-stream");
  assert.equal(rows.children.length, 5);
  const target = "wakeup-000000000000-8";
  let scrolled = 0;
  Element.prototype.scrollIntoView = function (options) {
    assert.equal(this.id, target);
    assert.deepEqual({ ...options }, { behavior: "smooth", block: "center" });
    scrolled++;
  };
  try {
    get("wakeup-filters").listeners.click({ target: { closest: () => filters[2] } });
    assert.equal(rows.children.length, 4);
    context.window.location.hash = "#" + target;
    windowListeners.hashchange();
    assert.equal(run("routedTab[0]"), "overview");
    assert.equal(run("routedTab[1]"), false);
    assert.equal(run("state.wakeupFilter"), "all");
    assert.equal(run("state.wakeupsExpanded"), true);
    assert.equal(rows.children.length, 8);
    assert.equal(new Set(rows.children.map((row) => row.id)).size, 8);
    assert.deepEqual(rows.children.filter((row) => row.classList.contains("is-highlighted")).map((row) => row.id), [target]);
    assert.equal(scrolled, 1);
    run("renderLiveActivity()");
    assert.equal(scrolled, 1);
    assert.equal(rows.children.at(-1).classList.contains("is-highlighted"), true);
    // The linked row may only arrive in a later heartbeat.
    context.payload = heartbeat(1, []);
    run("applyLiveHeartbeat(payload); routeHash()");
    assert.equal(rows.children.length, 0);
    context.payload = heartbeat(1, moves);
    run("applyLiveHeartbeat(payload)");
    assert.equal(scrolled, 2);
    assert.equal(rows.children.at(-1).classList.contains("is-highlighted"), true);
    context.window.location.hash = "#overview";
    windowListeners.hashchange();
    assert.equal(rows.children.some((row) => row.classList.contains("is-highlighted")), false);
  } finally {
    delete Element.prototype.scrollIntoView;
  }
});

test("Pages selects newest valid generation and reports stale scanner data independently of network", async () => {
  const { get, context, run } = client();
  const render = heartbeat(30);
  const pages = heartbeat(26);
  const requests = [];
  context.fetch = async (url, options) => {
    requests.push({ url, options });
    return { ok: true, json: async () => url.startsWith("https:") ? render : pages };
  };
  await run("loadLiveHeartbeat()");
  assert.equal(run("state.heartbeat.generated_utc"), pages.generated_utc);
  assert.equal(get("live-freshness").classList.contains("is-stale"), true);
  assert.equal(get("live-watch-coverage").textContent, "43,109 BTC · 8 ETH");
  assert.equal(get("live-wakeup-status").textContent, "No moves in this scan window.");
  assert.equal(requests[0].options.cache, "no-store");
  assert.equal(requests[0].options.credentials, "omit");
  assert.equal(requests[0].options.referrerPolicy, "no-referrer");
  assert.match(requests[1].url, /^\.\/api\/live-heartbeat\.json\?t=\d+$/);
  context.fetch = async (url) => ({ ok: true, json: async () => url.startsWith("https:") ? heartbeat(1) : { generated_utc: at(0) } });
  await run("loadLiveHeartbeat()");
  assert.equal(run("state.heartbeat.generated_utc"), at(1));
  assert.equal(get("live-freshness").classList.contains("is-stale"), false);
});

test("block and price providers fall back independently", async () => {
  const { context, run } = client();
  const rows = makeBlocks(978900).reverse().map((block) => ({
    height: block.height, id: block.hash, timestamp: block.timestamp, tx_count: block.tx_count, size: 1000000
  }));
  context.fetch = async (url) => {
    if (url.includes("mempool.space")) throw new Error("Unavailable");
    return { ok: true, json: async () => url.includes("blockstream.info") ? rows : { data: { amount: "45000.25" } } };
  };
  const blocks = await run("fetchLiveBlocks()");
  assert.equal(blocks.source, "blockstream.info");
  assert.equal(blocks.blocks.at(-1).height, 978900);
  const price = await run("fetchLiveBtcUsd()");
  assert.equal(price.source, "Coinbase");
  assert.equal(price.value, 45000.25);
});

test("SSE applies the partial scanner frame synchronously and rejects older full responses", async () => {
  const { get, context, run } = client(false);
  const full = heartbeat(2);
  full.hourly = [{ hour_utc: at(60) }];
  full.activated_moves = [{ id: "old-eth", chain: "ETH", tier: "ETH-1", observed_at_utc: at(2) }];
  full.new_activations_24h = 1;
  context.full = full;
  run("applyLiveHeartbeat(full)");
  const fresh = heartbeat(0, [makeWakeup(1, "high", "3B")]);
  fresh.btc_usd_live = 46000;
  fresh.blocks.at(-1).wakeups = 1;
  fresh.blocks.at(-1).activations = 1;
  const frame = Object.fromEntries(["generated_utc", "btc_tip_height", "last_scanned_btc_height", "block_scan_watches",
    "wakeups_24h", "flagged_wakeups_24h", "recent_wakeups", "blocks", "btc_usd_live", "activated_moves", "new_activations_24h"].map((key) => [key, fresh[key]]));
  class EventSource {
    constructor() { this.listeners = {}; }
    addEventListener(event, handler) { this.listeners[event] = handler; }
  }
  context.EventSource = context.window.EventSource = EventSource;
  context.fetch = async () => ({ ok: true, json: async () => full });
  run("connectStream()");
  const stream = run("state.stream");
  stream.listeners.heartbeat({ data: JSON.stringify(frame) });
  assert.equal(get("live-wakeups-count").textContent, "1");
  assert.equal(run("state.liveBtcUsd"), 46000);
  assert.equal(run("state.heartbeat.hourly.length"), 1);
  assert.equal(run("state.heartbeat.activated_moves.length"), 0);
  assert.equal(run("state.heartbeat.new_activations_24h"), 0);
  assert.match(run("pulseBlockDetail(liveBlockWindow().blocks.at(-1)).join(' ')"), /Ancient wakeups: 1 · Flagged alerts: 1/);
  await new Promise(setImmediate);
  assert.equal(run("state.heartbeat.generated_utc"), fresh.generated_utc);
});

test("static status is live on clean block fallback and snapshot when both live feeds fail", async () => {
  const { get, context, run } = client();
  const rows = makeBlocks(978900).reverse().map((block) => ({
    height: block.height, id: block.hash, timestamp: block.timestamp, tx_count: block.tx_count, size: 1000000
  }));
  context.fetch = async (url) => {
    if (url.startsWith("./api/")) return { ok: true, json: async () => heartbeat(35) };
    if (url.includes("blockstream.info")) return { ok: true, json: async () => rows };
    throw new Error("Unavailable");
  };
  await run("refreshLiveActivity()");
  assert.equal(get("stream-status").dataset.state, "live");
  assert.equal(get("stream-status").lastElementChild.textContent, "Live feed");
  assert.equal(get("live-freshness").classList.contains("is-stale"), true);
  assert.equal(get("live-latest-block").textContent, "Block #978,900 ↗");
  context.fetch = async (url) => {
    if (url.startsWith("./api/")) return { ok: true, json: async () => heartbeat(32) };
    throw new Error("Unavailable");
  };
  await run("refreshLiveActivity()");
  assert.equal(get("stream-status").dataset.state, "snapshot");
  assert.equal(get("stream-status").lastElementChild.textContent, "Pages snapshot");
});

test("closed SSE reconnects with capped backoff, resets on open, and catches up", async () => {
  const { context, run } = client(false);
  const timers = new Map();
  let nextTimer = 0;
  context.setTimeout = (callback, delay) => {
    timers.set(++nextTimer, { callback, delay });
    return nextTimer;
  };
  context.clearTimeout = (id) => timers.delete(id);
  class EventSource {
    static CLOSED = 2;
    constructor() { this.readyState = 0; }
    addEventListener() {}
    close() { this.readyState = 2; }
  }
  context.EventSource = context.window.EventSource = EventSource;
  run("let eventsRefreshed = 0, activityRefreshed = 0; loadEvents = async () => eventsRefreshed++; refreshLiveActivity = async () => activityRefreshed++; connectStream();");
  let stream = run("state.stream");
  stream.onerror();
  assert.equal(timers.size, 0);
  for (const delay of [2000, 4000, 8000, 15000, 30000, 30000]) {
    stream.readyState = EventSource.CLOSED;
    stream.onerror();
    stream.onerror();
    assert.equal(timers.size, 1);
    const [id, timer] = [...timers.entries()][0];
    assert.equal(timer.delay, delay);
    timers.delete(id);
    timer.callback();
    assert.notEqual(run("state.stream"), stream);
    stream = run("state.stream");
  }
  stream.onopen();
  assert.equal(run("eventsRefreshed"), 1);
  assert.equal(run("activityRefreshed"), 1);
  stream.readyState = EventSource.CLOSED;
  stream.onerror();
  assert.equal([...timers.values()][0].delay, 2000);
  run("connectStream()");
  assert.equal(timers.size, 0);
  stream.onerror();
  assert.equal(timers.size, 0);
});


test("100 benign wakeups keep matched moves clear and controller movements visible but non-escalating", () => {
  const { get, context, run } = client();
  const wakes = Array.from({ length: 101 }, (_, i) => ({ ...makeWakeup(i, "low", "5A"), verdict: "OWNER" }));
  context.payload = heartbeat(1, wakes);
  context.payload.activated_moves = [
    { ...wakes[0], observed_at_utc: at(1) },
    { id: "phantom", chain: "BTC", tier: "0B", address, observed_at_utc: at(1), label: "Phantom" },
    { id: "controller", chain: "ETH", tier: "ETH-2", label: "Known controller",
      address: "0x" + "a".repeat(40), observed_at_utc: at(1) }
  ];
  context.payload.new_activations_24h = 3;
  run("state.assessment = { level: 0 }; applyLiveHeartbeat(payload)");
  assert.equal(get("system-status").textContent, "Clear");
  assert.equal(get("live-wakeups-count").textContent, "101");
  assert.equal(get("live-activated-moves").children.length, 1);
  assert.match(get("live-activated-moves").textContent, /Active controller activity/);
  assert.equal(run("unmatchedActivations(recentWakeups()).length"), 0);
});

test("wall-clock expiry removes stale flagged wakeups even if heartbeat counters are stale", () => {
  const { get, context, run } = client();
  const stale = { ...makeWakeup(1, "critical", "6A"), block_time_utc: at(25 * 60) };
  context.payload = heartbeat(1, [stale]);
  run("state.assessment = { level: 0 }; applyLiveHeartbeat(payload)");
  assert.equal(get("system-status").textContent, "Clear");
  assert.equal(get("live-activations-count").textContent, "0");
  assert.equal(get("live-wakeups-count").textContent, "0");
  assert.equal(run("recentWakeups().length"), 0);
});
