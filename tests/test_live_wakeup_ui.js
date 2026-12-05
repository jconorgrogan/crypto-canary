// Offline client regression tests. Run with node --test tests/test_live_wakeup_ui.js.
"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");

const app = fs.readFileSync(path.join(__dirname, "../frontend/app.js"), "utf8");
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
  generated_utc: at(minutes), source: "live_scan", btc_tip_height: 978890, block_scan_watches: 43053,
  btc_watches: 127, eth_watches: 8, last_scanned_btc_height: 978890, hourly: [],
  activated_moves: [], recent_verified_moves: [], blocks: makeBlocks(978890), btc_usd_live: 44000,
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
  querySelectorAll() { return []; }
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
  const context = vm.createContext({
    window: { __CANARY_STATIC__: staticMode, addEventListener() {} },
    document: { getElementById: get, createElement: (tag) => new Element(tag), querySelectorAll: () => [],
      querySelector: () => new Element(), documentElement: new Element(), addEventListener() {} },
    setTimeout: () => 1, clearTimeout() {}, setInterval: () => 1, clearInterval() {},
    AbortController, URL, console, fetch: async () => { throw new Error("No network in tests"); }
  });
  vm.runInContext(source, context);
  // Other dashboard panels are covered by the existing backend/static tests.
  vm.runInContext("renderPulse = () => {}; renderEconomicRisk = () => {}; renderEvents = () => {};", context);
  const run = (code) => vm.runInContext(code, context);
  return { get, context, run, filters };
}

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
  assert.equal(get("live-activations-count").textContent, "2");
  assert.equal(get("live-wakeups-detail").textContent, "6 low concern · 1 review · 1 flagged");
  assert.equal(get("live-activated-moves").children.length, 1);
  const rows = get("live-wakeup-stream");
  assert.equal(rows.children.length, 5);
  assert.match(rows.children[0].children[0].children[0].className, /break/);
  assert.match(rows.children[0].textContent, /50\.00 BTC.*<0\.1% rule score/);
  assert.match(rows.children[0].textContent, /Nonce byte 0/);
  assert.equal(rows.children[0].children[2].textContent, wakes[7].description);
  assert.equal(rows.children[0].children[1].children.filter((node) => node.tagName === "A").length, 3);
  assert.doesNotMatch(rows.children[0].textContent, /Evidence D/);
  assert.equal(get("wakeup-expand").textContent, "Show all 8 wakeups");
  get("wakeup-expand").listeners.click();
  assert.equal(rows.children.length, 8);
  get("wakeup-filters").listeners.click({ target: { closest: () => filters[1] } });
  assert.equal(rows.children.length, 1);
  assert.equal(filters[1].getAttribute("aria-pressed"), "true");
  get("wakeup-filters").listeners.click({ target: { closest: () => filters[2] } });
  assert.equal(rows.children.length, 4);
  get("wakeup-filters").listeners.click({ target: { closest: () => filters[3] } });
  assert.equal(rows.children.length, 4);
  assert.equal(get("live-recent-spends").open, undefined);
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
  assert.match(get("live-wakeup-status").textContent, /43,053 Tier 0-6 BTC addresses/);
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
  context.full = full;
  run("applyLiveHeartbeat(full)");
  const fresh = heartbeat(0, [makeWakeup(1, "high", "3B")]);
  fresh.btc_usd_live = 46000;
  fresh.blocks.at(-1).wakeups = 1;
  fresh.blocks.at(-1).activations = 1;
  const frame = Object.fromEntries(["generated_utc", "btc_tip_height", "last_scanned_btc_height", "block_scan_watches",
    "wakeups_24h", "flagged_wakeups_24h", "recent_wakeups", "blocks", "btc_usd_live"].map((key) => [key, fresh[key]]));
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
  assert.equal(get("live-latest-block").textContent, "#978,900 ↗");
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
