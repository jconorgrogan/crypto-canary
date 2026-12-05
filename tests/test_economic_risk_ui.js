// Offline economic risk regressions using a minimal DOM, with no browser or network.
"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");

const root = path.resolve(__dirname, "..");
const read = (name) => fs.readFileSync(path.join(root, name), "utf8");
const app = read("frontend/app.js");
const html = read("frontend/index.html");
const exposure = JSON.parse(read("docs/api/exposure.json"));
const source = app.slice(0, app.lastIndexOf("\nrouteHash();"));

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
    this.classList = {
      contains: (name) => this.className.split(" ").includes(name),
      toggle: (name, enabled) => {
        const names = new Set(this.className.split(" ").filter(Boolean));
        if (enabled) names.add(name); else names.delete(name);
        this.className = [...names].join(" ");
      },
      add: (name) => { this.className += " " + name; }
    };
  }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; this._text = ""; }
  set textContent(value) { this._text = String(value); this.children = []; }
  get textContent() {
    return (this._text ?? "") + this.children.map((child) => typeof child === "string" ? child : child.textContent).join("");
  }
  setAttribute(key, value) { this.attributes[key] = String(value); }
  getAttribute(key) { return this.attributes[key]; }
  getBoundingClientRect() { return { left: Number(this.attributes.x), width: Number(this.attributes.width) }; }
  addEventListener(name, fn) { this.listeners[name] = fn; }
  querySelectorAll() { return []; }
  closest() { return null; }
  get cells() { return this.children; }
  get lastElementChild() { return this.children.at(-1); }
}

function client({ width = 760, coarse = false } = {}) {
  const ids = new Map();
  const get = (id) => {
    if (!ids.has(id)) ids.set(id, new Element());
    return ids.get(id);
  };
  get("live-heartbeat-seed").textContent = JSON.stringify({ btc_usd_live: 43708.615 });
  get("economic-risk-chart").clientWidth = width;
  const controlsFrom = (id) => {
    const body = html.split('id="' + id + '"')[1].split("</div>")[0];
    const buttons = Array.from(body.matchAll(/<button ([^>]+)>([^<]+)<\/button>/g), (match) => {
      const button = new Element("button");
      button.textContent = match[2];
      for (const [, key, value] of match[1].matchAll(/(data-[\w-]+|aria-pressed)="([^"]+)"/g)) {
        if (key.startsWith("data-")) {
          const datasetKey = key.slice(5).replace(/-([a-z])/g, (_, char) => char.toUpperCase());
          button.dataset[datasetKey] = value;
        } else button.setAttribute(key, value);
      }
      return button;
    });
    get(id).querySelectorAll = () => buttons;
    return buttons;
  };
  const presets = controlsFrom("economic-risk-controls");
  const prices = controlsFrom("economic-risk-price-modes");
  const coverage = controlsFrom("economic-risk-modes");
  const document = {
    getElementById: get, createElement: (tag) => new Element(tag),
    createElementNS: (_, tag) => new Element(tag), querySelectorAll: () => [],
    querySelector: () => new Element(), documentElement: new Element(), addEventListener() {}
  };
  const context = vm.createContext({
    window: { __CANARY_STATIC__: true, addEventListener() {} }, document,
    setTimeout: () => 1, clearTimeout() {}, setInterval: () => 1, clearInterval() {},
    AbortController, URL, console, fetch: async () => { throw new Error("No network in tests"); }
  });
  vm.runInContext(source, context);
  context.exposure = structuredClone(exposure);
  if (coarse) {
    delete context.exposure.economic_risk.script_curve;
    context.exposure.economic_risk.curve = context.exposure.economic_risk.thresholds.filter((row) => row.min_btc >= 1);
    context.exposure.economic_risk.cliff_50btc = null;
  }
  const run = (code) => vm.runInContext(code, context);
  run("state.exposure = exposure; renderEconomicRisk()");
  const pickPrice = (mode) => get("economic-risk-price-modes").listeners.click({
    target: { closest: () => prices.find((button) => button.dataset.mode === mode) }
  });
  const pickMode = (mode) => get("economic-risk-modes").listeners.click({
    target: { closest: () => coverage.find((button) => button.dataset.mode === mode) }
  });
  const pickPreset = (value) => presets.find((button) => Number(button.dataset.costUsd ?? button.dataset.minBtc) === value).onclick();
  const selection = () => JSON.parse(run("JSON.stringify(state.economicRiskSelection)"));
  const slider = () => get("economic-risk-chart").economicRiskChart.target;
  const key = (name) => slider().onkeydown({ key: name, preventDefault() {} });
  return { get, run, context, presets, prices, pickPrice, pickMode, pickPreset, selection, slider, key, document };
}

test("defaults to the exact $25M snapshot cohort and ranked composition", () => {
  const { get, selection, slider, pickMode, presets } = client();
  assert.deepEqual(selection(), { unit: "usd", value: 25_000_000 });
  assert.equal(get("economic-risk-cost").textContent, "$25M per key");
  assert.equal(get("economic-risk-all").textContent, "3.86M BTC");
  assert.match(get("economic-risk-addresses").textContent, /^1,123 addresses/);
  assert.equal(get("economic-risk-single").textContent, "Single-key: 2.16M BTC across 813 addresses");
  assert.match(get("economic-risk-composition").textContent, /Reused SegWit key hash · P2WPKH1,326,284 BTC · 34.37%/);
  assert.match(get("economic-risk-composition").textContent, /Reused address types hold 97.84%/);
  assert.match(get("economic-risk-profit").textContent, /Gross value\$190.41BModeled spend\$28.08BModeled net\$162.33B/);
  assert.match(get("economic-risk-profit").textContent, /Assumes one break per address/);
  assert.match(get("economic-risk-compute").textContent, /91 days\/key/);
  assert.match(slider().getAttribute("aria-valuetext"), /\$25M per key, 3.86M BTC, 1,123 addresses/);
  assert.equal(presets.find((button) => button.dataset.costUsd === "25000000").getAttribute("aria-pressed"), "true");
  const plot = get("economic-risk-chart").economicRiskChart.plot;
  const step = plot.children.find((node) => node.getAttribute("class") === "economic-risk-key-line").getAttribute("d");
  assert.match(step, /H[\d.]+ V[\d.]+/);
  assert.match(plot.textContent, /50 BTC Satoshi cliff\+1.70M BTC · 34,055 addresses\$2,467,119.50/);

  pickMode("single_key");
  assert.equal(get("economic-risk-single").textContent, "2.16M BTC");
  assert.match(get("economic-risk-addresses").textContent, /^813 addresses/);
  assert.equal(get("economic-risk-all").textContent, "All exposed: 3.86M BTC across 1,123 addresses");
  assert.match(get("economic-risk-profit").textContent, /Gross value\$106.37BModeled spend\$20.33BModeled net\$86.05B/);
  assert.match(get("economic-risk-composition").textContent, /Single-key group by script type/);
});

test("USD and BTC selections preserve their denomination across scenario changes", () => {
  const { get, pickPrice, pickPreset, selection, slider, document } = client();
  const control = slider();
  document.activeElement = control;
  for (const mode of ["100000", "250000", "snapshot"]) {
    pickPrice(mode);
    assert.equal(get("economic-risk-cost").textContent, "$25M per key");
    assert.deepEqual(selection(), { unit: "usd", value: 25_000_000 });
    assert.equal(slider(), control);
  }
  pickPreset(50);
  assert.deepEqual(selection(), { unit: "btc", value: 50 });
  assert.equal(get("economic-risk-cost").textContent, "50 BTC ($2.47M) per key");
  pickPrice("250000");
  assert.equal(get("economic-risk-cost").textContent, "50 BTC ($12.5M) per key");
  assert.match(get("economic-risk-composition").textContent, /Early P2PK concentration/);
  assert.match(get("economic-risk-note").textContent, /34,028 single-key addresses/);
  pickPreset(100_000);
  assert.match(get("economic-risk-addresses").textContent, /^At least /);
  assert.match(get("economic-risk-caption").textContent, /Below the 1 BTC data floor/);
});

test("live prices bracket adjacent confirmed samples without interpolation", () => {
  const { get, pickPrice, selection, run } = client();
  pickPrice("live");
  assert.deepEqual(selection(), { unit: "usd", value: 25_000_000 });
  assert.equal(get("economic-risk-price-label").textContent, "last hourly");
  assert.equal(get("economic-risk-all").textContent, "3.67M–3.81M BTC");
  assert.match(get("economic-risk-addresses").textContent, /^818–1,033 addresses/);
  assert.match(get("economic-risk-composition").textContent, /Confirmed portion/);
  assert.match(get("economic-risk-profit").textContent, /Confirmed portion · at least/);
  run("state.liveBtcUsd = 100000; renderEconomicRisk()");
  assert.equal(get("economic-risk-price-label").textContent, "live");
  assert.doesNotMatch(get("economic-risk-all").textContent, /–/);
  assert.doesNotMatch(get("economic-risk-profit").textContent, /Confirmed portion/);
  run("state.liveBtcUsd = null; state.heartbeat.btc_usd_live = null; renderEconomicRisk()");
  assert.equal(get("economic-risk-price-label").textContent, "snapshot");
  assert.equal(get("economic-risk-cost").textContent, "$25M per key");
});

test("pointer preview restores the committed pin, dragging and keyboard commit", () => {
  const { get, selection, slider, key, pickPreset } = client({ width: 340 });
  assert.equal(get("economic-risk-cliff-summary").hidden, false);
  const target = slider();
  const bounds = target.getBoundingClientRect();
  const right = { clientX: bounds.left + bounds.width, pointerId: 1 };
  const left = { clientX: bounds.left, pointerId: 1 };
  const originalAria = target.getAttribute("aria-valuetext");
  target.onpointermove(right);
  assert.deepEqual(selection(), { unit: "usd", value: 25_000_000 });
  assert.match(get("economic-risk-cost").textContent, /^1 BTC /);
  assert.equal(target.getAttribute("aria-valuetext"), originalAria);
  target.onpointerleave();
  assert.equal(get("economic-risk-cost").textContent, "$25M per key");
  target.onpointerdown(left);
  target.onpointermove(right);
  target.onpointerup(right);
  assert.deepEqual(selection(), { unit: "btc", value: 1 });
  key("ArrowLeft");
  assert.ok(selection().value > 1);
  key("End");
  assert.deepEqual(selection(), { unit: "btc", value: 1 });
  key("Home");
  assert.deepEqual(selection(), { unit: "btc", value: 200_000 });
  key(" ");
  assert.equal(get("economic-risk-pin").getAttribute("aria-pressed"), "false");
  pickPreset(25_000_000);
  target.onpointermove(right);
  key("Escape");
  assert.equal(get("economic-risk-cost").textContent, "$25M per key");
  assert.equal(get("economic-risk-pin").getAttribute("aria-pressed"), "true");
});

test("CSV-less fallback keeps coarse totals and the selector without composition", () => {
  const { get, pickPrice, pickPreset, selection } = client({ coarse: true });
  assert.equal(get("economic-risk-visual").hidden, false);
  assert.equal(get("economic-risk-table").hidden, false);
  assert.equal(get("economic-risk-composition").hidden, true);
  assert.match(get("economic-risk-profit").textContent, /Coarse balance tiers only/);
  assert.equal(get("economic-risk-cost").textContent, "$25M per key");
  pickPrice("250000");
  pickPreset(50);
  assert.deepEqual(selection(), { unit: "btc", value: 50 });
  assert.equal(get("economic-risk-cost").textContent, "50 BTC ($12.5M) per key");
  assert.equal(get("economic-risk-cliff-summary").hidden, true);
});

test("panel disclosures start closed and authored/generated sources contain no forbidden content", () => {
  const panel = html.split('id="economic-risk-panel"')[1].split("</section>")[0];
  assert.match(panel, /data-cost-usd="25000000"/);
  const details = html.slice(html.indexOf('id="economic-risk-panel"'), html.indexOf('id="recent-pulse-panel"'));
  assert.equal(Array.from(details.matchAll(/<details\b[^>]*>/g)).length, 2);
  assert.doesNotMatch(details, /<details\b[^>]*\bopen\b/);
  for (const file of ["frontend/app.js", "frontend/index.html", "frontend/styles.css", "docs/app.js",
    "docs/index.html", "docs/styles.css", "docs/api/exposure.json", "backend/exposure_analytics.py",
    "tests/test_v2_db_and_exposure.py", "tests/test_economic_risk_ui.js"]) {
    const content = read(file);
    assert.ok(!content.includes("inner" + "HTML"), file);
    assert.ok(!content.includes(String.fromCharCode(0x2014)), file);
  }
  assert.ok(fs.statSync(path.join(root, "docs/api/exposure.json")).size < 65_000);
});
