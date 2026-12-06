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

function client({ width = 760, coarse = false, legacy = false } = {}) {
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
  const efficiency = controlsFrom("economic-risk-algebraic-eff");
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
  if (coarse || legacy) delete context.exposure.economic_risk.script_curve;
  if (coarse) {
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
  const pickEfficiency = (value) => get("economic-risk-algebraic-eff").listeners.click({
    target: { closest: () => efficiency.find((button) => Number(button.dataset.eff) === value) }
  });
  const rungs = () => get("economic-risk-algebraic-rungs").children;
  const pickRung = (index) => rungs()[index].onclick();
  const selection = () => JSON.parse(run("JSON.stringify(state.economicRiskSelection)"));
  const slider = () => get("economic-risk-chart").economicRiskChart.target;
  const key = (name) => slider().onkeydown({ key: name, preventDefault() {} });
  return { get, run, context, presets, prices, pickPrice, pickMode, pickPreset, selection, slider, key, document, efficiency, pickEfficiency, rungs, pickRung };
}

test("defaults to the exact $25M snapshot cohort and ranked composition", () => {
  const { get, selection, slider, pickMode, presets, run } = client();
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
  assert.match(plot.textContent, /50 BTC Satoshi cliff\+1.70M BTC · 34,028 addresses/);
  assert.doesNotMatch(plot.textContent, /34,055 addresses/);
  get("economic-risk-chart").clientWidth = 390;
  // Coverage remains selected across responsive redraws.
  run("renderEconomicRisk()");
  assert.equal(get("economic-risk-cliff-summary").hidden, false);
  assert.match(get("economic-risk-cliff-summary").textContent, /\+1.70M BTC · 34,028 addresses/);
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
  assert.equal(get("economic-risk-all").textContent, "3.67M–3.82M BTC");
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

test("live monetary guarantees and BTC ranges round outward, including tooltips", () => {
  const { get, run } = client();
  run('state.economicRiskPriceMode = "live"; state.liveBtcUsd = 49343.4; renderEconomicRisk()');
  assert.match(get("economic-risk-all").textContent, /^3\.85M–/);
  const profit = get("economic-risk-profit");
  const net = profit.children.find((node) => node.tagName === "DL").children[2].children[1];
  assert.equal(net.textContent, "≥ $162.33B");
  assert.equal(net.title, "At least $162,336,125,853.56");
  assert.equal(run('economicRiskProfitFloor(3858897.55982867, 1123, {unit:"usd",value:25000000}, 49343.4)[2]'), 162336125853.64);
  const tooltipNet = Number(net.title.replace(/[^0-9.]/g, ""));
  assert.ok(tooltipNet <= 162_336_125_853.57);
  assert.equal(run('economicRiskBoundFormat(3858897.56, compactBtc, "floor")'), "3.85M");
  assert.equal(run('economicRiskBoundFormat(3858897.56, compactBtc, "ceil")'), "3.86M");
  assert.equal(run('economicRiskBoundFormat(1234.567, hundredths, "floor")'), "1,234.56");
  assert.equal(run('economicRiskBoundFormat(1234.567, hundredths, "ceil")'), "1,234.57");
  const bounds = JSON.parse(run('JSON.stringify(economicRiskBounds(state.exposure.economic_risk, economicRiskSamples(state.exposure.economic_risk), state.economicRiskSelection, 49343.4))'));
  const [low, high] = get("economic-risk-all").title.replace(/,/g, "").replace(" BTC", "").split("–").map(Number);
  assert.ok(low <= bounds.lower.all_btc);
  assert.ok(high >= bounds.upper.all_btc);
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

test("mobile pointer cancellation preserves the committed pin even across redraws", () => {
  const { get, selection, slider, run } = client({ width: 390 });
  const target = slider();
  const at = (fraction, pointerId = 7) => {
    const bounds = target.getBoundingClientRect();
    return { clientX: bounds.left + bounds.width * fraction, pointerId };
  };
  const aria = target.getAttribute("aria-valuetext");
  target.onpointerdown(at(1));
  assert.match(get("economic-risk-cost").textContent, /^1 BTC /);
  assert.deepEqual(selection(), { unit: "usd", value: 25_000_000 });
  assert.equal(target.getAttribute("aria-valuetext"), aria);
  target.onpointercancel(at(1));
  assert.equal(get("economic-risk-cost").textContent, "$25M per key");
  assert.deepEqual(selection(), { unit: "usd", value: 25_000_000 });
  assert.equal(get("economic-risk-pin").getAttribute("aria-pressed"), "true");
  target.onpointerdown(at(0));
  get("economic-risk-chart").clientWidth = 815;
  run("renderEconomicRisk()");
  assert.equal(slider(), target);
  assert.match(get("economic-risk-cost").textContent, /^200,000 BTC /);
  target.onpointermove(at(1, 8));
  assert.match(get("economic-risk-cost").textContent, /^200,000 BTC /);
  target.onpointermove(at(1));
  assert.match(get("economic-risk-cost").textContent, /^1 BTC /);
  assert.deepEqual(selection(), { unit: "usd", value: 25_000_000 });
  target.onpointerup(at(1));
  target.onpointerleave();
  assert.deepEqual(selection(), { unit: "btc", value: 1 });
  assert.match(get("economic-risk-cost").textContent, /^1 BTC /);
});

test("keyboard starts from the committed selection and clamps below the plot", () => {
  const baseline = client();
  baseline.key("ArrowLeft");
  const expected = baseline.selection();
  const { get, slider, key, selection, pickPrice, pickPreset } = client();
  const target = slider();
  const bounds = target.getBoundingClientRect();
  target.onpointermove({ clientX: bounds.left + bounds.width, pointerId: 1 });
  assert.match(get("economic-risk-cost").textContent, /^1 BTC /);
  assert.match(target.getAttribute("aria-valuetext"), /\$25M per key/);
  key("ArrowLeft");
  assert.deepEqual(selection(), expected);
  assert.ok(selection().value * exposure.economic_risk.btc_usd_reference > 25_000_000);
  pickPrice("250000");
  pickPreset(100_000);
  assert.equal(target.getAttribute("aria-valuenow"), target.getAttribute("aria-valuemax"));
  key("ArrowRight");
  assert.deepEqual(selection(), { unit: "usd", value: 100_000 });
  assert.equal(get("economic-risk-cost").textContent, "$100k per key");
  key("ArrowLeft");
  assert.deepEqual(selection(), { unit: "btc", value: 1 });
  key("Home");
  assert.match(get("economic-risk-compute").textContent, /500\.00 years\/key · 0\.002 keys\/year/);
});

test("desktop price ticks reserve the full right-aligned live BTC quote", () => {
  const { get, run } = client({ width: 815 });
  for (const price of [42100, 43000, 45000]) {
    run(`state.economicRiskPriceMode = "live"; state.liveBtcUsd = ${price}; renderEconomicRisk()`);
    const plot = get("economic-risk-chart").economicRiskChart.plot;
    const ticks = plot.children.filter((node) => node.tagName === "TEXT" && node.getAttribute("y") === "292");
    assert.equal(ticks.at(-1).textContent, "$" + price / 1000 + "k");
    let previousRight = -Infinity;
    for (const tick of ticks) {
      const width = tick.textContent.length * 7.5;
      const x = Number(tick.getAttribute("x"));
      const anchor = tick.getAttribute("text-anchor");
      const left = anchor === "end" ? x - width : anchor === "middle" ? x - width / 2 : x;
      assert.ok(left - previousRight >= 8, "Overlapping ticks near " + tick.textContent);
      previousRight = left + width;
    }
    assert.ok(ticks.length >= 3);
  }
});

test("legacy empirical payload retains its measured cliff without script composition", () => {
  const { get, run, pickMode } = client({ width: 390, legacy: true });
  assert.equal(get("economic-risk-composition").hidden, true);
  assert.equal(get("economic-risk-cliff-summary").hidden, false);
  assert.match(get("economic-risk-cliff-summary").textContent, /\+1.70M BTC · 34,055 addresses/);
  assert.match(get("economic-risk-profit").textContent, /Empirical balance samples/);
  assert.doesNotMatch(get("economic-risk-profit").textContent, /Coarse balance tiers only/);
  const cliff = JSON.parse(run("JSON.stringify(economicRiskCliff(state.exposure.economic_risk, economicRiskSamples(state.exposure.economic_risk)))"));
  assert.equal(cliff.btc, 1702760.24847871);
  pickMode("single_key");
  assert.match(get("economic-risk-cliff-summary").textContent, /34,028 addresses/);
  assert.doesNotMatch(get("economic-risk-note").textContent, /exactly 50 BTC/);
});

test("CSV-less fallback keeps coarse totals and the selector without composition", () => {
  const { get, pickPrice, pickPreset, selection, key, run } = client({ coarse: true });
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
  key("End");
  assert.deepEqual(selection(), { unit: "btc", value: 0.99999999 });
  assert.match(get("economic-risk-cost").textContent, /^0\.99999999 BTC/);
  assert.equal(get("economic-risk-all").title, "7,065,463.61 BTC");
  const samples = JSON.parse(run("JSON.stringify(economicRiskSamples(state.exposure.economic_risk))"));
  assert.equal(samples.at(-1).cutoff, 99_999_999);
  assert.equal(samples[0].cutoff, 9_999_999_999_999);
  const bounds = JSON.parse(run('JSON.stringify(economicRiskBounds(state.exposure.economic_risk, economicRiskSamples(state.exposure.economic_risk), {unit:"btc",value:1}, 250000))'));
  assert.equal(bounds.lower.cutoff, 999_999_999);
  assert.equal(bounds.upper.cutoff, 99_999_999);
  const line = get("economic-risk-chart").economicRiskChart.plot.children.find((node) => node.getAttribute("class") === "economic-risk-all-line");
  const endY = Number(line.getAttribute("d").match(/ V([\d.]+)$/)[1]);
  assert.equal(endY, 268 - (268 - 30) * samples.at(-1).all_btc / 8_000_000);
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


test("algebraic ladder models all six commodity rungs against measured snapshot cutoffs", () => {
  const { rungs, run, efficiency } = client();
  const bits = [256 / 3, 80, 75, 73, 70, 67.5];
  const labels = ["$58.4B/key", "$1.45B/key", "$45.3M/key", "$11.3M/key", "$1.41M/key", "$250k/key"];
  // The snapshot publishes sampled cutoffs, not per-address balances between them.
  // These outward-rounded intervals enclose the illustrative point estimates.
  const btc = ["0 BTC", "1.54M–1.75M BTC", "3.49M–3.68M BTC", "4.47M–4.53M BTC", "6.62M–6.68M BTC", "6.87M–6.90M BTC"];
  assert.equal(rungs().length, 6);
  assert.equal(run("ALGEBRAIC_ANCHOR_BITS"), 67.5);
  assert.equal(run("ALGEBRAIC_ANCHOR_GPU_YRS"), 200 * (5 / 12));
  assert.equal(run("ALGEBRAIC_ANCHOR_USD"), 250_000);
  assert.equal(efficiency[0].getAttribute("aria-pressed"), "true");
  rungs().forEach((rung, i) => {
    assert.equal(Number(rung.dataset.bits), bits[i]);
    assert.equal(Number(rung.dataset.costUsd), 250_000 * 2 ** (bits[i] - 67.5));
    assert.equal(rung.children[0].textContent, Number(bits[i].toFixed(1)) + " bits");
    assert.equal(rung.children[2].textContent, labels[i]);
    assert.equal(rung.children[3].textContent, btc[i]);
    assert.equal(rung.getAttribute("aria-pressed"), "false");
  });
  const fills = rungs().map((rung) => rung.children[4].children[0]);
  assert.equal(fills[0].style.width, "0%");
  assert.ok(parseFloat(fills[4].style.width) > parseFloat(fills[3].style.width));
  assert.match(fills[4].className, /algebraic-fill-cliff/);
  assert.doesNotMatch(fills[3].className, /algebraic-fill-cliff/);
});

test("hardware efficiency divides costs by ten and updates coverage, price, and cliff colors", () => {
  const { get, rungs, efficiency, pickEfficiency, pickMode, pickPrice, selection } = client();
  const before = rungs().map((rung) => Number(rung.dataset.costUsd));
  const first = rungs()[0];
  pickEfficiency(10);
  assert.deepEqual(selection(), { unit: "usd", value: 25_000_000 });
  assert.equal(efficiency[0].getAttribute("aria-pressed"), "false");
  assert.equal(efficiency[1].getAttribute("aria-pressed"), "true");
  assert.equal(rungs()[0], first);
  rungs().forEach((rung, i) => assert.equal(Number(rung.dataset.costUsd), before[i] / 10));
  assert.equal(first.children[2].textContent, "$5.84B/key");
  assert.equal(first.children[3].textContent, "711.34K BTC");
  assert.equal(rungs()[3].children[3].textContent, "6.67M–6.70M BTC");
  assert.ok(Number(rungs()[3].dataset.costUsd) < 50 * exposure.economic_risk.btc_usd_reference);
  assert.match(rungs()[3].children[4].children[0].className, /algebraic-fill-cliff/);
  assert.match(rungs()[5].children[3].textContent, /^At least 7\.06M BTC$/);
  pickMode("single_key");
  assert.equal(first.children[3].textContent, "140.85K BTC");
  assert.notEqual(rungs()[3].children[3].textContent, "6.67M–6.70M BTC");
  pickPrice("250000");
  assert.notEqual(first.children[3].textContent, "140.85K BTC");
  assert.match(get("economic-risk-bits").textContent, /77\.5 bits/);
  pickEfficiency(1);
  assert.equal(Number(first.dataset.costUsd), before[0]);
});

test("algebraic rungs commit their exact modeled USD costs, including selections beyond the plot", () => {
  const { get, rungs, pickRung, pickPreset, pickPrice, selection, slider } = client({ width: 390 });
  const choose = (index) => {
    pickRung(index);
    assert.deepEqual(selection(), { unit: "usd", value: Number(rungs()[index].dataset.costUsd) });
    rungs().forEach((rung, i) => assert.equal(rung.getAttribute("aria-pressed"), String(i === index)));
    assert.equal(get("economic-risk-pin").getAttribute("aria-pressed"), "true");
    assert.equal(get("economic-risk-all").textContent, rungs()[index].children[3].textContent);
  };
  choose(0);
  assert.equal(get("economic-risk-all").textContent, "0 BTC");
  assert.match(get("economic-risk-addresses").textContent, /^0 addresses/);
  assert.match(get("economic-risk-caption").textContent, /Above the largest exposed address \(~248,598 BTC\); 0 addresses clear this cost/);
  assert.match(get("economic-risk-composition").textContent, /No qualifying balance confirmed/);
  assert.match(get("economic-risk-profit").textContent, /Gross value\$0\.00Modeled spend\$0\.00Modeled net\$0\.00/);
  assert.match(slider().getAttribute("aria-valuetext"), /0 BTC, 0 addresses/);
  const chart = get("economic-risk-chart").economicRiskChart;
  assert.equal(chart.thumb.getAttribute("cx"), slider().getAttribute("x"));
  assert.doesNotMatch(chart.root.textContent + get("economic-risk-compute").textContent, /NaN|Infinity/);
  // At a higher price the same off-plot USD cost need not exceed the largest address.
  pickPrice("250000");
  assert.equal(get("economic-risk-all").textContent, "248.60K BTC");
  assert.match(get("economic-risk-addresses").textContent, /^1 addresses/);
  pickPrice("snapshot");
  choose(2);
  const before = chart.thumb.getAttribute("cx");
  assert.match(get("economic-risk-composition-title").textContent, /\$45\.3M/);
  assert.match(get("economic-risk-addresses").textContent, /^614–818 addresses/);
  assert.match(get("economic-risk-composition").textContent, /Reused SegWit key hash · P2WPKH1,127,788 BTC/);
  assert.match(get("economic-risk-profit").textContent, /Gross value≥ \$172\.40BModeled spend≥ \$27\.78BModeled net≥ \$144\.61B/);
  choose(4);
  assert.ok(Number(chart.thumb.getAttribute("cx")) > Number(before));
  assert.match(get("economic-risk-composition-title").textContent, /\$1\.41M/);
  assert.match(get("economic-risk-addresses").textContent, /^42,396–44,341 addresses/);
  assert.match(get("economic-risk-composition").textContent, /Early P2PK concentration/);
  assert.match(get("economic-risk-profit").textContent, /Gross value≥ \$326\.68BModeled spend≥ \$59\.95BModeled net≥ \$266\.72B/);
  pickPreset(25_000_000);
  assert.ok(rungs().every((rung) => rung.getAttribute("aria-pressed") === "false"));
});

test("implied bits respond to efficiency, cost presets, scrub previews and committed rungs", () => {
  const { get, pickEfficiency, pickRung, pickPreset, slider } = client();
  const readout = () => get("economic-risk-bits").textContent;
  assert.equal(readout(), "≈ 74.1 bits commodity GPUs · -11.2 bits below O(n^(1/3))");
  pickEfficiency(10);
  assert.equal(readout(), "≈ 77.5 bits 10x hardware opt · -7.9 bits below O(n^(1/3))");
  pickRung(0);
  assert.equal(readout(), "≈ 85.3 bits 10x hardware opt · O(n^(1/3)) base case");
  pickPreset(25_000_000);
  const committed = readout();
  const target = slider();
  const bounds = target.getBoundingClientRect();
  target.onpointermove({ clientX: bounds.left + bounds.width, pointerId: 1 });
  assert.notEqual(readout(), committed);
  target.onpointerleave();
  assert.equal(readout(), committed);
});

test("algebraic panel markup, benchmark placement, and two-column mobile grid", () => {
  assert.match(html, /id="economic-risk-algebraic"[^>]*>[\s\S]*?O\(n<sup>1\/3<\/sup>\) base case \(85\.3 bits\)/);
  assert.match(html, /id="economic-risk-algebraic-eff"[^>]*role="group"/);
  assert.ok(html.indexOf('id="economic-risk-algebraic"') < html.indexOf('id="economic-risk-compute-title"'));
  assert.match(html, /Classical GPUs \(Pollard rho\)[\s\S]*?<\/tr>\s*<tr><th scope="row">Hypothetical O\(n<sup>1\/3<\/sup>\) algebraic/);
  const css = read("frontend/styles.css");
  assert.match(css, /\.algebraic-rungs\s*\{[^}]*repeat\(6, minmax\(0, 1fr\)\)/);
  assert.match(css, /@media \(max-width: 519px\)\s*\{[^}]*\}[\s\S]*?\.algebraic-rungs\s*\{[^}]*repeat\(2, minmax\(0, 1fr\)\)/);
  assert.match(css, /\.algebraic-rung\s*\{[^}]*min-width: 0;[^}]*overflow-wrap: anywhere/);
});
