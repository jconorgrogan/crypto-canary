"use strict";

const byId = (id) => document.getElementById(id);
const missing = "–";
const whole = new Intl.NumberFormat("en-US", { maximumFractionDigits: 0 });
const decimal = new Intl.NumberFormat("en-US", { maximumFractionDigits: 8 });
const hundredths = new Intl.NumberFormat("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const compactBtc = new Intl.NumberFormat("en-US", { notation: "compact", minimumFractionDigits: 2, maximumFractionDigits: 2 });
const compactDelta = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1, signDisplay: "exceptZero" });
const compactRiskCost = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", notation: "compact", maximumSignificantDigits: 3 });
const compactRiskUsd = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", notation: "compact", maximumFractionDigits: 1 });
const usd = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", maximumFractionDigits: 2, minimumFractionDigits: 2 });
const wholeDollars = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", maximumFractionDigits: 0 });
const utc = new Intl.DateTimeFormat("en-GB", { timeZone: "UTC", day: "2-digit", month: "short", year: "2-digit", hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
const monthYear = new Intl.DateTimeFormat("en-US", { timeZone: "UTC", month: "short", year: "numeric" });
const label = (value) => String(value ?? missing).replace(/_/g, " ");
const verdictLabels = {
  OWNER: "Likely owner activity",
  CUSTODY: "Consistent with custody",
  CREATOR: "Likely creator activity",
  WATCH: "Needs review",
  HIGH: "Elevated alert",
  BREAK: "Possible key compromise"
};
const evidenceLabels = {
  "0/15 Patoshi": "No match among 15 early-mining records",
  "Zero Patoshi": "No early-mining match",
  "NY Suit Match": "Matched a New York court record",
  "P2WSH Target": "Consolidated into a SegWit script-hash output",
  "Script Path": "Used the expected spending script",
  "Key Path": "Used a key signature",
  "No Test Send": "No small test payment recorded",
  "Single Solve": "One puzzle reward moved",
  "Puzzle Mass Move": "Several puzzle rewards moved together",
  "DOJ Notice": "Matched a U.S. Justice Department notice"
};
const verdictLabel = (value) => Object.hasOwn(verdictLabels, value) ? verdictLabels[value] : "Movement reported";
const scriptLabels = {
  P2PK: "Public key in output (P2PK)",
  P2PKH: "Legacy key hash (P2PKH)",
  P2SH: "Legacy script hash (P2SH)",
  P2WPKH: "SegWit key hash (P2WPKH)",
  P2WSH: "SegWit script hash (P2WSH)",
  P2TR: "Taproot (P2TR)",
  P2MS: "Direct multisignature output (P2MS)",
  EOA: "Key-controlled Ethereum account",
  CONTRACT: "Ethereum address with code",
  UNKNOWN: "Type unknown"
};
const scriptLabel = (value) => Object.hasOwn(scriptLabels, value) ? scriptLabels[value] : value ?? missing;
const number = (value) => value == null || value === "" ? NaN : Number(value);
const format = (value, formatter = whole) => Number.isFinite(number(value)) ? formatter.format(number(value)) : missing;
const ratio = (value, digits = 2) => Number.isFinite(number(value)) ? number(value).toFixed(digits) + "x" : missing;
const ruleScore = (value) => Number.isFinite(number(value)) ? (number(value) * 100).toFixed(1) + "%" : missing;
const percent = (value, formatter = hundredths) => Number.isFinite(number(value)) ? formatter.format(number(value)) + "%" : missing;
const timestamp = (value) => typeof value === "number" ? value * 1000 : Date.parse(value);
const dateLabel = (value) => Number.isFinite(timestamp(value)) ? utc.format(timestamp(value)) + " UTC" : missing;
const signedJson = new WeakMap();
const staticMode = window.__CANARY_STATIC__ === true;

const publicReferrers = new Set(["direct", "x.com", "t.co", "twitter.com", "github.com", "reddit.com", "news.ycombinator.com", "google.com", "bing.com", "duckduckgo.com", "youtube.com", "linkedin.com", "substack.com", "bloomberg.com", "coindesk.com", "theblock.co", "decrypt.co", "cointelegraph.com", "jconorgrogan.github.io", "crypto-canary.onrender.com"]);

function safeReferrerHost() {
  if (!document.referrer) return "direct";
  try {
    const parsed = new URL(document.referrer);
    if (!["http:", "https:"].includes(parsed.protocol)) return "other";
    const host = parsed.hostname.toLowerCase().replace(/^(?:(?:www|m|mobile|old)\.)+/, "");
    if (host === "twitter.com") return "x.com";
    return publicReferrers.has(host) ? host : "other";
  } catch {
    return "other";
  }
}


function trackMetric(eventName) {
  fetch(staticMode ? "https://crypto-canary.onrender.com/api/metrics/hit" : "/api/metrics/hit", {
    method: "POST", headers: { "Content-Type": "text/plain" }, keepalive: true,
    credentials: "omit", referrerPolicy: "no-referrer", redirect: "error",
    body: JSON.stringify({ event: eventName, site: staticMode ? "pages" : "render", referrer_host: safeReferrerHost() })
  }).catch(() => {});
}

setTimeout(() => trackMetric("pageview"), 400);

const NOTABLE_FIELDS = ["address", "tier", "subtier", "label", "script_type", "exposure_class", "balance_native", "status"];
const staticRoutes = new Set(["status", "exposure", "control-index", "puzzles", "events", "oracle/pubkey"]);
const staticFiles = new Map();
const publicFetchOptions = { credentials: "omit", referrerPolicy: "no-referrer", redirect: "error", cache: "no-store" };
const RENDER_LIVE_ORIGIN = "https://crypto-canary.onrender.com";
const livePriceUrl = "https://mempool.space/api/v1/prices";
const liveBlocksUrl = "https://mempool.space/api/v1/blocks";
let notableRecords;

const state = {
  summary: null,
  assessmentLoading: true,
  assessment: staticMode && document.body?.dataset.confidence != null
    ? { level: Number(document.body.dataset.confidence), summary: byId("confidence-summary").textContent }
    : null,
  control: null,
  alertSettings: null,
  browserPush: false,
  pushDevicesCount: null,
  events: new Map(),
  announced: new Set(),
  tiers: [],
  exposure: null,
  puzzles: null,
  bobberSelectedId: "135",
  migration: null,
  migrationWindow: "since_rumor",
  atRiskFilter: "all",
  migrationMode: "net",
  migrationEnabledSources: ["from_reused_btc", "from_p2tr_btc", "from_p2pk_btc"],
  migrationSelectedHour: null,
  economicRiskMode: "all",
  economicRiskSelection: { unit: "usd", value: 25_000_000 },
  economicRiskPinned: true,
  economicRiskPriceMode: "snapshot",
  algebraicEfficiency: 1,
  liveBtcUsd: null,
  livePriceSource: null,
  liveBlockSource: null,
  wakeupFilter: "all",
  wakeupsExpanded: false,
  heatmapMode: "wealth",
  historyMode: "security",
  pulseMode: "hours",
  pulse: null,
  heartbeat: JSON.parse(byId("live-heartbeat-seed").textContent),
  liveBlocks: null,
  pulseBlockHeight: null,
  pinnedBlock: null,
  indexedCount: null,
  filter: "all",
  query: "",
  searchVersion: 0,
  searchResults: new Map(),
  drawers: new Map(),
  stream: null
};

function el(tag, className, content) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (content != null) element.textContent = content;
  return element;
}

function append(element, ...children) {
  element.append(...children);
  return element;
}

function button(text, handler, className = "button") {
  const element = el("button", className, text);
  element.type = "button";
  element.addEventListener("click", handler);
  return element;
}

function tone(value) {
  if (["INTACT", "NORMAL", "OWNER", "CUSTODY", "SOLVED", "VALID"].includes(value)) return "clear";
  if (["HIGH", "BREAK", "CODE_BLACK", "INVALID"].includes(value)) return "break";
  if (["WATCH", "CREATOR"].includes(value)) return "watch";
  return "info";
}

function badge(text, style = "", numeric = false) {
  return el("span", ["badge", style, numeric ? "mono" : ""].filter(Boolean).join(" "), text);
}

function emptyRow(columns, message) {
  const cell = el("td", "empty", message);
  cell.colSpan = columns;
  return append(el("tr"), cell);
}

function dataTable(className, title, columns, rows) {
  const header = append(el("tr"), ...columns.map((name, index) => {
    const numeric = rows[0]?.cells[index]?.classList.contains("num");
    const cell = el("th", numeric ? "num" : "", name);
    cell.scope = "col";
    return cell;
  }));
  const table = append(el("table", className), append(el("thead"), header), append(el("tbody"), ...rows));
  table.setAttribute("aria-label", title);
  return table;
}

function numeralText(element, text) {
  String(text).split(/(\$?\d[\d,.]*(?:%|x)?)/g).forEach((part, i) => {
    element.append(i % 2 ? el("span", "mono", part) : document.createTextNode(part));
  });
  return element;
}

function storageGet(key) {
  try { return localStorage.getItem(key); } catch { return null; }
}

function storageSet(key, value) {
  try {
    if (value === null) localStorage.removeItem(key);
    else localStorage.setItem(key, value);
  } catch {
    // Notification setup can continue when this browser blocks local storage.
  }
}

function parseEvents(source) {
  const payload = JSON.parse(source);
  const events = payload?.events ?? payload?.items ?? payload?.event ?? payload;
  const candidates = new Map((Array.isArray(events) ? events : [events])
    .filter((event) => event?.oracle && event.id != null)
    .map((event) => [event.id, event]));
  if (!candidates.size) return payload;
  const targetDepth = (events === payload ? 0 : 1) + (Array.isArray(events) ? 1 : 0);
  // Preserve signed number spellings such as 1780000000.0 across JSON transport.
  let depth = 0;
  let start = -1;
  for (const match of source.matchAll(/"(?:[^"\\]|\\[\s\S])*"|[{}\[\]]/g)) {
    const token = match[0];
    if (token === "{" && depth === targetDepth) start = match.index;
    if (token === "{" || token === "[") depth++;
    if (token === "}" || token === "]") depth--;
    if (token === "}" && depth === targetDepth && start >= 0) {
      const raw = source.slice(start, match.index + 1);
      const { id, oracle } = JSON.parse(raw);
      const event = candidates.get(id);
      if (event && oracle?.signature_b64 === event.oracle.signature_b64) signedJson.set(event, raw);
      start = -1;
    }
  }
  return payload;
}

async function api(path, method = "GET", body) {
  if (staticMode) return staticApi(path, method, body);
  const options = { method, credentials: "same-origin", cache: "no-store", redirect: "error" };
  if (body !== undefined) {
    options.headers = { "Content-Type": "application/json" };
    const original = path === "/api/oracle/verify" && signedJson.get(body.event);
    options.body = original ? '{"event":' + original + '}' : JSON.stringify(body);
  }
  const response = await fetch(path, options);
  if (response.status === 204) return {};
  const includesEvents = path === "/api/events" || path === "/api/simulate";
  const data = await (includesEvents ? response.text().then(parseEvents) : response.json()).catch(() => null);
  if (!response.ok) {
    const message = typeof data?.detail === "string" ? data.detail : "Request failed (" + response.status + ")";
    throw Object.assign(new Error(message), { status: response.status });
  }
  if (data == null) throw new Error("Invalid response");
  return data;
}

async function fetchJson(url, options) {
  const response = await fetch(url, options);
  if (!response.ok) throw new Error("Request failed (" + response.status + ")");
  return response.json();
}

function staticFile(route) {
  if (!staticFiles.has(route)) {
    staticFiles.set(route, fetchJson("./api/" + route + ".json").catch((error) => {
      staticFiles.delete(route);
      throw error;
    }));
  }
  return staticFiles.get(route);
}

function staticNotableIndex() {
  if (!notableRecords) {
    notableRecords = staticFile("notable_lookup").then((rows) => rows.map((row) => {
      const item = Object.fromEntries(NOTABLE_FIELDS.map((field, index) => [field, row[index]]));
      return { ...item, chain: item.tier.startsWith("ETH") ? "ETH" : "BTC" };
    })).catch((error) => {
      notableRecords = null;
      throw error;
    });
  }
  return notableRecords;
}

async function staticTiers(route, params) {
  const data = await staticFile(route);
  const query = (params.get("q") ?? "").trim().toLowerCase();
  const fields = ["address", "label", "notes", "script_type", "exposure_class"];
  const filtered = query ? data.items.filter((item) => fields.some((field) =>
    String(item[field] ?? "").toLowerCase().includes(query))) : data.items;
  const offset = Math.max(0, Number.parseInt(params.get("offset"), 10) || 0);
  const limit = Math.max(1, Number.parseInt(params.get("limit"), 10) || 50);
  return { ...data, total: filtered.length, sample_total: data.items.length,
    full_total: data.total, items: filtered.slice(offset, offset + limit) };
}

async function staticLookup(params) {
  const rows = await staticNotableIndex();
  const query = (params.get("q") ?? "").trim().toLowerCase();
  const chain = params.get("chain")?.toUpperCase();
  const scoped = rows.filter((item) => query && (!chain || item.chain === chain));
  const exact = scoped.filter((item) => item.address.toLowerCase() === query);
  const matches = exact.length ? exact : scoped.filter((item) =>
    item.address.toLowerCase().startsWith(query) || (item.label ?? "").toLowerCase().includes(query));
  const limit = Math.max(1, Math.min(100, Number.parseInt(params.get("limit"), 10) || 25));
  return { query: params.get("q"), total_indexed: rows.length, matches: matches.slice(0, limit),
    note: "Search by address, address prefix, or label." };
}

async function fetchBlockProvider(url) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 3500);
  const options = { ...publicFetchOptions, signal: controller.signal };
  try {
    const rows = await fetchJson(url, options);
    const heights = new Map(rows.map((row) => [row.height, row]));
    if (!heights.size) return null;
    if (heights.size < 15) {
      const earlier = await fetchJson(url + "/" + (Math.min(...heights.keys()) - 1), options);
      for (const row of earlier) heights.set(row.height, row);
    }
    const tip = Math.max(...heights.keys());
    const blocks = [];
    for (let height = tip - 14; height <= tip; height++) {
      const row = heights.get(height);
      if (!row || ![height, row.timestamp, row.tx_count, row.size].every(Number.isSafeInteger)
        || !/^[a-f0-9]{64}$/.test(row.id)) return null;
      const fee = row.extras?.medianFee;
      blocks.push({ height, hash: row.id, timestamp: row.timestamp, tx_count: row.tx_count, size_mb: row.size / 1e6,
        median_fee_sat_vb: Number.isFinite(fee) ? fee : null });
    }
    return blocks;
  } catch {
    return null;
  } finally {
    clearTimeout(timeout);
  }
}

async function fetchLiveBlocks() {
  for (const [url, source] of [[liveBlocksUrl, "mempool.space"], ["https://blockstream.info/api/blocks", "blockstream.info"]]) {
    const blocks = await fetchBlockProvider(url);
    if (blocks) return { blocks, source };
  }
  return null;
}

function validBtcPrice(value) {
  return typeof value === "number" && Number.isFinite(value) && value > 0;
}

async function fetchTimedJson(url, timeoutMs = 3500, options = publicFetchOptions) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchJson(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timeout);
  }
}

function validHeartbeat(payload, partial = false) {
  const records = (rows) => Array.isArray(rows) && rows.every((row) => row && typeof row === "object");
  const wakeups = payload?.recent_wakeups;
  return Number.isFinite(timestamp(payload?.generated_utc))
    && records(payload.blocks) && payload.blocks.length > 0
    && payload.blocks.every((block) => Number.isSafeInteger(block.height) && Number.isFinite(timestamp(block.timestamp)))
    && records(payload.activated_moves)
    && (partial ? payload.new_activations_24h === payload.activated_moves.length
      : records(payload.hourly) && records(payload.recent_verified_moves))
    && (!partial && wakeups == null || records(wakeups)
      && wakeups.every((wake) => ["low", "review", "high", "critical"].includes(wake.concern)
        && typeof wake.classification === "string" && typeof wake.description === "string"
        && Array.isArray(wake.tags) && Number.isSafeInteger(wake.block_height)));
}

async function fetchLiveHeartbeat() {
  const payload = await fetchTimedJson("/api/live-heartbeat", 10000,
    { ...publicFetchOptions, credentials: "same-origin" });
  if (!validHeartbeat(payload)) throw new Error("Invalid heartbeat");
  return payload;
}

async function loadLiveHeartbeat() {
  if (!staticMode) {
    applyLiveHeartbeat(await fetchLiveHeartbeat());
    return { live: true, snapshot: false };
  }
  const sources = await Promise.allSettled([
    fetchTimedJson("https://crypto-canary.onrender.com/api/live-heartbeat"),
    fetchTimedJson("./api/live-heartbeat.json?t=" + Date.now(), 10000)
  ]);
  const [render, pages] = sources.map((result) =>
    result.status === "fulfilled" && validHeartbeat(result.value) ? result.value : null);
  const newest = [render, pages].filter(Boolean)
    .sort((a, b) => timestamp(b.generated_utc) - timestamp(a.generated_utc))[0];
  if (newest) applyLiveHeartbeat(newest);
  return { live: !!render, snapshot: !!pages };
}

async function fetchLiveBtcUsd() {
  for (const [url, source, read] of [
    [livePriceUrl, "mempool.space", (data) => data?.USD],
    ["https://api.coinbase.com/v2/prices/BTC-USD/spot", "Coinbase", (data) => number(data?.data?.amount)]
  ]) {
    try {
      const value = read(await fetchTimedJson(url));
      if (validBtcPrice(value)) return { value, source };
    } catch { /* Try the next public price provider. */ }
  }
  return null;
}

// The static site has no scoring endpoint, so its examples use fixed scores.
const staticScenarios = new Map([
  ["nums_keypath_break", { tier: "6A", label: "NUMS Taproot vault movement", btc_amount: 19701,
    verdict: "BREAK", severity: "CODE_BLACK", p_break: 0.9999, fingerprint_tags: ["No Test Send", "Key Path"] }],
  ["p2pk_benign_rotation", { tier: "5A", label: "P2PK movement", btc_amount: 3900, block_height: 978793,
    verdict: "OWNER", severity: "INFO", p_break: 0.004, fingerprint_tags: ["0/15 Patoshi", "NY Suit Match", "P2WSH Target"] }],
  ["puzzle_150_solve", { tier: "6B", label: "Bitcoin Puzzle #150 movement", btc_amount: 15,
    verdict: "HIGH", severity: "HIGH", p_break: 0.95, fingerprint_tags: ["Single Solve"] }],
  ["puzzle_creator_sweep", { tier: "6B", label: "Bitcoin Puzzle cohort movement", btc_amount: 75, block_height: 978793,
    verdict: "CREATOR", severity: "WATCH", p_break: 0.02, fingerprint_tags: ["Puzzle Mass Move"] }],
  ["eth_lost_eoa_move", { tier: "ETH", chain: "ETH", label: "Dormant Ethereum account movement", eth_amount: 1200,
    verdict: "WATCH", severity: "WATCH", p_break: 0.093, fingerprint_tags: ["No Test Send", "Exposed Key"] }]
]);
let staticSimulationCount = 0;

function simulateStaticEvent(scenario) {
  const example = staticScenarios.get(scenario);
  if (!example) throw new Error("Unknown simulation scenario");
  const now = new Date();
  return { chain: "BTC", block_height: null, ...example, scenario, id: "local-simulation-" + ++staticSimulationCount,
    created_at: now.toISOString(), created_at_ts: now.getTime() / 1000,
    p_owner: Number((1 - example.p_break).toFixed(4)), is_simulated: true };
}

async function staticApi(path, method, body) {
  const [pathname, query] = path.split("?");
  const route = pathname.slice("/api/".length);
  const params = new URLSearchParams(query);
  if (method === "GET") {
    if (staticRoutes.has(route)) return staticFile(route);
    if (route === "migration") return fetchTimedJson("./api/migration-tracker.json", 10000);
    if (route === "live-heartbeat") return fetchJson("./api/live-heartbeat.json", { cache: "no-store" });
    if (/^tiers\/[A-Z0-9]+(?:-[A-Z0-9]+)*$/.test(route)) return staticTiers(route, params);
    if (route === "lookup") return staticLookup(params);
    if (route === "recent-pulse") return staticFile(route);
  }
  if (method === "POST") {
    if (route === "simulate") return simulateStaticEvent(body?.scenario);
    if (route === "oracle/verify") return verifyStaticEvent(body?.event);
  }
  throw new Error("This request is unavailable on the static mirror.");
}

function canonicalJson(value) {
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  if (value !== null && typeof value === "object") {
    return "{" + Object.keys(value).sort().map((key) =>
      JSON.stringify(key) + ":" + canonicalJson(value[key])).join(",") + "}";
  }
  return JSON.stringify(value);
}

function decodeBase64(value, length) {
  const decoded = atob(value);
  if (decoded.length !== length || btoa(decoded) !== value) throw new Error("Invalid base64 field");
  return Uint8Array.from(decoded, (character) => character.charCodeAt(0));
}

function hexDigest(bytes) {
  return Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function verifyStaticEvent(event) {
  const published = await staticFile("oracle/pubkey");
  const result = { valid: false, key_id: published.key_id };
  const { oracle, ...body } = event ?? {};
  if (!oracle || oracle.key_id !== published.key_id) return result;
  const { signature_b64, payload_sha256, ...metadata } = oracle;
  if (Object.keys(metadata).length !== 3 || metadata.algorithm !== "Ed25519" ||
      published.algorithm !== "Ed25519" || typeof metadata.signed_at !== "string") return result;

  const subtle = globalThis.crypto?.subtle;
  if (!subtle) return { ...result, unavailable: true };
  try {
    const keyBytes = decodeBase64(published.public_key_b64, 32);
    const signature = decodeBase64(signature_b64, 64);
    const keyHash = hexDigest(await subtle.digest("SHA-256", keyBytes));
    if (keyHash.slice(0, 16) !== published.key_id) return result;
    const data = new TextEncoder().encode(canonicalJson({ ...body, oracle: metadata }));
    if (hexDigest(await subtle.digest("SHA-256", data)) !== payload_sha256) return result;
    const key = await subtle.importKey("raw", keyBytes, { name: "Ed25519" }, false, ["verify"]);
    return { ...result, valid: await subtle.verify("Ed25519", key, signature, data) };
  } catch (error) {
    return error.name === "NotSupportedError" ? { ...result, unavailable: true } : result;
  }
}

function renderIndexedCount() {
  const summary = state.summary;
  const indexed = summary?.db_indexed_addresses ?? state.indexedCount;
  const count = number(indexed);
  const counter = byId("lookup-count");
  counter.hidden = !Number.isFinite(count);
  counter.textContent = counter.hidden ? "" : format(count) + " indexed";
  if (!counter.hidden) {
    byId("registry-indexed").textContent = "Addresses searchable here: " + format(count);
  }
}

const confidenceLabels = ["No credible key-break signal", "Watch", "Elevated alert", "High alert"];

function renderConfidence(assessment) {
  const valid = Number.isInteger(assessment?.level) && assessment.level >= 0 && assessment.level < confidenceLabels.length;
  state.assessmentLoading = false;
  state.assessment = valid ? assessment : null;
  const gates = Array.isArray(assessment?.gates) ? assessment.gates : [];
  const gateValue = (id) => gates.find((gate) => gate.id === id)?.value;
  const proof = gateValue("proof");
  if (byId("metric-proof")) byId("metric-proof").textContent = proof ?? missing;
  byId("gate-proof").textContent = proof ?? missing;
  renderFlaggedCanaryDetail();
  byId("gate-control").textContent = gateValue("control") ?? ratio(state.summary?.control_ratio?.current);
  byId("gate-lost").textContent = gateValue("lost_patoshi") ?? missing;
  const scale = Array.isArray(assessment?.scale) ? assessment.scale : [];
  byId("confidence-rules-list").replaceChildren(...scale.map((item) =>
    append(el("div"), el("dt", "", item.level + " · " + item.label), el("dd", "", item.rule))));
  byId("rules-unavailable").hidden = scale.length > 0;
  byId("rules-unavailable").textContent = "Alert rules unavailable.";
  renderConfidenceVerdict();
}

function renderConfidenceVerdict() {
  const assessment = state.assessment;
  const heartbeat = state.heartbeat;
  const wakeups = recentWakeups();
  const flagged = wakeups.filter(isFlaggedWakeup).length;
  const unmatched = unmatchedActivations(wakeups);
  const review = wakeups.filter((wake) => wake.concern === "review").length;
  const liveLevel = wakeups.some((wake) => wake.concern === "critical") ? 3
    : flagged ? 2 : review || unmatched.length ? 1 : 0;
  const level = Math.max(assessment?.level ?? 0, liveLevel);
  const known = Boolean(assessment || liveLevel);
  if (document.body) {
    if (known) document.body.dataset.confidence = level;
    else delete document.body.dataset.confidence;
  }
  const pendingLabel = state.assessmentLoading ? "Checking…" : "Status unavailable";
  byId("confidence-label").textContent = known ? confidenceLabels[level] : pendingLabel;
  byId("system-status").textContent = known ? ["Clear", "Watch", "Elevated", "High alert"][level] : pendingLabel;
  const count = wakeups.length;
  let summary;
  if (assessment?.level > 0 && assessment.level >= liveLevel) {
    summary = assessment.summary;
  } else if (flagged) {
    summary = format(flagged) + (flagged === 1 ? " flagged move needs" : " flagged moves need") + " urgent review.";
  } else if (review || unmatched.length) {
    const pending = review + unmatched.length;
    summary = format(pending) + (pending === 1 ? " move needs" : " moves need") + " review to identify who spent the funds.";
  } else if (!known) {
    summary = "Awaiting the alert assessment.";
  } else if (heartbeat.last_scanned_btc_height == null) {
    summary = "Awaiting verified block scans.";
  } else if (count > 0) {
    const wallets = new Set(wakeups.map((wake) => wake.address)).size;
    const routine = wakeups.every((wake) => ["OWNER", "CUSTODY", "CREATOR"].includes(wake.verdict));
    if (wallets > 0 && wallets !== count) {
      summary = format(count) + " moves across " + format(wallets) + " old Bitcoin " + (wallets === 1 ? "wallet" : "wallets");
    } else {
      summary = format(count) + " old Bitcoin " + (count === 1 ? "wallet moved" : "wallets moved");
    }
    summary += " in the last 24h, with " + (routine ? "signs of routine owner or vault activity and " : "") + "0 break alerts.";
  } else {
    summary = "The scanner recorded 0 break alerts across " + format(heartbeat.block_scan_watches ?? heartbeat.btc_watches)
      + " Bitcoin and " + format(heartbeat.eth_watches) + " Ethereum watches in the last 24h.";
  }
  byId("confidence-summary").textContent = summary;
}

function renderStatus() {
  const summary = state.summary;
  renderConfidence(summary.confidence_assessment);
  if (byId("tip")) byId("tip").textContent = "#" + format(summary.tip_height);
  renderIndexedCount();
  renderSecurityMetric(state.exposure?.global_summary ?? summary.global_exposure_summary);
}

let statusRequest = 0;
async function loadStatus() {
  const request = ++statusRequest;
  let summary;
  try {
    summary = await api("/api/status");
  } catch {
    if (request !== statusRequest) return;
    renderConfidence(null);
    if (!state.summary) {
      byId("registry-indexed").textContent = "Registry count unavailable";
      byId("registry-rows").replaceChildren(emptyRow(7, "Watch groups could not be loaded"));
      showSupplyUnavailable();
    }
    return;
  }
  if (request !== statusRequest) return;
  state.summary = summary;
  state.tiers = buildTiers(summary);
  renderStatus();
  if (state.query) searchRegistry();
  else renderRegistry();
}

const privateGroupNote = "Only totals are published for these 2,000 addresses.";

function isAntiEvasion(record) {
  return [record.tier, record.subtier].some((tier) => String(tier).trim().toUpperCase() === "4B");
}

function publicEvent(event) {
  return isAntiEvasion(event) ? {
    id: event.id, chain: event.chain, tier: "4B", created_at: event.created_at, created_at_ts: event.created_at_ts,
    verdict: event.verdict, severity: event.severity, p_break: event.p_break,
    alarm_only: event.alarm_only, is_simulated: event.is_simulated ?? event.simulated, label: "Activity in private watch group 4B"
  } : event;
}

function hasVerdict(event) {
  return Boolean(event.verdict && !event.alarm_only);
}

function storeEvent(raw) {
  if (raw?.id == null) return false;
  const id = String(raw.id);
  const previous = state.events.get(id);
  if (previous && hasVerdict(previous.event) && !hasVerdict(raw)) return false;
  const event = publicEvent(raw);
  state.events.set(id, { raw: event === raw ? raw : null, event });
  return true;
}

async function loadEvents() {
  const previous = new Map(state.events);
  const result = await api("/api/events");
  for (const event of Array.isArray(result) ? result : result.events ?? result.items ?? []) {
    const id = String(event?.id);
    const current = state.events.get(id);
    if (current && current !== previous.get(id) && (hasVerdict(current.event) || !hasVerdict(event))) continue;
    storeEvent(event);
  }
  renderEvents();
}

function eventTime(event) {
  if (Number.isFinite(number(event.created_at_ts))) return number(event.created_at_ts);
  const parsed = timestamp(event.created_at);
  return Number.isFinite(parsed) ? parsed / 1000 : 0;
}

function eventAmount(event) {
  const chain = event.chain ?? "BTC";
  const amount = chain === "ETH" ? event.eth_amount : event.btc_amount;
  return amount == null ? missing : format(amount, decimal) + " " + chain;
}

function renderFlaggedCanaryDetail() {
  if (document.body.dataset.confidence && !state.assessment) return;
  const proofCount = state.assessment?.gates?.find((gate) => gate.id === "proof")?.value;
  const expectedVaultSpend = [...state.events.values()].some(({ event }) =>
    !event.is_simulated && !event.simulated && event.tier === "6A" && event.verdict === "CUSTODY" &&
    Number(event.block_height) === 978787);
  const detail = byId("metric-value-sub");
  if (!detail) return;
  if (proofCount === "0") {
    detail.textContent = expectedVaultSpend
      ? "No qualifying break alerts · vault spend at #978,787 used its expected script rules"
      : "No qualifying break alerts across burn, vault, and puzzle watches";
  } else {
    detail.textContent = proofCount ? "Qualifying events across burn, vault, and puzzle watches"
      : byId("system-status").textContent === "Status unavailable" ? "Count unavailable" : "Checking recorded events…";
  }
}

function renderEvents() {
  const records = [...state.events.values()].sort((a, b) => eventTime(b.event) - eventTime(a.event));
  renderFlaggedCanaryDetail();
  for (const { event } of records.slice(50)) state.events.delete(String(event.id));
  const activations = liveActivations().map((move) => ({ event: {
    ...move, created_at: move.observed_at_utc, btc_amount: move.amount_btc,
    eth_amount: move.delta_eth, heartbeat_move: true
  } }));
  const reviews = [...activations, ...records.slice(0, 50)].sort((a, b) => eventTime(b.event) - eventTime(a.event));
  byId("feed-rows").replaceChildren(...(reviews.length
    ? reviews.map(renderEvent)
    : [emptyRow(7, "No reviewed events to show")]));
}

function explorerLink(chain, resource, value, text) {
  const origin = chain === "ETH" ? "https://etherscan.io" : "https://mempool.space";
  const hash = chain === "ETH" ? /^0x[0-9a-f]{64}$/i : /^[0-9a-f]{64}$/i;
  const address = chain === "ETH" ? /^0x[0-9a-f]{40}$/i
    : /^(?:bc1[02-9ac-hj-np-z]{38,58}|[13][1-9A-HJ-NP-Za-km-z]{25,34})$/;
  const prefix = origin + "/" + resource + "/";
  const candidate = String(value ?? "");
  const id = candidate.startsWith(prefix) ? candidate.slice(prefix.length) : candidate;
  const valid = resource === "tx" ? hash.test(id) : resource === "address" ? address.test(id)
    : /^[1-9][0-9]*$/.test(id) || hash.test(id);
  if (!valid) return null;
  const link = el("a", "explorer-link", text + " ↗");
  link.href = prefix + id;
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  return link;
}

function eventExplorerLinks(event) {
  if (event.is_simulated || event.simulated || !canShowRecord(event) || event.redacted) return {};
  const chain = event.chain ?? "BTC";
  const height = number(event.block_height);
  return {
    block: Number.isSafeInteger(height) && height > 0
      ? explorerLink(chain, "block", (event.heartbeat_move && event.block_url) || height, "#" + format(height)) : null,
    tx: explorerLink(chain, "tx", event.txid, "View tx") ?? explorerLink(chain, "tx", event.tx_url, "View tx"),
    address: explorerLink(chain, "address", event.address, "Address")
  };
}

function renderEvent({ event, raw }) {
  const row = el("tr");
  const time = el("time", "mono", event.observed_period ?? dateLabel(event.created_at ?? event.created_at_ts));
  const block = event.block_height == null ? (event.is_simulated ? "Simulated" : "Block unknown") : "#" + (format(event.block_height) === missing ? String(event.block_height) : format(event.block_height));
  const links = eventExplorerLinks(event);
  const resolved = hasVerdict(event);
  const verdict = append(el("td"), resolved
    ? badge(verdictLabel(event.verdict), tone(event.severity === "CODE_BLACK" ? "CODE_BLACK" : event.verdict))
    : badge("Movement reported", "info"));
  if (resolved && event.reason_short) verdict.title = event.reason_short;
  const details = el("td");
  const tags = resolved && Array.isArray(event.fingerprint_tags) ? event.fingerprint_tags : [];
  if (tags.length) details.append(append(el("div", "tags"), ...tags.map((tag) => numeralText(el("span", "tag"), evidenceLabels[tag] ?? tag))));
  if (event.label) details.append(numeralText(el("span", "subline"), event.label));
  if (event.heartbeat_move && event.note) details.append(el("span", "subline", event.note));
  if (links.tx || links.address) details.append(append(el("div", "explorer-links"), ...[links.tx, links.address].filter(Boolean)));
  if (event.is_simulated || event.simulated) details.append(badge("Simulation"));
  if (!details.textContent) details.textContent = missing;
  const proof = append(el("td"), resolved && raw?.oracle
    ? button("Check signature", () => inspectProof(raw), "text-button")
    : missing);
  row.append(
    append(el("td"), time, append(el("span", "subline mono"), links.block ?? block)),
    el("td", "mono", event.tier ?? missing),
    el("td", "num", eventAmount(event)),
    verdict,
    el("td", "num", resolved ? ruleScore(event.p_break) : missing),
    details,
    proof
  );
  return row;
}

let proofRequest = 0;
async function inspectProof(event) {
  const request = ++proofRequest;
  const dialog = byId("proof-dialog");
  byId("proof-valid").replaceChildren(badge("Checking event signature…", "info"));
  byId("proof-key").textContent = event.oracle.key_id ?? missing;
  byId("proof-hash").textContent = event.oracle.payload_sha256 ?? missing;
  byId("proof-signed").textContent = dateLabel(event.oracle.signed_at);
  byId("proof-published-key").textContent = missing;
  if (!dialog.open) dialog.showModal();
  try {
    const proof = await api("/api/oracle/verify", "POST", { event });
    if (request !== proofRequest) return;
    byId("proof-published-key").textContent = proof.key_id ?? missing;
    const result = proof.unavailable ? "Key ID matches; browser lacks Ed25519 verify"
      : proof.valid === true ? "Signature verified" : "Signature check failed";
    const style = proof.unavailable ? "info" : proof.valid === true ? "clear" : "break";
    byId("proof-valid").replaceChildren(badge(result, style));
  } catch (error) {
    if (request === proofRequest) byId("proof-valid").textContent = error.message;
  }
}

const tierLabels = {
  "0": "Burns and possible burns",
  "0A": "Invalid spending scripts",
  "0B": "Cryptographic burns and burn candidates",
  "0C": "Published burn candidates",
  "1": "Reported losses and thefts",
  "1A": "Reported losses with visible keys",
  "1B": "Reported losses with hashed outputs",
  "1C": "Theft, defunct-service and unresolved access records",
  "2": "Outputs linked to Satoshi",
  "2A": "First block and block 9 records",
  "3": "Early rewards grouped by the Patoshi mining pattern",
  "3A": "Core Patoshi estimate below block 25,000",
  "3B": "Extended estimate for blocks 25,000 to 50,000",
  "4": "Dormant Bitcoin records",
  "4A": "Large dormant balances with visible keys",
  "4B": "Private watch group (4B)",
  "4C": "Seizure and sanctions records",
  "4D": "Documented dormant addresses",
  "4P": "Casascius physical coins",
  "5": "Early public-key outputs outside the Patoshi group",
  "5A": "Early public-key outputs outside the Patoshi group",
  "6": "Watched vaults and Bitcoin puzzles",
  "6A": "Taproot vault key-signature watch",
  "6B": "Bitcoin puzzles by key length",
  "6C": "Proposed fork-related watch group",
  "7": "Other Bitcoin addresses with visible keys",
  "7A": "Exposed addresses holding at least 1 BTC",
  "ETH-0": "Ethereum hash-only burns (0x...dEaD, 0x0000...), frozen contracts, and mistaken transfers",
  "ETH-1": "Reported Ethereum key losses",
  "ETH-2": "Ethereum incident-linked accounts with published keys",
  "ETH-2A": "Ethereum incident-linked accounts with published keys",
  ETH: "Watched Ethereum addresses"
};

const watchReasons = {
  PROVEN_IMPOSSIBLE: "Hash-only burn (requires hash + ECC break, not Shor alone)",
  DOCUMENTED_LOSS: "Public loss records",
  CANONICAL_ATTRIBUTION: "Historical records",
  HEURISTIC_ATTRIBUTION: "Estimated mining attribution",
  DORMANCY: "Long inactivity",
  COHORT_CONTROL: "Comparison group",
  PATH_OR_PUZZLE_DEPENDENT: "Vault spending rules or puzzle history",
  HIGH_SIGNAL_EXPOSED_EOA: "Published Ethereum transaction signatures",
  EXPOSED_EOA_PUBKEY: "Published Ethereum transaction signatures",
  EXPOSED_NON_QUANTUM_SAFE: "Public key recorded on-chain"
};
const registryStatuses = {
  INTACT: "In registry",
  EXPOSED: "Key exposure recorded",
  WATCH: "Watched group",
  INDEXED: "Searchable",
  READY_FOR_IMPORT: "Reference records",
  HISTORICAL_SPEND: "Historical spend recorded",
  BURN_REFERENCE: "Burn reference",
  STAKING_DEPOSITS: "Staking deposits",
  DESTROYED_LIBRARY: "Library contract destroyed"
};

function tierChain(record, tier = record.tier) {
  const unit = String(record.chain || record.unit || "").toUpperCase();
  if (unit === "BTC" || unit === "ETH") return unit;
  return /^ETH(?:-|$)/i.test(tier) ? "ETH" : "BTC";
}

function nativeAmount(value, chain) {
  const amount = format(value, decimal);
  return amount === missing ? missing : amount + " " + chain;
}

function recordBalance(record, chain) {
  return nativeAmount(record.balance_native ?? (chain === "ETH" ? record.eth : record.btc), chain);
}

function tierList(value) {
  if (Array.isArray(value)) return value;
  return Object.entries(value ?? {}).map(([tier, summary]) => ({ tier, ...summary }));
}

function buildTiers(summary) {
  const tiers = new Map();
  for (const entry of tierList(summary.tiers)) {
    const tier = String(entry.tier ?? entry.id ?? "");
    if (!tier) continue;
    tiers.set(tier, { ...entry, tier });
    for (const child of tierList(entry.subtiers)) {
      const subtier = String(child.subtier ?? child.tier ?? child.id ?? "");
      if (!subtier || subtier === tier) continue;
      tiers.set(subtier, {
        chain: tierChain(entry, tier),
        proof_strength: entry.proof_strength,
        status: entry.status,
        ...child,
        tier: subtier
      });
    }
  }
  for (const tier of ["0", "1", "2", "3", "4", "5", "6", "4B"]) {
    if (!tiers.has(tier)) tiers.set(tier, { tier, label: tierLabels[tier] });
  }
  const eth = summary.eth_watch;
  const hasEthTiers = [...tiers.keys()].some((key) => key.startsWith("ETH-"));
  if (hasEthTiers) tiers.delete("ETH");
  else if (eth) {
    tiers.set("ETH", {
      ...tiers.get("ETH"), ...eth, tier: "ETH",
      label: eth.label ?? tierLabels.ETH,
      proof_strength: eth.exposed_eoa_rule,
      count: eth.count ?? eth.tracked_burns
    });
  } else if (!tiers.has("ETH")) {
    tiers.set("ETH", { tier: "ETH", label: tierLabels.ETH });
  }
  return [...tiers.values()].sort((a, b) => a.tier.localeCompare(b.tier, "en", { numeric: true }));
}

function tierFilter(entry) {
  const tier = entry.tier;
  switch (state.filter) {
    case "proof": return /^[06]/.test(tier);
    case "lost": return tier.startsWith("1");
    case "satoshi": return /^[23]/.test(tier);
    case "exposed": return tier.startsWith("7");
    case "eth": return tierChain(entry) === "ETH";
    default: return true;
  }
}

function exposureLabel(value) {
  switch (value) {
    case "EXPOSED_NON_QUANTUM_SAFE":
    case "EXPOSED_EOA_PUBKEY": return "Public key exposed";
    case "UNEXPOSED_EOA": return "No outgoing transaction recorded at the snapshot";
    case "NONE_OR_HASH_LOCKED": return "No key shown or output contains a hash";
    case "MIXED": return "Varies by record";
    case true: return "Public key exposure recorded";
    case false: return "No exposure recorded";
    default: return "Exposure unknown";
  }
}

function canShowRecord(item) {
  return !Number(item.is_private) && !isAntiEvasion(item);
}

function renderRegistry() {
  const body = byId("registry-rows");
  if (!state.summary) return;
  const activeTier = document.activeElement?.closest("[data-tier-button]")?.dataset.tierButton;
  const activePage = document.activeElement?.dataset.tierPage;
  const query = state.query.toLowerCase();
  const entries = state.tiers.filter((entry) => {
    if (!tierFilter(entry)) return false;
    if (!query) return state.filter !== "all" || entry.tier === "4B" || /^[0-7]$|^ETH(?:-\d+)?$/.test(entry.tier);
    const searchable = [entry.tier, entry.label, tierLabels[entry.tier], entry.proof_strength, entry.exposure_class, entry.status];
    return searchable.some((value) => String(value ?? "").toLowerCase().includes(query))
      || number(state.searchResults.get(entry.tier)?.total) > 0;
  });
  const rows = entries.flatMap((entry) => {
    const key = entry.tier;
    const expanded = state.drawers.has(key);
    const drawerId = "tier-detail-" + key;
    const tierButton = button("", () => toggleTier(key), "tier-button mono");
    tierButton.dataset.tierButton = key;
    tierButton.setAttribute("aria-expanded", String(expanded));
    if (expanded) tierButton.setAttribute("aria-controls", drawerId);
    const classification = tierLabels[key] ?? entry.label;
    tierButton.setAttribute("aria-label", "Tier " + key + " " + (classification ?? ""));
    tierButton.append(el("span", "chevron"), document.createTextNode(key));

    const row = el("tr", "tier-row");
    row.setAttribute("aria-expanded", String(expanded));
    row.addEventListener("click", (event) => {
      if (!event.target.closest("button")) toggleTier(key);
    });
    const redacted = key === "4B";
    const classificationCell = numeralText(el("td"), classification ?? missing);
    if (key === "ETH-2") {
      const block = entry.snapshot_block;
      if (block != null) classificationCell.append(el("span", "subline mono", "Snapshot block " + format(block)));
    }
    const chain = tierChain(entry);
    row.append(
      append(el("td"), tierButton),
      classificationCell,
      numeralText(el("td", "muted"), watchReasons[entry.proof_strength ?? entry.exposure_class] ?? missing),
      el("td", "num", format(entry.count)),
      el("td", "num", recordBalance(entry, chain)),
      el("td", "num", format(entry.balance_usd ?? entry.usd, usd)),
      append(el("td"), badge(redacted ? "Totals only" : registryStatuses[entry.status] ?? missing, redacted ? "watch" : tone(entry.status)))
    );
    if (!expanded) return [row];
    const drawer = el("td", "drawer-cell");
    drawer.colSpan = 7;
    drawer.append(tierDetails(key, chain, state.drawers.get(key)));
    const detailRow = append(el("tr"), drawer);
    detailRow.id = drawerId;
    return [row, detailRow];
  });

  const searching = state.query && state.searchPending;
  body.replaceChildren(...(rows.length ? rows : [emptyRow(7, searching ? "Searching registry…" : staticMode && query ? "No match in published snapshot sample" : "No watch groups match this filter")]));
  if (activeTier || activePage) {
    const page = [...body.querySelectorAll("[data-tier-page]")]
      .find((element) => element.dataset.tierPage === activePage);
    const tier = [...body.querySelectorAll("[data-tier-button]")]
      .find((element) => element.dataset.tierButton === (activeTier ?? activePage));
    (page ?? tier)?.focus({ preventScroll: true });
  }
}

function snapshotDrawerCount(shown, detail) {
  return `Showing ${format(shown)} of ${format(detail.sample_total)} in snapshot (full tier: ${format(detail.full_total)})`;
}

function tierDetails(tier, chain, drawer) {
  const container = el("div", "drawer-content");
  const { detail, error, loading, exhausted } = drawer;
  if (tier === "4B") return append(container, numeralText(el("p", "drawer-note"), privateGroupNote));
  if (!detail) return append(container, el("p", "empty", error ?? "Loading records…"));

  const items = detail.items.filter(canShowRecord);
  const references = tier === "ETH" && !items.length && !detail.redacted;
  if (references) {
    const examples = state.summary.eth_watch?.sample_addresses ?? [];
    const q = state.query.toLowerCase();
    for (const item of examples) {
      if ([item.label, item.address, item.status].some((value) => String(value ?? "").toLowerCase().includes(q))) {
        items.push({ ...item, exposure: item.status, notes: item.label });
      }
    }
  }
  if (detail.redacted) {
    const note = tier === "4" ? privateGroupNote : "Records withheld";
    container.append(numeralText(el("p", "drawer-note"), note));
  }
  if (!items.length) {
    if (!detail.redacted) {
      container.append(el("p", "empty", staticMode ? "No match in published snapshot sample" : detail.note ?? "No records in this group match your search"));
    }
    if (staticMode) container.append(el("p", "subline mono", snapshotDrawerCount(0, detail)));
    return container;
  }
  const rows = items.map((item) => append(el("tr"),
      el("td", "mono", item.address ?? item.label ?? missing),
      numeralText(el("td"), scriptLabel(item.script_type)),
      numeralText(el("td"), exposureLabel(item.exposure_class ?? item.exposure)),
      el("td", "num", recordBalance(item, tierChain({ ...item, chain: item.chain ?? chain }, tier))),
      el("td", "num", format(item.balance_usd ?? item.usd, usd)),
      numeralText(el("td"), item.notes || item.label || missing)));
  container.append(dataTable("detail-table", "Tier " + tier + " records",
    ["Address", "Output type", "Exposure", "Balance", "USD at snapshot price", "Notes"], rows));
  const footer = append(el("div", "drawer-footer"),
    el("span", "subline mono", references ? "Watch reference addresses"
      : staticMode ? snapshotDrawerCount(items.length, detail)
      : format(items.length) + " shown · " + format(detail.total ?? items.length) + " records"));
  if (!references && !exhausted && number(detail.total) > items.length) {
    const more = button(loading ? "Loading…" : "Load more", () => {
      if (!drawer.loading) fetchDrawer(tier, drawer);
    });
    more.dataset.tierPage = tier;
    more.setAttribute("aria-disabled", String(Boolean(loading)));
    footer.append(more);
  }
  if (error) footer.append(el("span", "subline", error));
  return append(container, footer);
}

const tierPageSize = 50;

function tierUrl(tier, limit, offset = 0) {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  if (state.query) params.set("q", state.query);
  return "/api/tiers/" + encodeURIComponent(tier) + "?" + params.toString();
}

async function fetchDrawer(tier, drawer = { offset: 0 }) {
  state.drawers.set(tier, drawer);
  drawer.loading = true;
  drawer.error = null;
  renderRegistry();
  if (tier === "4B") {
    drawer.loading = false;
    renderRegistry();
    return;
  }
  try {
    const offset = drawer.offset;
    let result;
    let page;
    if (!drawer.legacy) {
      result = await api(tierUrl(tier, tierPageSize, offset));
      if (state.drawers.get(tier) !== drawer) return;
      page = result.items ?? [];
      // The v1 endpoint ignores offset and can return the first page again.
      if (offset && page.length && page.every((item, index) => {
        const first = drawer.detail.items[index];
        return first && (item.id ?? item.address) === (first.id ?? first.address);
      })) drawer.legacy = true;
    }
    if (drawer.legacy) {
      const limit = Math.min(1000, offset + tierPageSize);
      result = await api(tierUrl(tier, limit));
      if (state.drawers.get(tier) !== drawer) return;
      page = (result.items ?? []).slice(offset);
      drawer.exhausted = limit === 1000 || page.length < tierPageSize;
    }
    drawer.offset += page.length;
    drawer.exhausted ||= !page.length;
    drawer.detail = { ...result, items: [...(drawer.detail?.items ?? []), ...page.filter(canShowRecord)] };
  } catch (error) {
    drawer.error = error.message;
  }
  drawer.loading = false;
  if (state.drawers.get(tier) === drawer) renderRegistry();
}

function toggleTier(tier) {
  if (state.drawers.delete(tier)) renderRegistry();
  else fetchDrawer(tier);
}

async function searchRegistry() {
  const version = ++state.searchVersion;
  state.searchResults.clear();
  state.searchPending = Boolean(state.query);
  if (state.searchPending) {
    const candidates = state.tiers.filter((entry) => tierFilter(entry) && entry.tier !== "4B");
    const results = await Promise.allSettled(candidates.map(async ({ tier }) => [tier, await api(tierUrl(tier, 1))]));
    if (version !== state.searchVersion) return;
    for (const result of results) {
      if (result.status === "fulfilled") state.searchResults.set(...result.value);
    }
    state.searchPending = false;
  }
  renderRegistry();
}

function svg(tag, attributes = {}, text) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, String(value));
  if (text != null) node.textContent = text;
  return node;
}

const exposureNames = {
  secure: "Hidden at rest",
  exposed: "Visible on-chain",
  reuse: "Reused address",
  structural: "Visible when funded"
};

function exposureKey(category, name, value) {
  return append(el("span", "exposure-key"),
    el("i", "swatch " + category),
    el("span", "", name),
    value ? el("span", "mono", value) : "");
}

function deltaBtc(summary) {
  return format(summary.ytd_delta_exposed_btc, compactDelta).replace(/K$/, "k");
}

// These fallback figures belong to block 978177.
const snapshotDrivers = {
  peak_block: 800000, peak_date: "2023-07-24", peak_secure_pct: 69.36,
  halving_block: 840000, halving_date: "2024-04-20",
  delta_secure_pp: -5.26, delta_exposed_btc: 1266298, delta_supply_btc: 681800,
  issuance_multiple: 1.86, net_reuse_share_pct: 87.1, net_reuse_btc: 1103548,
  drivers: [
    { label: "Reused SegWit key-hash addresses", delta_btc: 1386139, category: "reuse" },
    { label: "Reused SegWit script-hash addresses", delta_btc: 336283, category: "reuse" },
    { label: "Taproot outputs", delta_btc: 181952, category: "structural" },
    { label: "Early outputs containing a public key", delta_btc: -19237, category: "safe_shift" },
    { label: "Reused legacy Bitcoin addresses", delta_btc: -618874, category: "safe_shift" }
  ]
};

function driverAmount(value) {
  const magnitude = Math.abs(value);
  const amount = magnitude >= 1e6 ? (magnitude / 1e6).toFixed(2) + "M"
    : magnitude >= 1e3 ? Math.round(magnitude / 1e3) + "k" : format(magnitude);
  return (value < 0 ? "-" : "+") + amount;
}

function renderDrivers(data) {
  const container = byId("peak-drivers");
  const amounts = data.drivers.map((row) => row.delta_btc);
  const left = Math.abs(Math.min(0, ...amounts));
  const range = left + Math.max(0, ...amounts) || 1;
  const zero = 100 * left / range;
  container.style.setProperty("--zero", zero + "%");
  const rows = data.drivers.map((driver) => {
    const amount = driver.delta_btc;
    const value = el("strong", "num", driverAmount(amount) + " BTC");
    value.title = format(amount) + " BTC";
    const caption = append(el("div", "driver-caption"), el("span", "", driver.label), value);
    const track = el("div", "driver-track");
    track.setAttribute("aria-hidden", "true");
    const bar = el("i", "swatch " + (amount < 0 ? "secure" : driver.category));
    bar.style.left = (zero + 100 * Math.min(0, amount) / range) + "%";
    bar.style.width = 100 * Math.abs(amount) / range + "%";
    track.append(bar);
    return append(el("div", "driver-row"), caption, track);
  });
  container.replaceChildren(...rows);
  byId("drivers-title").textContent = "Change in Exposed BTC Since " + monthYear.format(Date.parse(data.peak_date ?? snapshotDrivers.peak_date));
  byId("drivers-net").textContent = "Exposed balances grew by " + format(data.delta_exposed_btc, compactBtc)
    + " BTC. Miners received " + format(data.delta_supply_btc, compactBtc) + " newly issued BTC over the same period.";
  byId("drivers-reuse").textContent = "Address reuse accounted for " + percent(data.net_reuse_share_pct, whole)
    + " of the increase, or " + format(data.net_reuse_btc, compactBtc) + " BTC.";
}

function renderSecurityMetric(summary) {
  if (!summary) return;
  const peak = state.exposure?.post_peak_drivers ?? snapshotDrivers;
  const change = number(summary.secure_pct) - peak.peak_secure_pct;
  const peakMonth = monthYear.format(Date.parse(peak.peak_date ?? snapshotDrivers.peak_date));
  const latestDate = Date.parse(state.exposure?.snapshot_utc);
  if (Number.isFinite(latestDate)) {
    byId("peak-summary").textContent = "Among the snapshots shown, the share of BTC with no recorded key exposure was highest in "
      + peakMonth + " at " + percent(peak.peak_secure_pct) + ". By " + monthYear.format(latestDate)
      + " it was " + percent(summary.secure_pct) + ", a change of " + format(change, hundredths) + " percentage points.";
  }
  const block = state.exposure?.snapshot_block ?? summary.snapshot_block;
  const suffix = block == null ? " BTC" : " BTC at block #" + format(block);
  if (byId("metric-btc-security")) byId("metric-btc-security").textContent = percent(summary.secure_pct);
  if (byId("metric-btc-exposed")) byId("metric-btc-exposed").textContent = format(summary.secure_btc, compactBtc) + suffix;
  if (byId("metric-exposed-total")) byId("metric-exposed-total").textContent = percent(summary.exposed_pct);
  if (byId("metric-exposed-split")) byId("metric-exposed-split").textContent = format(summary.exposed_btc, compactBtc) + suffix;
}

function methodologyNotes(value) {
  if (typeof value === "string") return value.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  if (Array.isArray(value)) return value.flatMap(methodologyNotes);
  if (!value || typeof value !== "object") return [];
  const text = value.summary ?? value.text ?? value.note ?? value.description;
  if (typeof text === "string") {
    const title = value.title ?? value.label ?? value.version;
    return [title ? title + " · " + text : text];
  }
  return Object.entries(value).flatMap(([key, notes]) =>
    methodologyNotes(notes).map((note) => label(key) + " · " + note));
}

function renderExposureMethodology(exposure) {
  const notes = methodologyNotes(exposure.methodology_notes);
  if (notes.length) {
    byId("exposure-methodology-notes").replaceChildren(...notes.map((note) => numeralText(el("li"), note)));
  }
}

function compactViableBtc(value) {
  const n = number(value);
  if (!Number.isFinite(n)) return missing;
  if (n >= 1e6) return format(n, compactBtc) + " BTC";
  if (n >= 1e3) return Math.round(n / 1e3) + "k BTC";
  return format(n, whole) + " BTC";
}

function compactKeyCount(value) {
  const n = number(value);
  if (!Number.isFinite(n)) return missing;
  return n >= 1e6 ? format(n, compactBtc) : format(n, whole);
}

function renderSupply(exposure) {
  const summary = exposure.global_summary;
  byId("synthesis-exposed-total").textContent = percent(summary.exposed_pct) + " exposed · "
    + format(summary.exposed_btc, compactBtc) + " BTC";
  const bar = el("div", "supply-bar");
  bar.setAttribute("aria-hidden", "true");
  const hasViabilitySplit = Number.isFinite(number(summary.exposed_uneconomical_btc))
    && Number.isFinite(number(summary.exposed_viable_reuse_btc))
    && Number.isFinite(number(summary.exposed_viable_structural_btc));
  const threshold = number(summary.exposed_uneconomical_threshold_btc) || 20;
  const legend = el("div", hasViabilitySplit ? "supply-legend is-four" : "supply-legend");
  const segments = hasViabilitySplit ? [
    ["secure", exposureNames.secure, summary.secure_pct, summary.secure_btc, null],
    ["reuse", "Reused (> " + threshold + " BTC)", summary.exposed_viable_reuse_pct, summary.exposed_viable_reuse_btc, null],
    ["structural", "Visible when funded (> " + threshold + " BTC)", summary.exposed_viable_structural_pct, summary.exposed_viable_structural_btc, null],
    ["uneconomical", "Small keys (≤ " + threshold + " BTC)", summary.exposed_uneconomical_pct, summary.exposed_uneconomical_btc, "Likely uneconomical to crack individually"]
  ] : [
    ["secure", exposureNames.secure, summary.secure_pct, summary.secure_btc, null],
    ["reuse", exposureNames.reuse, summary.exposed_reuse_pct, summary.exposed_reuse_btc, null],
    ["structural", exposureNames.structural, summary.exposed_structural_pct, summary.exposed_structural_btc, null]
  ];
  for (const [category, name, pct, btc, note] of segments) {
    const details = nativeAmount(btc, "BTC") + " · " + percent(pct);
    const segment = el("span", "swatch " + category);
    segment.style.flexGrow = Math.max(0, number(pct) || 0);
    segment.title = name + " · " + details + (note ? " · " + note : "");
    bar.append(segment);
    const item = append(el("div", "supply-item " + category),
      el("span", "supply-name", name), el("strong", "", percent(pct)),
      el("span", "supply-amount", format(btc, compactBtc) + " BTC"));
    if (note) {
      item.title = note;
      item.append(el("span", "supply-subline", note));
    }
    legend.append(item);
  }
  const nodes = [bar, legend];
  if (hasViabilitySplit && Number.isFinite(number(summary.exposed_viable_btc))) {
    nodes.push(el("p", "supply-viability-note",
      percent(summary.exposed_viable_pct) + " (" + compactViableBtc(summary.exposed_viable_btc) + ") sits in "
      + format(summary.exposed_viable_addresses) + " keys above " + threshold + " BTC; "
      + percent(summary.exposed_uneconomical_pct) + " (" + compactViableBtc(summary.exposed_uneconomical_btc)
      + ") sits across " + compactKeyCount(summary.exposed_uneconomical_addresses) + " small keys (≤ " + threshold
      + " BTC), unlikely economical to crack one by one."));
  }
  byId("supply-map").replaceChildren(...nodes);
  const foot = byId("exposure-snapshot");
  foot.textContent = "Snapshot #" + format(exposure.snapshot_block);
  foot.title = exposure.correction_note ?? "";
  foot.hidden = false;
}

function shareCell(value, formatter = hundredths) {
  const cell = el("td", "num share-cell", percent(value, formatter));
  cell.style.setProperty("--share", Math.max(0, Math.min(100, number(value) || 0)) + "%");
  return cell;
}

function exposureRiskCell(value) {
  const pct = number(value);
  const category = pct >= 50 ? "structural" : pct >= 25 ? "reuse" : "secure";
  const fill = el("i", "swatch " + category);
  fill.style.width = Math.max(0, Math.min(100, pct || 0)) + "%";
  const track = append(el("span", "risk-track"), fill);
  track.setAttribute("aria-hidden", "true");
  return append(el("td", "num"), append(el("span", "risk-value"), track, percent(value)));
}

function economicRiskPrice() {
  const snapshot = state.exposure?.economic_risk?.btc_usd_reference ?? 49342.39;
  const direct = validBtcPrice(state.liveBtcUsd);
  const live = direct ? state.liveBtcUsd
    : validBtcPrice(state.heartbeat?.btc_usd_live) ? state.heartbeat.btc_usd_live : null;
  const preference = state.economicRiskPriceMode;
  const mode = preference === "auto" || preference === "live" ? (live == null ? "snapshot" : "live") : preference;
  const activeBtcUsd = mode === "live" ? live : mode === "snapshot" ? snapshot : Number(mode);
  const priceLabel = mode === "live" ? (direct ? "live price" : "last hourly price")
    : mode === "snapshot" ? "snapshot price" : "scenario price";
  return { snapshot, live, direct, mode, activeBtcUsd, priceLabel };
}

function renderEconomicRiskPriceModes() {
  const { snapshot, live, direct, mode, activeBtcUsd, priceLabel } = economicRiskPrice();
  const shortPrice = (value) => format(value, compactRiskCost).replace(/K$/, "k");
  for (const button of byId("economic-risk-price-modes").querySelectorAll("button")) {
    button.setAttribute("aria-pressed", String(button.dataset.mode === mode));
    if (button.dataset.mode === "live") {
      button.disabled = live == null;
      button.textContent = live == null ? "Live" : `Live (${shortPrice(live)})`;
      button.title = live == null ? "Live BTC/USD unavailable"
        : direct ? "Live BTC/USD via " + state.livePriceSource : "Last scanner BTC/USD quote";
    } else if (button.dataset.mode === "snapshot") {
      button.textContent = `Snapshot (${shortPrice(snapshot)})`;
    }
  }
  byId("economic-risk-price").textContent = format(activeBtcUsd, usd);
  byId("economic-risk-price-label").textContent = priceLabel.replace(/ price$/, "");
}

function renderEconomicRisk() {
  renderAtRiskWallets();
  renderComplexityLadder();
  if (state.migration) renderMigrationKpis();
  renderEconomicRiskPriceModes();
  if (!state.exposure) return;
  const risk = state.exposure.economic_risk;
  const status = byId("economic-risk-status");
  if (!risk?.thresholds?.length) {
    status.textContent = "Economic risk estimates unavailable.";
    return;
  }
  const mode = state.economicRiskMode;
  const { activeBtcUsd } = economicRiskPrice();
  const columns = ["Assumed cost per key", "Minimum balance", "Addresses meeting cutoff", "BTC above cutoff", "Share of circulating BTC", "Share of all exposed BTC"];
  const rows = risk.thresholds.map((row) => {
    const addresses = row[mode + "_addresses"];
    const count = addresses == null ? "At least " + format(row.single_key_addresses_min) : format(addresses);
    const share = row[mode + "_exposed_pct"];
    const fill = el("i");
    fill.style.width = percent(share);
    const track = append(el("span", "risk-track"), fill);
    track.setAttribute("aria-hidden", "true");
    const amount = append(el("span", "economic-risk-amount"), track, format(row[mode + "_btc"], hundredths));
    return append(el("tr", row.min_btc === 50 ? "economic-risk-cliff" : ""),
      el("td", "num", format(row.min_btc * activeBtcUsd, wholeDollars)), el("td", "mono", row.min_btc === 0 ? "All funded exposed addresses" : row.label),
      el("td", "num", count), append(el("td", "num"), amount),
      el("td", "num", percent(row[mode + "_supply_pct"])), el("td", "num", percent(share)));
  });
  const container = byId("economic-risk-table");
  const coverage = mode === "all" ? "All Exposed (upper bound: 1 key/addr)" : "Single-Key Only";
  container.replaceChildren(dataTable("economic-risk-table", coverage + " by assumed cost", columns, rows));
  container.hidden = false;
  status.hidden = true;
  renderEconomicRiskChart();
}

const economicRiskScriptLabels = {
  P2PK: "Early public key", P2PKH: "Reused legacy key hash", P2WPKH: "Reused SegWit key hash",
  P2TR: "Taproot", P2SH: "Reused script hash", P2WSH: "Reused SegWit script hash",
  P2MS: "Bare multisig", OTHER: "Other scripts"
};
const economicRiskSingleTypes = new Set(["P2PK", "P2PKH", "P2WPKH", "P2TR"]);
const economicRiskReuseTypes = new Set(["P2PKH", "P2WPKH", "P2SH", "P2WSH"]);
const riskSatsPerBtc = 100_000_000;
const riskCostLabel = (cost) => format(cost, compactRiskCost).replace(/K$/, "k");
const riskMoney = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", notation: "compact", minimumFractionDigits: 2, maximumFractionDigits: 2 });
const riskSmallRate = new Intl.NumberFormat("en-US", { maximumSignificantDigits: 3 });

const ALGEBRAIC_ANCHOR_BITS = 67.5;
const ALGEBRAIC_ANCHOR_GPU_YRS = 200 * (5 / 12);
const ALGEBRAIC_ANCHOR_USD = 250_000;
const ALGEBRAIC_BASE_BITS = 256 / 3;
const algebraicRungs = [
  [ALGEBRAIC_BASE_BITS, "O(n^(1/3)) base"], [80, "-5.3 bits"], [75, "-10.3 bits"],
  [73, "-12.3 bits"], [70, "-15.3 bits · Cliff"], [67.5, "Puzzle #135"]
];

function costUsd(bits, eff) {
  return ALGEBRAIC_ANCHOR_USD * 2 ** (bits - ALGEBRAIC_ANCHOR_BITS) / eff;
}

function bitsForCost(cost, eff) {
  return ALGEBRAIC_ANCHOR_BITS + Math.log2(cost * eff / ALGEBRAIC_ANCHOR_USD);
}

function renderEconomicRiskBits(cost) {
  const bits = bitsForCost(cost, state.algebraicEfficiency);
  const delta = bits - ALGEBRAIC_BASE_BITS;
  const efficiency = state.algebraicEfficiency === 1 ? "commodity GPUs" : "10x hardware opt";
  const comparison = Math.abs(delta) < .05 ? "O(n^(1/3)) base case"
    : (delta < 0 ? "-" : "+") + Math.abs(delta).toFixed(1) + " bits " + (delta < 0 ? "below" : "above") + " O(n^(1/3))";
  byId("economic-risk-bits").textContent = "≈ " + bits.toFixed(1) + " bits " + efficiency + " · " + comparison;
}

const riskBoundFormatters = new Map();

function economicRiskBoundFormat(value, formatter, roundingMode) {
  if (!riskBoundFormatters.has(formatter)) {
    const options = formatter.resolvedOptions();
    riskBoundFormatters.set(formatter, {
      floor: new Intl.NumberFormat("en-US", { ...options, roundingMode: "floor" }),
      ceil: new Intl.NumberFormat("en-US", { ...options, roundingMode: "ceil" })
    });
  }
  return format(value, riskBoundFormatters.get(formatter)[roundingMode]);
}

// Convert the decimal spelling of a quote to an integer ratio before flooring.
function economicRiskDecimalRatio(value) {
  const [mantissa, exponent = "0"] = String(value).toLowerCase().split("e");
  const [integer, fraction = ""] = mantissa.split(".");
  const power = Number(exponent) - fraction.length;
  const digits = BigInt(integer + fraction);
  return power >= 0 ? [digits * 10n ** BigInt(power), 1n] : [digits, 10n ** BigInt(-power)];
}

function economicRiskCutoff(selection, price) {
  if (selection.unit === "btc") return Math.round(selection.value * riskSatsPerBtc);
  const [costNum, costDen] = economicRiskDecimalRatio(selection.value);
  const [priceNum, priceDen] = economicRiskDecimalRatio(price);
  return Number(costNum * priceDen * BigInt(riskSatsPerBtc) / (costDen * priceNum));
}

function economicRiskSamples(risk) {
  const script = risk.script_curve;
  if (script?.rows?.length) return script.rows.map(([cutoff, sats, counts]) => {
    const total = (values, single) => values.reduce((sum, value, i) =>
      sum + (!single || economicRiskSingleTypes.has(script.types[i]) ? value : 0), 0);
    return { cutoff, sats, counts, all_btc: total(sats, false) / riskSatsPerBtc,
      all_addresses: total(counts, false), single_key_btc: total(sats, true) / riskSatsPerBtc,
      single_key_addresses: total(counts, true) };
  });
  // Inclusive tiers measure balances >= minimum, equivalently > minimum minus one satoshi.
  return (risk.curve ?? []).map((row) => {
    // Legacy empirical USD milestones have a rounded BTC minimum; recover the original cutoff.
    const usdMilestone = risk.cliff_50btc && [1e9, 1e8, 1e7, 1e6, 1e5].includes(row.cost_usd);
    const [numerator, denominator] = usdMilestone
      ? economicRiskDecimalRatio(row.cost_usd) : economicRiskDecimalRatio(row.min_btc);
    const [priceNum, priceDen] = usdMilestone ? economicRiskDecimalRatio(risk.btc_usd_reference) : [1n, 1n];
    const cutoff = Number((numerator * priceDen * BigInt(riskSatsPerBtc) - 1n) / (denominator * priceNum));
    return { ...row, cutoff, all_btc: row.all_satoshis / riskSatsPerBtc,
      single_key_btc: row.single_key_satoshis / riskSatsPerBtc };
  });
}

function economicRiskBounds(risk, samples, selection, price) {
  const cutoff = economicRiskCutoff(selection, price);
  const empty = { all_btc: 0, all_addresses: 0, single_key_btc: 0, single_key_addresses: 0,
    sats: risk.script_curve?.types.map(() => 0), counts: risk.script_curve?.types.map(() => 0) };
  const top = samples[0];
  // If the highest sample contains one address, its aggregate is its exact balance.
  if (cutoff > top.cutoff && top.all_addresses === 1) {
    const largest = Math.round(top.all_btc * riskSatsPerBtc);
    if (cutoff >= largest) return { lower: empty, upper: empty, aboveLargest: top.all_btc };
    return { lower: top, upper: top };
  }
  // Even without a single-address top sample, its aggregate bounds every balance.
  if (cutoff > top.cutoff && cutoff >= Math.round(top.all_btc * riskSatsPerBtc)) {
    return { lower: empty, upper: empty };
  }
  const floor = samples.at(-1);
  if (cutoff < floor.cutoff || (risk.script_curve?.rows?.length && cutoff < riskSatsPerBtc)) {
    return { lower: floor, upper: null, belowFloor: true };
  }
  // All samples now represent strict cutoffs.
  const upperIndex = samples.findIndex((row) => row.cutoff <= cutoff);
  const upper = samples[upperIndex] ?? top;
  if (upper.cutoff === cutoff) return { lower: upper, upper };
  const lower = upperIndex < 0 ? empty : samples[upperIndex - 1] ?? empty;
  return { lower, upper };
}

function economicRiskExact(bounds, mode) {
  return bounds.upper != null && bounds.lower[mode + "_addresses"] === bounds.upper[mode + "_addresses"]
    && bounds.lower[mode + "_btc"] === bounds.upper[mode + "_btc"];
}

function economicRiskRange(bounds, mode, metric, formatter) {
  const key = mode + "_" + metric;
  if (economicRiskExact(bounds, mode)) return format(bounds.lower[key], formatter);
  const first = economicRiskBoundFormat(bounds.lower[key], formatter, "floor");
  if (!bounds.upper) return "At least " + first;
  return first + "–" + economicRiskBoundFormat(bounds.upper[key], formatter, "ceil");
}

function economicRiskBtcLabel(bounds, mode) {
  return (economicRiskExact(bounds, mode) && bounds.lower[mode + "_btc"] === 0
    ? "0" : economicRiskRange(bounds, mode, "btc", compactBtc)) + " BTC";
}

function economicRiskCliff(risk, samples) {
  const inclusive50 = samples.find((row) => row.cutoff === 50 * riskSatsPerBtc - 1);
  const inclusive501 = samples.find((row) => row.cutoff === 50.1 * riskSatsPerBtc - 1);
  const empirical = risk.script_curve?.rows?.length;
  if (!empirical && !risk.cliff_50btc) return null;
  const cliff = { btc: risk.cliff_50btc?.cliff_delta_btc };
  if (inclusive50 && inclusive501) {
    if (empirical || cliff.btc == null) cliff.btc = inclusive50.all_btc - inclusive501.all_btc;
    cliff.addresses = inclusive50.all_addresses - inclusive501.all_addresses;
    cliff.singleAddresses = inclusive50.single_key_addresses - inclusive501.single_key_addresses;
    cliff.singleBtc = inclusive50.single_key_btc - inclusive501.single_key_btc;
  }
  if (empirical && inclusive50) {
    cliff.exact50 = inclusive50.all_addresses - samples.find((row) => row.cutoff === 50 * riskSatsPerBtc)?.all_addresses;
    cliff.near50 = inclusive50.all_addresses - samples.find((row) => row.cutoff === 5_000_010_000)?.all_addresses;
  }
  return Number.isFinite(cliff.btc) ? cliff : null;
}

function economicRiskBar(parts, labelText) {
  const bar = el("div", "economic-risk-split");
  bar.setAttribute("role", "img");
  bar.setAttribute("aria-label", labelText);
  for (const [value, className] of parts) {
    const segment = el("span", className);
    segment.style.flexGrow = Math.max(0, value);
    bar.append(segment);
  }
  return bar;
}

// Floor exact dollar ratios to cents before formatting a guaranteed amount.
function economicRiskProfitFloor(btc, addresses, selection, price) {
  const [priceNum, priceDen] = economicRiskDecimalRatio(price);
  const grossNum = BigInt(Math.round(btc * riskSatsPerBtc)) * priceNum;
  const grossDen = BigInt(riskSatsPerBtc) * priceDen;
  const [selectionNum, selectionDen] = economicRiskDecimalRatio(selection.value);
  const spendNum = BigInt(addresses) * selectionNum * (selection.unit === "btc" ? priceNum : 1n);
  const spendDen = selectionDen * (selection.unit === "btc" ? priceDen : 1n);
  const floorCents = (num, den) => {
    const scaled = num * 100n;
    const cents = scaled / den - BigInt(scaled < 0n && scaled % den !== 0n);
    return Number(cents) / 100;
  };
  return [floorCents(grossNum, grossDen), floorCents(spendNum, spendDen),
    floorCents(grossNum * spendDen - spendNum * grossDen, grossDen * spendDen)];
}

function renderEconomicRiskComposition(risk, bounds, selection, cost, price, mode) {
  const composition = byId("economic-risk-composition");
  const profit = byId("economic-risk-profit");
  const confirmed = bounds.lower;
  const exact = economicRiskExact(bounds, mode);
  const btc = confirmed[mode + "_btc"];
  const addresses = confirmed[mode + "_addresses"];
  const qualifier = exact ? "" : "At least ";
  composition.hidden = !risk.script_curve;
  byId("economic-risk-composition-title").textContent = "Who is exposed at " + riskCostLabel(cost) + " per key?";
  if (risk.script_curve) {
    const all = confirmed.all_btc;
    const single = confirmed.single_key_btc;
    const scriptDependent = all - single;
    const share = (value, total) => total ? 100 * value / total : 0;
    const split = economicRiskBar([[single, "economic-risk-key-fill"], [scriptDependent, "economic-risk-script-fill"]],
      "Single-key " + percent(share(single, all)) + ", script-dependent " + percent(share(scriptDependent, all)));
    const legend = append(el("div", "economic-risk-split-labels"),
      el("span", "", "Single-key " + percent(share(single, all))),
      el("span", "", "Script-dependent " + percent(share(scriptDependent, all))));
    const records = risk.script_curve.types.map((type, i) => ({ type, btc: confirmed.sats[i] / riskSatsPerBtc }))
      .filter((row) => row.btc > 0 && (mode === "all" || economicRiskSingleTypes.has(row.type)))
      .sort((a, b) => b.btc - a.btc);
    const bars = el("div", "economic-risk-script-list");
    for (const row of records) {
      const proportion = share(row.btc, btc);
      const fill = el("i", economicRiskSingleTypes.has(row.type) ? "economic-risk-key-fill" : "economic-risk-script-fill");
      fill.style.width = proportion + "%";
      bars.append(append(el("div", "economic-risk-script-row"),
        append(el("div", "economic-risk-script-label"), el("span", "", economicRiskScriptLabels[row.type] + " · " + row.type),
          el("span", "mono", (exact ? format(row.btc) : economicRiskBoundFormat(row.btc, whole, "floor")) + " BTC · " + percent(proportion))),
        append(el("div", "economic-risk-script-track"), fill)));
    }
    const reused = records.filter((row) => economicRiskReuseTypes.has(row.type)).reduce((sum, row) => sum + row.btc, 0);
    const early = records.find((row) => row.type === "P2PK")?.btc ?? 0;
    const takeaway = btc === 0 ? "No qualifying balance confirmed at this cutoff."
      : early / btc >= .1 ? "Early P2PK concentration accounts for " + percent(share(early, btc)) + " of this BTC."
        : "Reused address types hold " + percent(share(reused, btc)) + " of this BTC.";
    composition.replaceChildren(el("p", "economic-risk-context",
      economicRiskExact(bounds, "all") ? "All-exposed spending-rule split (P2SH/P2WSH and other scripts)" : "Confirmed portion · all-exposed spending-rule split (P2SH/P2WSH and other scripts)"),
      split, legend, el("p", "economic-risk-context", mode === "all" ? "All exposed by script type" : "Single-key group by script type"),
      bars, el("p", "economic-risk-takeaway", takeaway));
  } else {
    composition.replaceChildren();
  }
  const gross = btc * price;
  const spend = addresses * cost;
  const net = gross - spend;
  const [grossDisplay, spendDisplay, netDisplay] = exact ? [gross, spend, net] : economicRiskProfitFloor(btc, addresses, selection, price);
  const profitFormat = (amount, formatter) => exact ? format(amount, formatter) : economicRiskBoundFormat(amount, formatter, "floor");
  const values = append(el("dl", "economic-risk-profit-values"), ...[
    ["Gross value", grossDisplay], ["Modeled spend", spendDisplay], ["Modeled net", netDisplay]
  ].map(([label, amount]) => {
    const value = el("dd", label === "Modeled net" ? "economic-risk-net" : "", (exact ? "" : "≥ ") + profitFormat(amount, riskMoney));
    value.title = qualifier + profitFormat(amount, usd);
    return append(el("div"), el("dt", "", label), value);
  }));
  profit.replaceChildren(el("h3", "", "Modeled profit"), el("p", "economic-risk-context", exact ? "Before fees and other costs" : "Confirmed portion · " + qualifier.toLowerCase() + "this much net"),
    economicRiskBar([[spend, "economic-risk-spend-fill"], [net, "economic-risk-net-fill"]],
      "Modeled key-breaking spend " + qualifier + profitFormat(spendDisplay, usd) + ", modeled net " + qualifier + profitFormat(netDisplay, usd)),
    values, el("p", "economic-risk-profit-note", mode === "all" ? "Assumes one break per address. Some scripts require multiple signatures; keys are not deduplicated."
      : "Assumes one break per qualifying single-key address. Keys are not deduplicated."));
  if (!risk.script_curve) profit.append(el("p", "economic-risk-profit-note", risk.cliff_50btc
    ? "Empirical balance samples; script composition unavailable." : "Coarse balance tiers only; script composition unavailable."));
}

function renderEconomicRiskCompute(cost) {
  const minutes = cost / 100_000_000 * 365 * 24 * 60;
  const duration = minutes >= 365 * 24 * 60 ? format(minutes / (365 * 24 * 60), hundredths) + " years"
    : minutes >= 24 * 60 ? format(minutes / (24 * 60)) + " days"
      : minutes >= 60 ? format(minutes / 60, hundredths) + " hours" : format(minutes) + " min";
  const rate = 100_000_000 / cost;
  byId("economic-risk-compute").textContent = riskCostLabel(cost) + "/key ≈ " + duration + "/key · " + format(rate, rate < .01 ? riskSmallRate : hundredths) + " keys/year";
  const position = (time) => Math.max(0, Math.min(100, 100 * Math.log(time / 10) / Math.log(365 * 24 * 60 / 10)));
  const marker = (time, text, className = "") => {
    const dot = el("span", "compute-marker " + className);
    dot.style.left = position(time) + "%";
    dot.title = text;
    return dot;
  };
  const row = (label, marks) => append(el("div", "compute-scale-row"), el("span", "compute-scale-label", label),
    append(el("div", "compute-track"), ...marks));
  const ticks = el("div", "compute-ticks");
  for (const [time, name] of [[10, "10 min"], [60, "1 hr"], [1440, "1 day"], [43200, "1 mo"], [525600, "1 yr"]]) {
    const tick = el("span", "", name);
    tick.style.left = position(time) + "%";
    ticks.append(tick);
  }
  byId("economic-risk-compute-scale").replaceChildren(
    append(el("div", "compute-scale-row"), el("span", "compute-scale-label", "Time per key"), ticks),
    row(minutes > 525600 ? "Selected · >1 yr" : minutes < 10 ? "Selected · <10 min" : "Selected cost",
      [marker(minutes, duration, "compute-selected-marker")]),
    row("Google · minutes", [marker(10, "Minutes (at or below scale)")] ),
    row("Litinski · ~10 min", [marker(10, "~10 min")]),
    row("Webber · 10m / 1h / 1d", [marker(10, "10 min"), marker(60, "1 hour"), marker(1440, "1 day")]),
    row("IonQ · 25.7 days", [marker(25.7 * 1440, "25.7 days")]));
}

function renderEconomicRiskAlgebraic(risk, samples, price, mode, commit) {
  const container = byId("economic-risk-algebraic-rungs");
  const efficiency = state.algebraicEfficiency;
  for (const control of byId("economic-risk-algebraic-eff").querySelectorAll("button")) {
    control.setAttribute("aria-pressed", String(Number(control.dataset.eff) === efficiency));
  }
  // Reuse the rung buttons across redraws so the toggle and rung keyboard focus stay intact.
  if (!container.algebraicCards) {
    container.algebraicCards = algebraicRungs.map(([bits, tag]) => {
      const control = el("button", "algebraic-rung");
      control.type = "button";
      control.dataset.bits = String(bits);
      const tagNode = tag === "O(n^(1/3)) base"
        ? append(el("span", "algebraic-tag"), "O(n", el("sup", "", "1/3"), ") base")
        : el("span", "algebraic-tag", tag);
      const cost = el("span", "algebraic-cost");
      const amount = el("span", "algebraic-btc");
      const fill = el("i", "algebraic-fill");
      const track = append(el("span", "algebraic-track"), fill);
      track.setAttribute("aria-hidden", "true");
      control.append(el("span", "algebraic-bits", Number(bits.toFixed(1)) + " bits"), tagNode, cost, amount, track);
      return { bits, control, cost, amount, fill };
    });
    container.replaceChildren(...container.algebraicCards.map(({ control }) => control));
  }
  const denominator = risk.thresholds.find((row) => row.min_btc === 0)?.[mode + "_btc"] ?? samples.at(-1)[mode + "_btc"];
  for (const card of container.algebraicCards) {
    const cost = costUsd(card.bits, efficiency);
    const selection = { unit: "usd", value: cost };
    const bounds = economicRiskBounds(risk, samples, selection, price);
    const proportion = denominator ? 100 * bounds.lower[mode + "_btc"] / denominator : 0;
    card.control.dataset.costUsd = String(cost);
    card.control.onclick = () => commit(selection);
    card.cost.textContent = riskCostLabel(cost) + "/key";
    card.cost.title = format(cost, usd) + " per key";
    card.amount.textContent = economicRiskBtcLabel(bounds, mode);
    card.amount.title = economicRiskRange(bounds, mode, "btc", hundredths) + " BTC";
    card.fill.style.width = Math.max(0, Math.min(100, proportion)) + "%";
    card.fill.className = "algebraic-fill" + (cost < 50 * price ? " algebraic-fill-cliff" : "");
  }
  return container.algebraicCards;
}

function renderEconomicRiskChart() {
  const risk = state.exposure?.economic_risk;
  const visual = byId("economic-risk-visual");
  const samples = risk ? economicRiskSamples(risk) : [];
  visual.hidden = !samples.length;
  if (!samples.length) return;
  const container = byId("economic-risk-chart");
  const width = container.clientWidth;
  if (width < 140) return;
  const points = risk.script_curve?.rows?.length ? samples.filter((row) => row.cutoff >= riskSatsPerBtc) : samples;
  const { activeBtcUsd: price } = economicRiskPrice();
  const mode = state.economicRiskMode;
  const readout = byId("economic-risk-readout");
  if (readout.economicRiskMode !== mode) {
    const allCell = byId("economic-risk-all"), singleCell = byId("economic-risk-single");
    readout.append(mode === "all" ? allCell : singleCell, byId("economic-risk-addresses"), mode === "all" ? singleCell : allCell);
    readout.economicRiskMode = mode;
  }
  const mobile = width < 500;
  const height = mobile ? 300 : 320;
  const left = 36, right = width - 24, top = 30, bottom = height - 52;
  const lowCost = points.at(-1).cutoff / riskSatsPerBtc * price;
  const highCost = points[0].cutoff / riskSatsPerBtc * price;
  const highLog = Math.log10(highCost), logSpan = highLog - Math.log10(lowCost);
  const x = (cost) => left + (right - left) * Math.max(0, Math.min(1, (highLog - Math.log10(cost)) / logSpan));
  const y = (btc) => bottom - (bottom - top) * btc / 8_000_000;
  const positions = points.map((point) => x(point.cutoff / riskSatsPerBtc * price));
  const last = points.length - 1;
  const nearestX = (position) => positions.reduce((best, point, index) =>
    Math.abs(point - position) < Math.abs(positions[best] - position) ? index : best, 0);
  const selectionFor = (index) => ({ unit: "btc", value: points[index].cutoff / riskSatsPerBtc });
  const costFor = (selection) => selection.unit === "usd" ? selection.value : selection.value * price;
  const cliff = economicRiskCliff(risk, samples);
  const cliffSummary = byId("economic-risk-cliff-summary");
  cliffSummary.hidden = !cliff || !mobile;
  const singleCliff = mode === "single_key" && Number.isFinite(cliff?.singleBtc);
  const cliffBtc = singleCliff ? cliff.singleBtc : cliff?.btc;
  const cliffAddresses = singleCliff ? cliff.singleAddresses : cliff?.addresses;
  const cliffText = cliff ? "+" + format(cliffBtc, compactBtc) + " BTC"
    + (Number.isFinite(cliffAddresses) ? " · " + format(cliffAddresses) + " addresses" : "")
    + (mode === "single_key" && !singleCliff ? " (all exposed)" : "") : "";
  const cliffCost = format(50 * price, usd);
  if (cliff) cliffSummary.textContent = "50 BTC Satoshi cliff (" + cliffCost + ") · " + cliffText + " in the [50, 50.1) BTC band";
  const note = byId("economic-risk-note");
  note.hidden = !cliff;
  if (cliff) note.textContent = "The [50, 50.1) BTC band adds " + cliffText.slice(1) + ". "
    + (Number.isFinite(cliff.singleAddresses) ? "Early P2PK concentration: " + format(cliff.singleAddresses)
      + " single-key addresses hold " + format(cliff.singleBtc) + " BTC. " : "")
    + (Number.isFinite(cliff.exact50) && Number.isFinite(cliff.near50) ? format(cliff.exact50)
      + " addresses hold exactly 50 BTC; " + format(cliff.near50) + " hold 50 to 50.0001 BTC inclusive. " : "")
    + "Script type and balance do not identify owners. The broader P2PK census uses 49.9–50.1 BTC inclusive.";

  // Reuse the SVG slider on price, coverage and width changes to preserve keyboard focus.
  if (!container.economicRiskChart) {
    const root = svg("svg", { role: "group", "aria-label": "Exposed BTC by cost per key", "aria-describedby": "economic-risk-caption" });
    const plot = svg("g");
    const crosshair = svg("line", { class: "economic-risk-crosshair" });
    const thumb = svg("circle", { class: "economic-risk-thumb", r: 7 });
    const target = svg("rect", { class: "economic-risk-target", tabindex: 0, role: "slider",
      "aria-label": "Cost to break one key", "aria-valuemin": 1 });
    root.append(plot, crosshair, thumb, target);
    container.economicRiskChart = { root, plot, crosshair, thumb, target, activePointerId: null, preview: null };
    container.replaceChildren(root);
  }
  const chart = container.economicRiskChart;
  const { root, plot, crosshair, thumb, target } = chart;
  root.setAttribute("viewBox", `0 0 ${width} ${height}`);
  root.setAttribute("height", height);
  root.setAttribute("class", mode === "single_key" ? "economic-risk-single-mode" : "");
  plot.replaceChildren(svg("rect", { x: left, y: top, width: right - left, height: bottom - top, fill: "#ffffff" }),
    svg("text", { x: left, y: 16, class: "economic-risk-axis-title" }, "BTC above cutoff"));
  for (let value = 0; value <= 8_000_000; value += 2_000_000) {
    plot.append(svg("line", { class: value === 0 ? "baseline" : "gridline", x1: left, x2: right, y1: y(value), y2: y(value) }),
      svg("text", { x: left - 7, y: y(value) + 4, "text-anchor": "end" }, value ? value / 1_000_000 + "M" : "0"));
  }
  const axisCosts = [highCost, ...[1e9, 1e8, 1e7, 1e6, 1e5].filter((cost) => cost < highCost && cost > lowCost), lowCost];
  // 12px monospace text: reserve the right-aligned final label before adding ticks.
  const labelWidth = (cost) => riskCostLabel(cost).length * 7.5;
  const finalLabelLeft = right - labelWidth(lowCost);
  let previousX = -Infinity, previousLabelRight = -Infinity;
  for (const cost of axisCosts) {
    const axisX = x(cost);
    const width = labelWidth(cost);
    const labelLeft = cost === highCost ? axisX : axisX - width / 2;
    const labelRight = cost === highCost ? axisX + width : axisX + width / 2;
    if (cost !== lowCost && (axisX - previousX < (mobile ? 75 : 60)
      || labelLeft - previousLabelRight < 8 || finalLabelLeft - labelRight < 8)) continue;
    plot.append(svg("line", { x1: axisX, x2: axisX, y1: bottom, y2: bottom + 4, class: "baseline" }),
      svg("text", { x: axisX, y: bottom + 24, "text-anchor": cost === lowCost ? "end" : cost === highCost ? "start" : "middle" }, riskCostLabel(cost)));
    previousX = axisX;
    previousLabelRight = labelRight;
  }
  plot.append(svg("text", { x: (left + right) / 2, y: height - 8, "text-anchor": "middle", class: "economic-risk-axis-title" }, "Cost to break one key"));
  const hatch = svg("pattern", { id: "economic-risk-hatch", width: 7, height: 7, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" });
  hatch.append(svg("rect", { width: 7, height: 7, fill: "#fdf1d9" }),
    svg("line", { x1: 0, x2: 0, y1: 0, y2: 7, stroke: "#d97706", "stroke-opacity": .55, "stroke-width": 2 }));
  plot.append(append(svg("defs"), hatch));
  const stepped = (key) => points.map((point, i) => i ? `H${positions[i]} V${y(point[key])}` : `M${positions[i]},${y(point[key])}`).join(" ");
  const single = stepped("single_key_btc"), all = stepped("all_btc");
  const reverseSingle = points.slice(0, -1).map((_, i) => {
    const j = last - i - 1;
    return `V${y(points[j].single_key_btc)} H${positions[j]}`;
  }).join(" ");
  plot.append(svg("path", { d: single + ` L${right},${bottom} L${left},${bottom} Z`, fill: "#e7e7e3" }),
    svg("path", { class: "economic-risk-band", d: all + ` L${right},${y(points[last].single_key_btc)} ` + reverseSingle + " Z", fill: "url(#economic-risk-hatch)" }),
    svg("path", { class: "economic-risk-all-line", d: all }),
    svg("path", { class: "economic-risk-key-line", d: single }),
    svg("text", { class: "economic-risk-direct-label", x: right - 5, y: y(points[last].all_btc) - 7, "text-anchor": "end" }, "All exposed"),
    svg("text", { class: "economic-risk-direct-label", x: right - 5, y: y(points[last].single_key_btc) + 15, "text-anchor": "end" }, "Single-key"));
  const presetX = x(25_000_000);
  plot.append(svg("line", { x1: presetX, x2: presetX, y1: bottom - 12, y2: bottom, stroke: "#161616", "stroke-width": 2 }),
    svg("text", { x: presetX, y: bottom - 17, "text-anchor": "middle", class: "economic-risk-direct-label" }, "$25M"));
  if (cliff) {
    const cliffX = x(50 * price);
    plot.append(svg("line", { x1: cliffX, x2: cliffX, y1: top, y2: bottom, class: "economic-risk-cliff-marker" }));
    if (!mobile) {
      const labelX = Math.max(left + 4, cliffX - 14);
      plot.append(svg("line", { x1: labelX, x2: cliffX, y1: top + 9, y2: top + 9, class: "economic-risk-cliff-marker" }),
        svg("text", { x: labelX - 4, y: top + 5, "text-anchor": "end", class: "economic-risk-cliff-label" }, "50 BTC Satoshi cliff"),
        svg("text", { x: labelX - 4, y: top + 20, "text-anchor": "end", class: "economic-risk-cliff-label" }, cliffText),
        svg("text", { x: labelX - 4, y: top + 35, "text-anchor": "end", class: "economic-risk-cliff-label" }, cliffCost),
        svg("text", { x: labelX - 4, y: top + 50, "text-anchor": "end", class: "economic-risk-cliff-label" }, "[50, 50.1) BTC band"));
    }
  }
  for (const [name, value] of Object.entries({ x: left, y: top, width: right - left, height: bottom - top + 44,
    "aria-valuemax": points.length })) target.setAttribute(name, value);
  crosshair.setAttribute("y1", top);
  crosshair.setAttribute("y2", bottom);
  thumb.setAttribute("cy", bottom);
  const controls = Array.from(byId("economic-risk-controls").querySelectorAll("button"));
  const controlSelection = (control) => control.dataset.costUsd ? { unit: "usd", value: Number(control.dataset.costUsd) }
    : { unit: "btc", value: Number(control.dataset.minBtc) };
  const sameSelection = (a, b) => a.unit === b.unit && a.value === b.value;
  const pin = byId("economic-risk-pin");
  let shown = state.economicRiskSelection;
  function show(selection, announce = true) {
    shown = selection;
    const cost = costFor(selection);
    const bounds = economicRiskBounds(risk, samples, selection, price);
    const costText = selection.unit === "btc" ? format(selection.value, decimal) + " BTC (" + riskCostLabel(cost) + ")" : riskCostLabel(cost);
    const amount = (coverage) => economicRiskBtcLabel(bounds, coverage);
    const count = (coverage) => economicRiskRange(bounds, coverage, "addresses", whole) + " addresses";
    for (const [coverage, name, id] of [["all", "All exposed", "economic-risk-all"], ["single_key", "Single-key", "economic-risk-single"]]) {
      const cell = byId(id);
      cell.className = coverage === mode ? "economic-risk-hero" : "economic-risk-secondary";
      cell.textContent = coverage === mode ? amount(coverage) : name + ": " + amount(coverage) + " across " + count(coverage);
      cell.title = economicRiskRange(bounds, coverage, "btc", hundredths) + " BTC";
    }
    byId("economic-risk-cost").textContent = costText + " per key";
    byId("economic-risk-cost").title = format(cost, usd) + " per key";
    byId("economic-risk-addresses").textContent = count(mode) + (mode === "all" ? " · All exposed (upper-bound spending model)" : " · Single-key only");
    renderEconomicRiskBits(cost);
    byId("economic-risk-caption").textContent = bounds.aboveLargest != null
      ? "Above the largest exposed address (~" + format(bounds.aboveLargest) + " BTC); 0 addresses clear this cost"
      : cost > highCost && economicRiskExact(bounds, mode)
        ? "Above the plotted cost range · " + count(mode) + " clear this cost"
      : bounds.belowFloor ? "Below the 1 BTC data floor · measured cohort is a lower bound"
      : economicRiskExact(bounds, mode) ? "Measured balance cutoffs · confirmed totals held between samples"
        : "Measured balance cutoffs · range between neighboring samples";
    const position = x(cost);
    crosshair.setAttribute("x1", position);
    crosshair.setAttribute("x2", position);
    thumb.setAttribute("cx", position);
    if (announce) {
      target.setAttribute("aria-valuenow", nearestX(position) + 1);
      target.setAttribute("aria-valuetext", costText + " per key, " + amount(mode) + ", " + count(mode));
    }
    renderEconomicRiskComposition(risk, bounds, selection, cost, price, mode);
    renderEconomicRiskCompute(cost);
  }
  function commit(selection, pinned = true) {
    state.economicRiskSelection = selection;
    state.economicRiskPinned = pinned;
    pin.textContent = pinned ? "Unpin" : "Pin";
    pin.setAttribute("aria-pressed", String(pinned));
    for (const control of controls) control.setAttribute("aria-pressed", String(sameSelection(controlSelection(control), selection)));
    for (const { control } of rungCards) control.setAttribute("aria-pressed", String(sameSelection(controlSelection(control), selection)));
    show(selection);
  }
  const nearestEvent = (event) => {
    const bounds = target.getBoundingClientRect();
    return selectionFor(nearestX(left + (event.clientX - bounds.left) * (right - left) / bounds.width));
  };
  for (const control of controls) control.onclick = () => commit(controlSelection(control));
  pin.onclick = () => commit(shown, !state.economicRiskPinned);
  target.onpointermove = (event) => {
    if (chart.activePointerId != null && event.pointerId !== chart.activePointerId) return;
    const selection = nearestEvent(event);
    if (chart.activePointerId != null) chart.preview = selection;
    if (!sameSelection(selection, shown)) show(selection, false);
  };
  target.onpointerdown = (event) => {
    if (chart.activePointerId != null) return;
    chart.activePointerId = event.pointerId;
    target.setPointerCapture?.(event.pointerId);
    chart.preview = nearestEvent(event);
    show(chart.preview, false);
  };
  target.onpointerup = (event) => {
    if (event.pointerId !== chart.activePointerId) return;
    chart.activePointerId = null;
    chart.preview = null;
    commit(nearestEvent(event));
  };
  target.onpointercancel = (event) => {
    if (event.pointerId !== chart.activePointerId) return;
    chart.activePointerId = null;
    chart.preview = null;
    show(state.economicRiskSelection);
  };
  target.onpointerleave = () => { if (chart.activePointerId == null) show(state.economicRiskSelection); };
  target.onblur = () => { if (chart.activePointerId == null) show(state.economicRiskSelection); };
  target.onkeydown = (event) => {
    const cutoff = economicRiskCutoff(state.economicRiskSelection, price);
    const atOrBelow = points.findIndex((point) => point.cutoff <= cutoff);
    const leftIndex = atOrBelow < 0 ? last : atOrBelow - 1;
    const rightIndex = atOrBelow < 0 ? last : atOrBelow + Number(points[atOrBelow].cutoff === cutoff);
    const next = { ArrowLeft: leftIndex, ArrowDown: leftIndex, ArrowRight: rightIndex, ArrowUp: rightIndex, Home: 0, End: last }[event.key];
    if (next == null && !["Escape", "Enter", " "].includes(event.key)) return;
    event.preventDefault();
    if (event.key === "Escape") show(state.economicRiskSelection);
    else if (event.key === "Enter" || event.key === " ") commit(state.economicRiskSelection, !state.economicRiskPinned);
    else if (atOrBelow < 0 && ["ArrowRight", "ArrowUp"].includes(event.key)) show(state.economicRiskSelection);
    else commit(selectionFor(Math.max(0, Math.min(last, next))));
  };
  const rungCards = renderEconomicRiskAlgebraic(risk, samples, price, mode, commit);
  commit(state.economicRiskSelection, state.economicRiskPinned);
  if (chart.activePointerId != null && chart.preview) show(chart.preview, false);
}

function renderHeatmap() {
  const historyMode = state.heatmapMode === "history";
  const container = byId("heatmap-table");
  container.hidden = historyMode;
  byId("history-panel-body").hidden = !historyMode;
  if (historyMode) {
    renderHistory();
    return;
  }
  const exposure = state.exposure;
  if (!exposure) return;
  const wealth = state.heatmapMode === "wealth";
  const columns = wealth ? ["Balance (BTC)", "Exposed %", "Unexposed %", "Exposed BTC", "Exposed / funded", "Share of exposed"]
    : ["Output type", "Key visibility", "Exposed BTC", "Share of supply", "Exposed (>=1 BTC)"];
  const entries = wealth ? exposure.wealth_heatmap : exposure.script_heatmap;
  const rows = (entries ?? []).map((entry) => {
    if (wealth) {
      return append(el("tr"), el("td", "tier-label", entry.tier_btc ?? missing), exposureRiskCell(entry.exposed_addr_pct),
        el("td", "num", percent(entry.secure_addr_pct)),
        el("td", "num", format(entry.exposed_btc, hundredths)),
        el("td", "num", format(entry.exposed_addresses) + " / " + format(entry.network_addresses_est)),
        shareCell(entry.share_of_exposed_btc_pct));
    }
    const structural = /structural/i.test(entry.mechanism) || /^(P2PK|P2TR|P2MS)$/i.test(entry.script_type);
    const mechanism = structural ? "When funded" : ["UNKNOWN", "P2SH", "P2WSH"].includes(entry.script_type)
      ? "Depends on the spending script" : "After a previous spend";
    const precise = number(entry.supply_pct) > 0 && number(entry.supply_pct) < .01;
    return append(el("tr"), el("td", "", scriptLabel(entry.script_type)),
      el("td", "", mechanism),
      el("td", "num", format(entry.exposed_btc, hundredths)),
      shareCell(entry.supply_pct, precise ? decimal : hundredths),
      el("td", "num", format(entry.ge1_addresses)));
  });
  container.replaceChildren(rows.length
    ? dataTable("heatmap-table", wealth ? "Balance tier exposure" : "Script type exposure", columns, rows)
    : el("p", "empty", "No exposure records"));
}

function renderHistorySummary(summary) {
  const ytd = number(summary.ytd_delta_exposed_pp);
  const signedPp = Number.isFinite(ytd) ? (ytd > 0 ? "+" : "") + hundredths.format(ytd) + " percentage points" : missing;
  const date = timestamp(summary.ytd_baseline_date);
  const change = deltaBtc(summary) + " BTC (" + signedPp + " of supply).";
  byId("history-summary").textContent = Number.isFinite(date)
    ? "Since " + historyDate.format(date) + ", exposed balances changed by " + change
    : "Exposed balances changed by " + change;
  byId("copy-citation").disabled = false;
}

function snapshotCitation(exposure) {
  const summary = exposure.global_summary;
  return "Crypto Canary exposure snapshot, block " + format(exposure.snapshot_block) + ", "
    + exposure.snapshot_utc.slice(0, 10) + ". Public keys were visible for " + format(summary.exposed_btc, hundredths)
    + " BTC, or " + percent(summary.exposed_pct) + " of circulating BTC. Address reuse accounted for "
    + percent(summary.exposed_reuse_pct) + " of supply and output type for " + percent(summary.exposed_structural_pct)
    + ". https://jconorgrogan.github.io/crypto-canary/#supply-history-title";
}

const copyTimers = new WeakMap();
async function copyText(control, value, fallback) {
  const original = control.dataset.copyLabel ?? control.textContent;
  control.dataset.copyLabel = original;
  try {
    await navigator.clipboard.writeText(value);
    control.textContent = "Copied";
    control.dataset.copied = "true";
    clearTimeout(copyTimers.get(control));
    copyTimers.set(control, setTimeout(() => {
      control.textContent = original;
      delete control.dataset.copied;
    }, 1800));
  } catch {
    try { window.prompt?.(fallback, value); } catch { /* Clipboard and prompt may both be unavailable. */ }
  }
}

byId("copy-citation").addEventListener("click", (event) => {
  trackMetric("citation_copy");
  copyText(event.currentTarget, snapshotCitation(state.exposure), "Copy this snapshot citation");
});

byId("tipjar-open").addEventListener("click", () => {
  trackMetric("tipjar_open");
  byId("tipjar-dialog").showModal();
});
for (const control of document.querySelectorAll("[data-copy-address]")) {
  control.addEventListener("click", () => {
    trackMetric("tipjar_copy");
    copyText(control, byId(control.dataset.copyAddress).textContent, "Copy this public receiving address");
  });
}

const historyDate = new Intl.DateTimeFormat("en-US", { timeZone: "UTC", month: "short", day: "numeric", year: "numeric" });
const historyMonth = new Intl.DateTimeFormat("en-US", { timeZone: "UTC", month: "short", year: "2-digit" });

function renderHistory() {
  if (!state.exposure || state.heatmapMode !== "history") return;
  const container = byId("supply-history");
  const chartWidth = container.clientWidth;
  if (!chartWidth) return;
  const readout = byId("history-readout");
  const legend = byId("history-legend");
  const zoom = state.historyMode === "zoom";
  const series = state.historyMode === "mechanisms"
    ? [["reuse", "Visible after reuse"], ["structural", "Visible when funded"]]
    : [["secure", "No exposure recorded"], ["exposed", "Visible on-chain"]];
  const checkpoints = (state.exposure.history ?? [])
    .map((entry) => ({ ...entry, date: Date.parse(entry.date_est) }))
    .filter((entry) => Number.isFinite(entry.date)
      && (!zoom || entry.date >= Date.UTC(2025, 0, 1) && entry.date < Date.UTC(2027, 0, 1)))
    .sort((a, b) => number(a.block_height) - number(b.block_height));
  byId("checkpoint-count").textContent = format(checkpoints.length) + " checkpoints";
  legend.replaceChildren();
  readout.hidden = !checkpoints.length;
  if (!checkpoints.length) {
    container.replaceChildren(el("p", "empty", "No snapshots in this date range"));
    return;
  }
  const first = checkpoints[0];
  const last = checkpoints.at(-1);
  const width = chartWidth - 20;
  const security = state.historyMode === "security";
  const drivers = state.exposure.post_peak_drivers ?? snapshotDrivers;
  const peak = security && checkpoints.find((entry) => entry.block_height === drivers.peak_block);
  const compact = width < 510;
  const left = 43;
  const endLabelSpace = state.historyMode === "mechanisms" ? 132 : 172;
  const right = compact ? width - 16 : width - endLabelSpace;
  const top = 27;
  const bottom = 210;
  const x = (entry) => left + (right - left) * (entry.date - first.date) / (last.date - first.date || 1);
  const y = (pct) => bottom - (bottom - top) * pct / 100;

  const chart = svg("svg", {
    viewBox: "0 0 " + width + " 240",
    role: "group",
    "aria-label": "Bitcoin supply exposure by checkpoint. Use arrow keys to inspect checkpoints. Click or press Enter to pin or unpin."
  });
  if (peak) {
    chart.append(svg("rect", { class: "reversal-band", x: x(peak), y: top, width: right - x(peak), height: bottom - top }));
    const halvingX = x({ date: Date.parse(drivers.halving_date) });
    const marker = svg("line", { class: "halving-marker", x1: halvingX, x2: halvingX, y1: top, y2: bottom });
    marker.append(svg("title", {}, "Apr 2024 halving · Block #" + format(drivers.halving_block)));
    chart.append(marker, svg("text", { class: "halving-label", x: halvingX, y: top - 8, "text-anchor": "end" }, "Apr 2024 halving"));
  }
  for (const value of [0, 25, 50, 75, 100]) {
    chart.append(svg("line", { class: value === 0 ? "baseline" : "gridline", x1: left, x2: right, y1: y(value), y2: y(value) }),
      svg("text", { x: left - 6, y: y(value) + 3, "text-anchor": "end" }, value + "%"));
  }

  const startYear = new Date(first.date).getUTCFullYear();
  const endYear = new Date(last.date).getUTCFullYear();
  const axisDates = [first.date];
  if (zoom) {
    for (let year = startYear; year <= endYear; year++) {
      for (const month of [0, 6]) {
        const date = Date.UTC(year, month, 1);
        if (date > first.date && date < last.date) axisDates.push(date);
      }
    }
  } else {
    for (let year = startYear + 4; year < endYear; year += 4) axisDates.push(Date.UTC(year, 0, 1));
  }
  if (first !== last) axisDates.push(last.date);
  let previousX = -Infinity;
  for (const date of axisDates) {
    const axisX = x({ date });
    const finalTick = date === last.date;
    if (!finalTick && (axisX - previousX < 38 || right - axisX < 38)) continue;
    const tick = zoom ? historyMonth.format(date) : new Date(date).getUTCFullYear();
    chart.append(svg("line", { class: "baseline", x1: axisX, x2: axisX, y1: bottom, y2: bottom + 4 }),
      svg("text", { x: axisX, y: bottom + 19, "text-anchor": "middle" }, tick));
    previousX = axisX;
  }

  const endpoints = [];
  for (const [key, name] of series) {
    const runs = [];
    let points = [];
    for (const entry of checkpoints) {
      const value = number(entry[key + "_pct"]);
      if (Number.isFinite(value)) {
        points.push([x(entry), y(value)]);
      } else if (points.length) {
        runs.push(points);
        points = [];
      }
    }
    if (points.length) runs.push(points);
    const split = key === "secure" && peak;
    const primaryRuns = split ? runs.map((run) => run.filter(([position]) => position <= x(peak))).filter((run) => run.length) : runs;
    const linePath = (run) => "M" + run.join(" L");
    if (key === "secure") {
      const gradient = svg("linearGradient", { id: "secure-wash", x1: "0%", x2: "0%", y1: "0%", y2: "100%" });
      gradient.append(svg("stop", { offset: "0%", "stop-color": "#0D6E57", "stop-opacity": 0.10 }),
        svg("stop", { offset: "100%", "stop-color": "#0D6E57", "stop-opacity": 0 }));
      chart.append(append(svg("defs"), gradient));
      const area = primaryRuns.map((run) => linePath(run) + " L" + run.at(-1)[0] + "," + bottom + " L" + run[0][0] + "," + bottom + " Z");
      chart.append(svg("path", { d: area.join(" "), fill: "url(#secure-wash)" }));
    }
    chart.append(svg("path", { class: "history-line " + key, d: primaryRuns.map(linePath).join(" ") }));
    if (split) {
      const reversal = runs.map((run) => run.filter(([position]) => position >= x(peak))).filter((run) => run.length);
      chart.append(svg("path", { class: "history-line reversal", d: reversal.map(linePath).join(" ") }));
    }
    const value = number(last[key + "_pct"]);
    if (Number.isFinite(value)) endpoints.push({ key, name, value, endY: y(value), labelY: y(value) });
    legend.append(exposureKey(key, name, Number.isFinite(value) ? value.toFixed(1) + "%" : missing));
  }
  endpoints.sort((a, b) => a.endY - b.endY);
  if (endpoints.length === 2 && endpoints[1].endY - endpoints[0].endY < 16) {
    const midpoint = Math.max(top + 8, Math.min(bottom - 8, (endpoints[0].endY + endpoints[1].endY) / 2));
    endpoints[0].labelY = midpoint - 8;
    endpoints[1].labelY = midpoint + 8;
  }
  for (const { key, name, value, endY, labelY } of endpoints) {
    const reversed = peak && key === "secure";
    const color = reversed ? "reversal" : key;
    chart.append(svg("circle", { class: "endpoint " + color, cx: right, cy: endY, r: 3.2 }));
    if (compact) continue;
    const change = reversed ? "(" + (value - peak.secure_pct).toFixed(2) + " pp)" : "";
    const text = svg("text", { class: "end-label " + color, x: right + 7, y: labelY + (change ? -1 : 4) }, value.toFixed(1) + "% " + name);
    if (change) text.append(svg("tspan", { x: right + 7, dy: 13 }, change));
    chart.append(text);
  }
  if (peak) {
    const px = x(peak);
    const py = y(peak.secure_pct);
    const boxWidth = 136;
    const boxX = Math.max(4, px - boxWidth + 8);
    chart.append(svg("line", { class: "peak-leader", x1: px, x2: px, y1: py - 17, y2: py }),
      svg("rect", { class: "peak-badge", x: boxX, y: py - 36, width: boxWidth, height: 20, rx: 2 }),
      svg("text", { class: "peak-label", x: boxX + boxWidth / 2, y: py - 22, "text-anchor": "middle" },
        "Peak " + peak.secure_pct.toFixed(1) + "% (" + monthYear.format(peak.date) + ")"),
      svg("circle", { class: "peak-dot", cx: px, cy: py, r: 3.5 }));
  }

  const crosshair = svg("line", { class: "history-crosshair", y1: top, y2: bottom });
  const dots = series.map(([key]) => svg("circle", { class: "history-point " + key, r: 3 }));
  const target = svg("rect", { class: "history-target", x: left, y: top, width: right - left, height: bottom - top,
    tabindex: 0, role: "slider", "aria-label": "Select a snapshot", "aria-valuemin": 1, "aria-valuemax": checkpoints.length });
  target.append(svg("title", {}, "Use the arrow keys to select a snapshot. Press Enter to keep it selected."));
  chart.append(crosshair, ...dots, target);
  const fields = ["Checkpoint", ...series.map(([, name]) => name), "Exposed BTC", "Exposed addresses"];
  const cells = fields.map(() => el("dd", "mono"));
  series.forEach(([key], i) => cells[i + 1].classList.add(key));
  readout.replaceChildren(...fields.map((name, i) => append(el("div"), el("dt", "", name), cells[i])));
  const pin = button("Pin", togglePin, "checkpoint-pin");
  const checkpointText = el("span");
  cells[0].append(checkpointText, pin);
  let selected;
  function show(index) {
    selected = index;
    const entry = checkpoints[index];
    const date = entry.date_est + (entry.date_basis === "halving_interpolated" ? " est." : "");
    const checkpoint = "Block #" + format(entry.block_height) + " · " + date;
    const pinned = state.pinnedBlock === entry.block_height;
    pin.textContent = pinned ? "Unpin" : "Pin";
    pin.setAttribute("aria-label", (pinned ? "Unpin " : "Pin ") + checkpoint);
    pin.setAttribute("aria-pressed", String(pinned));
    const data = [checkpoint,
      ...series.map(([key]) => percent(entry[key + "_pct"])),
      format(entry.exposed_btc, hundredths), format(entry.exposed_addresses)];
    checkpointText.textContent = checkpoint;
    cells.slice(1).forEach((cell, i) => { cell.textContent = data[i + 1]; });
    target.setAttribute("aria-valuenow", index + 1);
    target.setAttribute("aria-valuetext", fields.map((name, i) => name + " " + data[i]).join(", "));
    const position = x(entry);
    crosshair.setAttribute("visibility", index === checkpoints.length - 1 && state.pinnedBlock == null ? "hidden" : "visible");
    crosshair.setAttribute("x1", position);
    crosshair.setAttribute("x2", position);
    dots.forEach((dot, i) => {
      const value = number(entry[series[i][0] + "_pct"]);
      dot.setAttribute("visibility", Number.isFinite(value) && entry !== last ? "visible" : "hidden");
      dot.setAttribute("cx", position);
      if (Number.isFinite(value)) dot.setAttribute("cy", y(value));
    });
  }
  function track(event) {
    const bounds = target.getBoundingClientRect();
    const position = left + (event.clientX - bounds.left) / bounds.width * (right - left);
    const closest = checkpoints.reduce((best, entry, i) => Math.abs(x(entry) - position) < Math.abs(x(checkpoints[best]) - position) ? i : best, 0);
    show(closest);
  }
  target.addEventListener("pointermove", (event) => {
    if (state.pinnedBlock == null) track(event);
  });
  function togglePin() {
    state.pinnedBlock = state.pinnedBlock == null ? checkpoints[selected].block_height : null;
    show(selected);
  }
  target.addEventListener("click", (event) => {
    if (state.pinnedBlock == null) track(event);
    togglePin();
  });
  target.addEventListener("pointerleave", () => {
    if (state.pinnedBlock == null && document.activeElement !== target) show(checkpoints.length - 1);
  });
  target.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      togglePin();
      return;
    }
    if (event.key === "Escape") {
      state.pinnedBlock = null;
      show(checkpoints.length - 1);
      return;
    }
    const next = { ArrowLeft: selected - 1, ArrowDown: selected - 1, ArrowRight: selected + 1,
      ArrowUp: selected + 1, Home: 0, End: checkpoints.length - 1 }[event.key];
    if (next == null) return;
    event.preventDefault();
    const index = Math.max(0, Math.min(checkpoints.length - 1, next));
    if (state.pinnedBlock != null) state.pinnedBlock = checkpoints[index].block_height;
    show(index);
  });
  container.replaceChildren(chart);
  const pinned = checkpoints.findIndex((entry) => entry.block_height === state.pinnedBlock);
  if (pinned < 0) state.pinnedBlock = null;
  show(pinned < 0 ? checkpoints.length - 1 : pinned);
}

async function loadExposure() {
  const exposure = await api("/api/exposure");
  renderExposureMethodology(exposure);
  if (!exposure.global_summary) throw new Error("Missing exposure summary");
  state.exposure = exposure;
  renderDrivers(exposure.post_peak_drivers ?? snapshotDrivers);
  const summary = exposure.global_summary;
  renderSupply(exposure);
  renderEconomicRisk();
  renderHeatmap();
  renderHistorySummary(summary);
  renderSecurityMetric(summary);
  if (state.migration) {
    renderMigrationKpis();
    renderMigrationBreakdown();
  }
}

const migrationStarts = {
  since_rumor: "2026-12-04T00:00:00Z",
  since_headline: "2026-12-05T14:00:00Z",
  all_tracked: null
};
const migrationSources = [
  ["from_reused_btc", "Reused addresses (bc1q / 1... / 3...)", "#d97706", "Reused"],
  ["from_p2tr_btc", "Taproot (P2TR · bc1p)", "#b91c1c", "Taproot P2TR"],
  ["from_p2pk_btc", "Early public key (P2PK)", "#161616", "Early P2PK"]
];
const migrationDestinations = [
  ["to_p2tr_btc", "Into Taproot P2TR", "#b91c1c"],
  ["to_reuse_btc", "Address reuse", "#d97706"]
];
const migrationSigned = new Intl.NumberFormat("en-US", { maximumFractionDigits: 2, signDisplay: "always" });
const migrationShortBtc = new Intl.NumberFormat("en-US", { maximumFractionDigits: 2 });
const migrationPct = new Intl.NumberFormat("en-US", { maximumFractionDigits: 5 });
const migrationHourMs = 3600000;
let migrationRequest = null;
let migrationRefreshTimer = null;
let migrationRefreshRevision = null;
let migrationLastAttempt = -Infinity;

function migrationWindowStart(window = state.migrationWindow) {
  if (window === "last_24h") {
    const last = state.migration?.hourly?.at(-1);
    return last ? timestamp(last.hour_utc) - 23 * migrationHourMs : null;
  }
  return migrationStarts[window] ? timestamp(migrationStarts[window]) : null;
}

function migrationRows(window = state.migrationWindow) {
  const start = migrationWindowStart(window);
  return (state.migration?.hourly ?? []).filter((row) => start === null || timestamp(row.hour_utc) >= start);
}

function migrationSummary(window = state.migrationWindow) {
  const supplied = state.migration?.summary?.[window];
  if (supplied || window !== "last_24h") return supplied ?? {};
  const rows = migrationRows(window);
  const result = { hours: rows.length, blocks: 0, tx_count_ge1btc: 0 };
  for (const key of ["blocks", "tx_count_ge1btc"]) {
    result[key] = rows.reduce((sum, row) => sum + row[key], 0);
  }
  for (const key of ["converted_btc", "newly_exposed_btc", "net_btc",
    ...migrationSources.map(([key]) => key), ...migrationDestinations.map(([key]) => key)]) {
    const sats = rows.reduce((sum, row) => sum + BigInt(row[key.replace("_btc", "_sats")]), 0n);
    result[key] = Number(sats) / 1e8;
  }
  result.converted_btc_per_hour = result.hours ? result.converted_btc / result.hours : 0;
  result.net_btc_per_hour = result.hours ? result.net_btc / result.hours : 0;
  result.pct_of_exposed = result.net_btc / (state.migration?.baseline_exposed_btc || 7222124.85) * 100;
  return result;
}

function enabledMigrationSources() {
  return migrationSources.filter(([key]) => state.migrationEnabledSources.includes(key));
}

function allMigrationSourcesEnabled() {
  return enabledMigrationSources().length === migrationSources.length;
}

function migrationSourceLabel() {
  return enabledMigrationSources().map(([, , , label]) => label).join(" + ");
}

function migrationSelectedAmount(summary) {
  return enabledMigrationSources().reduce((sum, [key]) => sum + Math.round((summary[key] ?? 0) * 1e8), 0) / 1e8;
}

function renderMigrationFilter() {
  renderMigrationKpis();
  renderMigrationBreakdown();
  renderMigrationChart();
  updateMigrationStatus();
}

function resetMigrationSources() {
  state.migrationEnabledSources = migrationSources.map(([key]) => key);
}

function toggleMigrationSource(key) {
  const enabled = state.migrationEnabledSources;
  if (!migrationSources.some(([source]) => source === key)) return;
  if (enabled.includes(key)) {
    if (enabled.length === 1) resetMigrationSources();
    else state.migrationEnabledSources = enabled.filter((source) => source !== key);
  } else {
    state.migrationEnabledSources = [...enabled, key];
  }
  renderMigrationFilter();
}

function setMigrationGrossMode() {
  state.migrationMode = "gross";
  for (const item of byId("migration-modes").querySelectorAll("button")) {
    item.setAttribute("aria-pressed", String(item.dataset.mode === "gross"));
  }
}

function soloMigrationSource(key) {
  if (state.migrationMode === "gross" && state.migrationEnabledSources.length === 1
      && state.migrationEnabledSources.includes(key)) resetMigrationSources();
  else state.migrationEnabledSources = [key];
  setMigrationGrossMode();
  renderMigrationFilter();
}

const migrationCohorts = {
  from_reused_btc: { types: ["P2WPKH", "P2PKH", "P2SH", "P2WSH", "P2MS"], fallback: 5290442, label: "exposed reused" },
  from_p2tr_btc: { types: ["P2TR"], fallback: 216905.87, label: "Taproot" },
  from_p2pk_btc: { types: ["P2PK"], fallback: 1714776.98, label: "P2PK" }
};

function migrationCohortBaseline(key) {
  const cohort = migrationCohorts[key];
  const amounts = cohort.types.map((type) => state.exposure?.script_heatmap?.find((row) => row.script_type === type)?.exposed_btc);
  return amounts.every((amount) => Number.isFinite(amount) && amount >= 0)
    ? amounts.reduce((sum, amount) => sum + amount, 0) : cohort.fallback;
}

function migrationSupplyLabel(value) {
  return value >= 1e6 ? format(value / 1e6, migrationShortBtc) + "M" : format(value / 1e3) + "k";
}

function migrationProgress(amount, baseline) {
  const pct = baseline > 0 ? amount / baseline * 100 : 0;
  return percent(pct, Math.abs(pct) >= .01 ? hundredths : migrationPct);
}

function migrationCohortMeta(key, summary) {
  const baseline = migrationCohortBaseline(key);
  const amount = summary[key] ?? 0;
  let label = migrationProgress(amount, baseline) + " of " + migrationSupplyLabel(baseline) + " " + migrationCohorts[key].label;
  if (key === "from_p2tr_btc") {
    const incoming = summary.to_p2tr_btc ?? 0;
    label += " · net " + migrationBtc(amount - incoming, true) + " vs " + migrationShort(incoming) + " entering Taproot";
  } else if (key === "from_p2pk_btc") {
    label += " (~" + format(amount / 50) + " x 50-BTC blocks; ~1.10M Satoshi immobile)";
  }
  return label;
}

function migrationBtc(value, signed = false) {
  return format(value, signed ? migrationSigned : hundredths) + " BTC";
}

function migrationExact(value) {
  return format(value, decimal) + " BTC";
}

function migrationShort(value) {
  return format(value, migrationShortBtc) + " BTC";
}

function validMigration(data) {
  const height = (value) => Number.isSafeInteger(value) && value >= 0;
  const time = (value) => typeof value === "string" && Number.isFinite(timestamp(value));
  const summaryKeys = ["hours", "blocks", "tx_count_ge1btc", "converted_btc", "newly_exposed_btc", "net_btc",
    ...migrationSources.map(([key]) => key), ...migrationDestinations.map(([key]) => key),
    "converted_btc_per_hour", "net_btc_per_hour", "pct_of_exposed"];
  return data?.schema_version === 1 && time(data.generated_utc) && validBtcPrice(data.baseline_exposed_btc)
    && height(data.blocks_scanned) && (data.blocks_scanned
      ? height(data.start_height) && height(data.last_height) && time(data.last_utc)
      : data.last_height === null)
    && Array.isArray(data.hourly) && data.hourly.length <= 720
    && data.hourly.every((row, index) => row && time(row.hour_utc)
      && (!index || data.hourly[index - 1].hour_utc < row.hour_utc)
      && height(row.first_height) && height(row.last_height)
      && ["converted_sats", "newly_exposed_sats", "from_reused_sats", "from_p2tr_sats", "from_p2pk_sats",
        "to_p2tr_sats", "to_reuse_sats", "blocks", "tx_count_ge1btc"]
        .every((key) => height(row[key]))
      && row.net_sats === row.converted_sats - row.newly_exposed_sats
      && row.converted_sats === row.from_reused_sats + row.from_p2tr_sats + row.from_p2pk_sats)
    && Array.isArray(data.milestones) && data.milestones.length <= 2
    && data.milestones.every((item) => item && time(item.time_utc) && ["rumor_start", "headline_25m"].includes(item.id))
    && Array.isArray(data.top_migrations) && data.top_migrations.length <= 25
    && data.top_migrations.every((entry) => entry && /^[0-9a-f]{64}$/.test(entry.txid)
      && time(entry.block_time_utc) && height(entry.block_height) && validBtcPrice(entry.amount_btc)
      && typeof entry.dest_address === "string" && ["P2WPKH", "P2WSH", "P2PKH", "P2SH"].includes(entry.dest_script_type)
      && ["Reused", "Taproot P2TR", "Early P2PK"].includes(entry.source_type)
      && [null, true, false].includes(entry.dest_verified_fresh))
    && Object.keys(migrationStarts).concat("pre_rumor_baseline").every((key) =>
      summaryKeys.every((field) => Number.isFinite(data.summary?.[key]?.[field])));
}

function newerMigration(a, b, authoritative = false) {
  if (!b) return true;
  const heightDifference = (a.last_height ?? -1) - (b.last_height ?? -1);
  const newerTime = timestamp(a.generated_utc) > timestamp(b.generated_utc);
  if (authoritative && migrationRevision(a) === migrationRefreshRevision && migrationRevision(a) !== migrationRevision(b)) return true;
  return heightDifference > 0 || (heightDifference === 0 && (newerTime
    || (authoritative && a.generated_utc === b.generated_utc && a.last_hash !== b.last_hash)));
}

function migrationRevision(data) {
  return JSON.stringify([data?.last_height ?? null, data?.last_hash ?? null]);
}

function loadMigration() {
  if (migrationRequest) return migrationRequest;
  migrationLastAttempt = Date.now();
  const sources = [staticMode ? api("/api/migration") : fetchTimedJson("/api/migration", 10000)];
  if (staticMode) sources.push(fetchTimedJson(RENDER_LIVE_ORIGIN + "/api/migration"));
  let found = false;
  migrationRequest = Promise.allSettled(sources.map((source, index) => source.then((data) => {
    if (!validMigration(data)) return;
    found = true;
    if (newerMigration(data, state.migration, !staticMode || index === 1)) {
      const changed = !state.migration || migrationRevision(data) !== migrationRevision(state.migration);
      state.migration = data;
      if (changed) renderMigration();
    }
  }))).then(() => {
    if (!found) byId("migration-status").textContent = state.migration
      ? "Refresh unavailable. Showing the last loaded tracker."
      : "Migration tracker unavailable. Try reopening this tab.";
    else if (state.migration) updateMigrationStatus();
  }).finally(() => { migrationRequest = null; });
  return migrationRequest;
}

function refreshMigrationForHeight(height, hash) {
  if (!Number.isSafeInteger(height) && !(height === null && hash === null)) return;
  const revision = migrationRevision({last_height: height, last_hash: hash});
  if (height === state.migration?.last_height && (!hash || hash === state.migration?.last_hash)) return;
  migrationRefreshRevision = revision;
  if (migrationRefreshTimer !== null) return;
  const delay = Math.max(250, 5000 - (Date.now() - migrationLastAttempt));
  migrationRefreshTimer = setTimeout(() => {
    migrationRefreshTimer = null;
    Promise.resolve(migrationRequest).then(() => {
      if (migrationRefreshRevision !== migrationRevision(state.migration)) loadMigration();
    });
  }, delay);
}

function renderMigrationKpis() {
  const summary = migrationSummary();
  const baseline = migrationSummary("pre_rumor_baseline");
  const available = !!summary.hours;
  const grossMode = state.migrationMode === "gross";
  const filtered = grossMode && !allMigrationSourcesEnabled();
  const value = filtered ? migrationSelectedAmount(summary) : grossMode ? summary.converted_btc : summary.net_btc;
  const primary = byId("migration-primary");
  const activeBtcUsd = validBtcPrice(state.liveBtcUsd) ? state.liveBtcUsd
    : validBtcPrice(state.heartbeat?.btc_usd_live) ? state.heartbeat.btc_usd_live
      : state.exposure?.economic_risk?.btc_usd_reference ?? 49342.39;
  const priceLabel = validBtcPrice(state.liveBtcUsd) ? "live price"
    : validBtcPrice(state.heartbeat?.btc_usd_live) ? "last hourly price" : "snapshot price";
  const exposed = state.migration?.baseline_exposed_btc;
  byId("migration-primary-label").textContent = grossMode
    ? "Gross Converted" + (filtered ? " (" + migrationSourceLabel() + ")" : "") : "Net Converted";
  primary.textContent = available ? migrationBtc(value, true) : missing;
  primary.title = available ? migrationExact(value) : "";
  primary.dataset.tone = !available ? "neutral" : value < 0 ? "negative" : "positive";
  const cohortBaseline = filtered ? enabledMigrationSources().reduce((sum, [key]) => sum + migrationCohortBaseline(key), 0) : exposed;
  const cohortLabel = filtered ? migrationSupplyLabel(cohortBaseline) + " "
    + enabledMigrationSources().map(([key]) => migrationCohorts[key].label).join(" + ") + " supply" : "7.22M exposed supply";
  const usdValue = value * activeBtcUsd;
  byId("migration-primary-sub").textContent = available
    ? migrationProgress(value, cohortBaseline) + " of " + cohortLabel + " · "
      + format(usdValue, Math.abs(usdValue) >= 1e9 ? riskMoney : wholeDollars) + " (" + priceLabel + ")"
      + (filtered ? "" : " · " + migrationProgress(value, 5210000) + " of 5.21M migratable")
    : "No observed block hours in this window.";
  byId("migration-gross").textContent = available ? migrationBtc(summary.converted_btc) : missing;
  byId("migration-gross-sub").textContent = available ? format(summary.tx_count_ge1btc) + " moves ≥ 1 BTC" : "";
  byId("migration-exposed").textContent = available ? migrationBtc(summary.newly_exposed_btc) : missing;
  byId("migration-exposed-sub").textContent = available
    ? migrationShort(summary.to_p2tr_btc) + " Taproot · " + migrationShort(summary.to_reuse_btc) + " reuse" : "";
  byId("migration-pace").textContent = available && baseline.converted_btc_per_hour > 0
    ? ratio(summary.converted_btc_per_hour / baseline.converted_btc_per_hour) : missing;
  byId("migration-pace-sub").textContent = available
    ? format(summary.converted_btc_per_hour, hundredths) + " BTC/hr vs "
      + (baseline.hours ? format(baseline.converted_btc_per_hour, hundredths) + " BTC/hr" : "baseline unavailable") : "";
}

function migrationSplit(container, definitions, summary, total, interactive = false) {
  const parts = definitions.map(([key, name, color]) => ({ key, name, color, amount: summary[key] ?? 0 }))
    .sort((a, b) => b.amount - a.amount);
  const split = el("div", "migration-split");
  split.setAttribute("aria-hidden", "true");
  const rows = parts.map(({ key, name, color, amount }) => {
    const share = total > 0 ? amount / total * 100 : 0;
    const segment = el("i");
    segment.style.backgroundColor = color;
    segment.style.width = share + "%";
    if (share > 0) split.append(segment);
    const fill = el("i");
    fill.style.backgroundColor = color;
    fill.style.width = share + "%";
    const amountNode = el("strong", "mono", migrationShort(amount) + " · " + percent(share));
    amountNode.title = migrationExact(amount);
    const row = interactive
      ? button("", () => soloMigrationSource(key), "migration-breakdown-row migration-source-btn")
      : el("div", "migration-breakdown-row");
    if (interactive) {
      row.dataset.source = key;
      row.setAttribute("aria-pressed", String(state.migrationEnabledSources.includes(key)));
      row.dataset.solo = String(state.migrationMode === "gross" && state.migrationEnabledSources.length === 1
        && state.migrationEnabledSources.includes(key));
      row.style.setProperty("--source-color", color);
    }
    append(row, append(el("span", "migration-breakdown-label"), el("span", "", name), amountNode),
      append(el("span", "migration-track"), fill));
    if (interactive) row.append(el("span", "subline mono migration-cohort-meta", migrationCohortMeta(key, summary)));
    return row;
  });
  const focused = interactive && container.contains?.(document.activeElement);
  const focusedKey = document.activeElement?.dataset?.source;
  container.replaceChildren(split, ...rows);
  if (focused) rows.find((row) => row.dataset.source === focusedKey)?.focus({ preventScroll: true });
}

function renderMigrationBreakdown() {
  const summary = migrationSummary();
  migrationSplit(byId("migration-sources"), migrationSources, summary, summary.converted_btc, true);
  migrationSplit(byId("migration-destinations"), migrationDestinations, summary, summary.newly_exposed_btc);
  const periods = [
    ["Dec 3 baseline", migrationSummary("pre_rumor_baseline")],
    ["Since Dec 4 rumor", migrationSummary("since_rumor")],
    ["Since Dec 5 $25M headline", migrationSummary("since_headline")]
  ];
  const last24h = migrationSummary("last_24h");
  if (last24h.hours) periods.push(["Last 24h", last24h]);
  const minimum = Math.min(0, ...periods.map(([, row]) => row.net_btc_per_hour ?? 0));
  const maximum = Math.max(0, ...periods.flatMap(([, row]) => [row.converted_btc_per_hour ?? 0, row.net_btc_per_hour ?? 0]));
  const range = maximum - minimum || 1;
  const origin = -minimum / range * 100;
  const rows = periods.map(([name, row]) => {
    const rate = (label, value, color, signed) => {
      const fill = el("i");
      const width = Math.abs(value ?? 0) / range * 100;
      fill.style.backgroundColor = color;
      fill.style.width = width + "%";
      fill.style.left = (value < 0 ? origin - width : origin) + "%";
      const track = append(el("div", "migration-track migration-rate-track"), fill);
      track.style.setProperty("--rate-zero", origin + "%");
      return append(el("div", "migration-rate"),
        append(el("div", "migration-breakdown-label"), el("span", "", label),
          el("strong", "mono", row.hours ? format(value, signed ? migrationSigned : hundredths) + " BTC/hr" : "No blocks")),
        track);
    };
    return append(el("div", "migration-period"), append(el("div", "migration-period-heading"),
      el("h3", "", name), el("span", "subline mono", format(row.hours ?? 0) + " observed hours")),
      rate("Gross converted", row.converted_btc_per_hour, "#15803d", false),
      rate("Net converted", row.net_btc_per_hour, row.net_btc_per_hour < 0 ? "#b91c1c" : "#161616", true));
  });
  byId("migration-comparison").replaceChildren(...rows);
  const headlineSelected = state.migrationWindow === "since_headline";
  const last24hSelected = state.migrationWindow === "last_24h";
  const baseline = periods[0][1], post = last24hSelected ? last24h : periods[headlineSelected ? 2 : 1][1];
  byId("migration-takeaway").textContent = baseline.hours && post.hours
    ? (last24hSelected ? "Over the last 24h, " : headlineSelected ? "Since the headline hour (14:00 UTC), " : "Since the rumor, ") + "gross conversion pace is "
      + (baseline.converted_btc_per_hour > 0 ? ratio(post.converted_btc_per_hour / baseline.converted_btc_per_hour) + " the Dec 3 baseline"
        : format(post.converted_btc_per_hour, hundredths) + " BTC/hr compared with a zero-conversion baseline")
      + ", with net flows of " + format(post.net_btc_per_hour, migrationSigned) + " BTC/hr; this does not establish causation."
    : "More observed hours are needed to compare pre-rumor and post-rumor pace.";
}

function renderMigrationTop() {
  const start = migrationWindowStart();
  const rows = (state.migration?.top_migrations ?? []).filter((entry) =>
    (start === null || timestamp(entry.block_time_utc) >= start) && entry.dest_verified_fresh !== false
    && /^[0-9a-f]{64}$/.test(entry.txid));
  const columns = ["Time / Block", "Amount", "From", "To", "Transaction", "Share"];
  const body = rows.map((entry) => {
    const url = "https://mempool.space/tx/" + entry.txid;
    const link = el("a", "explorer-link mono", entry.txid.slice(0, 10) + "…");
    link.href = url;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    const share = button("Copy", (event) => copyText(event.currentTarget,
      migrationExact(entry.amount_btc) + " converted in this transaction (Block #" + format(entry.block_height)
      + "). Largest destination: " + entry.dest_script_type
      + " (" + (entry.dest_verified_fresh === true ? "Verified fresh" : "freshness unverified") + "). " + url, "Copy this migration summary"), "button migration-copy");
    const destination = append(el("td"), el("strong", "", entry.dest_script_type),
      el("span", "subline", entry.dest_address.slice(0, 12) + "…"),
      entry.dest_verified_fresh === true ? badge("Verified fresh", "clear") : badge("Freshness unverified", "watch"));
    destination.title = entry.dest_address;
    const amountCell = el("td", "num", migrationShort(entry.amount_btc));
    amountCell.title = migrationExact(entry.amount_btc);
    const cells = [
      append(el("td"), el("time", "", dateLabel(entry.block_time_utc)), el("span", "subline mono", "#" + format(entry.block_height))),
      amountCell, el("td", "", entry.source_type),
      destination, append(el("td"), link), append(el("td"), share)
    ];
    cells.forEach((cell, i) => { cell.dataset.label = columns[i]; });
    return append(el("tr"), ...cells);
  });
  byId("migration-top").replaceChildren(body.length ? dataTable("migration-table", "Largest tracked conversions", columns, body)
    : el("p", "empty", "No entries from the published top 25 in this window."));
}

function migrationReadout(point) {
  const summary = migrationSummary();
  let fields = point ? [
    ["Hour UTC", dateLabel(point.row.hour_utc)],
    ["Block range", "#" + format(point.row.first_height) + "–#" + format(point.row.last_height)],
    ["Cumulative net", migrationBtc(point.net, true)],
    ["Cumulative gross", migrationBtc(point.gross)],
    ["Hourly converted", migrationBtc(point.row.converted_sats / 1e8)],
    ["Hourly newly exposed", migrationBtc(point.row.newly_exposed_sats / 1e8)]
  ] : [
    ["Window coverage", format(summary.blocks ?? 0) + " blocks · " + format(summary.hours ?? 0) + " observed hours"],
    ["Total net", migrationBtc(summary.net_btc ?? 0, true)],
    ["Total gross", migrationBtc(summary.converted_btc ?? 0)],
    ["Total newly exposed", migrationBtc(summary.newly_exposed_btc ?? 0)]
  ];
  if (state.migrationMode !== "net" && !allMigrationSourcesEnabled()) {
    const label = migrationSourceLabel();
    fields = point ? [
      ...fields.slice(0, 2),
      [label + " cumulative", migrationExact(point.selectedGross)],
      [label + " hourly", migrationExact(point.selectedHourly)],
      ["All-source gross", migrationExact(point.gross)]
    ] : [
      fields[0], [label + " cumulative", migrationExact(migrationSelectedAmount(summary))],
      ["All-source gross", migrationExact(summary.converted_btc ?? 0)]
    ];
    if (point && state.migrationMode === "hourly" && state.migrationEnabledSources.length === 1
        && state.migrationEnabledSources.includes("from_p2tr_btc")) {
      fields.push(["Entering Taproot", migrationExact(point.hourlyExposed)],
        ["Net Taproot outflow", migrationExact(point.hourlyNet)]);
    }
  }
  byId("migration-scrubber-readout").replaceChildren(...fields.map(([name, value]) =>
    append(el("div"), el("span", "subline", name), el("strong", "mono", value))));
}

function renderMigrationChart() {
  const container = byId("migration-chart");
  if (byId("migration").hidden || !state.migration) return;
  const rows = migrationRows();
  const mode = state.migrationMode;
  const sources = enabledMigrationSources();
  const all = allMigrationSourcesEnabled();
  const taprootOnly = mode === "hourly" && sources.length === 1 && sources[0][0] === "from_p2tr_btc";
  const legend = mode === "net" ? [["Positive net", "#15803d"], ["Negative net", "#b91c1c"], ["Cumulative net", "#161616"]]
    : mode === "hourly" && all ? [["Converted", "#15803d"], ["Newly exposed", "#d97706"], ["Hourly net", "#161616"]]
      : taprootOnly ? [["Entering Taproot", "#d97706"], ["Net Taproot outflow", "#161616"]] : [];
  const legendNodes = legend.map(([name, color]) => {
    const swatch = el("i");
    swatch.style.backgroundColor = color;
    return append(el("span"), swatch, el("span", "", name));
  });
  if (mode === "net") {
    legendNodes.push(button("Filter by key type", () => {
      setMigrationGrossMode();
      renderMigrationFilter();
    }, "migration-legend-action"));
  } else {
    const summary = migrationSummary();
    for (const [key, , color, label] of migrationSources) {
      const chip = button("", () => toggleMigrationSource(key), "migration-legend-toggle");
      chip.dataset.source = key;
      chip.setAttribute("aria-pressed", String(state.migrationEnabledSources.includes(key)));
      const swatch = el("i");
      swatch.style.setProperty("--source-color", color);
      chip.append(swatch, el("span", "", label + " · " + migrationShort(summary[key] ?? 0)));
      legendNodes.push(chip);
    }
    legendNodes.push(all ? el("span", "muted", "Click to hide/show") : button("Show all 3", () => {
      resetMigrationSources();
      renderMigrationFilter();
    }, "migration-legend-reset"));
  }
  const legendContainer = byId("migration-legend");
  const focusedSource = document.activeElement?.dataset?.source;
  const focusedLegend = document.activeElement && legendContainer.contains?.(document.activeElement);
  legendContainer.replaceChildren(...legendNodes);
  if (focusedLegend) (legendNodes.find((node) => node.dataset.source === focusedSource && focusedSource)
    ?? legendNodes.find((node) => node.tagName === "BUTTON"))?.focus({ preventScroll: true });
  if (!rows.length) {
    state.migrationSelectedHour = null;
    container.migrationTarget = null;
    container.replaceChildren(el("p", "empty", "No scanned block hours in this window yet."));
    migrationReadout(null);
    return;
  }

  let netSats = 0, grossSats = 0;
  const sourceSats = sources.map(() => 0);
  const series = rows.map((row) => {
    netSats += row.net_sats;
    grossSats += row.converted_sats;
    let stack = 0;
    const selectedLayers = sources.map(([key], i) => {
      sourceSats[i] += row[key.replace("_btc", "_sats")];
      stack += sourceSats[i];
      return stack / 1e8;
    });
    const selectedHourlySats = sources.reduce((sum, [key]) => sum + row[key.replace("_btc", "_sats")], 0);
    const hourlyExposedSats = all ? row.newly_exposed_sats : taprootOnly ? row.to_p2tr_sats : 0;
    return { row, time: timestamp(row.hour_utc), net: netSats / 1e8, gross: grossSats / 1e8,
      selectedLayers, selectedGross: stack / 1e8, selectedHourly: selectedHourlySats / 1e8,
      hourlyExposed: hourlyExposedSats / 1e8, hourlyNet: (selectedHourlySats - hourlyExposedSats) / 1e8 };
  });
  const hourly = mode === "hourly";
  const width = Math.max(240, container.clientWidth || 720);
  const height = width < 500 ? 220 : 310;
  const left = width < 500 ? 50 : 75, right = width - 12;
  const top = 46, bottom = height - 31;
  const start = migrationWindowStart();
  const retainedFrom = timestamp(state.migration.first_retained_utc ?? state.migration.hourly[0].hour_utc);
  const from = start === null ? series[0].time : Math.max(start, retainedFrom);
  const to = series.at(-1).time + migrationHourMs;
  const x = (time) => left + (time - from) / (to - from) * (right - left);
  const values = series.flatMap((point) => hourly ? [point.selectedHourly, -point.hourlyExposed]
    : [mode === "gross" ? point.selectedGross : point.net]);
  const low = Math.min(0, ...values), high = Math.max(0, ...values);
  const span = high - low || 1;
  const min = low < 0 ? low - span * .06 : 0;
  const max = high > 0 ? high + span * .06 : low === 0 ? 1 : span * .06;
  const y = (value) => bottom - (value - min) / (max - min) * (bottom - top);
  const zero = y(0);
  const plot = svg("svg", { viewBox: "0 0 " + width + " " + height, height, role: "group",
    "aria-label": "Bitcoin migration flows in BTC by UTC hour" });
  plot.append(svg("text", { x: 2, y: 13, class: "migration-axis-title" }, "BTC"));
  for (const tick of [...new Set([min < 0 ? low : 0, 0, high])].sort((a, b) => a - b)) {
    if (tick !== 0 && Math.abs(y(tick) - zero) < 14) continue;
    plot.append(svg("line", { x1: left, x2: right, y1: y(tick), y2: y(tick), class: "migration-gridline" }),
      svg("text", { x: left - 5, y: y(tick) + 3, "text-anchor": "end" },
        format(tick, new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 2 }))));
  }
  const pointX = (point) => x(point.time + (hourly ? migrationHourMs / 2 : migrationHourMs));
  if (hourly) {
    const barWidth = Math.max(.15, (x(from + migrationHourMs) - left) * .72);
    for (const point of series) {
      const cx = pointX(point);
      if (all) {
        plot.append(svg("rect", { x: cx - barWidth/2, y: y(point.selectedHourly), width: barWidth, height: zero - y(point.selectedHourly), fill: "#15803d" }));
      } else {
        let stack = 0;
        for (const [key, , color] of sources) {
          const amount = point.row[key.replace("_btc", "_sats")] / 1e8;
          plot.append(svg("rect", { x: cx - barWidth/2, y: y(stack + amount), width: barWidth,
            height: y(stack) - y(stack + amount), fill: color, "data-source": key }));
          stack += amount;
        }
      }
      if (all || taprootOnly) {
        plot.append(svg("rect", { x: cx - barWidth/2, y: zero, width: barWidth,
          height: y(-point.hourlyExposed) - zero, fill: "#d97706", ...(taprootOnly ? { "data-source": "to_p2tr_btc" } : {}) }),
          svg("circle", { cx, cy: y(point.hourlyNet), r: Math.min(2.5, Math.max(1, barWidth/2)), fill: "#161616" }));
      }
    }
  } else {
    // Insert flat segments across unseen hours rather than implying measured flows there.
    const pathFor = (value) => {
      let d = "M" + left + " " + zero;
      let previous = 0;
      for (const point of series) {
        d += " L" + x(point.time) + " " + y(previous) + " L" + pointX(point) + " " + y(value(point));
        previous = value(point);
      }
      return d;
    };
    const areaFor = (value) => pathFor(value) + " L" + right + " " + zero + " Z";
    if (mode === "gross") {
      for (let i = sources.length - 1; i >= 0; i--) {
        plot.append(svg("path", { d: areaFor((point) => point.selectedLayers[i]), fill: sources[i][2],
          stroke: sources[i][2], "stroke-width": .8, class: "migration-gross-layer", "data-source": sources[i][0] }));
      }
    } else {
      const defs = svg("defs");
      for (const [name, color, startY, endY] of [
        ["positive", "#15803d", top, zero], ["negative", "#b91c1c", zero, bottom]
      ]) {
        defs.append(append(svg("clipPath", { id: "migration-clip-" + name }),
          svg("rect", { x: left, y: startY, width: right - left, height: endY - startY })));
        plot.append(svg("path", { d: areaFor((point) => point.net), fill: color, "fill-opacity": .17,
          "clip-path": "url(#migration-clip-" + name + ")" }));
      }
      plot.append(defs, svg("path", { d: pathFor((point) => point.net), fill: "none", stroke: "#161616",
        "stroke-width": 2, "stroke-linejoin": "round", class: "migration-net-line" }));
    }
  }
  plot.append(svg("line", { x1: left, x2: right, y1: zero, y2: zero, class: "migration-zero" }));
  const milestones = state.migration.milestones.filter((item) => timestamp(item.time_utc) >= from && timestamp(item.time_utc) <= timestamp(state.migration.last_utc));
  milestones.forEach((item, i) => {
    const markerX = x(timestamp(item.time_utc));
    const name = item.id === "rumor_start" ? "Dec 4 · Rumor" : "Dec 5 14:57 UTC · Headline";
    const labelWidth = name.length * 6.6;
    const labelX = Math.max(left, Math.min(right - labelWidth, markerX + 4));
    const group = svg("g", { class: "migration-milestone", "data-milestone": item.id });
    group.append(svg("line", { x1: markerX, x2: markerX, y1: top - 2, y2: bottom, class: "migration-milestone-line" }),
      svg("text", { x: labelX, y: 25 + i * 13 }, name));
    plot.append(group);
  });
  const ticks = width < 500 ? 2 : Math.max(2, Math.floor((right - left) / 145));
  for (let i = 0; i <= ticks; i++) {
    const time = from + (to - from) * i / ticks;
    const subday = to - from < 24 * migrationHourMs;
    const label = width < 500 && subday ? format(time, pulseTime)
      : format(time, pulseDay) + " " + format(time, pulseTime);
    plot.append(svg("text", { x: x(time), y: bottom + 20, "text-anchor": i === 0 ? "start" : i === ticks ? "end" : "middle" }, label));
  }
  const crosshair = svg("line", { y1: top, y2: bottom, class: "migration-crosshair", visibility: "hidden" });
  const dot = svg("circle", { r: 4, fill: "#ffffff", stroke: "#161616", "stroke-width": 1.8, visibility: "hidden" });
  const target = svg("rect", { x: left, y: top, width: right - left, height: bottom - top, fill: "transparent",
    tabindex: 0, role: "slider", "aria-label": "Inspect migration hour", "aria-valuemin": 1, "aria-valuemax": series.length });
  function selectedIndex() {
    return series.findIndex((point) => point.row.hour_utc === state.migrationSelectedHour);
  }
  let shownIndex;
  function show(index) {
    if (index === shownIndex) return;
    shownIndex = index;
    const point = series[index];
    migrationReadout(point);
    crosshair.setAttribute("visibility", point ? "visible" : "hidden");
    dot.setAttribute("visibility", point ? "visible" : "hidden");
    if (!point) return;
    const px = pointX(point);
    const py = y(hourly ? point.hourlyNet : mode === "gross" ? point.selectedGross : point.net);
    crosshair.setAttribute("x1", px);
    crosshair.setAttribute("x2", px);
    dot.setAttribute("cx", px);
    dot.setAttribute("cy", py);
  }
  function commit(index) {
    state.migrationSelectedHour = series[index]?.row.hour_utc ?? null;
    const point = series[index];
    target.setAttribute("aria-valuenow", point ? index + 1 : series.length);
    target.setAttribute("aria-valuetext", point ? dateLabel(point.row.hour_utc) + (!all && mode !== "net"
      ? ", " + migrationSourceLabel() + " cumulative " + migrationExact(point.selectedGross)
        + ", " + migrationSourceLabel() + " hourly " + migrationExact(point.selectedHourly)
        + ", All-source gross " + migrationExact(point.gross)
        + (taprootOnly ? ", entering Taproot " + migrationExact(point.hourlyExposed) + ", net Taproot outflow " + migrationExact(point.hourlyNet) : "")
      : hourly ? ", hourly converted " + migrationBtc(point.row.converted_sats / 1e8) + ", newly exposed " + migrationBtc(point.row.newly_exposed_sats / 1e8) + ", net " + migrationBtc(point.row.net_sats / 1e8, true)
      : ", net " + migrationBtc(point.net, true)) : !all && mode !== "net"
        ? "Window summary, " + migrationSourceLabel() + " cumulative " + migrationExact(migrationSelectedAmount(migrationSummary()))
          + ", All-source gross " + migrationExact(migrationSummary().converted_btc ?? 0) : "Window summary");
    show(index);
  }
  function pointerIndex(event) {
    const bounds = target.getBoundingClientRect();
    if (!(bounds.width > 0)) return series.length - 1;
    const px = left + Math.max(0, Math.min(1, (event.clientX - bounds.left) / bounds.width)) * (right - left);
    return series.reduce((nearest, point, i) => Math.abs(pointX(point) - px) < Math.abs(pointX(series[nearest]) - px) ? i : nearest, 0);
  }
  target.onpointermove = (event) => show(pointerIndex(event));
  target.onpointerleave = () => show(selectedIndex());
  target.onclick = (event) => commit(pointerIndex(event));
  target.onkeydown = (event) => {
    const index = selectedIndex();
    const next = { ArrowLeft: Math.max(0, (index < 0 ? series.length : index) - 1),
      ArrowRight: Math.min(series.length - 1, index + 1), Home: 0, End: series.length - 1, Escape: -1 }[event.key];
    if (next == null) return;
    event.preventDefault();
    commit(next);
  };
  plot.append(crosshair, dot, target);
  const focused = container.migrationTarget && document.activeElement === container.migrationTarget;
  container.replaceChildren(plot);
  container.migrationTarget = target;
  commit(selectedIndex());
  if (focused) target.focus({ preventScroll: true });
}

function updateMigrationStatus() {
  const filtered = state.migrationMode !== "net" && !allMigrationSourcesEnabled();
  byId("migration-status").textContent = migrationRows().length
    ? (filtered ? "Chart: " + migrationSourceLabel() + " · comparison and secondary totals include all sources. " : "")
      + "Tracked flows only · coverage is limited to observed blocks, not all wallet activity."
    : "No scanned blocks in the selected window.";
}

function renderMigration() {
  if (!state.migration) return;
  const data = state.migration;
  byId("migration-coverage").textContent = data.blocks_scanned
    ? format(data.blocks_scanned) + " blocks · #" + format(data.start_height) + "–#" + format(data.last_height)
      + " · through " + dateLabel(data.last_utc)
      + (data.first_retained_utc && timestamp(data.first_retained_utc) > timestamp(data.start_utc) ? " · retained hours from " + dateLabel(data.first_retained_utc) : "")
    : "Awaiting first scanned block";
  updateMigrationStatus();
  renderMigrationKpis();
  renderMigrationBreakdown();
  renderMigrationTop();
  renderMigrationChart();
}

const pulseDay = new Intl.DateTimeFormat("en-US", { timeZone: "UTC", month: "short", day: "numeric" });
const pulseYear = new Intl.DateTimeFormat("en-US", { timeZone: "UTC", month: "short", day: "numeric", year: "numeric" });
const pulseTime = new Intl.DateTimeFormat("en-US", { timeZone: "UTC", hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
const pulseWhole = new Intl.NumberFormat("en-US", { maximumFractionDigits: 0, signDisplay: "exceptZero" });
const pulsePp = new Intl.NumberFormat("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2, signDisplay: "exceptZero" });
let pulseLoading = false;
let pulseError = "";
let heartbeatRequest = null;
const liveRefreshMs = 60000;
let liveRefreshTimer = null;
let liveFreshnessTimer = null;
let lastLiveRefresh = null;
let liveRefreshFailed = false;
let lastRenderedLiveCounts = null;

function renderLiveFreshness() {
  const freshness = byId("live-freshness");
  const generated = state.heartbeat.generated_utc;
  const time = timestamp(generated);
  const stale = !Number.isFinite(time) || Date.now() - time > 25 * 60000;
  freshness.classList.toggle("is-stale", stale);
  freshness.textContent = (stale ? "Stale" : "Live") + " · "
    + (Number.isFinite(time) ? activityAge(generated) : "awaiting update")
    + (liveRefreshFailed ? " · retrying" : "");
  freshness.title = Number.isFinite(time) ? "Scanner data generated " + dateLabel(generated) : "";
}

function scheduleLiveRefresh() {
  clearTimeout(liveRefreshTimer);
  clearInterval(liveFreshnessTimer);
  if (document.hidden) return;
  renderLiveFreshness();
  liveFreshnessTimer = setInterval(() => {
    const counts = [recentWakeups().length, liveActivations().length];
    if (lastRenderedLiveCounts && counts.some((count, i) => count !== lastRenderedLiveCounts[i])) {
      renderLiveActivity();
      renderEvents();
    } else renderLiveFreshness();
  }, 10000);
  const elapsed = lastLiveRefresh == null ? liveRefreshMs : Date.now() - lastLiveRefresh;
  if (elapsed >= liveRefreshMs) refreshLiveActivity();
  else liveRefreshTimer = setTimeout(refreshLiveActivity, liveRefreshMs - elapsed);
}
document.addEventListener("visibilitychange", scheduleLiveRefresh);

function activityAge(value) {
  const elapsed = Date.now() - timestamp(value);
  if (!Number.isFinite(elapsed) || elapsed < 0) return dateLabel(value);
  const minutes = Math.floor(elapsed / 60000);
  if (minutes < 1) return "Just now";
  if (minutes < 60) return minutes + "m ago";
  if (minutes < 1440) return Math.floor(minutes / 60) + "h ago";
  return Math.floor(minutes / 1440) + "d ago";
}

function liveActivations() {
  const now = Date.now();
  return (state.heartbeat.activated_moves ?? []).filter((move) => {
    const time = timestamp(move.observed_at_utc);
    return time >= now - 86400000 && time <= now && canShowRecord(move)
      && (move.chain !== "BTC" || (Boolean(move.txid) && move.block_height != null
        && !(move.tier === "6A" && (move.note ?? "").includes("Taproot script-path spend"))));
  });
}

function liveBlockWindow() {
  const archived = state.heartbeat.blocks ?? state.pulse?.hours?.blocks ?? [];
  const scannerTip = state.heartbeat.last_scanned_btc_height;
  const hasLiveWindow = state.heartbeat.source === "live_sweep" || state.heartbeat.source === "live_scan";
  const live = (staticMode || !hasLiveWindow) && state.liveBlocks
    && state.liveBlocks.at(-1).height >= (archived.at(-1)?.height ?? 0);
  const byHash = new Map(archived.filter((block) => block.hash).map((block) => [block.hash, block]));
  return {
    source: live ? "Live via " + state.liveBlockSource
      : hasLiveWindow ? "Public block scanner" : "Archived Bitcoin audit",
    blocks: (live ? state.liveBlocks : archived).map((block) => {
      const scanned = live ? byHash.get(block.hash) : block;
      return {
        ...block, activations: scanned?.activations ?? 0, wakeups: scanned?.wakeups ?? 0,
        checked: scannerTip != null && block.height <= scannerTip && !!scanned
      };
    })
  };
}

function liveMoveRow(move) {
  const links = eventExplorerLinks({ ...move, heartbeat_move: true });
  const row = el("li");
  const time = move.block_time_utc ?? move.observed_at_utc;
  const amount = move.chain === "ETH"
    ? (number(move.delta_eth) === 0 ? "Balance unchanged"
      : (number(move.delta_eth) < 0 ? "Balance rose " : "Balance fell ") + format(Math.abs(move.delta_eth), decimal) + " ETH")
    : pulseWithUnit(move.amount_btc, decimal, "BTC");
  const added = [links.block, links.tx, links.address].filter(Boolean);
  row.append(el("strong", "", move.label), el("span", "mono", "Tier " + move.tier));
  if (amount !== missing) row.append(el("span", "mono", amount));
  if (time) row.append(el("time", "live-detail", dateLabel(time)));
  if (added.length) row.append(append(el("span", "explorer-links"), ...added));
  if (move.tier === "ETH-2") row.append(el("span", "live-detail", "Active controller activity, not evidence of a key break."));
  else if (move.note) row.append(el("span", "live-detail", move.note));
  return row;
}

function isFlaggedWakeup(wakeup) {
  return wakeup.concern === "high" || wakeup.concern === "critical";
}

function recentWakeups() {
  const heartbeat = state.heartbeat;
  const cutoff = Math.max(Date.now(), timestamp(heartbeat.generated_utc)) - 86400000;
  return (heartbeat.recent_wakeups ?? []).filter((wake) => canShowRecord(wake)
    && (heartbeat.source === "audit_snapshot" || timestamp(wake.block_time_utc) >= cutoff)).slice()
    .sort((a, b) => b.block_height - a.block_height || timestamp(b.block_time_utc) - timestamp(a.block_time_utc));
}

function movementKey(move) {
  return move.txid ? [move.chain, move.txid, move.address].join(":") : move.id;
}

function unmatchedActivations(wakeups, includeControllers = false) {
  const seen = new Set(wakeups.map(movementKey));
  return liveActivations().filter((move) => {
    if ((move.chain === "BTC" && !move.txid) || (move.tier === "ETH-2" && !includeControllers)) return false;
    const key = movementKey(move);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

const wakeupCohorts = {
  "0A": "Burn address", "0B": "Burn address", "0C": "Possible burn",
  "1A": "Lost-key watch", "1B": "Lost-key watch", "1C": "Theft, service or access watch",
  "2A": "Satoshi-linked coin", "3A": "Published Patoshi list", "3B": "Published Patoshi list",
  "4A": "Dormant whale", "4C": "Seizure or sanctions watch", "4D": "Dormant wallet",
  "4P": "Physical bitcoin", "5A": "2009-2010 coin", "6A": "Taproot NUMS vault", "6B": "Puzzle reward"
};

function wakeupDescription(wake) {
  // Older scanner checkpoints put the witness evidence only in the long description.
  const text = wake.description;
  if (!text.includes(" watched input(s); largest addressed output is ")) return text;
  const script = wake.dest_script_type;
  if (wake.tier === "5A" && wake.output_count === 1 && ["P2WSH", "P2WPKH"].includes(script)) {
    return "Outside the Patoshi lists, this sweep to a single SegWit (" + script + ") address fits routine owner migration.";
  }
  if (["3A", "3B"].includes(wake.tier) && wake.nonce_lsb != null) {
    const band = wake.tags.includes("Non-Patoshi Nonce Byte") ? "outside" : "inside";
    return "Nonce byte " + wake.nonce_lsb + " falls " + band + " Lerner's Patoshi bands, and the largest output is " + script + ".";
  }
  const witness = text.match(/Observed script-path witness (\(\d+ witness items, control block (?:present|not identified)\))\./);
  if (witness) return "The vault used its expected Taproot script path " + witness[1] + ".";
  // Historical rows end with the scanner's reason, after its repeated concern label.
  return text.split(/ (?:Critical concern|High concern|Low concern|Review): /).at(-1).replace(/^./, (c) => c.toUpperCase());
}

const wakeupConcerns = { low: "Low concern", review: "Review", high: "High alert", critical: "Critical" };

function wakeupAnchorId(wakeup, index) {
  const prefix = String(wakeup.txid ?? "").toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 12);
  return "wakeup-" + (prefix || "item-" + index);
}

function anchoredWakeups(wakeups) {
  const counts = new Map();
  return wakeups.map((wakeup, index) => {
    const base = wakeupAnchorId(wakeup, index);
    const count = (counts.get(base) ?? 0) + 1;
    counts.set(base, count);
    return { wakeup, anchorId: base + (count > 1 ? "-" + count : "") };
  });
}

function wakeupShareText(wakeup, anchorId) {
  const location = window.location;
  const base = location?.origin && location.origin !== "null"
    ? location.origin + location.pathname : "https://jconorgrogan.github.io/crypto-canary/";
  const concern = wakeupConcerns[wakeup.concern] ?? "Review";
  const cohort = wakeupCohorts[wakeup.tier] ?? "Watched wallet";
  return (concern + " (Block #" + format(wakeup.block_height) + "): "
    + format(wakeup.amount_btc, hundredths) + " BTC from " + cohort + ". "
    + wakeupDescription(wakeup) + " UTC block time: " + wakeup.block_time_utc + ". " + wakeup.tx_url + " " + base + "#" + anchorId)
    .replaceAll(String.fromCharCode(0x2014), "-").replace(/\s+/g, " ").trim();
}

function renderWakeup(wakeup, anchorId) {
  const tone = isFlaggedWakeup(wakeup) ? "break" : wakeup.concern === "review" ? "watch" : "clear";
  const pill = badge(wakeupConcerns[wakeup.concern], tone);
  pill.classList.add("wakeup-badge");
  let cohort = wakeupCohorts[wakeup.tier] ?? "Watched wallet";
  if (["3A", "3B"].includes(wakeup.tier) && wakeup.origin_height != null) cohort += " · #" + format(wakeup.origin_height);
  const time = el("time", "", activityAge(wakeup.block_time_utc));
  time.dateTime = wakeup.block_time_utc;
  time.title = wakeup.block_time_utc;
  const links = [
    explorerLink("BTC", "tx", wakeup.tx_url, "tx " + String(wakeup.txid ?? "").slice(0, 8) + "…"),
    explorerLink("BTC", "block", wakeup.block_url, "#" + format(wakeup.block_height))
  ].filter(Boolean);
  const copy = el("button", "wakeup-copy", "Copy");
  copy.type = "button";
  copy.setAttribute("aria-live", "polite");
  copy.addEventListener("click", () => copyText(copy, wakeupShareText(wakeup, anchorId), "Copy this wakeup summary"));
  const head = append(el("div", "wakeup-head"), pill,
    el("strong", "mono", format(wakeup.amount_btc, hundredths) + " BTC"), el("span", "wakeup-cohort", cohort),
    append(el("span", "wakeup-links"), time, ...links, copy));
  const row = append(el("li", "wakeup-item"), head, el("p", "wakeup-desc", wakeupDescription(wakeup)));
  row.id = anchorId;
  row.classList.toggle("is-highlighted", window.location?.hash === "#" + anchorId);
  return row;
}

function renderWakeups(wakeups = recentWakeups()) {
  const filter = state.wakeupFilter;
  const filtered = anchoredWakeups(wakeups).filter(({ wakeup }) => filter === "all" ||
    (filter === "flagged" && isFlaggedWakeup(wakeup)) ||
    (filter === "early" && ["2A", "3A", "3B", "5A"].includes(wakeup.tier)) ||
    (filter === "proof" && ["0A", "0B", "0C", "6A", "6B"].includes(wakeup.tier)));
  for (const button of byId("wakeup-filters").querySelectorAll("button")) {
    button.setAttribute("aria-pressed", String(button.dataset.filter === filter));
  }
  const list = byId("live-wakeup-stream");
  list.replaceChildren(...(state.wakeupsExpanded ? filtered : filtered.slice(0, 5))
    .map(({ wakeup, anchorId }) => renderWakeup(wakeup, anchorId)));
  const status = byId("live-wakeup-status");
  status.hidden = filtered.length > 0;
  status.textContent = wakeups.length ? "No moves match this filter."
    : state.heartbeat.last_scanned_btc_height == null ? "Awaiting the first verified scan." : "No moves in this scan window.";
  const expand = byId("wakeup-expand");
  expand.hidden = filtered.length <= 5;
  expand.textContent = state.wakeupsExpanded ? "Show fewer" : "Show all " + format(filtered.length);
  expand.setAttribute("aria-expanded", String(state.wakeupsExpanded && filtered.length > 5));
}

let pendingWakeupHash = "";

function revealWakeupHash(hash) {
  const anchorId = hash.slice(1);
  const wakeups = recentWakeups();
  if (!anchoredWakeups(wakeups).some((entry) => entry.anchorId === anchorId)) return false;
  const list = byId("live-wakeup-stream");
  const findTarget = () => Array.from(list.children).find((row) => row.id === anchorId);
  if (!findTarget()) {
    state.wakeupFilter = "all";
    state.wakeupsExpanded = true;
    renderWakeups(wakeups);
  }
  const target = findTarget();
  if (!target) return false;
  for (const row of list.children) row.classList.toggle("is-highlighted", row === target);
  target.scrollIntoView?.({ behavior: "smooth", block: "center" });
  return true;
}

function renderLiveActivity() {
  const heartbeat = state.heartbeat;
  const wakeups = recentWakeups();
  const moves = unmatchedActivations(wakeups, true);
  lastRenderedLiveCounts = [wakeups.length, liveActivations().length];
  const flagged = wakeups.filter(isFlaggedWakeup).length;
  const scanned = heartbeat.last_scanned_btc_height != null;
  byId("live-activations-count").textContent = scanned || flagged ? format(flagged) : missing;
  byId("live-wakeups-count").textContent = scanned || wakeups.length ? format(wakeups.length) : missing;
  byId("live-watch-coverage").textContent = format(heartbeat.block_scan_watches ?? heartbeat.btc_watches)
    + " BTC · " + format(heartbeat.eth_watches) + " ETH";
  const block = liveBlockWindow().blocks.at(-1);
  if (block) {
    const latest = byId("live-latest-block");
    const link = explorerLink("BTC", "block", block.hash ?? block.height, "Block #" + format(block.height));
    if (link) {
      latest.href = link.href;
      latest.textContent = link.textContent;
    }
    latest.title = dateLabel(block.timestamp);
    const age = byId("live-block-detail");
    age.textContent = activityAge(block.timestamp);
    const cursor = heartbeat.last_scanned_btc_height;
    if (cursor == null) age.textContent += " · scan pending";
    else if (cursor < block.height) age.textContent += " · scanned to #" + format(cursor);
  }
  renderWakeups(wakeups);
  if (pendingWakeupHash && pendingWakeupHash === window.location?.hash && revealWakeupHash(pendingWakeupHash)) {
    pendingWakeupHash = "";
  }
  byId("live-moved-coins").hidden = !moves.length;
  byId("live-activated-moves").replaceChildren(...moves.map(liveMoveRow));
  renderLiveFreshness();
  renderConfidenceVerdict();
}

function applyLiveHeartbeat(payload, partial = false) {
  if (!validHeartbeat(payload, partial) || timestamp(payload.generated_utc) < timestamp(state.heartbeat.generated_utc)) return false;
  if (partial) {
    // The SSE frame contains only scanner summary fields, not the hourly sweep history.
    const fields = ["migration_last_height", "migration_last_hash", "generated_utc", "btc_tip_height", "last_scanned_btc_height", "block_scan_watches",
      "wakeups_24h", "flagged_wakeups_24h", "recent_wakeups", "blocks", "btc_usd_live", "activated_moves", "new_activations_24h"];
    state.heartbeat = { ...state.heartbeat, source: "live_scan",
      ...Object.fromEntries(fields.filter((field) => Object.hasOwn(payload, field)).map((field) => [field, payload[field]])) };
  } else {
    state.heartbeat = payload;
  }
  if (!staticMode && validBtcPrice(payload.btc_usd_live) && Date.now() - timestamp(payload.generated_utc) <= 25 * 60000) {
    state.liveBtcUsd = payload.btc_usd_live;
    state.livePriceSource = payload.btc_usd_source ?? "public scanner";
  }
  renderLiveActivity();
  renderPulse();
  renderEconomicRisk();
  renderEvents();
  refreshMigrationForHeight(payload.migration_last_height, payload.migration_last_hash);
  return true;
}

function refreshLiveActivity() {
  if (heartbeatRequest) return heartbeatRequest;
  if (document.hidden) return;
  lastLiveRefresh = Date.now();
  byId("live-refresh").disabled = true;
  byId("pulse-refresh").disabled = true;
  if (staticMode && !byId("migration").hidden) loadMigration();
  const heartbeat = loadLiveHeartbeat();
  const blocks = fetchLiveBlocks().then((result) => {
    if (!result) return false;
    state.liveBlocks = result.blocks;
    state.liveBlockSource = result.source;
    renderLiveActivity();
    renderPulse();
    if (staticMode) connection("Live feed", "live");
    return true;
  });
  const price = fetchLiveBtcUsd().then((result) => {
    if (!result) {
      if (staticMode) {
        state.liveBtcUsd = null;
        state.livePriceSource = null;
        renderEconomicRisk();
      }
      return false;
    }
    state.liveBtcUsd = result.value;
    state.livePriceSource = result.source;
    renderEconomicRisk();
    return true;
  });
  heartbeatRequest = Promise.allSettled([heartbeat, blocks, price]).then(([report, blockResult, priceResult]) => {
    const data = report.status === "fulfilled" ? report.value : {};
    const liveBlocks = blockResult.status === "fulfilled" && blockResult.value;
    const livePrice = priceResult.status === "fulfilled" && priceResult.value;
    if (staticMode) connection(data.live || liveBlocks ? "Live feed" : "Pages snapshot",
      data.live || liveBlocks ? "live" : "snapshot");
    liveRefreshFailed = !(data.live || data.snapshot) || !liveBlocks || !livePrice;
    renderLiveFreshness();
  }).finally(() => {
    heartbeatRequest = null;
    byId("live-refresh").disabled = false;
    byId("pulse-refresh").disabled = false;
    scheduleLiveRefresh();
  });
  return heartbeatRequest;
}

function pulseRange(start, end) {
  if (!Number.isFinite(end)) return format(start, pulseYear);
  if (!Number.isFinite(start) || start === end) return pulseYear.format(end);
  const sameYear = new Date(start).getUTCFullYear() === new Date(end).getUTCFullYear();
  return (sameYear ? pulseDay : pulseYear).format(start) + " to " + pulseYear.format(end);
}

function pulseStat(name, value) {
  return append(el("div"), el("dt", "", name), append(el("dd", "mono"), value));
}

function pulseWithUnit(value, formatter, unit) {
  return Number.isFinite(number(value)) ? format(value, formatter) + " " + unit : missing;
}

function pulseUtcTime(time) {
  return pulseDay.format(time) + ", " + pulseTime.format(time) + " UTC";
}

function pulseBlockDetail(block) {
  const height = "Block #" + format(block.height);
  const time = timestamp(block.timestamp);
  const utcTime = Number.isFinite(time) ? pulseUtcTime(time) : block.time_utc ?? missing;
  return [height, activityAge(block.timestamp) + " · " + utcTime,
    "Transactions " + format(block.tx_count), "Size " + pulseWithUnit(block.size_mb, hundredths, "MB"),
    ...(block.median_fee_sat_vb == null ? [] : ["Median fee " + pulseWithUnit(block.median_fee_sat_vb, hundredths, "sat/vB")]),
    "Ancient wakeups: " + format(block.wakeups ?? 0) + " · Flagged alerts: " + format(block.activations ?? 0)
      + (block.checked ? "" : " · Scan pending")];
}

function pulseWeeklySummary(windowData, weeks, selected) {
  const rising = windowData.positive_weeks;
  const count = windowData.total_weeks;
  const exposed = selected ? selected.delta_exposed_btc : windowData.net_exposed_btc;
  const secure = selected ? selected.delta_secure_pp : windowData.net_secure_pp;
  return [
    pulseStat(selected ? "Selected week" : "Window", pulseRange(
      selected?.start ?? weeks[0].start, selected?.end ?? weeks.at(-1).end)),
    pulseStat(selected ? "Weekly exposed change" : "Net exposed change", pulseWithUnit(exposed, pulseWhole, "BTC")),
    pulseStat("Hidden-at-rest change", pulseWithUnit(secure, pulsePp, "percentage points")),
    pulseStat("Weeks rising", format(rising) + " / " + format(count))
  ];
}

function pulseBlockSummary(windowData, blocks) {
  const count = blocks.every((block) => block.tx_count != null)
    ? blocks.reduce((total, block) => total + block.tx_count, 0) : null;
  return [
    pulseStat("Source", badge(windowData.source, windowData.source.startsWith("Live") ? "clear" : "")),
    pulseStat("Latest block", "#" + format(blocks.at(-1).height)),
    pulseStat("Transactions", format(count)),
    pulseStat("Flagged alerts", format(blocks.reduce((total, block) => total + block.activations, 0)))
  ];
}

function pulseSweepResult(entry) {
  return entry.checked ? format(entry.new_activations) + " activations" : "No sweep recorded";
}

function pulseHourlySummary(entry, coverage) {
  return [
    pulseStat("Selected hour", pulseUtcTime(entry.hour)),
    pulseStat("Sweep result", badge(pulseSweepResult(entry),
      entry.checked ? (entry.new_activations > 0 ? "break" : "clear") : "")),
    pulseStat("Watches checked", entry.checked ? format(entry.watches_checked) + " / " + format(entry.watches_total) : missing),
    pulseStat("24h coverage", coverage + " / 24 hours")
  ];
}

const pulseSubtitles = {
  hours: "Transactions per block · green = 0 alerts",
  hourly: "Checks every 15 min · green = 0 alerts",
  days_30: "Weekly net change in exposed BTC (last 4 snapshots)",
  days_90: "Weekly net change in exposed BTC (last 11 snapshots)"
};

function renderPulseStatus() {
  const status = byId("pulse-status");
  const hourly = state.pulseMode === "hourly";
  const weekly = state.pulseMode.startsWith("days_");
  status.textContent = byId("pulse-chart").firstChild ? ""
    : hourly ? "No verified hourly checks in the last 24 hours."
    : weekly && pulseLoading ? "Loading weekly exposure…"
    : weekly && pulseError ? pulseError : "No activity available for this window.";
  status.hidden = !status.textContent;
}

async function loadPulse() {
  pulseLoading = true;
  try {
    state.pulse = await api("/api/recent-pulse?live=0");
    renderPulse();
  } catch {
    pulseError = "Weekly exposure unavailable.";
  } finally {
    pulseLoading = false;
    renderPulseStatus();
  }
}

function renderPulse() {
  const mode = state.pulseMode;
  const hours = mode === "hours";
  const hourly = mode === "hourly";
  const weekly = !hours && !hourly;
  const container = byId("pulse-chart");
  const summary = byId("pulse-summary");
  const detail = byId("pulse-detail");
  const legend = byId("pulse-legend");
  byId("pulse-subtitle").textContent = pulseSubtitles[mode];
  if (!container.clientWidth) return;
  container.classList.toggle("pulse-timeline", hourly);
  byId("pulse-refresh").hidden = weekly;
  const windowData = hours ? liveBlockWindow() : state.pulse?.[mode] ?? {};
  const rows = hours ? windowData.blocks : hourly ? state.heartbeat.hourly : windowData.points;
  const records = Array.isArray(rows) ? rows : [];
  const currentHour = Math.floor(Date.now() / 3600000) * 3600000;
  const firstHour = currentHour - 23 * 3600000;
  const hourlyRecords = new Map(hourly ? records.map((entry) => [timestamp(entry.hour_utc), entry]) : []);
  const items = hours
    ? records.filter((entry) => Number.isFinite(number(entry?.height))).sort((a, b) => a.height - b.height).slice(-15)
    : hourly ? Array.from({ length: 24 }, (_, index) => {
      const hour = firstHour + index * 3600000;
      const entry = hourlyRecords.get(hour);
      return { ...entry, hour, checked: !!entry };
    })
    : records.filter((entry) => Number.isFinite(number(entry?.delta_exposed_btc)))
      .map((entry) => ({ ...entry, start: timestamp(entry.from_date), end: timestamp(entry.to_date) }))
      .filter((entry) => Number.isFinite(entry.end)).sort((a, b) => a.end - b.end);
  legend.hidden = !hourly;
  legend.textContent = hourly ? "Red = activity · grey = no check" : "";
  detail.hidden = !hours || !items.length;
  if (!items.length) {
    summary.replaceChildren();
    detail.replaceChildren();
    container.replaceChildren();
    renderPulseStatus();
    return;
  }

  const focusedIndex = container.contains(document.activeElement)
    ? Number(document.activeElement.getAttribute("data-pulse-index")) : -1;
  const slotCount = items.length;
  const coverage = hourly ? items.filter((entry) => entry.checked).length : 0;
  const latestChecked = hourly ? items.findLastIndex((entry) => entry.checked) : -1;
  const chartHeight = hourly ? 120 : 176;
  const minWidth = slotCount * (weekly ? 53 : 18) + (weekly ? 54 : hours ? 54 : 28);
  const width = Math.max(container.clientWidth, minWidth);
  const left = weekly ? 42 : hours ? 40 : 14;
  const right = width - (weekly ? 12 : 14);
  const top = 22;
  const bottom = 137;
  const slot = (right - left) / slotCount;
  const values = hourly ? [] : items.map((entry) => number(hours ? entry.tx_count : entry.delta_exposed_btc));
  const dataMax = Math.max(0, ...values.filter(Number.isFinite)) || 1;
  const max = hours ? Math.max(2, Math.ceil(dataMax / 1000) * 1000) : dataMax;
  const min = weekly ? Math.min(0, ...values) : 0;
  const y = (value) => bottom - (bottom - top) * (value - min) / (max - min);
  const baseline = y(0);
  const chart = svg("svg", { viewBox: "0 0 " + width + " " + chartHeight, role: "group",
    "aria-label": hours ? "Recent Bitcoin blocks, oldest first. Bar height represents transaction count when available."
      : hourly ? "24 hourly sweep statuses, oldest first. Green means checked with no activations; red means activations; grey means no sweep recorded."
      : "Weekly net change in exposed Bitcoin. Focus a bar to inspect its week." });
  chart.style.minWidth = minWidth + "px";
  if (!hourly) {
    const steps = hours ? 2 : 4;
    for (let step = 0; step <= steps; step++) {
      const gridY = top + (bottom - top) * step / steps;
      chart.append(svg("line", { class: "pulse-grid", x1: left, x2: right, y1: gridY, y2: gridY }));
      if (hours) {
        const value = max * (1 - step / steps);
        const label = value >= 1000 ? format(value / 1000, decimal) + "k" : format(value);
        chart.append(svg("text", { class: "pulse-axis", x: left - 5, y: gridY + 3, "text-anchor": "end" },
          label + (step === 0 ? " txs" : "")));
      }
    }
  }
  const zeroLine = svg("line", { class: "pulse-zero", x1: left, x2: right, y1: baseline, y2: baseline });
  if (weekly) chart.append(svg("text", { class: "pulse-axis", x: left - 6, y: baseline + 3, "text-anchor": "end" }, "0 BTC"));

  let hover = -1;
  let focus = -1;
  let active = null;
  const targets = [];
  function showSelection() {
    if (container.firstChild !== chart) return;
    const selectedBlock = hours ? items.findIndex((entry) => entry.height === state.pulseBlockHeight) : -1;
    const fallback = hourly ? (latestChecked >= 0 ? latestChecked : items.length - 1)
      : hours && selectedBlock < 0 ? items.length - 1 : selectedBlock;
    const next = hover >= 0 ? hover : focus >= 0 ? focus : fallback;
    if (next === active) return;
    targets[active]?.classList.remove("is-active");
    targets[next]?.classList.add("is-active");
    active = next;
    if (hours) {
      const block = items[active] ?? items.at(-1);
      const [title, ...fields] = pulseBlockDetail(block);
      const link = explorerLink("BTC", "block", block.hash ?? block.height, title);
      detail.replaceChildren(append(el("span"), link ?? title), ...fields.map((part) => el("span", "", part)));
    } else if (hourly) {
      summary.replaceChildren(...pulseHourlySummary(items[active], coverage));
    } else {
      summary.replaceChildren(...pulseWeeklySummary(windowData, items, items[active]));
    }
  }

  const tickEvery = weekly ? 1 : Math.ceil(55 / slot);
  if (hourly) {
    items.forEach((entry, index) => {
      const utcHour = new Date(entry.hour).getUTCHours();
      if (index !== 23 && utcHour % 4 !== 0) return;
      const center = left + slot * (index + .5);
      chart.append(svg("text", { class: "pulse-axis", x: Math.min(width - 14, Math.max(17, center)),
        y: index === 23 && utcHour % 4 === 1 ? 114 : 101, "text-anchor": "middle" }, index === 23 ? "Now" : pulseTime.format(entry.hour)));
    });
  }
  items.forEach((entry, index) => {
    const value = values[index];
    const label = hours ? "#" + format(entry.height)
      : hourly ? pulseTime.format(entry.hour) : pulseDay.format(entry.end);
    const position = Number.isFinite(value) ? y(value) : baseline;
    const isBelow = value < 0;
    const height = hourly ? 56 : Math.max(1, Math.abs(baseline - position));
    const slotIndex = index;
    const center = left + slot * (slotIndex + .5);
    const barWidth = hourly ? slot - 4 : Math.min(weekly ? 64 : 35, slot * (weekly ? .58 : .65));
    const fill = hours ? (entry.activations > 0 ? "var(--red-bar)" : !entry.checked ? "var(--strong)" : "var(--green)")
      : hourly ? (!entry.checked ? "var(--shade)" : entry.new_activations > 0 ? "var(--red-bar)" : "var(--green)")
      : isBelow ? "var(--green)" : value > 30000 ? "var(--red-bar)" : value > 0 ? "var(--amber-bar)" : "var(--strong)";
    const description = hours ? pulseBlockDetail(entry).join(" · ")
      : hourly ? [pulseUtcTime(entry.hour), pulseSweepResult(entry),
        ...(entry.checked ? [format(entry.watches_checked) + " / " + format(entry.watches_total) + " watches checked"] : [])].join(" · ")
      : [pulseRange(entry.start, entry.end), pulseWithUnit(value, pulseWhole, "BTC"),
        "Change in share with no recorded exposure " + pulseWithUnit(entry.delta_secure_pp, pulsePp, "percentage points")].join(" · ");
    const target = svg("g", { class: "pulse-target", role: "img", tabindex: 0, "data-pulse-index": index, "aria-label": description });
    const barTop = hourly ? 22 : isBelow ? baseline : Math.min(position, baseline - 1);
    target.append(svg("rect", { class: "pulse-slot", x: left + slot * slotIndex + 1, y: 2, width: slot - 2, height: hourly ? 84 : chartHeight - 4 }),
      svg("rect", { class: "pulse-bar", x: center - barWidth / 2, y: barTop, width: barWidth, height, rx: hourly ? 3 : 1, fill,
        ...(hourly && !entry.checked ? { stroke: "var(--line)" } : {}) }));
    if (weekly) target.append(svg("text", { class: "pulse-value", x: center, y: position + (isBelow ? 13 : -6), "text-anchor": "middle" },
      compactDelta.format(value).replace(/K$/, "k")));
    if (!hourly && (items.length - 1 - index) % tickEvery === 0) {
      target.append(svg("text", { class: "pulse-axis", x: Math.min(width - 25, Math.max(25, center)), y: 169, "text-anchor": "middle" }, label));
    }
    target.addEventListener("pointerenter", () => {
      if (hours) state.pulseBlockHeight = entry.height;
      hover = index;
      showSelection();
    });
    target.addEventListener("pointerleave", () => { hover = -1; showSelection(); });
    target.addEventListener("focus", () => {
      if (hours) state.pulseBlockHeight = entry.height;
      hover = -1;
      focus = index;
      showSelection();
    });
    target.addEventListener("blur", () => { focus = -1; showSelection(); });
    target.addEventListener("click", () => target.focus({ preventScroll: true }));
    targets.push(target);
    chart.append(target);
  });
  if (weekly) {
    zeroLine.setAttribute("pointer-events", "none");
    chart.append(zeroLine);
  }
  container.replaceChildren(chart);
  if (hours) summary.replaceChildren(...pulseBlockSummary(windowData, items));
  showSelection();
  targets[focusedIndex]?.focus({ preventScroll: true });
  renderPulseStatus();
}

let lookupVersion = 0;

function lookupStatus(message) {
  const status = byId("lookup-status");
  status.hidden = !message;
  status.textContent = message;
}

function clearLookupResults(message = "") {
  lookupVersion++;
  const results = byId("lookup-results");
  results.hidden = true;
  results.replaceChildren();
  lookupStatus(message);
}

async function searchLookup(form) {
  const query = form.elements.q.value.trim();
  if (!query) {
    clearLookupResults("Enter an address, prefix, or label.");
    return;
  }
  clearLookupResults("Searching address index…");
  const version = lookupVersion;
  const params = new URLSearchParams({ q: query });
  if (form.elements.chain.value) params.set("chain", form.elements.chain.value);
  try {
    const payload = await api("/api/lookup?" + params.toString());
    if (version !== lookupVersion) return;
    if (Number.isFinite(number(payload.total_indexed))) {
      state.indexedCount = payload.total_indexed;
      renderIndexedCount();
    }
    const matches = (payload.matches ?? []).filter(canShowRecord);
    if (!matches.length) {
      lookupStatus(staticMode ? "No match in published snapshot sample." : "No public registry match for this search.");
      return;
    }
    const rows = matches.map((item) => {
      const chain = tierChain(item);
      const tier = [item.tier, item.subtier].filter((value, i, values) => value != null && values.indexOf(value) === i).join(" / ");
      const balance = recordBalance(item, chain);
      const dollars = format(item.balance_usd ?? item.usd, usd);
      const amount = el("td", "num", balance === missing ? dollars : balance);
      if (balance !== missing && dollars !== missing) amount.append(el("span", "subline mono", dollars));
      return append(el("tr"), el("td", "mono", item.address ?? missing), el("td", "mono", chain),
        el("td", "mono", tier || missing), el("td", "", item.label ?? missing), el("td", "", scriptLabel(item.script_type ?? item.type)),
        amount, el("td", "", exposureLabel(item.exposure_class ?? item.exposure)),
        append(el("td"), badge(registryStatuses[item.status] ?? missing, tone(item.status))));
    });
    const results = byId("lookup-results");
    results.replaceChildren(dataTable("lookup-table", "Address lookup results",
      ["Address", "Chain", "Group / subgroup", "Label", "Address or output type", "Balance", "Exposure", "Status"], rows));
    results.hidden = false;
    lookupStatus(format(matches.length) + (matches.length === 1 ? " match shown" : " matches shown"));
  } catch {
    if (version === lookupVersion) lookupStatus("Address lookup unavailable. Try again.");
  }
}

function renderControlDial(value) {
  if (!byId("control-dial")) return;
  const current = number(value);
  const available = Number.isFinite(current) && current >= 0;
  const band = !available ? "Ratio unavailable" : current < 0.5 ? "Below example range"
    : current < 2 ? "Within example range" : current < 3 ? "Watch range" : "Elevated range";
  const reading = available ? ratio(current) : missing;
  const dial = svg("svg", { viewBox: "0 0 280 178", role: "img", "aria-label": "Control index: " + reading + ", " + band });
  const cx = 140;
  const cy = 124;
  const radius = 92;
  function point(ratioValue, distance) {
    const angle = Math.PI * (1 - ratioValue / 4);
    return [cx + distance * Math.cos(angle), cy - distance * Math.sin(angle)];
  }

  for (const [start, end, color] of [[0, 0.5, "--line"], [0.5, 2, "--green"], [2, 3, "--amber-bar"], [3, 4, "--red-bar"]]) {
    const path = "M " + point(start, radius) + " A " + radius + " " + radius + " 0 0 1 " + point(end, radius);
    dial.append(svg("path", { d: path, fill: "none", stroke: "var(" + color + ")", "stroke-width": 9 }));
  }
  for (const [tick, name] of [[0, "0x"], [0.5, "0.5x"], [2, "2.0x"], [3, "3.0x"], [4, "4x"]]) {
    const [x, y] = point(tick, radius + 23);
    dial.append(svg("text", { class: "dial-tick", x, y: y + 3, "text-anchor": "middle" }, name));
  }
  if (available) {
    const [x, y] = point(Math.min(4, current), radius - 8);
    dial.append(svg("line", { x1: cx, y1: cy, x2: x, y2: y, stroke: "var(--ink)", "stroke-width": 2.5 }),
      svg("circle", { cx, cy, r: 4, fill: "var(--ink)" }));
  }
  dial.append(svg("text", { class: "dial-reading", x: cx, y: 151, "text-anchor": "middle" }, reading),
    svg("text", { class: "dial-band", x: cx, y: 170, "text-anchor": "middle" }, band));
  byId("control-dial").replaceChildren(dial);
}

async function loadControl() {
  state.control = await api("/api/control-index");
  renderControlDial(state.control.current_ratio);
  renderControl();
}

function addressLink(address, text = address.slice(0, 12) + "…" + address.slice(-6)) {
  const link = el("a", "explorer-link mono", text);
  link.href = "https://mempool.space/address/" + address;
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  link.title = address;
  return link;
}

function activeBtcPrice() {
  const value = state.liveBtcUsd ?? state.heartbeat?.btc_usd_live
    ?? state.exposure?.economic_risk?.btc_usd_reference ?? 49342.39;
  const labelText = state.liveBtcUsd != null ? "live price" : state.heartbeat?.btc_usd_live != null
    ? "last hourly price" : "snapshot price";
  return { price: value, priceLabel: labelText };
}

// Public address snapshot verified Dec 9, 2026. Balances are not live quotes.
const atRiskWallets = [
  ["3M219KR5vEneNb47ewrPfWyb5jQ2DjxRP6", 183083.27, "single_mega", "P2SH-P2WPKH (reused)", "1 key", "Binance Cold #2", "Post-2017 (0 BCH)", "na", null, "Active exchange cold", "Largest single-key exposed address on Bitcoin after Binance Cold #1 (248,598 BTC) rotated to fresh bc1q on Dec 6, 2026.", null, null],
  ["bc1qgdjqv0av3q56jvd82tkdjpy7gdp9ut8tlqmgrpmv24sq90ecnvqqjwvw97", 157010.08, "multisig", "P2WSH (3-of-6 multisig)", "3 keys", "Bitfinex Cold", "N/A (SegWit)", "na", null, "Active exchange multisig", "Largest exposed multisig balance, but attacker must crack 3 distinct keys (~52,337 BTC per key).", null, null],
  ["bc1ql49ydapnjafl5t2cp9zqpjwe6pdgmxy98859v2", 140849.99, "single_mega", "P2WPKH (reused)", "1 key", "Robinhood Cold", "N/A (SegWit)", "na", null, "Active custodial cold", "600 prior outgoing spends exposed its single public key on-chain.", null, null],
  ["bc1qjasf9z3h7w3jspkhtgatgpyvvzgpa2wwd2lr0eh5tx44reyn2k7sfc27a4", 96932.41, "multisig", "P2WSH (3-of-5 multisig)", "3 keys", "Tether Treasury", "N/A (SegWit)", "na", null, "Active custodial multisig", "Exposed via prior spends; requires cracking 3 keys (~32,311 BTC per key).", null, null],
  ["bc1qd4ysezhmypwty5dnw7c8nqy5h5nxg0xqsvaefd0qn5kq32vwnwqqgv4rzr", 91850.12, "multisig", "P2WSH (3-of-5 multisig)", "3 keys", "3-of-5 P2WSH cold whale", "N/A (SegWit)", "na", null, "Active multisig whale", "Exposed via 242 prior spends; requires cracking 3 keys (~30,617 BTC per key).", null, null],
  ["1Ay8vMC7R1UbyCCZRVULMV7iQpHSAbguJP", 86862.18, "single_mega", "P2PKH (reused)", "1 key", "Upbit / Mr. 100 Cold", "Post-2017 (0 BCH)", "na", null, "Active exchange cold", "Active single-key legacy address with hundreds of outgoing spends (last spend Dec 7, 2026).", null, null],
  ["3LYJfcfHPXYJreMsASk2jkn69LWEYKzexb", 68200.01, "single_mega", "P2SH-P2WPKH (reused)", "1 key", "Binance BTCB Reserve", "Post-2017 (0 BCH)", "na", null, "Active exchange reserve", "Created Jun 2019; 59 prior outgoing spends exposed its single SegWit-in-P2SH key.", null, null],
  ["bc1q0ymzksy046tv4z88ts5nmu7s574umnwmdev3rt", 60657.51, "single_mega", "P2WPKH (reused)", "1 key", "Single-key P2WPKH whale", "N/A (SegWit)", "na", null, "Active whale", "4 prior outgoing spends (last spend Nov 2026); single public key on-chain.", null, null],
  ["12ib7dApVFvg82TXKycWBNpN8kFyiAN1dr", 31000.08, "dormant_lost", "P2PKH (reused)", "1 key", "Dormant 2010 whale #21", "31,000 BCH untouched", "untouched", "0 post-fork spends", "Dormant 16.4 yrs (likely lost)", "Last BTC spend Jul 24, 2010; 31,000.07 BCH also untouched since the 2017 fork (Tier 4A).", "First funded May 13, 2010; 4 early spends (21,700 BTC out) ended Jul 24, 2010, with largest UTXO from Jun 19, 2010. Zero post-fork BCH spends confirm the private key has never signed on BTC or BCH in 16.4 years. Cataloged on dormant whale lists since 2014 (Roger Ripple, Unchained, Crystal). In 2020, Craig Wright's lawyers falsely claimed ownership alongside Mt. Gox's 1Feex (rejected in UK High Court COPA v. Wright, 2024). Named in the Jun 2025 NY \"Noah Doe\" / Salomon Brothers OP_RETURN abandoned-property dust notice campaign. No verified owner; strong lost-key candidate.", null],
  ["17rm2dvb439dZqyMe2d4D6AQJSgg6yeNRn", 20008.00, "dormant_lost", "P2PKH (reused)", "1 key", "Dormant 2017 whale #31", "20,008 BCH & BSV untouched", "untouched", "0 post-fork spends", "Dormant 9.7 yrs (unclaimed forks)", "Funded and last spent Mar 28, 2017 (0.66 BTC out); 20,008 BCH and 20,008 BSV untouched (Tier 4A).", "First seen Mar 28, 2017 (block 459,341), four months before the Aug 2017 BCH fork; a single 0.66 BTC outgoing spend on Mar 28, 2017 revealed its public key. Neither BTC, 20,008.02 BCH, nor 20,008.02 BSV has moved in 9.7 years, leaving tens of millions in peak fork value unclaimed. Included in the Jun 2025 NY \"Noah Doe\" OP_RETURN dust campaign. Unattributed; zero fork claims strengthen dormancy/loss risk, though disciplined cold storage cannot be ruled out.", null],
  ["1GR9qNz7zgtaW5HwwVpEJWMnGWhsbsieCG", 15745.56, "dormant_lost", "P2PKH (reused)", "1 key", "Dormant 2018 whale #36", "Post-2017 (no BCH)", "na", "Created Jan 2018", "Dormant 8.9 yrs (unattributed)", "Created Jan 22, 2018 (0.01 BTC test spend exposed key); principal untouched since May 2018 (Tier 4A).", "First active Jan 22, 2018 (post-dating the Aug 2017 BCH fork, so no BCH balance exists). A 0.01 BTC outgoing spend on Jan 22, 2018 exposed the public key before 15,745 BTC arrived on May 17, 2018. NBER research (Makarov & Schoar) traced that inflow to parent cluster 1MzG9Gx5 dating back to 2014. Named in the Jun 2025 NY \"Noah Doe\" OP_RETURN dust campaign. Unattributed; long-term cold storage vs. key loss cannot be separated via BCH.", null],
  ["bc1pdwu79dady576y3fupmm82m3g7p2p9f6hgyeqy0tdg7ztxg7xrayqlkl8j9", 12583.50, "taproot", "Taproot P2TR", "1 output key", "Largest active Taproot wallet", "N/A (Taproot)", "na", null, "Active Taproot whale", "Taproot places the 32-byte x-only public key directly on-chain at funding.", null, null],
  ["15Z5YJaaNSxeynvr6uW6jQZLwq3n1Hu6RX", 7941.07, "dormant_lost", "P2PKH (reused)", "1 key", "Dormant 2010 whale", "7,941 BCH & BSV untouched", "untouched", "0 post-fork spends", "Dormant 16.2 yrs (likely lost)", "Active Apr-Oct 2010; 7,941.06 BCH and 7,941.06 BSV untouched for 16+ years (Tier 4D).", "First funded Apr 10, 2010 (block 49,995); early spends (6,347 BTC out) ended Oct 15, 2010, with largest UTXO from Apr 24, 2010. Zero post-fork movement on BTC, BCH (7,941.06), or BSV (7,941.06). Named in the Jun 2025 NY \"Noah Doe\" OP_RETURN dust campaign. Unverified early forum lore links the address to an early 2010 community contributor, but ownership and key recovery status remain unconfirmed.", null],
  ["1FvUkW8thcqG6HP7gAvAjcR52fR7CYodBx", 3350.00, "dormant_lost", "P2PKH (reused)", "1 key", "Dormant 2010-2011 whale", "3,350 BCH & BSV untouched", "untouched", "0 post-fork spends", "Dormant 15.6 yrs (likely lost)", "Two early spends (400 BTC out) ended Apr 24, 2011; 3,350 BCH and BSV untouched (Tier 4D).", "First funded Aug 7, 2010 (block 72,785), largest UTXO Oct 27, 2010, last outgoing BTC spend Apr 24, 2011. All 3,350.00 BCH and 3,350.00 BSV remain unspent with zero post-fork signatures. Listed on public dormant tables and received June 2025 dust outputs; unattributed, strong lost-key candidate.", null],
  ["1PTYXwamXXgQoAhDbmUf98rY2Pg1pYXhin", 3233.17, "p2pk", "Early P2PK", "1 key", "Largest single P2PK address", "3,233 BCH & BSV untouched", "untouched", "0 spends ever", "Dormant 16.8 yrs (likely lost)", "Funded Feb 2010 with zero outgoing spends ever; largest individual P2PK balance on Bitcoin (Tier 4D).", "First funded Feb 17, 2010 directly to raw Pay-to-Public-Key scripts before P2PKH became standard. Has never executed a single outgoing transaction on BTC, BCH (3,233.17 untouched on P2PK script), or BSV (3,233.17 untouched). Largest single P2PK key on the blockchain; unattributed.", null],
  ["1EgH7EUfgjr8gAK9t1BeHLDC1ijrVvdec3", 3081.59, "dormant_lost", "P2PKH (reused)", "1 key", "Dormant 2014 whale", "3,082 BCH & BSV untouched", "untouched", "0 post-fork spends", "Dormant 12.4 yrs (likely lost)", "Last BTC spend Jul 22, 2014; 3,081.58 BCH and 3,081.58 BSV untouched (Tier 4D).", "First funded Apr 16, 2014; 354.58 BTC sent out by Jul 22, 2014 and largest UTXO arrived Aug 6, 2014. Zero outgoing movement on BTC, BCH (3,081.58), or BSV (3,081.58) in 12.4 years. Cataloged on dormant rich lists and tagged by June 2025 dust campaigns; owner unknown.", null],
  ["16mEzobs4wQPuAMq1C8QSQafcDHvzczVcs", 875.00, "p2pk", "Early P2PK", "1 key", "Early 2010 P2PK miner", "875 BCH & BSV untouched", "untouched", "0 spends ever", "Dormant 16.5 yrs (likely lost)", "Funded Jun 2010 with zero outgoing spends ever; second-largest single P2PK address on Bitcoin.", "First funded Jun 23, 2010 via early mining P2PK outputs. Never spent on BTC, BCH (875.00 untouched), or BSV (875.00 untouched) across 16.5 years. Unattributed early miner consolidation.", null],
  ["bc1ppjgtr9vnszzl9qcusukye4lehqu32vg7rxulccxgwrzjvlllzyws7wgs97", 847.65, "taproot", "Taproot P2TR (BIP-341 NUMS)", "1 impossible key", "BIP-341 NUMS Vault", "N/A (Taproot)", "na", null, "Proof-of-break vault (Tier 6A)", "Script-only Taproot vault whose internal key has no classical private key. Any key-path spend proves ECC is broken. Three larger NUMS vaults (11,255, 8,420, and 1,480 BTC) rotated safely via script path on Dec 4-8.", null, null],
  ["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", 57.80, "p2pk", "Early P2PK / P2PKH twin", "1 key", "Satoshi Genesis address", "27+ BCH / 73.8 BSV untouched", "untouched", "0 spends ever", "Confirmed Satoshi (Tier 2A)", "Original 50 BTC genesis coinbase is consensus-unspendable, but its public key is on-chain, exposing ~57.80 BTC in donations.", "Genesis block (Jan 3, 2009). The original 50 BTC coinbase output is excluded from Bitcoin's UTXO set by consensus, but subsequent P2PKH donations share the exposed Genesis secp256k1 public key. Zero outgoing spends ever on BTC, BCH, or BSV.", "57.80 BTC spendable · 107.80 BTC total"],
  ["12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S", 18.44, "p2pk", "Early P2PK", "1 key", "Satoshi Block 9 (Hal Finney tx)", "18.26 BCH & BSV untouched", "untouched", "0 post-fork spends", "Confirmed Satoshi (Tier 2A)", "Jan 2009 Satoshi address (sent 10 BTC to Hal Finney). Patoshi's ~1.10M BTC is split across ~22,000 separate 50 BTC P2PK keys.", "Block 9 coinbase (Jan 9, 2009); last outgoing spend Jan 12, 2009 (first peer-to-peer Bitcoin transaction to Hal Finney). All remaining 18.44 BTC, 18.26 BCH, and 18.27 BSV remain untouched for nearly 18 years.", null]
].map(([address, btc, category, script, keys, label, bchText, bchTone, bchSub, status, fact, dossier, spendableNote]) => ({
  address, btc, category, script, keys, label, bchText, bchTone, bchSub, status, fact, dossier,
  spendable_note: spendableNote, keys_needed: category === "multisig" ? 3 : 1
})).sort((a, b) => b.btc - a.btc);

function renderAtRiskWallets() {
  const container = byId("at-risk-table-wrap");
  if (!container) return;
  const { price, priceLabel } = activeBtcPrice();
  const targets = atRiskWallets.filter((row) => state.atRiskFilter === "all" || row.category === state.atRiskFilter);
  const total = targets.reduce((sum, row) => sum + Math.round(row.btc * 1e8), 0) / 1e8;
  byId("at-risk-summary").textContent = targets.length + " public targets · " + migrationBtc(total)
    + " · " + format(total * price, wholeDollars) + " (" + priceLabel + ") · snapshot verified Dec 9, 2026";
  const columns = ["Wallet / Address", "Single size", "Key type", "BCH / Fork", "Status / context", "Inspect"];
  const rows = targets.map((row) => {
    const link = addressLink(row.address);
    const size = append(el("td", "num"), el("strong", "", migrationBtc(row.btc)),
      el("span", "subline", format(row.btc * price, wholeDollars)));
    if (row.keys_needed > 1) size.append(el("span", "subline", "~" + format(row.btc / row.keys_needed) + " BTC / key"));
    if (row.spendable_note) size.append(el("span", "subline", row.spendable_note));
    const bchCell = append(el("td"), el("span", "fork-signal " + row.bchTone, row.bchText));
    if (row.bchSub) bchCell.append(el("span", "subline", row.bchSub));
    const statusCell = append(el("td"), el("span", "at-risk-status", row.status), el("span", "subline", row.fact));
    if (row.dossier) {
      statusCell.append(append(el("details", "at-risk-dossier"),
        el("summary", "", "Research & timeline"), el("p", "", row.dossier)));
    }
    const inspect = button("Check live", () => {
      switchTab("wallet");
      byId("wallet-address").value = row.address;
      byId("wallet-submit").focus();
    }, "button");
    inspect.setAttribute("aria-label", "Check live: " + row.label);
    const cells = [
      append(el("td"), el("strong", "", row.label), append(el("span", "subline"), link)),
      size,
      el("td", "", row.script + " · " + row.keys),
      bchCell,
      statusCell,
      append(el("td"), inspect)
    ];
    cells.forEach((cell, index) => { cell.dataset.label = columns[index]; });
    return append(el("tr"), ...cells);
  });
  container.replaceChildren(dataTable("at-risk-table", "Most at-risk public wallets", columns, rows));
}

byId("at-risk-filters").addEventListener("click", (event) => {
  const control = event.target.closest("button[data-filter]");
  if (!control || !["all", "single_mega", "dormant_lost", "p2pk", "taproot", "multisig"].includes(control.dataset.filter)) return;
  state.atRiskFilter = control.dataset.filter;
  for (const item of byId("at-risk-filters").querySelectorAll("button")) {
    item.setAttribute("aria-pressed", String(item === control));
  }
  renderAtRiskWallets();
});

function renderControl() {
  renderAtRiskWallets();
  renderComplexityLadder();
  const control = state.control;
  const container = byId("control-chart");
  if (!control || !container.clientWidth) return;
  const series = (control.series ?? [])
    .filter((item) => Number.isFinite(number(item.ratio)));
  const methodology = byId("control-methodology");
  methodology.hidden = !control.methodology;
  methodology.querySelector("p").replaceChildren(numeralText(el("span"), control.methodology ?? ""));
  byId("control-current").textContent = ratio(control.current_ratio ?? series.at(-1)?.ratio);
  byId("control-series-key").textContent = control.status === "REFERENCE_BASELINE" ? "Illustrative baseline" : "Observed ratio";
  if (!series.length) {
    container.replaceChildren(el("p", "empty", "Quarterly comparison unavailable"));
    return;
  }
  const width = container.clientWidth - 20;
  const height = 198;
  const left = 40;
  const right = width - 32;
  const top = 10;
  const bottom = height - 31;
  const low = number(control.band_low ?? .5);
  const high = number(control.band_high ?? 2);
  const threshold = number(control.alert_threshold ?? 3);
  const max = Math.max(threshold * 1.18, high, ...series.map((item) => number(item.ratio)));
  const x = (i) => left + (right - left) * i / Math.max(1, series.length - 1);
  const y = (value) => bottom - (bottom - top) * value / max;

  const chart = svg("svg", {
    viewBox: "0 0 " + width + " " + height,
    role: "group",
    "aria-label": "Exposed vs. hidden control ratio by quarter, " + series[0].period + " to " + series.at(-1).period
  });
  chart.append(svg("rect", { class: "normal-band", x: left, y: y(high), width: right - left, height: y(low) - y(high) }));
  for (const value of [...new Set([0, low, 1, high, threshold])].sort((a, b) => a - b)) {
    chart.append(
      svg("line", { class: value === threshold ? "threshold-line" : "gridline", x1: left, y1: y(value), x2: right, y2: y(value) }),
      svg("text", { x: left - 7, y: y(value) + 3, "text-anchor": "end" }, ratio(value, 1))
    );
  }
  chart.append(svg("polyline", { class: "ratio-line", points: series.map((item, i) => x(i) + "," + y(item.ratio)).join(" ") }));

  const tooltip = el("div", "chart-tip mono");
  tooltip.hidden = true;
  series.forEach((item, i) => {
    const period = String(item.period);
    if (i === 0 || i === series.length - 1 || /Q1\b/.test(period)) {
      const anchor = i === 0 ? "start" : i === series.length - 1 ? "end" : "middle";
      chart.append(svg("text", { x: x(i), y: bottom + 19, "text-anchor": anchor }, period));
    }
    const description = period + " · " + ratio(item.ratio);
    const point = svg("circle", { class: "point", cx: x(i), cy: y(item.ratio), r: 4, tabindex: 0, "aria-label": description });
    point.append(svg("title", {}, description));
    const show = () => {
      const exposed = percent(number(item.exposed_rate_bps) / 100, decimal);
      const hidden = percent(number(item.hidden_rate_bps) / 100, decimal);
      tooltip.textContent = description + (exposed !== missing && hidden !== missing
        ? ". Exposed coins moved at " + exposed + ". Coins with hidden keys moved at " + hidden + "." : "");
      tooltip.hidden = false;
    };
    const hide = () => { tooltip.hidden = true; };
    point.addEventListener("pointerenter", show);
    point.addEventListener("pointerleave", hide);
    point.addEventListener("focus", show);
    point.addEventListener("blur", hide);
    chart.append(point);
  });
  container.replaceChildren(chart, tooltip);
}

function ladderBadgeStyle(status) {
  if (status === "INTACT") return "clear";
  if (status === "SOLVED") return "watch";
  return "break";
}

function renderComplexityLadder() {
  const tbody = byId("puzzle-rows");
  if (!tbody) return;
  const { price, priceLabel } = activeBtcPrice();
  const byNumber = new Map((state.puzzles ?? []).map((item) => [number(item.number), item]));
  const puzzleInfo = (num, fallbackBtc, fallbackAddress, fallbackStatus = "INTACT") => {
    const item = byNumber.get(num);
    const rawBtc = item?.bounty_btc != null ? number(item.bounty_btc) : fallbackBtc;
    return {
      number: num,
      status: String(item?.status ?? fallbackStatus).toUpperCase(),
      bounty: Number.isFinite(rawBtc) ? rawBtc : fallbackBtc,
      address: item?.address || fallbackAddress
    };
  };
  const p71 = puzzleInfo(71, 7.1020, "1PWo3JeB9jrGwfHDNpdGK54CRas7fsVzXU", "INTACT");
  const p135 = puzzleInfo(135, 13.50, "16RGFo6hjq9ym6Pj7N5H7L1NR1rVPJyw2v", "SOLVED");
  const p140 = puzzleInfo(140, 14.0000288, "1QKBaU6WAeycb3DbKbLBkX7vJiaS8r42Xo", "INTACT");
  const p145 = puzzleInfo(145, 14.500006, "19GpszRNUej5yYqxXoLnbZWKew3KdVLkXg", "INTACT");
  const p150 = puzzleInfo(150, 15.000016, "1MUJSJYtGPVGkBCTqGspnxyHahpt5Te8jy", "INTACT");
  const p155 = puzzleInfo(155, 15.500116, "1AoeP37TmHdFh8uN72fu9AqgtLrUwcv2wJ", "INTACT");
  const p160 = puzzleInfo(160, 16.00123082, "1NBC8uXJy1GiJ6drkiZa1WuKn51ps7EPTv", "INTACT");
  const combined155_160 = (p155.bounty || 15.5) + (p160.bounty || 16.0);
  const combinedStatus = p155.status === p160.status ? p155.status : "WATCH";
  const shortUsd = (value) => format(value, compactRiskCost).replace(/K$/, "k");

  const solvedCeiling = [p160, p155, p150, p145, p140, p135, p71].find((item) => item.status === "SOLVED") ?? p135;
  const firstIntactEcdlp = [p140, p145, p150, p155, p160].find((item) => item.status === "INTACT");
  const highestIntact = [p160, p155, p150, p145, p140, p71].find((item) => item.status === "INTACT");
  const summaryNode = byId("bobber-summary");
  if (summaryNode) {
    const firstPart = firstIntactEcdlp
      ? "First intact ECDLP bobber: Puzzle #" + firstIntactEcdlp.number + " (" + format(firstIntactEcdlp.bounty, hundredths) + " BTC / ~" + shortUsd(firstIntactEcdlp.bounty * price) + ")"
      : "All tracked ECDLP puzzles (#140-#160) solved";
    const highPart = highestIntact
      ? "Highest intact puzzle: #" + highestIntact.number + " (" + format(highestIntact.bounty, hundredths) + " BTC)"
      : "Highest intact puzzle: None";
    summaryNode.textContent = "Classical ceiling: Puzzle #" + solvedCeiling.number + " (solved) · "
      + firstPart + " · " + highPart + " (" + priceLabel + ")";
  }

  const columns = ["Rung / Target", "Bit barrier", "Classical vs. Quantum work", "Live bounty", "Bobber status"];
  const rungs = [
    {
      title: "Rung 1 · Weak RNG & Brainwallets",
      subtitle: "Milk Sad 32-bit, Randstorm, Profanity, low-entropy passphrases",
      addresses: [],
      bits: "≤ 32-48 bits",
      bitsSub: "entropy flaw",
      classical: "Classical: Seconds-hours (1 GPU)",
      quantum: "Quantum: Trivial",
      bounty: "Swept continuously",
      bountySub: null,
      status: "BROKEN (Baseline)",
      statusTone: "break",
      note: "Baseline floor: bad-crypto keys are drained in seconds by commodity bots today."
    },
    {
      title: "Rung 2 · Bitcoin Puzzle #71",
      subtitle: null,
      addresses: [[p71.address, p71.address.slice(0, 10) + "…" + p71.address.slice(-6)]],
      bits: "71-bit key range",
      bitsSub: "HASH160 only, pubkey hidden",
      classical: "Classical: ~2^70 hash+EC ops",
      quantum: "Quantum: ~2^35.5 Grover (no Shor)",
      bounty: format(p71.bounty, hundredths) + " BTC",
      bountySub: format(p71.bounty * price, wholeDollars),
      status: p71.status,
      statusTone: ladderBadgeStyle(p71.status),
      note: "Classical brute-force frontier (Puzzles #69 and #70 solved). Pubkey is hidden, so Shor's algorithm alone cannot solve it."
    },
    {
      title: "Rung 3 · Bitcoin Puzzle #135",
      subtitle: null,
      addresses: [[p135.address, p135.address.slice(0, 10) + "…" + p135.address.slice(-6)]],
      bits: "135-bit ECDLP",
      bitsSub: "pubkey exposed",
      classical: "Classical: ~2^67.5 Kangaroo (~83 GPU-yrs)",
      quantum: "Quantum: Poly-time Shor",
      bounty: p135.status === "SOLVED" ? "13.50 BTC (claimed)" : format(p135.bounty, hundredths) + " BTC",
      bountySub: p135.status === "SOLVED" ? null : format(p135.bounty * price, wholeDollars),
      status: p135.status,
      statusTone: ladderBadgeStyle(p135.status),
      note: "Proven classical ECDLP ceiling (~200 GPUs for 5 months)."
    },
    {
      title: "Rung 4 · Bitcoin Puzzle #140",
      subtitle: null,
      addresses: [[p140.address, p140.address.slice(0, 10) + "…" + p140.address.slice(-6)]],
      bits: "140-bit ECDLP",
      bitsSub: "pubkey exposed",
      classical: "Classical: ~2^70 Kangaroo (~469 GPU-yrs · ~$1.4M)",
      quantum: "Quantum: Poly-time Shor",
      bounty: format(p140.bounty, hundredths) + " BTC",
      bountySub: format(p140.bounty * price, wholeDollars),
      status: p140.status,
      statusTone: ladderBadgeStyle(p140.status),
      note: "First live bobber above rented-GPU break-even. Draining signals cheaper ECDLP speedup or early quantum ECC."
    },
    {
      title: "Rung 5 · Bitcoin Puzzle #145",
      subtitle: null,
      addresses: [[p145.address, p145.address.slice(0, 10) + "…" + p145.address.slice(-6)]],
      bits: "145-bit ECDLP",
      bitsSub: "pubkey exposed",
      classical: "Classical: ~2^72.5 Kangaroo (~2,652 GPU-yrs · ~$8.0M)",
      quantum: "Quantum: Poly-time Shor",
      bounty: format(p145.bounty, hundredths) + " BTC",
      bountySub: format(p145.bounty * price, wholeDollars),
      status: p145.status,
      statusTone: ladderBadgeStyle(p145.status),
      note: "~11x above bounty classically. Solo solve is a strong early-warning tripwire."
    },
    {
      title: "Rung 6 · Bitcoin Puzzle #150",
      subtitle: null,
      addresses: [[p150.address, p150.address.slice(0, 10) + "…" + p150.address.slice(-6)]],
      bits: "150-bit ECDLP",
      bitsSub: "pubkey exposed",
      classical: "Classical: ~2^75 Kangaroo (~15,000 GPU-yrs · ~$45M)",
      quantum: "Quantum: Poly-time Shor",
      bounty: format(p150.bounty, hundredths) + " BTC",
      bountySub: format(p150.bounty * price, wholeDollars),
      status: p150.status,
      statusTone: ladderBadgeStyle(p150.status),
      note: "~60x beyond classical GPU economics. Solo solve points sharply to an algorithmic or quantum break."
    },
    {
      title: "Rung 7 · Bitcoin Puzzles #155 & #160",
      subtitle: null,
      addresses: [
        [p155.address, "#155 · " + p155.address.slice(0, 8) + "…" + p155.address.slice(-4)],
        [p160.address, "#160 · " + p160.address.slice(0, 8) + "…" + p160.address.slice(-4)]
      ],
      bits: "155-160 bit ECDLP",
      bitsSub: "pubkeys exposed",
      classical: "Classical: ~2^77.5-2^80 Kangaroo (~85k-480k GPU-yrs · $255M-$1.44B)",
      quantum: "Quantum: Poly-time Shor",
      bounty: format(combined155_160, hundredths) + " BTC combined (15.5 + 16.0)",
      bountySub: format(combined155_160 * price, wholeDollars),
      status: combinedStatus,
      statusTone: ladderBadgeStyle(combinedStatus),
      note: "Effectively unreachable classically. Solo movement implies secp256k1 ECDLP is broken."
    },
    {
      title: "Rung 8 · Full 256-bit Exposed Keys & BIP-341 NUMS Vault",
      subtitle: null,
      addresses: [["bc1ppjgtr9vnszzl9qcusukye4lehqu32vg7rxulccxgwrzjvlllzyws7wgs97", "bc1ppjgtr9…7wgs97"]],
      bits: "256-bit secp256k1",
      bitsSub: "full ECC",
      classical: "Classical: 2^128 EC ops (impossible)",
      quantum: "Quantum: Shor (~2,330 logical qubits)",
      bounty: "847.65 BTC NUMS · 6.70M BTC (> 20 BTC keys)",
      bountySub: format(847.65 * price, wholeDollars) + " (NUMS)",
      status: "INTACT",
      statusTone: "clear",
      note: "Full ECC threshold. A key-path spend from the BIP-341 NUMS vault has zero false positives (no classical key exists)."
    },
    {
      title: "Rung 9 · Hash-Locked HASH160 Burns",
      subtitle: null,
      addresses: [
        ["1CounterpartyXXXXXXXXXXXXXXXUWLpVr", "1Counterparty…"],
        ["1111111111111111111114oLvT2", "11111…4oLvT2"],
        ["1BitcoinEaterAddressDontSendf59kuE", "1BitcoinEater…"]
      ],
      bits: "160-bit HASH160 preimage + ECC",
      bitsSub: null,
      classical: "Classical: 2^160 hashes (impossible)",
      quantum: "Quantum: ~2^80 sequential Grover + Shor",
      bounty: "2,954+ BTC burns · 12.90M BTC hidden",
      bountySub: null,
      status: "INTACT",
      statusTone: "clear",
      note: "Hardest barrier on Bitcoin. Shor alone cannot touch unspent hash-locked addresses; draining requires a hash preimage break or consensus bug."
    }
  ];

  const rows = rungs.map((rung) => {
    const targetCell = append(el("td"), el("strong", "", rung.title));
    if (rung.subtitle) targetCell.append(el("span", "subline", rung.subtitle));
    if (rung.addresses.length) {
      const links = el("div", "ladder-links");
      for (const [address, text] of rung.addresses) links.append(addressLink(address, text));
      targetCell.append(links);
    }
    const barrierCell = append(el("td"), el("span", "mono", rung.bits));
    if (rung.bitsSub) barrierCell.append(el("span", "subline", rung.bitsSub));
    const workCell = append(el("td"), el("span", "mono", rung.classical), el("span", "subline mono", rung.quantum));
    const bountyCell = append(el("td", "num"), el("strong", "", rung.bounty));
    if (rung.bountySub) bountyCell.append(el("span", "subline", rung.bountySub));
    const statusCell = append(el("td"), badge(rung.status, rung.statusTone), el("span", "subline", rung.note));
    const cells = [targetCell, barrierCell, workCell, bountyCell, statusCell];
    cells.forEach((cell, index) => { cell.dataset.label = columns[index]; });
    return append(el("tr"), ...cells);
  });
  tbody.replaceChildren(...rows);
  renderBobberChart(state.puzzles, price);
}

function updateBobberReadout(item, btcUsd, priceLabel) {
  const readout = byId("bobber-chart-readout");
  if (!readout || !item) return;
  const shortUsd = (value) => format(value, compactRiskCost).replace(/K$/, "k");
  let bountyHead = item.bountyText ?? missing;
  let bountySub = "";
  if (item.bountyBtc != null) {
    const usdStr = "~" + shortUsd(item.bountyBtc * btcUsd);
    bountyHead = format(item.bountyBtc, hundredths) + " BTC (" + usdStr + ")";
    bountySub = item.status === "SOLVED"
      ? "Claimed (" + priceLabel + ")"
      : "Live value (" + priceLabel + ")";
  } else if (item.id === "weak_rng") {
    bountySub = "Commodity bot sweeps";
  } else {
    bountySub = "Aggregate exposed / locked supply";
  }
  const statusDetail = item.status === "SOLVED" && item.id === "135"
    ? "PROVEN CEILING"
    : item.status === "INTACT" && item.id === "140"
      ? "First bobber above GPU break-even"
      : item.note;
  readout.replaceChildren(
    append(el("div"), el("span", "", "Milestone"), el("strong", "", item.title), el("small", "", item.barrier)),
    append(el("div"), el("span", "", "Classical GPU cost"), el("strong", "mono", item.costDisplay), el("small", "mono", item.gpuYrsLabel)),
    append(el("div"), el("span", "", "Live bounty"), el("strong", "mono", bountyHead), el("small", "", bountySub)),
    append(el("div"), el("span", "", "Bobber status"), badge(item.status, ladderBadgeStyle(item.status)), el("small", "", statusDetail))
  );
}

function renderBobberChart(liveItems = state.puzzles, price = activeBtcPrice().price) {
  const container = byId("bobber-chart");
  if (!container) return;
  const { price: activePrice, priceLabel } = activeBtcPrice();
  const btcUsd = Number.isFinite(number(price)) && number(price) > 0 ? number(price) : activePrice;
  const items = Array.isArray(liveItems) ? liveItems : [];
  const byNum = new Map(items.map((item) => [number(item.number), item]));
  const livePuzzle = (num, fallbackBtc, fallbackStatus) => {
    const item = byNum.get(num);
    const rawBtc = item?.bounty_btc != null ? number(item.bounty_btc) : NaN;
    const rawCost = item?.est_gpu_cost_usd != null ? number(item.est_gpu_cost_usd) : NaN;
    const rawGpuYrs = item?.classical_gpu_years != null ? number(item.classical_gpu_years) : NaN;
    return {
      status: String(item?.status ?? fallbackStatus).toUpperCase(),
      bountyBtc: Number.isFinite(rawBtc) ? rawBtc : fallbackBtc,
      costUsd: Number.isFinite(rawCost) && rawCost > 0 ? rawCost : null,
      gpuYrs: Number.isFinite(rawGpuYrs) && rawGpuYrs > 0 ? rawGpuYrs : null
    };
  };
  const fmtCost = (val) => "~" + format(val, compactRiskCost).replace(/k$/i, "K");
  const makePuzzle = (num, barrier, defaultCost, costLabel, gpuYrsLabel, defaultStatus, defaultBtc, note) => {
    const live = livePuzzle(num, defaultBtc, defaultStatus);
    const costUsd = live.costUsd ?? defaultCost;
    const costDisplay = live.costUsd ? fmtCost(costUsd) : costLabel;
    return {
      id: String(num),
      number: num,
      label: "#" + num,
      shortLabel: String(num),
      title: "Puzzle #" + num,
      barrier,
      offScale: false,
      costUsd,
      costDisplay,
      compactCostLabel: costDisplay.replace(/^~/, ""),
      gpuYrsLabel,
      status: live.status,
      bountyBtc: live.bountyBtc,
      note
    };
  };
  const p71 = livePuzzle(71, 7.10, "INTACT");
  const milestones = [
    {
      id: "weak_rng",
      number: null,
      label: "Weak RNG",
      shortLabel: "Weak",
      title: "Weak RNG (<=48b)",
      barrier: "<=48-bit entropy flaw",
      offScale: false,
      costUsd: 100,
      costDisplay: "<$1",
      compactCostLabel: "<$1",
      gpuYrsLabel: "Seconds-hours (1 GPU)",
      status: "BROKEN",
      bountyBtc: null,
      bountyText: "Drained instantly",
      note: "Continuous bot sweeps (Milk Sad, Randstorm, Profanity)."
    },
    makePuzzle(120, "120-bit ECDLP (2020, exposed pubkey)", 1381, "~$1.4K", "~0.46 GPU-yr", "SOLVED", 12.0, "Solved 2020 with Kangaroo."),
    makePuzzle(125, "125-bit ECDLP (2022, exposed pubkey)", 7813, "~$7.8K", "~2.6 GPU-yrs", "SOLVED", 12.5, "Solved 2022 with Kangaroo."),
    makePuzzle(130, "130-bit ECDLP (2024, exposed pubkey)", 44194, "~$44K", "~14.7 GPU-yrs", "SOLVED", 13.0, "Solved 2024 with Kangaroo."),
    makePuzzle(135, "135-bit ECDLP (2025, exposed pubkey)", 250000, "~$250K", "83.3 GPU-yrs (200 GPUs x 5 mo)", "SOLVED", 13.5, "Proven classical ECDLP ceiling."),
    makePuzzle(140, "140-bit ECDLP (exposed pubkey)", 1406250, "~$1.41M", "469 GPU-yrs", "INTACT", 14.0000288, "First bobber above GPU break-even."),
    makePuzzle(145, "145-bit ECDLP (exposed pubkey)", 7954951, "~$7.95M", "2,652 GPU-yrs", "INTACT", 14.500006, "~11x above bounty classically."),
    makePuzzle(150, "150-bit ECDLP (exposed pubkey)", 45000000, "~$45.0M", "15,000 GPU-yrs", "INTACT", 15.000016, "~60x beyond classical GPU economics."),
    makePuzzle(155, "155-bit ECDLP (exposed pubkey)", 254558441, "~$255M", "84,853 GPU-yrs", "INTACT", 15.500116, "Effectively unreachable classically."),
    makePuzzle(160, "160-bit ECDLP (exposed pubkey)", 1440000000, "~$1.44B", "480,000 GPU-yrs", "INTACT", 16.00123082, "Highest active ECDLP puzzle bobber."),
    {
      id: "ecc256",
      number: null,
      label: "256b ECC",
      shortLabel: "256b",
      title: "256-bit ECC / NUMS",
      barrier: "Full secp256k1 (Shor only)",
      offScale: true,
      costUsd: null,
      costDisplay: "Off-scale (2^128 · Shor only)",
      compactCostLabel: "2^128",
      gpuYrsLabel: "2^128 EC ops (Shor ~2,330 qubits)",
      status: "INTACT",
      bountyBtc: null,
      bountyText: "847.65 BTC NUMS · 6.70M BTC (>20 BTC keys)",
      note: "Full ECC threshold. Key-path spend requires Shor."
    },
    {
      id: "hash160",
      number: null,
      label: "HASH160",
      shortLabel: "H160",
      title: "HASH160 Burns",
      barrier: "160-bit preimage + ECC",
      offScale: true,
      costUsd: null,
      costDisplay: "Off-scale (2^160 · ~2^80 Grover+Shor)",
      compactCostLabel: "2^160",
      gpuYrsLabel: "2^160 hashes (Grover + Shor)",
      status: "INTACT",
      bountyBtc: null,
      bountyText: "2,954+ BTC burns · 12.90M BTC hidden",
      note: "Hardest barrier on Bitcoin; Shor alone cannot touch hidden keys."
    }
  ];

  const width = Math.max(240, container.clientWidth || 760);
  const compact = width < 600;
  const height = compact ? 292 : 346;
  const left = compact ? 44 : 58;
  const right = width - (compact ? 10 : 18);
  const breakTop = 34;
  const breakGapY = 58;
  const plotTop = 74;
  const plotBottom = height - (compact ? 38 : 42);
  const logMin = 1.5;
  const logMax = 10;
  const yCost = (val) => {
    const clamped = Math.max(Math.pow(10, logMin), Math.min(1e10, val));
    return plotBottom - (Math.log10(clamped) - logMin) / (logMax - logMin) * (plotBottom - plotTop);
  };
  const slotW = (right - left) / milestones.length;
  const barW = Math.max(10, Math.min(compact ? 22 : 42, slotW * (compact ? 0.62 : 0.60)));
  const cx = (i) => left + (i + 0.5) * slotW;

  let ceilingIdx = 0;
  for (let i = 0; i < milestones.length; i++) {
    if (!milestones[i].offScale && (milestones[i].status === "SOLVED" || milestones[i].status === "BROKEN")) {
      ceilingIdx = i;
    }
  }
  const ceilingItem = milestones[ceilingIdx];
  const frontierX = left + (ceilingIdx + 1) * slotW;

  const plot = svg("svg", {
    viewBox: "0 0 " + width + " " + height,
    height,
    role: "group",
    "aria-label": "Proof of cryptographic work demonstrated on Bitcoin vs. classical GPU cost"
  });

  const defs = svg("defs");
  const addHatch = (id, bg, strokeColor) => {
    const pat = svg("pattern", { id, width: 6, height: 6, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" });
    pat.append(
      svg("rect", { x: 0, y: 0, width: 6, height: 6, fill: bg }),
      svg("line", { x1: 0, y1: 0, x2: 0, y2: 6, stroke: strokeColor, "stroke-width": 2 })
    );
    defs.append(pat);
  };
  addHatch("bobber-hatch-amber", "#fef3c7", "#d97706");
  addHatch("bobber-hatch-orange", "#ffedd5", "#c2410c");
  addHatch("bobber-hatch-red", "#fceceb", "#b91c1c");
  addHatch("bobber-hatch-slate", "#f1f5f9", "#334155");
  plot.append(defs);

  // Solved region warm sage tint + off-scale band tint
  plot.append(
    svg("rect", {
      x: left,
      y: plotTop,
      width: Math.max(0, frontierX - left),
      height: plotBottom - plotTop,
      fill: "#f3f6f2"
    }),
    svg("rect", {
      x: left,
      y: breakTop - 10,
      width: Math.max(0, right - left),
      height: plotTop - (breakTop - 10) - 4,
      fill: "#faf9f6"
    })
  );

  // Horizontal log10 gridlines ($100 .. $10B)
  const ticks = [
    [1e2, "$100"],
    [1e4, "$10K"],
    [1e6, "$1M"],
    [1e8, "$100M"],
    [1e10, "$10B"]
  ];
  for (const [val, text] of ticks) {
    const ty = yCost(val);
    plot.append(
      svg("line", { x1: left, x2: right, y1: ty, y2: ty, class: "bobber-gridline" }),
      svg("text", { x: left - 6, y: ty + 3, "text-anchor": "end" }, text)
    );
  }
  plot.append(svg("line", { x1: left, x2: right, y1: plotBottom, y2: plotBottom, stroke: "#cfcbc2", "stroke-width": 1 }));

  // Off-scale break band separator & label
  const firstOffScaleEdge = cx(10) - barW / 2 - (compact ? 6 : 10);
  plot.append(
    svg("line", { x1: left, x2: right, y1: breakGapY + 6, y2: breakGapY + 6, stroke: "#d6d3cb", "stroke-dasharray": "2 3" }),
    svg("text", {
      x: Math.max(frontierX + 6, firstOffScaleEdge),
      y: breakTop + 12,
      "text-anchor": "end",
      fill: "#666d77",
      "font-size": compact ? 8.5 : 9.5,
      "font-weight": 600
    }, compact ? "Off-scale (2^128+)" : "Off-scale (2^128+ / Quantum only)")
  );

  // Puzzle #71 hash-only frontier callout pill in open upper-left quadrant
  const pillW = Math.max(84, Math.min(compact ? 112 : 340, frontierX - left - (compact ? 10 : 18)));
  const pillX = left + (compact ? 5 : 9);
  const pillY = plotTop + (compact ? 6 : 8);
  const pillH = compact ? 28 : 22;
  plot.append(
    svg("rect", {
      x: pillX,
      y: pillY,
      width: pillW,
      height: pillH,
      rx: 3,
      fill: "#ffffff",
      stroke: "#cfcbc2",
      "stroke-width": 1
    })
  );
  if (compact) {
    plot.append(
      svg("text", { x: pillX + 6, y: pillY + 11, fill: "#161616", "font-size": 8, "font-weight": 600 },
        "#71 hash · " + format(p71.bountyBtc, hundredths) + " BTC"),
      svg("text", { x: pillX + 6, y: pillY + 22, fill: "#15803d", "font-size": 8, "font-weight": 700 },
        "71-bit · " + p71.status)
    );
  } else {
    plot.append(
      svg("text", { x: pillX + 8, y: pillY + 14.5, fill: "#161616", "font-size": 9.5, "font-weight": 600 },
        "Hash-only frontier: Puzzle #71 (71-bit, " + format(p71.bountyBtc, hundredths) + " BTC) · " + p71.status)
    );
  }

  // Proven Classical Ceiling vertical dashed frontier line
  const frontierLabelText = (compact ? "PROVEN CEILING · " : "PROVEN CEILING · ")
    + ceilingItem.label + " (" + ceilingItem.costDisplay + ")";
  const clampedFrontierTextX = Math.max(left + 78, Math.min(right - 78, frontierX));
  plot.append(
    svg("line", {
      x1: frontierX,
      x2: frontierX,
      y1: 22,
      y2: plotBottom,
      class: "bobber-frontier-line",
      "data-frontier": ceilingItem.id
    }),
    svg("text", {
      x: clampedFrontierTextX,
      y: 16,
      "text-anchor": "middle",
      class: "bobber-frontier-label"
    }, frontierLabelText)
  );

  // Live puzzle bounty horizontal dashed reference line (14.5 * btcUsd)
  const refBountyUsd = 14.5 * btcUsd;
  const bountyLineY = yCost(refBountyUsd);
  const bountyLineText = (compact ? "Bounty " : "Live puzzle bounty (")
    + fmtCost(refBountyUsd) + (compact ? "" : ")");
  const bountyTextY = Math.max(pillY + pillH + 14, Math.min(yCost(1e4) - 18, bountyLineY - 6));
  plot.append(
    svg("line", {
      x1: left,
      x2: cx(9) + barW / 2,
      y1: bountyLineY,
      y2: bountyLineY,
      class: "bobber-bounty-line",
      "data-bounty-line": "true"
    }),
    svg("text", {
      x: left + (compact ? 6 : 10),
      y: bountyTextY,
      class: "bobber-bounty-label"
    }, bountyLineText)
  );

  // Bar groups + diamond bounty markers
  const selectionRings = new Map();
  const barPalette = (item) => {
    if (item.id === "weak_rng") return { fill: "#161616", stroke: "#161616" };
    if (item.status === "SOLVED" || item.status === "BROKEN") return { fill: "#15803d", stroke: "#14532d" };
    if (item.id === "140") return { fill: "url(#bobber-hatch-amber)", stroke: "#d97706" };
    if (item.id === "145" || item.id === "150") return { fill: "url(#bobber-hatch-orange)", stroke: "#c2410c" };
    if (item.id === "155" || item.id === "160") return { fill: "url(#bobber-hatch-red)", stroke: "#b91c1c" };
    if (item.id === "ecc256") return { fill: "url(#bobber-hatch-slate)", stroke: "#334155" };
    return { fill: "url(#bobber-hatch-red)", stroke: "#b91c1c" };
  };

  if (!milestones.some((m) => m.id === state.bobberSelectedId)) state.bobberSelectedId = "135";

  const selectMilestone = (id) => {
    const item = milestones.find((m) => m.id === id);
    if (!item) return;
    state.bobberSelectedId = id;
    for (const [key, ring] of selectionRings.entries()) {
      ring.setAttribute("visibility", key === id ? "visible" : "hidden");
    }
    updateBobberReadout(item, btcUsd, priceLabel);
  };

  const groups = [];
  milestones.forEach((item, i) => {
    const xCenter = cx(i);
    const bx = xCenter - barW / 2;
    const topY = item.offScale ? breakTop : yCost(item.costUsd);
    const barH = Math.max(4, plotBottom - topY);
    const { fill, stroke } = barPalette(item);
    const group = svg("g", {
      class: "bobber-bar-group",
      tabindex: 0,
      role: "button",
      "aria-label": item.title + ", " + item.costDisplay + ", " + item.status,
      "data-milestone-id": item.id
    });

    const ring = svg("rect", {
      x: bx - 3,
      y: topY - 3,
      width: barW + 6,
      height: barH + 5,
      rx: 2,
      class: "bobber-selection-ring",
      visibility: item.id === state.bobberSelectedId ? "visible" : "hidden"
    });
    selectionRings.set(item.id, ring);

    group.append(
      svg("rect", {
        x: bx,
        y: topY,
        width: barW,
        height: barH,
        rx: 1.5,
        fill,
        stroke,
        "stroke-width": 1.5
      })
    );

    if (item.offScale) {
      // Diagonal break cutout across off-scale bar
      const d = "M" + (bx - 2) + " " + (breakGapY + 5)
        + " L" + (bx + barW + 2) + " " + (breakGapY - 2)
        + " L" + (bx + barW + 2) + " " + (breakGapY + 5)
        + " L" + (bx - 2) + " " + (breakGapY + 12) + " Z";
      group.append(
        svg("path", { d, fill: "#ffffff" }),
        svg("line", { x1: bx - 1, x2: bx + barW + 1, y1: breakGapY + 5, y2: breakGapY - 2, stroke, "stroke-width": 1.4 }),
        svg("line", { x1: bx - 1, x2: bx + barW + 1, y1: breakGapY + 12, y2: breakGapY + 5, stroke, "stroke-width": 1.4 })
      );
    }

    let diamondY = null;
    if (item.bountyBtc != null) {
      diamondY = yCost(item.bountyBtc * btcUsd);
      const r = compact ? 4.2 : 5.2;
      const pts = [
        xCenter + "," + (diamondY - r),
        (xCenter + r) + "," + diamondY,
        xCenter + "," + (diamondY + r),
        (xCenter - r) + "," + diamondY
      ].join(" ");
      group.append(
        svg("polygon", {
          points: pts,
          fill: "#1e4e79",
          stroke: "#ffffff",
          "stroke-width": 1.4,
          "data-bounty-marker": String(item.number)
        })
      );
    }

    // Value label cleanly positioned above bar (or above diamond if diamond sits just above bar)
    const barLabelText = compact ? item.compactCostLabel : item.costDisplay.replace("Off-scale (", "").replace(/ ·.*/, "");
    const labelAnchorY = diamondY != null && diamondY < topY && topY - diamondY < 18
      ? diamondY - 7
      : topY - 6;
    const safeLabelY = Math.max(item.offScale ? 26 : plotTop + 10, labelAnchorY);
    group.append(
      svg("text", {
        x: xCenter,
        y: safeLabelY,
        "text-anchor": "middle",
        class: "bobber-bar-value",
        "font-size": compact ? 8 : 9.5
      }, barLabelText)
    );

    // X-axis category label
    group.append(
      svg("text", {
        x: xCenter,
        y: plotBottom + (compact ? 15 : 17),
        "text-anchor": "middle",
        class: "bobber-x-label",
        "font-size": compact ? 8.5 : 10
      }, compact ? item.shortLabel : item.label)
    );

    // Full-column transparent hit target + focus ring
    group.append(
      ring,
      svg("rect", {
        x: left + i * slotW,
        y: breakTop - 6,
        width: slotW,
        height: plotBottom - (breakTop - 6) + 24,
        fill: "transparent",
        class: "bobber-focus-ring"
      })
    );

    const activate = () => selectMilestone(item.id);
    group.addEventListener("mouseenter", activate);
    group.addEventListener("focus", activate);
    group.addEventListener("click", activate);
    group.addEventListener("keydown", (event) => {
      const nextIdx = {
        ArrowLeft: (i - 1 + milestones.length) % milestones.length,
        ArrowRight: (i + 1) % milestones.length,
        Home: 0,
        End: milestones.length - 1
      }[event.key];
      if (nextIdx != null) {
        event.preventDefault();
        groups[nextIdx].focus();
        selectMilestone(milestones[nextIdx].id);
      } else if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        activate();
      }
    });
    groups.push(group);
    plot.append(group);
  });

  if (!compact) {
    plot.append(
      svg("text", { x: left + 8, y: plotBottom + 33, fill: "#15803d", "font-size": 9.5, "font-weight": 600 },
        "PROVEN / SOLVED CLASSICAL WORK"),
      svg("text", { x: frontierX + 8, y: plotBottom + 33, fill: "#b45309", "font-size": 9.5, "font-weight": 600 },
        "INTACT BOBBERS (ABOVE RENTED-GPU BREAK-EVEN)")
    );
  }

  container.replaceChildren(plot);
  container.bobberChart = { plot, milestones, select: selectMilestone };
  selectMilestone(state.bobberSelectedId);
}

async function loadPuzzles() {
  const puzzles = await api("/api/puzzles");
  state.puzzles = puzzles.items ?? [];
  renderComplexityLadder();
}

function setMessage(text, error = false) {
  const message = byId("alerts-message");
  message.hidden = !text;
  message.classList.toggle("error", error);
  message.textContent = text;
}

function alertError(error) {
  return [401, 403, 404, 405].includes(error.status)
    ? "Public alerts are unavailable on this server."
    : error.message;
}

function renderAlertState() {
  const hasPush = state.browserPush || number(state.pushDevicesCount) > 0;
  const active = Boolean(hasPush || state.alertSettings?.webhook_url || state.alertSettings?.ntfy_topic);
  const action = byId("header-action");
  action.querySelector(".alerts-dot").hidden = !active;
  action.querySelector(".sr-only").hidden = !active;
  const test = byId("test-push");
  test.disabled = !active || test.dataset.busy === "true";
}

function applyAlertSettings(settings) {
  state.alertSettings = { ...state.alertSettings, ...settings };
  const fields = byId("preferences").elements;
  fields.min_severity.value = state.alertSettings.min_severity ?? "INFO";
  if (!fields.min_severity.value) fields.min_severity.value = "INFO";
  fields.webhook_url.value = state.alertSettings.webhook_url ?? "";
  fields.ntfy_topic.value = state.alertSettings.ntfy_topic ?? "";
  renderAlertState();
}

let settingsRequest;
let pushRevision = 0;
function loadAlertSettings() {
  if (settingsRequest) return settingsRequest;
  const form = byId("preferences");
  const submit = form.querySelector("[type=submit]");
  const fields = [...form.querySelectorAll("input, select")];
  for (const field of [...fields, submit]) field.disabled = true;
  const revision = pushRevision;
  settingsRequest = api("/api/alerts/me").then((result) => {
    if (revision === pushRevision) {
      state.pushDevicesCount = result.push_devices_count;
    }
    applyAlertSettings(result);
    syncPushToggle();
  }).finally(() => {
    settingsRequest = null;
    for (const field of [...fields, submit]) field.disabled = false;
  });
  return settingsRequest;
}

function openAlerts() {
  const dialog = byId("alerts-dialog");
  if (dialog.open) return;
  setMessage("");
  dialog.showModal();
  if (staticMode) return;
  if (!state.alertSettings) {
    loadAlertSettings().catch((error) => {
      if (dialog.open) setMessage(alertError(error), true);
    });
  }
  syncPushToggle();
}

function connection(text, status) {
  const indicator = byId("stream-status");
  indicator.dataset.state = status;
  indicator.title = text;
  indicator.lastElementChild.textContent = text;
}

function toast(title, text, style = "info") {
  const container = byId("alerts-dialog").open ? dialogToasts() : byId("toasts");
  const item = append(el("div", "toast " + style),
    numeralText(el("strong"), title),
    numeralText(el("p"), text));
  container.append(item);
  while (container.children.length > 4) container.firstElementChild.remove();
  setTimeout(() => item.remove(), 8000);
}

function dialogToasts() {
  const dialog = byId("alerts-dialog");
  let container = dialog.querySelector(".dialog-toasts");
  if (!container) {
    container = el("div", "dialog-toasts");
    container.setAttribute("aria-live", "polite");
    dialog.append(container);
  }
  return container;
}

function announceEvent(event) {
  const key = String(event.id) + (hasVerdict(event) ? ":verdict" : ":movement");
  if (state.announced.has(key)) return;
  state.announced.add(key);
  if (state.announced.size > 100) state.announced.delete(state.announced.values().next().value);
  const amount = eventAmount(event);
  const movement = "Tier " + (event.tier ?? missing) + (amount === missing ? "" : " · " + amount);
  const risk = number(event.p_break);
  const text = hasVerdict(event) && Number.isFinite(risk) ? movement + " · Rule score " + ruleScore(risk) : movement;
  const prefix = event.is_simulated || event.simulated ? "Simulation: " : "";
  toast(prefix + (hasVerdict(event) ? verdictLabel(event.verdict) : "Movement reported"), text, tone(event.severity ?? event.verdict));
}

function receiveEvent(event) {
  if (!storeEvent(event)) return;
  const current = state.events.get(String(event.id)).event;
  renderEvents();
  announceEvent(current);
}

let statusRefresh;
let testToastAt = 0;
function scheduleStatus() {
  clearTimeout(statusRefresh);
  statusRefresh = setTimeout(() => loadStatus().catch(() => {}), 500);
}

function announceTest(message) {
  if (Date.now() - testToastAt < 3000) return;
  testToastAt = Date.now();
  toast("A dashboard test event was broadcast", typeof message === "string" ? message : "Test notification");
}

const streamRetryDelays = [2000, 4000, 8000, 15000, 30000];
let streamRetryIndex = 0;
let streamRetryTimer = null;

function connectStream() {
  if (streamRetryTimer !== null) {
    clearTimeout(streamRetryTimer);
    streamRetryTimer = null;
  }
  if (staticMode) {
    connection("Pages snapshot", "snapshot");
    return;
  }
  state.stream?.close();
  connection("Connecting event feed", "pending");
  if (!window.EventSource) {
    connection("Live event feed unavailable", "offline");
    return;
  }
  const stream = new EventSource("/api/stream");
  state.stream = stream;
  stream.onopen = () => {
    if (state.stream !== stream) return;
    streamRetryIndex = 0;
    if (streamRetryTimer !== null) {
      clearTimeout(streamRetryTimer);
      streamRetryTimer = null;
    }
    connection("Event feed connected", "live");
    loadEvents().catch(() => {});
    refreshLiveActivity().catch(() => {});
  };
  stream.onerror = () => {
    if (state.stream !== stream) return;
    const closed = stream.readyState === EventSource.CLOSED;
    connection(closed ? "Event feed offline" : "Reconnecting event feed", closed ? "offline" : "pending");
    if (closed && streamRetryTimer === null) {
      const delay = streamRetryDelays[streamRetryIndex];
      streamRetryIndex = Math.min(streamRetryIndex + 1, streamRetryDelays.length - 1);
      streamRetryTimer = setTimeout(() => {
        streamRetryTimer = null;
        if (state.stream === stream) connectStream();
      }, delay);
    }
  };
  function read(frame) {
    if (state.stream !== stream) return null;
    try { return parseEvents(frame.data); } catch { return null; }
  }
  for (const type of ["event", "alarm"]) {
    stream.addEventListener(type, (frame) => {
      const data = read(frame);
      if (!data) return;
      receiveEvent(data.event ?? data);
      scheduleStatus();
    });
  }
  stream.addEventListener("heartbeat", (frame) => {
    const summary = read(frame);
    if (!summary || !applyLiveHeartbeat(summary, true)) return;
    // Apply the scanner frame immediately, then reconcile the remaining sweep fields.
    fetchLiveHeartbeat().then((payload) => {
      if (state.stream === stream) applyLiveHeartbeat(payload);
    }).catch(() => {});
  });
  stream.addEventListener("push_test", (frame) => {
    const data = read(frame);
    if (data) announceTest(data.message ?? data.body);
  });
}

function bind(selector, handler) {
  const element = byId(selector);
  element.addEventListener(element.tagName === "FORM" ? "submit" : "click", async (event) => {
    event.preventDefault();
    if (element.dataset.busy === "true") return;
    const control = element.tagName === "FORM" ? element.querySelector("[type=submit]") : element;
    element.dataset.busy = "true";
    control.disabled = true;
    try {
      await handler(element);
    } catch (error) {
      if (selector === "simulate") toast("Simulation failed", error.message, "break");
      else setMessage(alertError(error), true);
    } finally {
      delete element.dataset.busy;
      control.disabled = false;
      if (selector === "test-push") renderAlertState();
    }
  });
}

function preferences(form) {
  return {
    min_severity: form.elements.min_severity.value,
    webhook_url: form.elements.webhook_url.value.trim() || null,
    ntfy_topic: form.elements.ntfy_topic.value.trim() || null
  };
}

function approveDelivery(values) {
  const recipients = [];
  if (values.webhook_url && values.webhook_url !== state.alertSettings?.webhook_url) {
    const target = new URL(values.webhook_url);
    if (target.protocol !== "https:") throw new Error("Enter an HTTPS webhook URL.");
    if (target.username || target.password || target.hash) throw new Error("Use a webhook URL without embedded credentials or a fragment.");
    recipients.push("Send signed alert event data to the webhook at " + target.origin + " using the URL you entered?");
  }
  if (values.ntfy_topic && values.ntfy_topic !== state.alertSettings?.ntfy_topic) {
    recipients.push("Send alert contents and your topic name to ntfy.sh for mobile notification delivery?");
  }
  return !recipients.length || window.confirm(recipients.join("\n\n"));
}

function pushSupported() {
  return window.isSecureContext && "serviceWorker" in navigator && "Notification" in window && "PushManager" in window;
}

const pushMarker = "canary-push-endpoint";
let browserPushEndpoint = storageGet(pushMarker);
let pushBusy = false;

function showBrowserPush(enabled, canToggle, message = "") {
  state.browserPush = enabled;
  const toggle = byId("enable-push");
  toggle.checked = enabled;
  toggle.disabled = !canToggle || pushBusy;
  byId("push-toggle-label").textContent = enabled ? "Disable Push" : "Enable Push";
  const status = byId("push-status");
  status.hidden = !message;
  status.textContent = message;
  renderAlertState();
}

async function syncPushToggle() {
  if (pushBusy) return;
  if (!pushSupported()) {
    showBrowserPush(false, false, "Browser push requires a supported browser on HTTPS or localhost.");
    return;
  }
  try {
    const registration = await navigator.serviceWorker.getRegistration("/");
    const subscription = registration ? await registration.pushManager.getSubscription() : null;
    if (pushBusy) return;
    const enabled = Boolean(subscription && browserPushEndpoint === subscription.endpoint && state.pushDevicesCount !== 0);
    const denied = Notification.permission === "denied";
    showBrowserPush(enabled, enabled || !denied, denied ? "Notifications are blocked in your browser." : "");
  } catch (error) {
    if (!pushBusy) showBrowserPush(false, false, error.message);
  }
}

function decodeVapid(key) {
  const base64 = key.replace(/-/g, "+").replace(/_/g, "/");
  const bytes = Uint8Array.from(atob(base64.padEnd(Math.ceil(base64.length / 4) * 4, "=")), (character) => character.charCodeAt(0));
  if (bytes.length !== 65 || bytes[0] !== 4) throw new Error("Invalid VAPID public key.");
  return bytes;
}

function waitForWorker(registration) {
  if (registration.active?.state === "activated") return Promise.resolve(registration);
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("Service worker activation timed out.")), 10000);
    navigator.serviceWorker.ready.then((ready) => {
      clearTimeout(timer);
      resolve(ready);
    }, (error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

async function updatePush(enabled) {
  if (enabled) {
    const accepted = window.confirm("Share this browser’s notification address and notification keys with Crypto Canary? Crypto Canary will use your browser’s notification provider to deliver alerts.");
    if (!accepted) return null;
    if (await Notification.requestPermission() !== "granted") throw new Error("Allow notifications in this site’s browser settings.");
    const { public_key: publicKey } = await api("/api/push/vapid-public-key");
    const registration = await waitForWorker(await navigator.serviceWorker.register("/sw.js", { scope: "/" }));
    const existing = await registration.pushManager.getSubscription();
    const subscription = existing ?? await registration.pushManager.subscribe({
      userVisibleOnly: true,
      applicationServerKey: decodeVapid(publicKey)
    });
    const json = subscription.toJSON();
    try {
      const result = await api("/api/push/subscribe", "POST", { endpoint: json.endpoint, keys: json.keys });
      browserPushEndpoint = json.endpoint;
      storageSet(pushMarker, browserPushEndpoint);
      return result;
    } catch (error) {
      if (!existing) await subscription.unsubscribe().catch(() => {});
      throw error;
    }
  }

  const registration = await navigator.serviceWorker.getRegistration("/");
  const subscription = registration ? await registration.pushManager.getSubscription() : null;
  const endpoint = subscription?.endpoint ?? browserPushEndpoint;
  const result = endpoint ? await api("/api/push/subscribe", "DELETE", { endpoint }) : {};
  browserPushEndpoint = null;
  storageSet(pushMarker, null);
  if (subscription) await subscription.unsubscribe().catch(() => {});
  return result;
}

const walletVerdicts = new Map([
  ["SAFE_AT_REST", ""],
  ["HASH_ONLY_BURN", ""],
  ["EXPOSED_REUSE", "watch"],
  ["EXPOSED_INDEXED", "watch"],
  ["EXPOSED_STRUCTURAL", "watch"],
  ["EMPTY_DO_NOT_REUSE", ""],
  ["CONTRACT_CHECK_SIGNERS", "info"],
  ["UNKNOWN_OFFLINE", ""]
]);
const scriptHash = (scriptType) => scriptType === "P2SH" || scriptType === "P2WSH";
const walletSamples = new Map([
  ["eth-burn", "0x000000000000000000000000000000000000dEaD"],
  ["eth-hidden", "0x2B6eD29A95753C3Ad948348e3e7b1A251080Ffb9"],
  ["btc-reused", "34xp4vRoCGJym3xR7yCVPFHoCNxv4Twseo"],
  ["eth-reused", "0xB3764761E297D6f121e79C32A65829Cd1dDb4D32"]
]);
const walletScamWarning = "Keep your seed phrase private. This check requires no signature.";
const walletInput = byId("wallet-address");
let walletOperation;

function walletFormat(address) {
  if (typeof address !== "string") return null;
  if (/^0x[0-9a-fA-F]{40}$/.test(address)) return { chain: "ETH" };
  if (/^[13][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(address)) {
    return { chain: "BTC", script_type: address.startsWith("1") ? "P2PKH" : "P2SH" };
  }
  if (address !== address.toLowerCase() && address !== address.toUpperCase()) return null;
  const normalized = address.toLowerCase();
  if (/^bc1q[02-9ac-hj-np-z]{38}$/.test(normalized)) return { chain: "BTC", script_type: "P2WPKH" };
  if (/^bc1q[02-9ac-hj-np-z]{58}$/.test(normalized)) return { chain: "BTC", script_type: "P2WSH" };
  if (/^bc1p[02-9ac-hj-np-z]{58}$/.test(normalized)) return { chain: "BTC", script_type: "P2TR" };
  return null;
}

function walletStatus(message, announceOnly = false) {
  const status = byId("wallet-status");
  status.classList.toggle("sr-only", announceOnly);
  status.textContent = message;
}

function resetWalletCheck(clearAddress = false) {
  walletOperation?.abort();
  walletOperation = null;
  if (clearAddress) {
    walletInput.value = "";
    byId("wallet-live").checked = false;
  }
  walletInput.removeAttribute("aria-invalid");
  walletStatus("");
  for (const id of ["wallet-result", "wallet-notices"]) {
    const container = byId(id);
    container.replaceChildren();
    container.hidden = true;
  }
  byId("wallet-footer").hidden = !walletInput.value;
}

function walletHeadline(result) {
  const eth = result.chain === "ETH";
  switch (result.safety_status) {
    case "HASH_ONLY_BURN": return result.headline ?? "Hash-only burn address";
    case "SAFE_AT_REST": return eth ? "No outgoing transactions recorded" : "No previous spend found at this address";
    case "EXPOSED_REUSE": return eth ? "Public key revealed in a previous send" : scriptHash(result.script_type)
      ? "Previous spend found" : "Public key revealed in a previous spend";
    case "EXPOSED_INDEXED": return "Key exposure listed in the registry";
    case "EXPOSED_STRUCTURAL": return result.live_checked
      ? "Taproot output key visible on-chain" : "Taproot address recognized. Funding history unchecked.";
    case "EMPTY_DO_NOT_REUSE": {
      if (eth) return "Zero ETH balance · other assets unchecked";
      if (result.outgoing_count > 0) return "Previously spent · zero BTC balance";
      return result.funded_count > 0 ? "Previously funded · zero BTC balance" : "Empty · never funded";
    }
    case "CONTRACT_CHECK_SIGNERS": return "Code found at this address";
    default: return "Address format recognized";
  }
}

function walletEvidence(result) {
  if (result.safety_status === "HASH_ONLY_BURN") return result.why_summary;
  if (result.registry_unavailable && !result.live_checked) return "Registry unavailable. Only the address format was checked.";
  if (result.safety_status === "EXPOSED_INDEXED" && result.live_checked && (result.nonce ?? result.outgoing_count) === 0) {
    return "The registry records key exposure. The provider reports no outgoing activity.";
  }
  if (result.live_checked && scriptHash(result.script_type) && result.outgoing_count > 0) {
    const recorded = result.safety_status === "EXPOSED_INDEXED" ? "The registry records key exposure. " : "";
    return recorded + "The spend revealed a script. Individual keys were not checked by the provider.";
  }
  if (result.safety_status === "EXPOSED_STRUCTURAL" && !result.live_checked) {
    return "A funded Taproot output includes its public key.";
  }
  return result.why_summary ?? "";
}

function renderWalletCheck(result, address) {
  const verdict = walletHeadline(result);
  const style = result.live_checked || result.safety_status === "EXPOSED_INDEXED"
    ? walletVerdicts.get(result.safety_status) : "";
  const chain = result.chain;
  const balance = chain === "BTC" ? result.balance_btc : result.balance_eth_exact ?? result.balance_eth;
  const displayBalance = balance == null ? null : balance + " " + chain;
  const keyStatus = result.safety_status === "HASH_ONLY_BURN" ? (result.pubkey_exposed === false ? "No public key on-chain" : "Spendability unproven") : result.is_contract ? "Signer exposure unchecked" : result.pubkey_exposed === true
    ? "Exposure recorded" : result.pubkey_exposed === false ? "No exposure found in this check" : "Unchecked";
  const registrySource = result.live_source === "local_index_only";
  const localOnly = registrySource && result.live_lookup_requires_approval;
  const registryName = staticMode ? "Downloaded registry snapshot" : "Crypto Canary registry";
  let source = result.live_source;
  if (registrySource) source = (result.registry_unavailable ? "Registry unavailable" : registryName)
    + (localOnly ? " · Live lookup off" : " · Provider unavailable");
  const unchecked = localOnly ? "Live lookup off" : "Unavailable";
  const fields = [["Chain", chain], ["Address or account type", result.script_type ? scriptLabel(result.script_type) : null],
    [chain === "ETH" ? "ETH balance, excluding tokens" : "BTC balance", displayBalance]];
  fields.push(chain === "ETH" ? ["Account transaction counter (nonce)", result.nonce_exact ?? result.nonce]
    : ["Spent Bitcoin outputs, including pending spends", result.outgoing_count]);
  fields.push(["Public key", keyStatus]);
  if (result.canary_match) {
    const match = result.canary_match;
    fields.push(["Registry match", (match.label || "Watched address") + " · Tier " + (match.subtier || match.tier)]);
  }
  const telemetry = append(el("dl", "wallet-telemetry"), ...fields.map(([name, value]) =>
    append(el("div"), el("dt", "", name), el("dd", "", value ?? unchecked))));
  const header = append(el("div", "wallet-verdict"), badge(verdict, style), el("span", "wallet-source", source));
  if (result.live_lookup_requires_approval) {
    header.append(button("Check via " + walletProvider(chain), () => {
      if (approveWalletLookup(chain, true)) checkWalletAddress(address, true);
    }));
  }
  const summary = append(el("section"), el("h3", "", "Summary"), telemetry);
  const evidence = walletEvidence(result);
  if (evidence) summary.append(el("p", "wallet-status", evidence));
  if (result.safety_status === "HASH_ONLY_BURN") {
    for (const option of result.options ?? []) {
      summary.append(append(el("div", "burn-watch-note"), el("h3", "", option.title), el("p", "", option.detail)));
    }
  }
  const container = byId("wallet-result");
  container.replaceChildren(header, append(el("div", "wallet-diagnostics"), summary));
  const notices = byId("wallet-notices");
  notices.textContent = walletScamWarning;
  notices.hidden = false;
  container.hidden = false;
  walletStatus(verdict + ". Source: " + source, true);
}

function walletProvider(chain) {
  return chain === "BTC" ? "mempool.space" : "ethereum.publicnode.com";
}

async function staticBtcWallet(address, scriptType, signal) {
  const data = await fetchJson("https://mempool.space/api/address/" + encodeURIComponent(address), { ...publicFetchOptions, signal });
  const sources = [data.chain_stats, data.mempool_stats];
  const totals = ["funded_txo_count", "spent_txo_count", "funded_txo_sum", "spent_txo_sum"].map((field) => {
    const values = sources.map((stats) => stats?.[field]);
    if (!values.every((value) => Number.isSafeInteger(value) && value >= 0)) throw new Error("Invalid Bitcoin output statistics");
    return values[0] + values[1];
  });
  const [funded, outgoing, fundedSats, spentSats] = totals;
  if (outgoing > funded || spentSats > fundedSats) throw new Error("Inconsistent Bitcoin output statistics");
  const balance = (fundedSats - spentSats) / 1e8;
  const taproot = scriptType === "P2TR";
  const exposed = taproot ? funded > 0 : outgoing > 0 && scriptHash(scriptType) ? null : outgoing > 0;
  let status = "SAFE_AT_REST";
  if (taproot) status = balance > 0 ? "EXPOSED_STRUCTURAL" : "EMPTY_DO_NOT_REUSE";
  else if (outgoing > 0) status = balance > 0 ? "EXPOSED_REUSE" : "EMPTY_DO_NOT_REUSE";
  return { script_type: scriptType, balance_btc: balance, outgoing_count: outgoing, funded_count: funded,
    safety_status: status, pubkey_exposed: exposed };
}

async function staticEthWallet(address, signal) {
  const methods = ["eth_getBalance", "eth_getTransactionCount", "eth_getCode"];
  const batch = methods.map((method, index) => ({ jsonrpc: "2.0", id: index + 1, method, params: [address, "latest"] }));
  const data = await fetchJson("https://ethereum.publicnode.com", {
    ...publicFetchOptions, method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(batch), signal
  });
  if (!Array.isArray(data) || data.length !== batch.length || data.some((reply) => reply.error)) {
    throw new Error("Invalid Ethereum RPC batch");
  }
  const results = new Map(data.map(({ id, result }) => [id, result]));
  const [balance, nonce, code] = batch.map(({ id }) => results.get(id));
  if (![balance, nonce].every((value) => typeof value === "string" && /^0x[0-9a-f]+$/i.test(value)) ||
      typeof code !== "string" || !/^0x(?:[0-9a-f]{2})*$/i.test(code)) throw new Error("Invalid Ethereum RPC result");

  const wei = BigInt(balance);
  const unit = 10n ** 18n;
  const fraction = String(wei % unit).padStart(18, "0").replace(/0+$/, "");
  const exact = String(wei / unit) + (fraction ? "." + fraction : "");
  const txCount = BigInt(nonce);
  const contract = code.length > 2;
  let status = "SAFE_AT_REST";
  if (contract) status = "CONTRACT_CHECK_SIGNERS";
  else if (txCount > 0n) status = wei > 0n ? "EXPOSED_REUSE" : "EMPTY_DO_NOT_REUSE";
  return { script_type: contract ? "CONTRACT" : "EOA", balance_eth: Number(exact), balance_eth_exact: exact,
    nonce: txCount <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(txCount) : String(txCount), is_contract: contract,
    safety_status: status, pubkey_exposed: !contract && txCount > 0n };
}

function hashOnlyBurnAssessment(chain, scriptType, liveChecked, match) {
  const eth = chain === "ETH";
  const candidate = /candidate|message-encoded/i.test(match?.label ?? "") || match?.subtier === "0C" || scriptHash(scriptType);
  const commitment = eth ? "Ethereum addresses are 160-bit Keccak-256 hashes of public keys."
    : scriptType === "P2SH" ? "Bitcoin P2SH addresses commit to a redeem script via HASH160, not a public-key hash."
      : scriptType === "P2WSH" ? "Bitcoin P2WSH addresses commit to a witness script via SHA-256, not a public-key hash."
        : "Bitcoin P2PKH addresses commit to a public key via HASH160.";
  const evidence = candidate ? "This is a speculative burn candidate; an unknown spending key or script is not proof of unspendability."
    : "This address is tracked as a canonical burn with no known spending key.";
  return {
    safety_status: "HASH_ONLY_BURN", risk_level: candidate ? "INFO" : "SAFE", pubkey_exposed: candidate ? null : false,
    headline: candidate ? "Hash-only burn candidate · spendability unproven" : "Hash-only burn address · no public key on-chain",
    why_summary: commitment + " " + evidence + " An exposed-key ECC break alone does not establish spendability."
      + (liveChecked ? eth ? " Live provider reports nonce 0." : " Live provider reports 0 spent outputs." : ""),
    options: [{
      title: "Why Crypto Canary watches this address",
      detail: "Watched as a hash-preimage and protocol-bug control. An exposed-key ECC break alone does not establish spendability."
    }]
  };
}

async function staticWalletCheck(address, shape, live, signal) {
  const { chain, script_type: scriptType } = shape;
  const normalize = (value) => chain === "ETH" || /^bc1/i.test(value) ? value.toLowerCase() : value;
  const normalized = normalize(address);
  const rows = await staticNotableIndex().catch(() => null);
  const match = rows?.find((item) => item.chain === chain && normalize(item.address) === normalized);
  const exposed = match?.exposure_class?.startsWith("EXPOSED") ?? false;
  const burn = scriptType !== "P2TR" && (match?.exposure_class === "BURN" || match?.subtier === "0B");
  const local = {
    chain, script_type: burn ? scriptType ?? null : scriptType ?? match?.script_type, ...(match ? { canary_match: match } : {}),
    safety_status: exposed ? "EXPOSED_INDEXED" : scriptType === "P2TR" ? "EXPOSED_STRUCTURAL" : "UNKNOWN_OFFLINE",
    pubkey_exposed: exposed ? true : null, registry_unavailable: rows === null,
    live_checked: false, live_source: "local_index_only", live_lookup_requires_approval: !live
  };
  if (burn) Object.assign(local, hashOnlyBurnAssessment(chain, scriptType, false, match));
  if (!live || signal.aborted) return local;
  try {
    const details = chain === "BTC" ? await staticBtcWallet(normalized, scriptType, signal) : await staticEthWallet(normalized, signal);
    if (exposed && details.pubkey_exposed !== true &&
        ["SAFE_AT_REST", "EXPOSED_REUSE", "EMPTY_DO_NOT_REUSE"].includes(details.safety_status)) {
      details.pubkey_exposed = true;
      if (scriptType === "P2TR") details.why_summary = "The provider reports no funding. The registry records key exposure.";
      else details.safety_status = "EXPOSED_INDEXED";
    }
    if (burn) {
      const outgoing = chain === "ETH" ? details.nonce : details.outgoing_count;
      // Clear the offline burn verdict before applying live evidence.
      const { headline, why_summary, risk_level, options, ...base } = local;
      if (!details.is_contract && outgoing === 0) Object.assign(details, hashOnlyBurnAssessment(chain, scriptType, true, match));
      else if (!details.is_contract && outgoing > 0) {
        Object.assign(details, {
          safety_status: "EXPOSED_REUSE", risk_level: "HIGH", pubkey_exposed: scriptHash(scriptType) ? null : true,
          why_summary: chain === "ETH"
            ? "A signed outgoing transaction from a key-controlled account can reveal its public key."
            : `The provider reports ${outgoing} spent outputs.` + (scriptHash(scriptType) ? " Script signer exposure is unchecked." : " A previous spend revealed the public key.")
        });
      } else if (details.is_contract) {
        details.why_summary = "The provider found code at this address. Signer exposure is unchecked.";
        details.risk_level = "INFO";
      }
      return { ...base, ...details, live_checked: true, live_source: walletProvider(chain) + " (direct)" };
    }
    return { ...local, ...details, live_checked: true, live_source: walletProvider(chain) + " (direct)" };
  } catch {
    return local;
  }
}

async function checkWalletAddress(address, live) {
  walletInput.value = address.trim();
  resetWalletCheck();
  const shape = walletFormat(walletInput.value);
  if (!shape) {
    walletInput.setAttribute("aria-invalid", "true");
    walletStatus("Enter a public BTC or ETH address. Keep recovery phrases and private keys in your wallet.");
    walletInput.focus();
    return;
  }

  trackMetric("wallet_check");
  const operation = new AbortController();
  walletOperation = operation;
  walletStatus("Checking public address exposure…");
  const timeout = setTimeout(() => operation.abort(), 12000);
  let result;
  try {
    if (staticMode) {
      result = await staticWalletCheck(walletInput.value, shape, live, operation.signal);
    } else {
      const response = await fetch("/api/wallet-check", {
        method: "POST", headers: { "Content-Type": "application/json" },
        credentials: "omit", cache: "no-store", redirect: "error", referrerPolicy: "no-referrer",
        body: JSON.stringify({ address: walletInput.value, approve_live_lookup: live ? walletProvider(shape.chain) : undefined }), signal: operation.signal
      });
      if (!response.ok) throw new Error("Wallet check unavailable");
      result = await response.json();
    }
    if (!walletVerdicts.has(result?.safety_status)) result = null;
  } catch {
    result = null;
  } finally {
    clearTimeout(timeout);
  }
  if (walletOperation !== operation) return;
  walletOperation = null;
  renderWalletCheck(result ?? {
    ...shape,
    safety_status: "UNKNOWN_OFFLINE",
    live_source: "Crypto Canary registry unavailable", registry_unavailable: true
  }, address);
}

function btcWalletReader() {
  if (typeof window.unisat?.requestAccounts === "function") return () => window.unisat.requestAccounts();
  const leather = window.LeatherProvider ?? window.btc;
  if (typeof leather?.request === "function") return () => leather.request("getAddresses");
  const xverse = window.XverseProviders?.BitcoinProvider ?? window.BitcoinProvider;
  if (typeof xverse?.request === "function") {
    return () => xverse.request("getAccounts", { purposes: ["payment"] });
  }
  return null;
}

function approveWalletLookup(chain, live) {
  if (!live) return staticMode || window.confirm("Send this public address to Crypto Canary to search its registry?");
  const provider = walletProvider(chain);
  const message = staticMode ? "Send this public address directly to "
    : "Send this public address to Crypto Canary to search its registry and forward it to ";
  return window.confirm(message + provider + " to check the balance and transaction activity?");
}

async function connectWallet(chain) {
  const ethereum = window.ethereum;
  const read = chain === "BTC" ? btcWalletReader() : typeof ethereum?.request === "function"
    ? () => ethereum.request({ method: "eth_requestAccounts" }) : null;
  resetWalletCheck();
  if (!read) {
    walletStatus(chain === "ETH"
      ? "No supported Ethereum wallet found in this browser. Paste your public Ethereum address."
      : "No supported Bitcoin wallet found in this browser. Paste your public Bitcoin address.");
    return;
  }

  const operation = new AbortController();
  walletOperation = operation;
  byId("wallet-footer").hidden = false;
  walletStatus("Waiting for your wallet to share a public address…");
  let address;
  try {
    const reply = await read();
    const payload = reply?.result ?? reply;
    const accounts = Array.isArray(payload) ? payload : payload?.addresses;
    address = accounts?.filter((account) => account?.purpose !== "ordinals")
      .map((account) => typeof account === "string" ? account : account?.address)
      .find((candidate) => walletFormat(candidate)?.chain === chain);
  } catch {
    // Provider errors can contain account data. Keep the inline message generic.
  }
  if (walletOperation !== operation) return;
  walletOperation = null;
  byId("wallet-footer").hidden = !walletInput.value;
  if (!address) {
    walletStatus(`The wallet did not share a supported ${chain} address. You can paste one instead.`);
    return;
  }
  const live = byId("wallet-live").checked;
  if (!approveWalletLookup(chain, live)) {
    walletStatus("Address sharing cancelled. You can paste a public address instead.");
    return;
  }
  await checkWalletAddress(address, live);
}

function bindModes(group, render) {
  group.addEventListener("click", (event) => {
    const control = event.target.closest("[data-mode]");
    if (!control || control.getAttribute("aria-pressed") === "true") return;
    for (const option of group.querySelectorAll("[data-mode]")) {
      option.setAttribute("aria-pressed", String(option === control));
    }
    render(control.dataset.mode);
  });
}

function isHistoryTarget(target) {
  return target?.closest("#history-panel-body, #history-disclosure-summary");
}

bindModes(byId("heatmap-modes"), (mode) => {
  if (mode !== "history" && isHistoryTarget(byId(location.hash.slice(1)))) {
    history.replaceState(null, "", "#exposure-panel");
  }
  state.heatmapMode = mode;
  renderHeatmap();
});

bindModes(byId("economic-risk-modes"), (mode) => {
  state.economicRiskMode = mode;
  renderEconomicRisk();
});

byId("economic-risk-price-modes").addEventListener("click", (event) => {
  const control = event.target.closest("button[data-mode]");
  if (!control || control.disabled) return;
  state.economicRiskPriceMode = control.dataset.mode;
  renderEconomicRisk();
});

byId("economic-risk-algebraic-eff").addEventListener("click", (event) => {
  const control = event.target.closest("button[data-eff]");
  const efficiency = Number(control?.dataset.eff);
  if (efficiency !== 1 && efficiency !== 10) return;
  state.algebraicEfficiency = efficiency;
  renderEconomicRiskChart();
});

bindModes(byId("history-modes"), (mode) => {
  state.historyMode = mode;
  renderHistory();
});

bindModes(byId("pulse-modes"), (mode) => {
  state.pulseMode = mode;
  byId("pulse-chart").scrollLeft = 0;
  renderPulse();
});
byId("pulse-refresh").addEventListener("click", refreshLiveActivity);
byId("live-refresh").addEventListener("click", refreshLiveActivity);
byId("wakeup-filters").addEventListener("click", (event) => {
  const button = event.target.closest("button[data-filter]");
  if (!button) return;
  state.wakeupFilter = button.dataset.filter;
  state.wakeupsExpanded = false;
  renderWakeups();
});
byId("wakeup-expand").addEventListener("click", () => {
  state.wakeupsExpanded = !state.wakeupsExpanded;
  renderWakeups();
});

for (const [id, field, key] of [
  ["migration-windows", "migrationWindow", "window"], ["migration-modes", "migrationMode", "mode"]
]) {
  const group = byId(id);
  group.addEventListener("click", (event) => {
    const control = event.target.closest("button[data-" + key + "]");
    if (!control || state[field] === control.dataset[key]) return;
    state[field] = control.dataset[key];
    if (key === "window") state.migrationSelectedHour = null;
    for (const item of group.querySelectorAll("button")) item.setAttribute("aria-pressed", String(item === control));
    renderMigration();
  });
}

const viewTabs = Array.from(byId("view-tabs").querySelectorAll('[role="tab"]'));

function switchTab(name, updateHistory = true) {
  const selected = viewTabs.find((tab) => tab.getAttribute("aria-controls") === name);
  if (!selected) return;
  if (updateHistory && selected.getAttribute("aria-selected") !== "true") trackMetric("tab_" + name);
  for (const tab of viewTabs) {
    const active = tab === selected;
    byId(tab.getAttribute("aria-controls")).hidden = !active;
    tab.setAttribute("aria-selected", String(active));
    tab.tabIndex = active ? 0 : -1;
  }
  if (updateHistory && location.hash !== "#" + name) history.pushState(null, "", "#" + name);
  if (name === "overview") {
    renderHistory();
    renderEconomicRiskChart();
    renderPulse();
  }
  if (name === "canaries") renderControl();
  if (name === "migration") {
    renderMigration();
    loadMigration();
  }
}

function routeHash() {
  const hash = window.location?.hash ?? location.hash;
  pendingWakeupHash = "";
  if (hash.startsWith("#wakeup-")) {
    switchTab("overview", false);
    if (!byId("live-wakeup-stream").children.length || !revealWakeupHash(hash)) pendingWakeupHash = hash;
    return;
  }
  for (const row of byId("live-wakeup-stream").children) row.classList.toggle("is-highlighted", false);
  const target = byId(hash.slice(1));
  const panel = target?.closest('[role="tabpanel"]');
  const name = panel?.id ?? "overview";
  switchTab(name, false);
  if (panel && target !== panel) {
    if (isHistoryTarget(target)) {
      byId("history-disclosure-summary").click();
    }
    const disclosure = target.closest("details");
    if (disclosure) disclosure.open = true;
    target.focus({ preventScroll: true });
    target.scrollIntoView();
  }
}

for (const [index, tab] of viewTabs.entries()) {
  tab.addEventListener("click", () => {
    switchTab(tab.getAttribute("aria-controls"));
    window.scrollTo(0, 0);
  });
  tab.addEventListener("keydown", (event) => {
    const last = viewTabs.length - 1;
    const next = { ArrowLeft: index ? index - 1 : last, ArrowRight: index === last ? 0 : index + 1,
      Home: 0, End: last }[event.key];
    if (next == null) return;
    event.preventDefault();
    viewTabs[next].focus();
    viewTabs[next].click();
  });
}

window.addEventListener("hashchange", routeHash);
for (const link of document.querySelectorAll('a[href="#canaries"]')) {
  link.addEventListener("click", (event) => {
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    if (link.id === "overview-bobber-link") {
      switchTab("canaries");
      const target = byId("complexity-ladder-section");
      target?.focus?.({ preventScroll: true });
      target?.scrollIntoView?.();
      return;
    }
    byId("tab-canaries").click();
    byId("tab-canaries").focus();
  });
}

const topbar = document.querySelector(".topbar");
function updateTopbarOffset() {
  document.documentElement.style.setProperty("--topbar-offset", (topbar.offsetHeight + 8) + "px");
}

updateTopbarOffset();
if (window.ResizeObserver) {
  new ResizeObserver(updateTopbarOffset).observe(topbar);
  const renderers = new Map([
    [byId("supply-history"), renderHistory],
    [byId("economic-risk-chart"), renderEconomicRiskChart],
    [byId("control-chart"), renderControl],
    [byId("bobber-chart"), () => renderBobberChart()],
    [byId("pulse-chart"), renderPulse],
    [byId("migration-chart"), renderMigrationChart]
  ]);
  const widths = new Map();
  const resize = new ResizeObserver((entries) => {
    for (const entry of entries) {
      const width = entry.contentRect.width;
      if (width > 0 && width !== widths.get(entry.target)) renderers.get(entry.target)();
      widths.set(entry.target, width);
    }
  });
  for (const container of renderers.keys()) resize.observe(container);
} else {
  window.addEventListener("resize", updateTopbarOffset);
  window.addEventListener("resize", renderHistory);
  window.addEventListener("resize", renderPulse);
  window.addEventListener("resize", renderEconomicRiskChart);
  window.addEventListener("resize", () => renderBobberChart());
  window.addEventListener("resize", renderMigrationChart);
}

if (staticMode) byId("overview-wallet-note").textContent = "Searches this browser's local snapshot; addresses stay in your browser.";
byId("overview-wallet-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const address = byId("overview-address").value;
  event.currentTarget.reset();
  byId("wallet-live").checked = false;
  switchTab("wallet");
  window.scrollTo(0, 0);
  walletInput.focus();
  checkWalletAddress(address, false);
});

byId("address-lookup").addEventListener("submit", (event) => {
  event.preventDefault();
  searchLookup(event.currentTarget);
});

byId("lookup-clear").addEventListener("click", () => {
  byId("address-lookup").reset();
  clearLookupResults("");
  byId("lookup-query").focus();
});

byId("wallet-check").addEventListener("submit", (event) => {
  event.preventDefault();
  checkWalletAddress(walletInput.value, byId("wallet-live").checked);
});
byId("wallet-samples").addEventListener("click", (event) => {
  const sample = walletSamples.get(event.target.closest("[data-sample]")?.dataset.sample);
  if (sample) {
    byId("wallet-live").checked = false;
    checkWalletAddress(sample, false);
  }
});
byId("wallet-connect-eth").addEventListener("click", () => connectWallet("ETH"));
byId("wallet-connect-btc").addEventListener("click", () => connectWallet("BTC"));
byId("wallet-live").addEventListener("change", () => resetWalletCheck());
walletInput.addEventListener("input", () => {
  byId("wallet-live").checked = false;
  resetWalletCheck();
});
byId("wallet-clear").addEventListener("click", () => {
  resetWalletCheck(true);
  walletStatus("Address and result cleared.");
  walletInput.focus();
});
window.addEventListener("pagehide", () => {
  resetWalletCheck(true);
  byId("overview-wallet-form").reset();
});

byId("header-action").addEventListener("click", openAlerts);
for (const close of document.querySelectorAll(".close-dialog")) {
  close.addEventListener("click", () => close.closest("dialog").close());
}

byId("filters").addEventListener("click", (event) => {
  const control = event.target.closest("[data-filter]");
  if (!control) return;
  state.filter = control.dataset.filter;
  for (const filter of byId("filters").querySelectorAll("button")) filter.setAttribute("aria-pressed", String(filter === control));
  if (state.query) searchRegistry();
  else renderRegistry();
});

let searchTimer;
byId("registry-search").addEventListener("input", (event) => {
  const query = event.target.value.trim();
  if (query === state.query) return;
  state.query = query;
  state.searchVersion++;
  state.searchResults.clear();
  state.searchPending = Boolean(query);
  const open = [...state.drawers.keys()];
  state.drawers.clear();
  renderRegistry();
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => {
    searchRegistry();
    for (const tier of open) fetchDrawer(tier);
  }, 300);
});

bind("simulate", async (form) => {
  if (!staticMode && !window.confirm("Run this simulation scenario locally in the public preview feed? Simulated events never trigger real alerts.")) return;
  const result = await api("/api/simulate", "POST", { scenario: form.elements.scenario.value });
  receiveEvent(result.event ?? result);
  if (!staticMode) scheduleStatus();
});

bind("preferences", async (form) => {
  setMessage("");
  const values = preferences(form);
  if (!approveDelivery(values)) return;
  const fields = [...form.querySelectorAll("input, select")];
  for (const field of fields) field.disabled = true;
  try {
    const result = await api("/api/alerts/preferences", "POST", values);
    applyAlertSettings(result);
    setMessage("Preferences saved.");
  } finally {
    for (const field of fields) field.disabled = false;
  }
});

bind("test-push", async () => {
  setMessage("");
  const destinations = [];
  if (state.browserPush || state.pushDevicesCount > 0) destinations.push("your registered browser push providers");
  if (state.alertSettings?.webhook_url) destinations.push(state.alertSettings.webhook_url);
  if (state.alertSettings?.ntfy_topic) destinations.push("ntfy.sh/" + state.alertSettings.ntfy_topic);
  const delivery = destinations.length ? " and send a test notification to " + destinations.join(", ") : "";
  if (!window.confirm("Broadcast a test event to connected dashboards" + delivery + "?")) return;
  const result = await api("/api/push/test", "POST", {});
  const deliveries = result.delivery_results;
  if (Array.isArray(deliveries)) {
    if (!deliveries.length) {
      setMessage("No notification destinations are configured.", true);
      return;
    }
    const failures = deliveries.filter((delivery) => delivery?.status === "failed" || delivery?.status === "skipped"
      || delivery?.ok === false || delivery?.success === false || delivery?.error).length;
    if (failures) {
      setMessage(format(failures) + " notification delivery failure(s). Check the configured destinations.", true);
      return;
    }
  }
  setMessage("The notification service accepted the test alert.");
});

byId("enable-push").addEventListener("change", async (event) => {
  const toggle = event.currentTarget;
  const enabled = toggle.checked;
  pushBusy = true;
  toggle.disabled = true;
  setMessage("");
  try {
    const result = await updatePush(enabled);
    if (!result) return;
    pushRevision++;
    state.pushDevicesCount = result.push_devices_count ?? null;
    setMessage(enabled ? "Browser push enabled on this device." : "Browser push disabled on this device.");
  } catch (error) {
    setMessage(alertError(error), true);
  } finally {
    pushBusy = false;
    await syncPushToggle();
  }
});

function showSupplyUnavailable() {
  for (const id of ["metric-btc-exposed", "metric-exposed-split"]) {
    if (byId(id)?.textContent === "Loading supply snapshot…") byId(id).textContent = "Supply snapshot unavailable";
  }
}

function refreshEvents() {
  return loadEvents().catch(() => {
    if (!state.events.size) byId("feed-rows").replaceChildren(emptyRow(7, "Transaction reviews could not be loaded"));
  });
}

routeHash();
renderLiveActivity();
scheduleLiveRefresh();
connectStream();
refreshEvents();
loadStatus();
if (staticMode) {
  byId("static-alerts-notice").hidden = false;
  for (const control of byId("alerts-dialog").querySelectorAll("input, select, .push-actions button, [type=submit]")) {
    control.disabled = true;
  }
  byId("wallet-recipient").textContent = "Addresses are never logged. Live lookups query the public provider above. Registry checks stay in this browser.";
  byId("lookup-notice").textContent = "Search runs in this browser against the notable-address snapshot.";
  byId("simulate").querySelector("[type=submit]").textContent = "Run local example";
} else {
  loadAlertSettings().catch(() => {});
  syncPushToggle();
  setInterval(() => {
    loadStatus().catch(() => {});
    if (state.stream?.readyState !== window.EventSource?.OPEN ||
        [...state.events.values()].some(({ event }) => !hasVerdict(event))) refreshEvents();
  }, 30000);
}

loadControl().catch(() => {
  renderControlDial(null);
  byId("control-chart").replaceChildren(el("p", "empty", "Control index unavailable"));
});
loadPuzzles().catch(() => {
  state.puzzles = [];
  renderComplexityLadder();
});
loadPulse();
loadMigration();
loadExposure().catch(() => {
  showSupplyUnavailable();
  byId("peak-summary").textContent = "Supply history unavailable.";
  byId("economic-risk-status").textContent = "Economic risk estimates unavailable.";
  byId("supply-map").replaceChildren(el("p", "empty", "Global Bitcoin exposure unavailable"));
  byId("heatmap-table").replaceChildren(el("p", "empty", "Exposure breakdown unavailable"));
  byId("supply-history").replaceChildren(el("p", "empty", "Supply history unavailable"));
});
