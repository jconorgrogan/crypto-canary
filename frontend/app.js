"use strict";

const byId = (id) => document.getElementById(id);
const missing = "–";
const whole = new Intl.NumberFormat("en-US", { maximumFractionDigits: 0 });
const decimal = new Intl.NumberFormat("en-US", { maximumFractionDigits: 8 });
const hundredths = new Intl.NumberFormat("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const compactBtc = new Intl.NumberFormat("en-US", { notation: "compact", minimumFractionDigits: 2, maximumFractionDigits: 2 });
const compactEth = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 3 });
const compactDelta = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1, signDisplay: "exceptZero" });
const usd = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", maximumFractionDigits: 2, minimumFractionDigits: 0 });
const utc = new Intl.DateTimeFormat("en-GB", { timeZone: "UTC", day: "2-digit", month: "short", year: "2-digit", hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
const label = (value) => String(value ?? missing).replace(/_/g, " ");
const number = (value) => value == null || value === "" ? NaN : Number(value);
const format = (value, formatter = whole) => Number.isFinite(number(value)) ? formatter.format(number(value)) : missing;
const ratio = (value, digits = 2) => Number.isFinite(number(value)) ? number(value).toFixed(digits) + "x" : missing;
const probability = (value) => Number.isFinite(number(value)) ? (number(value) * 100).toFixed(2) + "%" : missing;
const percent = (value, formatter = hundredths) => Number.isFinite(number(value)) ? formatter.format(number(value)) + "%" : missing;
const timestamp = (value) => typeof value === "number" ? value * 1000 : Date.parse(value);
const dateLabel = (value) => Number.isFinite(timestamp(value)) ? utc.format(timestamp(value)) + " UTC" : missing;
const signedJson = new WeakMap();

const state = {
  summary: null,
  alertSettings: null,
  browserPush: false,
  pushDevicesCount: null,
  events: new Map(),
  announced: new Set(),
  tiers: [],
  exposure: null,
  heatmapMode: "wealth",
  historyMode: "security",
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
  if (["ALL_CLEAR", "INTACT", "NORMAL", "OWNER", "CUSTODY", "SOLVED", "VALID"].includes(value)) return "clear";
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
    // A blocked storage API only prevents remembering this preference.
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

function renderIndexedCount() {
  const summary = state.summary;
  const indexed = summary?.db_indexed_addresses ?? state.indexedCount;
  const count = number(indexed);
  const counter = byId("lookup-count");
  counter.hidden = !Number.isFinite(count);
  counter.textContent = counter.hidden ? "" : format(count) + " indexed";
  if (!counter.hidden) {
    byId("metric-value-sub").textContent = format(count) + " indexed · BTC & ETH mainnet";
  }
}

function renderStatus() {
  const summary = state.summary;
  const status = summary.status;
  byId("system-status").textContent = label(status);
  byId("system-status").className = "badge " + tone(status);
  document.body.dataset.status = tone(status);
  const explanation = format(summary.proof_break_events) + " recorded breaks across " + format(summary.proof_canaries_count) + " monitored proof canaries";
  byId("system-status").title = explanation;
  byId("system-status").setAttribute("aria-label", label(status) + ". " + explanation);
  byId("tip").textContent = "#" + format(summary.tip_height);
  const btc = format(summary.total_btc, compactBtc);
  const eth = format(summary.total_eth, compactEth);
  byId("metric-value").replaceChildren(btc, el("span", "unit", " BTC + "), eth, el("span", "unit", " ETH"));
  byId("metric-value").title = nativeAmount(summary.total_btc, "BTC") + " + " + nativeAmount(summary.total_eth, "ETH");
  renderIndexedCount();
  renderSecurityMetric(state.exposure?.global_summary ?? summary.global_exposure_summary);
  if (Number.isFinite(number(summary.proof_canaries_count))) {
    byId("metric-proof").replaceChildren(format(summary.proof_canaries_count), el("span", "unit", " Active"));
  }
  byId("metric-proof-sub").textContent = format(summary.proof_break_events) + " recorded breaks · Ed25519 signed";
}

let statusRequest = 0;
async function loadStatus() {
  const request = ++statusRequest;
  const summary = await api("/api/status");
  if (request !== statusRequest) return;
  state.summary = summary;
  state.tiers = buildTiers(summary);
  renderStatus();
  if (state.query) searchRegistry();
  else renderRegistry();
}

const antiEvasionLabel = "Anti-evasion cohort (2,000 addresses withheld to prevent attacker avoidance)";

function isAntiEvasion(record) {
  return [record.tier, record.subtier].some((tier) => String(tier).trim().toUpperCase() === "4B");
}

function publicEvent(event) {
  return isAntiEvasion(event) ? {
    id: event.id, chain: event.chain, tier: "4B", created_at: event.created_at, created_at_ts: event.created_at_ts,
    block_height: event.block_height, verdict: event.verdict, severity: event.severity, p_break: event.p_break,
    alarm_only: event.alarm_only, is_simulated: event.is_simulated ?? event.simulated, label: "Anti-evasion cohort movement"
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

function renderEvents() {
  const records = [...state.events.values()].sort((a, b) => eventTime(b.event) - eventTime(a.event));
  // Retain a compact rolling window while keeping older events in the server's history.
  for (const { event } of records.slice(50)) state.events.delete(String(event.id));
  byId("feed-rows").replaceChildren(...(records.length
    ? records.slice(0, 50).map(renderEvent)
    : [emptyRow(7, "No recent events")]));
}

function renderEvent({ event, raw }) {
  const row = el("tr");
  const time = el("time", "mono", event.observed_period ?? dateLabel(event.created_at ?? event.created_at_ts));
  const block = event.block_height == null ? (event.is_simulated ? "Simulated" : "Block unknown") : "#" + (format(event.block_height) === missing ? String(event.block_height) : format(event.block_height));
  const resolved = hasVerdict(event);
  const verdict = append(el("td"), resolved
    ? badge(label(event.verdict), tone(event.severity === "CODE_BLACK" ? "CODE_BLACK" : event.verdict))
    : badge("Movement reported", "info"));
  if (resolved && event.reason_short) verdict.title = event.reason_short;
  const details = el("td");
  const tags = resolved && Array.isArray(event.fingerprint_tags) ? event.fingerprint_tags : [];
  if (tags.length) details.append(append(el("div", "tags"), ...tags.map((tag) => numeralText(el("span", "tag"), tag))));
  if (event.label) details.append(numeralText(el("span", "subline"), event.label));
  if (event.is_simulated || event.simulated) details.append(badge("SIMULATED"));
  if (!details.textContent) details.textContent = missing;
  const proof = append(el("td"), resolved && raw?.oracle
    ? button("Ed25519", () => inspectProof(raw), "text-button mono")
    : missing);
  row.append(
    append(el("td"), time, el("span", "subline mono", block)),
    el("td", "mono", event.tier ?? missing),
    el("td", "num", eventAmount(event)),
    verdict,
    el("td", "num", resolved ? probability(event.p_break) : missing),
    details,
    proof
  );
  return row;
}

let proofRequest = 0;
async function inspectProof(event) {
  const request = ++proofRequest;
  const dialog = byId("proof-dialog");
  byId("proof-valid").replaceChildren(badge("VERIFYING", "info"));
  byId("proof-key").textContent = event.oracle.key_id ?? missing;
  byId("proof-hash").textContent = event.oracle.payload_sha256 ?? missing;
  byId("proof-signed").textContent = dateLabel(event.oracle.signed_at);
  if (!dialog.open) dialog.showModal();
  try {
    const proof = await api("/api/oracle/verify", "POST", { event });
    if (request !== proofRequest) return;
    byId("proof-key").textContent = proof.key_id ?? event.oracle.key_id ?? missing;
    byId("proof-valid").replaceChildren(badge(proof.valid ? "VALID" : "INVALID", tone(proof.valid ? "VALID" : "INVALID")));
  } catch (error) {
    if (request === proofRequest) byId("proof-valid").textContent = error.message;
  }
}

const tierLabels = {
  "0": "Physics & Hash Burns",
  "1": "Confirmed Lost",
  "2": "Satoshi Canonical",
  "3": "Patoshi Cohort",
  "4": "Dormant Singlesig",
  "5": "Non-Patoshi P2PK",
  "6": "Math Canaries",
  "4B": antiEvasionLabel,
  "7": "General Non-Quantum-Secure Exposed BTC",
  "ETH-0": "Lost-ETH Burns, Frozen Contracts & Typos",
  "ETH-1": "Lost-ETH Key Losses",
  "ETH-2": "Exposed-Pubkey Stolen/Sanctioned ETH EOAs",
  ETH: "Lost-ETH (EOA & Burns)"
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
    if (!query) return state.filter !== "all" || Object.hasOwn(tierLabels, entry.tier) || /^[0-7]$|^ETH-\d+$/.test(entry.tier);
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
    const classification = key === "4B" ? tierLabels[key] : entry.label ?? tierLabels[key];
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
      numeralText(el("td", "muted"), label(entry.proof_strength ?? entry.exposure_class)),
      el("td", "num", format(entry.count)),
      el("td", "num", recordBalance(entry, chain)),
      el("td", "num", format(entry.balance_usd ?? entry.usd, usd)),
      append(el("td"), badge(redacted ? "WITHHELD" : label(entry.status), redacted ? "watch" : tone(entry.status)))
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
  body.replaceChildren(...(rows.length ? rows : [emptyRow(7, searching ? "Searching registry…" : "No matching tiers")]));
  if (activeTier || activePage) {
    const page = [...body.querySelectorAll("[data-tier-page]")]
      .find((element) => element.dataset.tierPage === activePage);
    const tier = [...body.querySelectorAll("[data-tier-button]")]
      .find((element) => element.dataset.tierButton === (activeTier ?? activePage));
    (page ?? tier)?.focus({ preventScroll: true });
  }
}

function tierDetails(tier, chain, drawer) {
  const container = el("div", "drawer-content");
  const { detail, error, loading, exhausted } = drawer;
  if (tier === "4B") return append(container, numeralText(el("p", "drawer-note"), antiEvasionLabel));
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
    const note = tier === "4" ? antiEvasionLabel : "Records withheld";
    container.append(numeralText(el("p", "drawer-note"), note));
  }
  if (!items.length) {
    if (!detail.redacted) {
      container.append(el("p", "empty", detail.note ?? "No matching records"));
    }
    return container;
  }
  const rows = items.map((item) => append(el("tr"),
      el("td", "mono", item.address ?? item.label ?? missing),
      numeralText(el("td"), item.script_type ?? missing),
      numeralText(el("td"), label(item.exposure_class ?? item.exposure)),
      el("td", "num", recordBalance(item, tierChain({ ...item, chain: item.chain ?? chain }, tier))),
      el("td", "num", format(item.balance_usd ?? item.usd, usd)),
      numeralText(el("td"), item.notes || item.label || missing)));
  container.append(dataTable("detail-table", "Tier " + tier + " records",
    ["Address", "Script", "Exposure", "Balance", "USD", "Notes"], rows));
  const footer = append(el("div", "drawer-footer"),
    el("span", "subline mono", references ? "Watch reference addresses"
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
  secure: "Quantum-Safe",
  exposed: "Exposed",
  reuse: "Operational Reuse",
  structural: "Structural"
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

function renderSecurityMetric(summary) {
  if (!summary) return;
  byId("metric-btc-security").replaceChildren(percent(summary.secure_pct), el("span", "unit", " Secure"));
  byId("metric-btc-exposed").textContent = format(summary.secure_btc, compactBtc) + " BTC unexposed · " + percent(summary.exposed_pct) + " exposed";
  byId("metric-exposed-total").replaceChildren(format(summary.exposed_btc, compactBtc), el("span", "unit", " BTC"));
  byId("metric-exposed-split").textContent = format(summary.exposed_reuse_btc, compactBtc) + " reuse · "
    + format(summary.exposed_structural_btc, compactBtc) + " structural · " + deltaBtc(summary) + " YTD";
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

function renderSupply(exposure) {
  const summary = exposure.global_summary;
  const bar = el("div", "supply-bar");
  bar.setAttribute("aria-hidden", "true");
  const legend = el("div", "supply-legend");
  for (const [category, key] of [["secure", "secure"], ["reuse", "exposed_reuse"], ["structural", "exposed_structural"]]) {
    const pct = summary[key + "_pct"];
    const name = exposureNames[category];
    const details = nativeAmount(summary[key + "_btc"], "BTC") + " · " + percent(pct);
    const segment = el("span", "swatch " + category);
    segment.style.flexGrow = Math.max(0, number(pct) || 0);
    segment.title = name + " · " + details;
    bar.append(segment);
    legend.append(append(el("div", "supply-item " + category),
      el("span", "supply-name", name), el("strong", "", percent(pct)),
      el("span", "supply-amount", format(summary[key + "_btc"], compactBtc) + " BTC")));
  }
  byId("supply-map").replaceChildren(bar, legend);
  const foot = byId("exposure-snapshot");
  foot.replaceChildren(el("span", "mono", "Snapshot #" + format(exposure.snapshot_block)),
    " · −150 BTC Genesis/BIP-30 adj.");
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

function renderHeatmap() {
  const exposure = state.exposure;
  if (!exposure) return;
  const container = byId("heatmap-table");
  const wealth = state.heatmapMode === "wealth";
  const columns = wealth ? ["BTC Tier", "Exposed %", "Secure %", "Exposed BTC", "Exposed / Funded", "Share"]
    : ["Script", "Mechanism", "Exposed BTC", "% of Supply", "≥1 BTC Addresses", "Risk"];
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
    const mechanism = badge(structural ? "Structural" : "Reuse", structural ? "break" : "watch");
    mechanism.title = entry.mechanism ?? "";
    const risk = String(entry.risk_level ?? "").toUpperCase();
    const riskTone = { LOW: "clear", SAFE: "clear", MEDIUM: "watch", HIGH: "break", CRITICAL: "break" }[risk] ?? "";
    const precise = number(entry.supply_pct) > 0 && number(entry.supply_pct) < .01;
    return append(el("tr"), el("td", "mono", entry.script_type ?? missing),
      append(el("td"), mechanism),
      el("td", "num", format(entry.exposed_btc, hundredths)),
      shareCell(entry.supply_pct, precise ? decimal : hundredths),
      el("td", "num", format(entry.ge1_addresses)),
      append(el("td"), badge(risk || missing, riskTone)));
  });
  container.replaceChildren(rows.length
    ? dataTable("heatmap-table", wealth ? "Wealth tier exposure" : "Script type exposure", columns, rows)
    : el("p", "empty", "No exposure records"));
}

function renderHistorySummary(summary) {
  const ytd = number(summary.ytd_delta_exposed_pp);
  const signedPp = Number.isFinite(ytd) ? (ytd > 0 ? "+" : "") + hundredths.format(ytd) + " pp" : missing;
  byId("history-summary").textContent = "Exposed YTD: " + deltaBtc(summary) + " BTC (" + signedPp + ")";
  byId("copy-citation").disabled = false;
}

function snapshotCitation(exposure) {
  const s = exposure.global_summary;
  return "Crypto Canary (Exposure snapshot #" + format(exposure.snapshot_block) + ", " + exposure.snapshot_utc.slice(0, 10)
    + ", v1.2): " + percent(s.secure_pct) + " Quantum-Safe (" + format(s.secure_btc, compactBtc) + " BTC), "
    + percent(s.exposed_pct) + " Exposed (" + format(s.exposed_btc, compactBtc) + " BTC; "
    + percent(s.exposed_reuse_pct) + " reuse, " + percent(s.exposed_structural_pct) + " structural; "
    + deltaBtc(s) + " BTC YTD).";
}

let citationTimer;
byId("copy-citation").addEventListener("click", async (event) => {
  const control = event.currentTarget;
  const citation = snapshotCitation(state.exposure);
  try {
    await navigator.clipboard.writeText(citation);
    control.textContent = "Copied";
    clearTimeout(citationTimer);
    citationTimer = setTimeout(() => { control.textContent = "Copy citation"; }, 1800);
  } catch {
    window.prompt("Copy this snapshot citation", citation);
  }
});

const historyMonth = new Intl.DateTimeFormat("en-US", { timeZone: "UTC", month: "short", year: "2-digit" });

function renderHistory() {
  if (!state.exposure) return;
  const container = byId("supply-history");
  const readout = byId("history-readout");
  const legend = byId("history-legend");
  const zoom = state.historyMode === "zoom";
  const series = state.historyMode === "mechanisms"
    ? [["reuse", "Reuse"], ["structural", "Structural"]]
    : [["secure", "Secure"], ["exposed", "Exposed"]];
  const checkpoints = (state.exposure.history ?? [])
    .map((entry) => ({ ...entry, date: Date.parse(entry.date_est) }))
    .filter((entry) => Number.isFinite(entry.date)
      && (!zoom || entry.date >= Date.UTC(2025, 0, 1) && entry.date < Date.UTC(2027, 0, 1)))
    .sort((a, b) => number(a.block_height) - number(b.block_height));
  legend.replaceChildren();
  readout.hidden = !checkpoints.length;
  if (!checkpoints.length) {
    container.replaceChildren(el("p", "empty", "No historical checkpoints for this view"));
    return;
  }
  const first = checkpoints[0];
  const last = checkpoints.at(-1);
  const width = Math.max(260, container.clientWidth - 20);
  const left = 43;
  const right = width - 108;
  const top = 16;
  const bottom = 192;
  const x = (entry) => left + (right - left) * (entry.date - first.date) / (last.date - first.date || 1);
  const y = (pct) => bottom - (bottom - top) * pct / 100;

  const chart = svg("svg", {
    viewBox: "0 0 " + width + " 224",
    role: "group",
    "aria-label": "Bitcoin supply exposure by checkpoint. Use arrow keys to inspect checkpoints. Click or press Enter to pin or unpin."
  });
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
    const paths = runs.map((run) => "M" + run.join(" L"));
    if (key === "secure") {
      const gradient = svg("linearGradient", { id: "secure-wash", x1: "0%", x2: "0%", y1: "0%", y2: "100%" });
      gradient.append(svg("stop", { offset: "0%", "stop-color": "#0D6E57", "stop-opacity": 0.10 }),
        svg("stop", { offset: "100%", "stop-color": "#0D6E57", "stop-opacity": 0 }));
      chart.append(append(svg("defs"), gradient));
      const area = runs.map((run, i) => paths[i] + " L" + run.at(-1)[0] + "," + bottom + " L" + run[0][0] + "," + bottom + " Z");
      chart.append(svg("path", { d: area.join(" "), fill: "url(#secure-wash)" }));
    }
    chart.append(svg("path", { class: "history-line " + key, d: paths.join(" ") }));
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
    chart.append(svg("circle", { class: "endpoint " + key, cx: right, cy: endY, r: 3.2 }),
      svg("text", { class: "end-label " + key, x: right + 8, y: labelY + 4 }, value.toFixed(1) + "% " + name));
  }

  const crosshair = svg("line", { class: "history-crosshair", y1: top, y2: bottom });
  const dots = series.map(([key]) => svg("circle", { class: "history-point " + key, r: 3 }));
  const target = svg("rect", { class: "history-target", x: left, y: top, width: right - left, height: bottom - top,
    tabindex: 0, role: "slider", "aria-label": "Historical checkpoint", "aria-valuemin": 1, "aria-valuemax": checkpoints.length });
  target.append(svg("title", {}, "Click to pin or unpin a checkpoint. Use arrow keys to scrub."));
  chart.append(crosshair, ...dots, target);
  const fields = ["Checkpoint", ...series.map(([, name]) => name), "Exposed BTC", "Exposed Addrs"];
  const cells = fields.map(() => el("dd", "mono"));
  series.forEach(([key], i) => cells[i + 1].classList.add(key));
  readout.replaceChildren(...fields.map((name, i) => append(el("div"), el("dt", "", name), cells[i])));
  let selected;
  function show(index) {
    selected = index;
    const entry = checkpoints[index];
    const date = entry.date_est + (entry.date_basis === "halving_interpolated" ? " est." : "");
    const checkpoint = "Block #" + format(entry.block_height) + " · " + date;
    const data = [checkpoint + (state.pinnedBlock === entry.block_height ? " (pinned)" : ""),
      ...series.map(([key]) => percent(entry[key + "_pct"])),
      format(entry.exposed_btc, hundredths), format(entry.exposed_addresses)];
    cells.forEach((cell, i) => { cell.textContent = data[i]; });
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
  const summary = exposure.global_summary;
  renderSupply(exposure);
  renderHeatmap();
  renderHistory();
  renderHistorySummary(summary);
  renderSecurityMetric(summary);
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
      lookupStatus("No matching records in the exposed or lost address registries for this search.");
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
        el("td", "mono", tier || missing), el("td", "", item.label ?? missing), el("td", "", item.script_type ?? item.type ?? missing),
        amount, el("td", "", label(item.exposure_class ?? item.exposure)),
        append(el("td"), badge(label(item.status), tone(item.status))));
    });
    const results = byId("lookup-results");
    results.replaceChildren(dataTable("lookup-table", "Address lookup results",
      ["Address", "Chain", "Tier / Subtier", "Label", "Script / Type", "Balance", "Exposure", "Status"], rows));
    results.hidden = false;
    lookupStatus(format(matches.length) + (matches.length === 1 ? " match shown" : " matches shown"));
  } catch {
    if (version === lookupVersion) lookupStatus("Address lookup unavailable. Try again.");
  }
}

async function loadControl() {
  const control = await api("/api/control-index");
  const series = control.series
    .filter((item) => Number.isFinite(number(item.ratio)));
  const methodology = byId("control-methodology");
  methodology.hidden = !control.methodology;
  methodology.querySelector("p").replaceChildren(numeralText(el("span"), control.methodology ?? ""));
  const container = byId("control-chart");
  byId("control-current").textContent = ratio(control.current_ratio ?? series.at(-1)?.ratio);
  byId("control-series-key").textContent = control.status === "REFERENCE_BASELINE" ? "Reference baseline" : "Observed ratio";
  if (!series.length) {
    container.replaceChildren(el("p", "empty", "No quarterly observations"));
    return;
  }
  const width = 600;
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
      const exposed = format(item.exposed_rate_bps, decimal);
      const hidden = format(item.hidden_rate_bps, decimal);
      tooltip.textContent = description + (exposed !== missing && hidden !== missing ? " · E " + exposed + " / H " + hidden + " bps" : "");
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

function scientific(value, currency = false) {
  const amount = number(value);
  if (!Number.isFinite(amount)) return missing;
  if (Math.abs(amount) >= 1e6) return (currency ? "$" : "") + amount.toExponential(2).replace("e+", "e");
  return format(amount, currency ? usd : decimal);
}

async function loadPuzzles() {
  const puzzles = await api("/api/puzzles");
  const items = [...(puzzles.items ?? [])].sort((a, b) => number(a.number) - number(b.number));
  const logValues = items.map((item) => number(item.classical_gpu_years) > 0
    ? Math.log10(number(item.classical_gpu_years)) : NaN).filter(Number.isFinite);
  const min = Math.min(...logValues);
  const max = Math.max(...logValues);
  const rows = items.map((item) => {
    const years = number(item.classical_gpu_years);
    const size = years > 0 ? 8 + 92 * (Math.log10(years) - min) / (max - min || 1) : 0;
    const bar = svg("svg", { viewBox: "0 0 100 5", preserveAspectRatio: "none", "aria-hidden": "true" });
    bar.append(svg("rect", { class: "track", width: 100, height: 5 }), svg("rect", { class: "bar", width: size, height: 5 }));
    const title = append(el("td"), el("span", "mono", "#" + format(item.number)), badge(item.status ?? missing, tone(item.status)));
    const row = append(el("tr"),
      title,
      append(el("td"), append(el("span", "difficulty mono"), bar, format(item.bits) + " bit")),
      el("td", "num", scientific(years)),
      el("td", "num", scientific(item.est_gpu_cost_usd, true)),
      el("td", "num", format(item.bounty_btc, decimal) + " BTC"));
    if (item.signal_note) row.title = item.signal_note;
    return row;
  });
  byId("puzzle-rows").replaceChildren(...(rows.length ? rows : [emptyRow(5, "No puzzle records")]));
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
  const text = hasVerdict(event) && Number.isFinite(risk) ? movement + " · P(Break) " + probability(risk) : movement;
  toast(hasVerdict(event) ? label(event.verdict) : "Movement reported", text, tone(event.severity ?? event.verdict));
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
  toast("Test push", typeof message === "string" ? message : "Test alert received");
}

function connectStream() {
  state.stream?.close();
  connection("Connecting", "pending");
  if (!window.EventSource) {
    connection("SSE unavailable", "offline");
    return;
  }
  const stream = new EventSource("/api/stream");
  state.stream = stream;
  stream.onopen = () => {
    if (state.stream !== stream) return;
    connection("SSE live", "live");
    loadEvents().catch(() => {});
  };
  stream.onerror = () => {
    if (state.stream !== stream) return;
    connection(stream.readyState === EventSource.CLOSED ? "SSE offline" : "Reconnecting", stream.readyState === EventSource.CLOSED ? "offline" : "pending");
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
    if (target.protocol !== "https:" && target.protocol !== "http:") throw new Error("Enter an HTTP or HTTPS webhook URL.");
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
    const accepted = window.confirm("Share this browser’s push endpoint and encryption keys with Crypto Canary and use your browser’s push provider to deliver alert notifications?");
    if (!accepted) return null;
    if (await Notification.requestPermission() !== "granted") throw new Error("Browser notification permission was not granted.");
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
  ["SAFE_AT_REST", ["QUANTUM-SAFE AT REST", "clear"]],
  ["EXPOSED_REUSE", ["EXPOSED BY REUSE", "watch"]],
  ["EXPOSED_INDEXED", ["EXPOSED IN REGISTRY", "watch"]],
  ["EXPOSED_STRUCTURAL", ["STRUCTURALLY EXPOSED", "break"]],
  ["EMPTY_DO_NOT_REUSE", ["EMPTY · DO NOT REUSE", ""]],
  ["CONTRACT_CHECK_SIGNERS", ["SMART CONTRACT", "info"]],
  ["UNKNOWN_OFFLINE", ["LIVE ACTIVITY UNKNOWN", ""]]
]);
const walletSamples = new Map([
  ["eth-hidden", "0x2B6eD29A95753C3Ad948348e3e7b1A251080Ffb9"],
  ["btc-reused", "34xp4vRoCGJym3xR7yCVPFHoCNxv4Twseo"],
  ["eth-reused", "0xB3764761E297D6f121e79C32A65829Cd1dDb4D32"]
]);
const walletScamWarning = 'Never enter a 12 or 24-word seed phrase or sign any "quantum-upgrade" transaction.';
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

function renderWalletCheck(result, address) {
  const [verdict, style] = walletVerdicts.get(result.safety_status);
  const chain = result.chain;
  const balance = chain === "BTC" ? result.balance_btc : result.balance_eth_exact ?? result.balance_eth;
  const displayBalance = balance == null ? null : balance + " " + chain;
  const keyStatus = result.is_contract ? "Review signers" : result.pubkey_exposed === true ? "Exposed" :
    result.pubkey_exposed === false ? "No exposure identified" : null;
  const registrySource = result.live_source === "local_index_only";
  const localOnly = registrySource && result.live_lookup_requires_approval;
  let source = result.live_source;
  if (registrySource) source = localOnly ? "Local registry" : "Local registry · live provider unavailable";
  const unchecked = localOnly ? "Not queried (local check)" : "Unavailable";
  const fields = [["Chain", chain], ["Script type", result.script_type],
    [chain === "ETH" ? "Native ETH balance" : "Balance", displayBalance]];
  if (chain === "ETH") {
    let nonce = result.nonce;
    if (nonce != null && !result.is_contract) {
      nonce = "Nonce " + format(nonce) + (nonce === 0 ? " · No outgoing tx indicated" : " · Public key revealed by prior outgoing tx");
    }
    fields.push(["Account nonce", nonce]);
  } else {
    fields.push(["Prior outgoing spends", result.outgoing_count]);
  }
  fields.push(["Public key status", keyStatus ?? "Unverified"]);
  const telemetry = append(el("dl", "wallet-telemetry"), ...fields.map(([name, value]) =>
    append(el("div"), el("dt", "", name), el("dd", "", value ?? unchecked))));
  const explanation = append(el("section", "wallet-explanation"), el("h3", "", "What This Means"));
  for (const message of [result.why_summary, result.reassurance]) {
    if (message) explanation.append(el("p", "", message));
  }
  const headline = {
    SAFE_AT_REST: "No on-chain key exposure identified.",
    EXPOSED_REUSE: "Prior spending revealed this address’s key or script.",
    EXPOSED_INDEXED: "The registry records public key exposure.",
    EXPOSED_STRUCTURAL: "Taproot outputs publish a key when funded.",
    EMPTY_DO_NOT_REUSE: "This address has no remaining native balance.",
    CONTRACT_CHECK_SIGNERS: "Review the accounts authorized to sign.",
    UNKNOWN_OFFLINE: localOnly ? "Live activity has not been checked." : "Live activity could not be verified."
  }[result.safety_status];
  const header = append(el("div", "wallet-verdict"), badge(verdict, style), el("strong", "", headline),
    el("span", "source-pill", source));
  if (result.live_lookup_requires_approval) {
    header.append(button("Run Live Check via " + walletProvider(chain), () => checkWalletAddress(address, true)));
  }
  const body = append(el("div", "wallet-diagnostics"), append(el("div"), telemetry, explanation));
  const options = el("ol");
  for (const option of result.options ?? []) {
    if (!option?.title) continue;
    const item = append(el("li"), el("strong", "", option.title));
    if (option.detail) item.append(el("p", "", option.detail));
    options.append(item);
  }
  if (options.children.length) {
    body.append(append(el("section", "wallet-options"), el("h3", "", "Practical Next Steps"), options));
  }
  const container = byId("wallet-result");
  container.dataset.tone = style || "info";
  container.replaceChildren(header, body);
  const notices = byId("wallet-notices");
  notices.textContent = walletScamWarning;
  notices.hidden = false;
  container.hidden = false;
  walletStatus(verdict + ". " + headline + " Source: " + source, true);
}

function walletProvider(chain) {
  return chain === "BTC" ? "mempool.space" : "ethereum.publicnode.com";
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

  const operation = new AbortController();
  walletOperation = operation;
  walletStatus("Checking public address exposure…");
  const timeout = setTimeout(() => operation.abort(), 12000);
  let result;
  try {
    const response = await fetch("/api/wallet-check", {
      method: "POST", headers: { "Content-Type": "application/json" },
      credentials: "omit", cache: "no-store", redirect: "error", referrerPolicy: "no-referrer",
      body: JSON.stringify({ address: walletInput.value, approve_live_lookup: live ? walletProvider(shape.chain) : undefined }), signal: operation.signal
    });
    if (!response.ok) throw new Error("Wallet check unavailable");
    result = await response.json();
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
    live_source: "Local format check",
    why_summary: "The address matches a supported format. The live check is unavailable, so its checksum, balance, history and exposure are unverified.",
    options: [{ title: "Try again later", detail: "Run a live check before making a decision about moving funds." }]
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

async function connectWallet(chain) {
  const ethereum = window.ethereum;
  const read = chain === "BTC" ? btcWalletReader() : typeof ethereum?.request === "function"
    ? () => ethereum.request({ method: "eth_requestAccounts" }) : null;
  resetWalletCheck();
  if (!read) {
    walletStatus(chain === "ETH"
      ? "No browser ETH wallet detected. Paste your public 0x address instead."
      : "No browser BTC wallet detected (UniSat, Leather, Xverse). Paste your public bc1q/bc1p/1/3 address instead.");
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
  const destination = live ? "Crypto Canary and " + walletProvider(chain) : "Crypto Canary only";
  if (!window.confirm(`Send this public ${chain} address to ${destination} to check its balance and exposure?\n\n${address}`)) {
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

bindModes(byId("heatmap-modes"), (mode) => {
  state.heatmapMode = mode;
  renderHeatmap();
});

bindModes(byId("history-modes"), (mode) => {
  state.historyMode = mode;
  renderHistory();
});

if (window.ResizeObserver) {
  let historyWidth;
  const resize = new ResizeObserver(([entry]) => {
    const width = Math.floor(entry.contentRect.width);
    if (width === historyWidth) return;
    historyWidth = width;
    renderHistory();
  });
  resize.observe(byId("supply-history"));
}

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
window.addEventListener("pagehide", () => resetWalletCheck(true));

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
  if (!window.confirm("Send this simulation scenario to Crypto Canary and publish the simulated verdict to the public feed and configured alert destinations?")) return;
  const result = await api("/api/simulate", "POST", { scenario: form.elements.scenario.value });
  receiveEvent(result.event ?? result);
  scheduleStatus();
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
  if (!window.confirm("Send a test notification to " + destinations.join(", ") + " to verify delivery?")) return;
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
  setMessage("Test alert sent.");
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

function refreshEvents() {
  return loadEvents().catch(() => {
    if (!state.events.size) byId("feed-rows").replaceChildren(emptyRow(7, "Feed unavailable"));
  });
}

connectStream();
refreshEvents();
loadStatus().catch(() => {
  if (state.summary) return;
  byId("system-status").textContent = "STATUS UNAVAILABLE";
  byId("registry-rows").replaceChildren(emptyRow(7, "Registry unavailable"));
});
loadAlertSettings().catch(() => {});
syncPushToggle();
setInterval(() => {
  loadStatus().catch(() => {});
  if (state.stream?.readyState !== window.EventSource?.OPEN ||
      [...state.events.values()].some(({ event }) => !hasVerdict(event))) refreshEvents();
}, 30000);

loadControl().catch(() => byId("control-chart").replaceChildren(el("p", "empty", "Control index unavailable")));
loadPuzzles().catch(() => byId("puzzle-rows").replaceChildren(emptyRow(5, "Puzzle ladder unavailable")));
loadExposure().catch(() => {
  byId("supply-map").replaceChildren(el("p", "empty", "Global Bitcoin exposure unavailable"));
  byId("supply-history").replaceChildren(el("p", "empty", "Supply history unavailable"));
});
