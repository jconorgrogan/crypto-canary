"use strict";

const staticMode = window.__CANARY_STATIC__ === true;
const liveUrl = staticMode ? "https://crypto-canary.onrender.com/api/metrics" : "/api/metrics";
const checkpointUrl = "./api/site-metrics.json";
const events = {
  pageview: "Pageviews", tab_overview: "Overview tab", tab_wallet: "Address check tab",
  tab_canaries: "Watched addresses tab", wallet_check: "Address checks",
  tipjar_open: "Tip Jar opens", tipjar_copy: "Tip Jar copies", citation_copy: "Citation copies"
};
const sites = { pages: "GitHub Pages", render: "Render", other: "Other" };
const hourFields = ["pageviews", "wallet_checks", "tipjar_opens"];
const byId = (id) => document.getElementById(id);
const format = (n) => Number(n).toLocaleString("en-US");
const count = (n) => Number.isSafeInteger(n) && n >= 0 ? n : 0;
const delta = (now, before) => Math.max(0, count(now) - count(before));
const empty = () => ({ total_events: {}, total_sites: {}, total_referrers: {}, daily: [], hourly: [], last_instance: null });
const utcDay = () => new Date().toISOString().slice(0, 10);
const hourKey = (time) => new Date(Math.floor(time / 3600000) * 3600000).toISOString().replace(".000Z", "Z");

function merge(checkpoint, live) {
  const result = structuredClone(checkpoint || empty());
  if (!live || (result.updated_at_utc && Date.parse(live.updated_at_utc) < Date.parse(result.updated_at_utc))) return result;
  const last = result.last_instance?.instance_id === live.instance_id ? result.last_instance : {};
  const refs = Object.fromEntries(live.referrers.map(({ host, count }) => [host, count]));
  for (const [category, current] of Object.entries({ events: live.events, sites: live.sites, referrers: refs })) {
    const totals = result["total_" + category];
    for (const [key, value] of Object.entries(current)) {
      const change = delta(value, last[category]?.[key]);
      if (!change) continue;
      let target = key;
      if (category === "referrers" && !Object.hasOwn(totals, key) && !["direct", "other"].includes(key)
          && Object.keys(totals).filter((host) => !["direct", "other"].includes(host)).length >= 200) target = "other";
      Object.defineProperty(totals, target, { value: count(totals[target]) + change, enumerable: true, writable: true, configurable: true });
    }
  }
  const hours = new Map(result.hourly.map((row) => [row.hour_utc, row]));
  const previous = new Map((last.hourly || []).map((row) => [row.hour_utc, row]));
  for (const row of live.hourly) {
    const bucket = hours.get(row.hour_utc) || { hour_utc: row.hour_utc };
    for (const field of hourFields) bucket[field] = count(bucket[field]) + delta(row[field], previous.get(row.hour_utc)?.[field]);
    hours.set(row.hour_utc, bucket);
  }
  result.hourly = [...hours.values()];
  const day = result.daily.find((row) => row.day_utc === live.today_utc);
  const unique = count(day?.unique_visitors_est) + delta(live.unique_visitors_today,
    last.today_utc === live.today_utc ? last.unique_visitors_today : 0);
  if (day) day.unique_visitors_est = unique;
  else result.daily.push({ day_utc: live.today_utc, unique_visitors_est: unique });
  result.updated_at_utc = live.updated_at_utc;
  return result;
}

function element(tag, content) {
  const node = document.createElement(tag);
  if (content !== undefined) node.textContent = content;
  return node;
}

function table(id, rows, withShare = false) {
  const total = rows.reduce((sum, row) => sum + row[1], 0);
  const body = byId(id);
  body.replaceChildren();
  for (const [label, value] of rows) {
    const row = element("tr");
    const name = element("th", label);
    name.scope = "row";
    row.append(name);
    if (withShare) {
      const cell = element("td");
      const share = total ? value / total * 100 : 0;
      const bar = element("progress");
      bar.max = 100;
      bar.value = share;
      bar.setAttribute("aria-label", label + " share");
      cell.append(bar, element("span", share.toFixed(1) + "%"));
      row.append(cell);
    }
    row.append(element("td", format(value)));
    body.append(row);
  }
  if (!rows.length) {
    const cell = element("td", "No recorded referrers yet");
    cell.colSpan = 3;
    const row = element("tr");
    row.append(cell);
    body.append(row);
  }
}

function svgNode(tag, attrs, content) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  if (content !== undefined) node.textContent = content;
  return node;
}

function chart(rows) {
  const svg = byId("metrics-chart");
  svg.replaceChildren();
  const series = new Map(rows.map((row) => [row.hour_utc, count(row.pageviews)]));
  const hours = Array.from({ length: 24 }, (_, i) => hourKey(Date.now() - (23 - i) * 3600000));
  const values = hours.map((key) => series.get(key) || 0);
  const max = Math.max(1, ...values);
  const height = 156;
  for (const fraction of [0, 0.5, 1]) {
    const y = 176 - fraction * height;
    svg.append(svgNode("line", { x1: 48, y1: y, x2: 708, y2: y, stroke: "var(--line)" }));
    svg.append(svgNode("text", { x: 42, y: y + 4, "text-anchor": "end" }, format(Math.round(max * fraction))));
  }
  values.forEach((value, i) => {
    const h = value / max * height;
    const x = 51 + i * 27.4;
    const bar = svgNode("rect", { x, y: 176 - h, width: 20, height: h, fill: "var(--green)" });
    bar.append(svgNode("title", {}, hours[i].slice(0, 16).replace("T", " ") + " UTC: " + format(value) + " pageviews"));
    svg.append(bar);
    if (i % 4 === 0 || i === 23) {
      svg.append(svgNode("text", { x: x + 10, y: 198, "text-anchor": "middle" }, hours[i].slice(11, 16)));
    }
  });
  const total = values.reduce((sum, value) => sum + value, 0);
  byId("chart-detail").textContent = format(total) + " pageviews over the current 24-hour window.";
  svg.setAttribute("aria-label", byId("chart-detail").textContent);
}

function render(data) {
  const totals = data.total_events;
  byId("total-pageviews").textContent = format(count(totals.pageview));
  byId("total-uniques").textContent = format(count(data.daily.find((row) => row.day_utc === utcDay())?.unique_visitors_est));
  byId("total-checks").textContent = format(count(totals.wallet_check));
  byId("total-tips").textContent = format(count(totals.tipjar_open) + count(totals.tipjar_copy));
  byId("tips-detail").textContent = format(count(totals.tipjar_open)) + " opens · " + format(count(totals.tipjar_copy)) + " copies";
  chart(data.hourly);
  table("metrics-referrers", Object.entries(data.total_referrers).map(([host, value]) => [host, count(value)])
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])), true);
  table("metrics-events", Object.entries(events).map(([key, label]) => [label, count(totals[key])]));
  table("metrics-sites", Object.entries(sites).map(([key, label]) => [label, count(data.total_sites[key])]), true);
  byId("metrics-updated").textContent = data.updated_at_utc ? "Updated " + data.updated_at_utc.replace("T", " ").replace("Z", " UTC") : "No checkpoint yet";
}

async function getJson(url) {
  const response = await fetch(url, { credentials: "omit", cache: "no-store", redirect: "error",
    referrerPolicy: "no-referrer", signal: AbortSignal.timeout(8000) });
  if (!response.ok) throw new Error("Metrics unavailable");
  return response.json();
}

let checkpoint = null;
let checkpointChecked = 0;
let busy = false;
async function refresh(force = false) {
  if (busy) return;
  busy = true;
  const button = byId("metrics-refresh");
  button.disabled = true;
  const status = byId("metrics-status");
  try {
    const fetchCheckpoint = force || !checkpoint || Date.now() - checkpointChecked > 60000;
    const [saved, live] = await Promise.allSettled([
      fetchCheckpoint ? getJson(checkpointUrl) : Promise.resolve(checkpoint), getJson(liveUrl)
    ]);
    if (saved.status === "fulfilled") {
      checkpoint = saved.value;
      checkpointChecked = Date.now();
    }
    const snapshot = live.status === "fulfilled" ? live.value : null;
    if (checkpoint || snapshot) {
      render(merge(checkpoint, snapshot));
      status.dataset.state = snapshot ? "live" : "snapshot";
      status.lastElementChild.textContent = snapshot
        ? (checkpoint ? "Live + checkpoint" : "Live only · checkpoint unavailable")
        : "Checkpoint only · live unavailable";
    } else {
      status.dataset.state = "offline";
      status.lastElementChild.textContent = "Metrics unavailable";
    }
  } catch {
    status.dataset.state = "offline";
    status.lastElementChild.textContent = "Metrics unavailable";
  } finally {
    button.disabled = false;
    busy = false;
  }
}
byId("metrics-refresh").addEventListener("click", () => refresh(true));
refresh(true);
setInterval(() => { if (!document.hidden) refresh(); }, 1000);
