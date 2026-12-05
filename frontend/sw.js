"use strict";

self.addEventListener("install", (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

const verdictLabels = {
  OWNER: "Likely owner activity",
  CUSTODY: "Consistent with custody",
  CREATOR: "Likely creator activity",
  WATCH: "Needs review",
  HIGH: "Elevated alert",
  BREAK: "Possible key compromise"
};

self.addEventListener("push", (event) => {
  let payload = {};
  try {
    payload = event.data?.json() ?? {};
  } catch {
    payload = { body: event.data?.text() ?? "" };
  }
  if (!payload || typeof payload !== "object") payload = {};
  const alert = payload.event ?? payload.data ?? payload;
  const verdict = Object.hasOwn(verdictLabels, alert.verdict) ? verdictLabels[alert.verdict] : "";
  const simulated = Boolean(alert.is_simulated || alert.simulated || payload.is_simulated || payload.simulated);
  const prefix = simulated ? "Simulation: " : "";
  const severity = String(alert.severity ?? payload.severity ?? "").toUpperCase();
  const high = severity === "HIGH" || severity === "CODE_BLACK";
  const probability = alert.p_break == null ? NaN : Number(alert.p_break);
  const reason = alert.reason_short ?? alert.reason ?? payload.body ?? payload.message;
  const body = [
    alert.tier == null ? "" : "Tier " + alert.tier,
    Number.isFinite(probability) ? "Rule score " + (probability * 100).toFixed(1) + "%" : "",
    typeof reason === "string" ? reason : ""
  ].filter(Boolean).join(" · ");
  const title = verdict ? "Crypto Canary · " + verdict : payload.title || "Crypto Canary";
  const tag = String(payload.tag ?? alert.tag ?? (alert.id == null ? "crypto-canary" : "canary-" + alert.id));

  event.waitUntil(self.registration.showNotification(prefix + title, {
    body: prefix + body,
    tag,
    requireInteraction: high && !simulated
  }));
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  event.waitUntil((async () => {
    const windows = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    const existing = windows.find((client) => new URL(client.url).origin === self.location.origin);
    if (existing) await existing.focus();
    else await self.clients.openWindow("/");
  })());
});
