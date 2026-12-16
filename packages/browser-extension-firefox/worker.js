"use strict";
// Firefox flavour: the proxy API here is browser.proxy.settings with an
// autoConfigUrl — Firefox cannot take an inline PAC script (and has no
// `mandatory`), so the gateway serves the script itself at /pac. Status
// polling and storage keys are the same as the Chromium extension.

const GATEWAY_PORT = 47613;
const STATUS_URL = `http://127.0.0.1:${GATEWAY_PORT}/status`;
const PAC_URL = `http://127.0.0.1:${GATEWAY_PORT}/pac`;
const REFRESH_ALARM = "abweb-refresh";

async function fetchStatus() {
  try {
    const res = await fetch(STATUS_URL, { cache: "no-store" });
    if (!res.ok) throw new Error(res.status);
    const data = await res.json();
    return { active: data.port === GATEWAY_PORT, hosts: data.hosts || [], fallback: data.fallback || null };
  } catch {
    return { active: false, hosts: [], fallback: null };
  }
}

async function apply() {
  const { userEnabled = true } = await browser.storage.local.get("userEnabled");
  const status = await fetchStatus();
  if (!userEnabled || !status.active || !status.hosts.length) {
    await browser.proxy.settings.clear({}).catch(() => {});
    await browser.storage.local.set({ active: false, fallback: null });
    return;
  }
  await browser.proxy.settings.set({
    value: { proxyType: "autoConfig", autoConfigUrl: PAC_URL },
  });
  await browser.storage.local.set({
    active: true,
    hosts: status.hosts,
    fallback: status.fallback || null,
  });
}

browser.runtime.onInstalled.addListener(apply);
browser.runtime.onStartup.addListener(apply);
browser.alarms.create(REFRESH_ALARM, { periodInMinutes: 1 });
browser.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === REFRESH_ALARM) apply();
});
// The popup toggle flips userEnabled; reapply immediately, not on the next tick.
browser.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.userEnabled) apply();
});
