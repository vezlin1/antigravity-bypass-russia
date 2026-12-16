"use strict";
// Routes only the whitelisted Gemini/AI Studio hosts to the local gateway
// of Antigravity Bypass Russia. Everything else stays DIRECT.
// The port must match web_gateway.rs:GATEWAY_PORT.

const GATEWAY_PORT = 47613;
const STATUS_URL = `http://127.0.0.1:${GATEWAY_PORT}/status`;
const REFRESH_ALARM = "abweb-refresh";

async function fetchStatus() {
  try {
    const res = await fetch(STATUS_URL, { cache: "no-store" });
    if (!res.ok) throw new Error(res.status);
    const data = await res.json();
    return { active: data.port === GATEWAY_PORT, hosts: data.hosts || [], fallback: data.fallback || null };
  } catch {
    return { active: false, hosts: [] };
  }
}

function pacScript(hosts, fallback) {
  // Chromium requires a plain function; the host list is validated upstream.
  // Non-whitelisted sites keep the user's own proxy instead of going DIRECT,
  // so a system proxy like v2rayN keeps working alongside the extension.
  let other = "DIRECT";
  if (typeof fallback === "string" && /^socks:\/\/[a-z0-9.\-]+:\d+$/.test(fallback)) {
    other = "SOCKS5 " + fallback.slice("socks://".length);
  } else if (typeof fallback === "string" && /^https?:\/\/[a-z0-9.\-]+:\d+$/.test(fallback)) {
    other = "PROXY " + fallback.slice(fallback.indexOf("://") + 3);
  }
  return (
    "function FindProxyForURL(url,host){\n" +
    "host=host.toLowerCase().replace(/\\.$/,'');\n" +
    "if(host==='127.0.0.1'||host==='localhost'||host==='[::1]')return 'DIRECT';\n" +
    "return " + JSON.stringify(hosts) + ".indexOf(host)!==-1?'PROXY 127.0.0.1:" +
    GATEWAY_PORT + "':'" + other + "';\n}"
  );
}

async function apply() {
  const { userEnabled = true } = await chrome.storage.local.get("userEnabled");
  const status = await fetchStatus();
  if (!userEnabled || !status.active || !status.hosts.length) {
    await chrome.proxy.settings.clear({ scope: "regular_only" }).catch(() => {});
    await chrome.storage.local.set({ active: false, fallback: null });
    return;
  }
  const bad = status.hosts.some((h) => !/^[a-z0-9.-]+$/.test(h));
  if (bad) return;
  await chrome.proxy.settings.set({
    scope: "regular_only",
    value: {
      mode: "pac_script",
      pacScript: { data: pacScript(status.hosts, status.fallback), mandatory: true },
    },
  });
  await chrome.storage.local.set({
    active: true,
    hosts: status.hosts,
    fallback: status.fallback || null,
  });
}

chrome.runtime.onInstalled.addListener(apply);
chrome.runtime.onStartup.addListener(apply);
chrome.alarms.create(REFRESH_ALARM, { periodInMinutes: 1 });
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === REFRESH_ALARM) apply();
});
// The popup toggle flips userEnabled; reapply immediately, not on the next tick.
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.userEnabled) apply();
});
