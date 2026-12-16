"use strict";
// Status dot: green — gateway reachable and route applied; red — user wants
// the route but the gateway is down; gray — user turned the route off.
(async () => {
  const dot = document.getElementById("dot");
  const st = document.getElementById("st");
  const btn = document.getElementById("toggle");
  const { active = false, userEnabled = true, fallback = null } =
    await chrome.storage.local.get(["active", "userEnabled", "fallback"]);
  document.getElementById("note").textContent = fallback
    ? `Маршрут идёт только на Gemini и AI Studio; остальные сайты — через ваш прокси ${fallback.slice(fallback.indexOf("://") + 3)}.`
    : "Маршрут идёт только на Gemini и AI Studio, остальные сайты — напрямую.";
  document.getElementById("ver").textContent =
    `v${chrome.runtime.getManifest().version} · fallback: ${fallback || "нет"}`;
  if (!userEnabled) {
    dot.className = "dot off";
    st.textContent = "Выключено.";
  } else if (active) {
    dot.className = "dot ok";
    st.textContent = "Работает: маршрут через локальный шлюз.";
  } else {
    dot.className = "dot down";
    st.textContent = "Шлюз недоступен. Запустите установку веб-обхода (пункт 8).";
  }
  btn.textContent = userEnabled ? "Выключить" : "Включить";
  btn.onclick = async () => {
    const next = !userEnabled;
    await chrome.storage.local.set({ userEnabled: next });
    window.close();
  };
})();
