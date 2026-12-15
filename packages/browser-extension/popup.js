"use strict";
(async () => {
  const el = document.getElementById("st");
  const { active = false } = await chrome.storage.local.get("active");
  if (active) {
    el.textContent = "Работает: маршрут через локальный шлюз.";
    el.className = "ok";
  } else {
    el.textContent = "Шлюз недоступен. Включите обход в Antigravity Bypass Russia.";
    el.className = "down";
  }
})();
