// SPDX-License-Identifier: Apache-2.0
(() => {
  "use strict";
  const {feed, page, icon, mode, user} = document.currentScript.dataset;
  const key = "erratalens.notifications.v1." + mode + page + ":" + user;
  const form = document.getElementById("notification-settings");
  const names = {critical: "Critical", soon: "Due soon", overdue: "Overdue",
    stale: "Missing reports", failed: "Failed checks", reboot: "Reboots", recovered: "Recovered"};
  const minute = 60000;

  function status(text) {
    if (form) document.getElementById("notification-status").textContent = text;
  }

  if (!window.isSecureContext) return status("Open ErrataLens over HTTPS or localhost to enable alerts.");
  if (!window.Notification || !navigator.locks) return status("This browser does not support desktop notifications.");

  function read() {
    return JSON.parse(localStorage.getItem(key) || "null");
  }

  function render() {
    if (!form) return;
    const saved = read();
    const blocked = Notification.permission === "denied";
    const enabled = saved && Notification.permission === "granted";
    form.querySelector("fieldset").disabled = blocked;
    const submit = form.querySelector("[type=submit]");
    submit.disabled = blocked;
    submit.textContent = enabled ? "Save preferences" : "Enable notifications";
    document.getElementById("disable-notifications").hidden = !saved;
    document.getElementById("test-notification").disabled = !enabled;
    for (const box of form.querySelectorAll("input")) {
      box.checked = !saved || saved.selected.includes(box.value);
    }
    status(blocked ? "Notifications are blocked. Allow them in your browser’s site settings." :
      enabled ? "Notifications are on for this browser." : "Notifications are off.");
  }

  function notify(body) {
    const n = new Notification(mode === "demo" ? "ErrataLens demo" : "ErrataLens", {body, icon});
    n.onclick = () => {
      window.focus();
      if (location.pathname === page) location.reload();
      else window.open(page, "_blank", "noopener");
      n.close();
    };
    n.onerror = () => status("Delivery failed. Check your browser and system notification settings.");
  }

  async function snapshot() {
    const response = await fetch(feed, {cache: "no-store", credentials: "same-origin",
      redirect: "error", signal: AbortSignal.timeout(15000)});
    if (!response.ok) throw new Error();
    const data = await response.json();
    if (data.user !== user) throw new Error();
    return data.states;
  }

  // Keep the last known condition when an incomplete scan cannot assess it.
  function changes(saved, states) {
    const counts = {};
    for (const [host, current] of Object.entries(states)) {
      const previous = saved.states[host] || {};
      for (const kind of saved.selected) {
        if (kind === "recovered") continue;
        if (!(kind in current)) {
          if (previous[kind]) current[kind] = previous[kind];
          continue;
        }
        const before = new Set(previous[kind]);
        const after = new Set(current[kind]);
        for (const id of after) {
          if (!before.has(id)) counts[kind] = (counts[kind] || 0) + 1;
        }
        if (saved.selected.includes("recovered")) {
          for (const id of before) {
            if (after.has(id) || (kind === "soon" && current.overdue?.includes(id))) continue;
            counts.recovered = (counts.recovered || 0) + 1;
          }
        }
      }
    }
    return Object.entries(counts).map(([k, n]) => names[k] + " " + n).join(" · ");
  }

  async function check() {
    try {
      if (Notification.permission !== "granted" || !read()) return;
      await navigator.locks.request(key, {ifAvailable: true}, async lock => {
        if (!lock) return;
        const saved = read();
        if (!saved || Date.now() - saved.time < minute - 1000) return;
        const states = await snapshot();
        const body = changes(saved, states);
        if (body) notify(body);
        localStorage.setItem(key, JSON.stringify({...saved, states, time: Date.now()}));
        status("Notifications are on. Last checked at " + new Date().toLocaleTimeString());
      });
    } catch {
      status("Could not check for alerts. Retrying in one minute.");
    }
  }

  try {
    read();
    render();
  } catch {
    return status("Allow site storage to use notifications.");
  }

  if (form) {
    form.addEventListener("submit", async event => {
      event.preventDefault();
      const selected = Array.from(form.querySelectorAll("input:checked"), box => box.value);
      if (!selected.some(k => k !== "recovered")) return status("Select at least one alert category.");
      try {
        if (Notification.permission === "denied") return render();
        if (Notification.permission !== "granted" && await Notification.requestPermission() !== "granted") {
          render();
          if (Notification.permission === "default") status("Permission was not granted.");
          return;
        }
        await navigator.locks.request(key, async () => {
          const states = await snapshot();
          localStorage.setItem(key, JSON.stringify({selected, states, time: Date.now()}));
        });
        render();
        status("Notifications are on. Preferences saved.");
      } catch {
        status("Could not save alerts. Check your connection and site storage.");
      }
    });
    document.getElementById("test-notification").onclick = () => {
      try {
        notify("Test successful. Browser notifications are enabled.");
        status("Test sent. Check your system notification settings if it did not appear.");
      } catch {
        status("Desktop notification failed. Check browser support and permissions.");
      }
    };
    document.getElementById("disable-notifications").onclick = async () => {
      await navigator.locks.request(key, () => localStorage.removeItem(key));
      render();
    };
    window.addEventListener("storage", event => {
      if (event.key === null || (event.key === key && (
        !event.newValue || !event.oldValue ||
        JSON.stringify(JSON.parse(event.oldValue).selected) !== JSON.stringify(JSON.parse(event.newValue).selected)
      ))) render();
    });
  }
  check();
  setInterval(check, minute);
  document.addEventListener("visibilitychange", () => { if (!document.hidden) check(); });
})();
