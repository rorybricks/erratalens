// SPDX-License-Identifier: Apache-2.0
const test = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const fs = require("node:fs");
const code = fs.readFileSync("server/static/notifications.js", "utf8");

function browser(selected, states) {
  let stored = JSON.stringify({selected, states, time: 0});
  let locked = false;
  const messages = [];
  let tick;
  const context = {
    document: {
      currentScript: {dataset: {}}, getElementById: () => null, addEventListener() {}
    },
    localStorage: {getItem: () => stored, setItem: (_, value) => { stored = value; }},
    navigator: {locks: {async request(key, options, callback) {
      if (locked) return callback(null);
      locked = true;
      try { await callback(true); } finally { locked = false; }
    }}},
    AbortSignal,
    Notification: class {
      static permission = "default";
      constructor(title, options) { messages.push(options.body); }
    },
    isSecureContext: true,
    setInterval(fn) { tick = fn; }
  };
  context.window = context;
  vm.runInNewContext(code, context);
  context.Notification.permission = "granted";
  return {
    messages,
    async poll(states) {
      stored = JSON.stringify({...JSON.parse(stored), time: 0});
      context.fetch = async () => ({ok: Boolean(states), json: async () => ({states})});
      await Promise.all([tick(), tick()]);
    }
  };
}

test("duplicate checks, failures and missing evidence never clear active issues", async () => {
  const b = browser(["critical", "failed", "recovered"], {});
  await b.poll({host: {critical: ["a"], failed: [], reboot: ["host"]}});
  await b.poll({host: {critical: ["a"], failed: []}});
  await b.poll(null);
  await b.poll({host: {failed: ["host"]}});
  await b.poll({host: {critical: [], failed: []}});
  assert.deepEqual(b.messages, ["Critical 1", "Failed checks 1", "Recovered 2"]);
});

test("deadline escalation and archived hosts are not recoveries", async () => {
  const b = browser(["soon", "overdue", "recovered"], {host: {soon: ["a"]}});
  await b.poll({host: {soon: [], overdue: ["a"]}});
  await b.poll({});
  assert.deepEqual(b.messages, ["Overdue 1"]);
});
