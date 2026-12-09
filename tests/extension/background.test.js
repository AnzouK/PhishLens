// The service worker (background.js), loaded in a sandbox with its real
// libraries and stand-ins for chrome.* and fetch: who may send it
// messages, where each request goes, what the reply looks like, the
// notifications and the refresh of open mail tabs.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const EXT = path.join(__dirname, "..", "..", "extension");
const ME = "phishlens-test-id";
const CLOUD = "https://phishlens.dev";

// Objects made inside the sandbox have its own Object.prototype, which
// deepEqual tells apart: compare plain copies.
const plain = (v) => (v === undefined ? v : JSON.parse(JSON.stringify(v)));
const answer = (body, status = 200) => ({ ok: status < 400, status, json: async () => body });

// `settings` is the content of chrome.storage.local; `respond(url, init)`
// stands in for the server.
function worker({ settings = {}, respond = () => answer({}) } = {}) {
    const store = structuredClone(settings);
    const seen = { fetch: [], notifications: [], cleared: [], tabs: [], windows: [], css: [], scripts: [], loaded: [] };
    const listeners = {};
    const event = (name) => ({ addListener: (fn) => { listeners[name] = fn; } });
    const chrome = {
        runtime: {
            id: ME,
            onInstalled: event("installed"),
            onMessage: event("message"),
            getManifest: () => ({ content_scripts: [
                { matches: ["https://mail.google.com/*"], js: ["a.js", "b.js"], css: ["banner.css"] },
                { matches: ["https://outlook.office.com/*"], js: ["c.js"] },
            ] }),
        },
        storage: {
            local: {
                get(keys, cb) { cb(Object.fromEntries([].concat(keys).filter((k) => k in store).map((k) => [k, structuredClone(store[k])]))); },
                set(obj, cb) { Object.assign(store, structuredClone(obj)); if (cb) cb(); },
                remove(keys, cb) { for (const k of [].concat(keys)) delete store[k]; if (cb) cb(); },
            },
            onChanged: { addListener() {} },
        },
        notifications: {
            onClicked: event("notificationClicked"),
            create: (id, options) => seen.notifications.push({ id, ...plain(options) }),
            clear: (id) => seen.cleared.push(id),
        },
        tabs: {
            query: async ({ url }) => (url[0].includes("google")
                ? [{ id: 7 }, { id: 8, discarded: true }, { id: 9 }] : Promise.reject(new Error("no access"))),
            update: async (id, change) => { seen.tabs.push([id, plain(change)]); },
        },
        windows: { update: async (id, change) => { seen.windows.push([id, plain(change)]); } },
        scripting: {
            insertCSS: async (o) => { seen.css.push(plain(o)); },
            executeScript: async (o) => {
                if (o.target.tabId === 9) throw new Error("tab closed");
                seen.scripts.push(plain(o));
            },
        },
    };
    const ctx = {
        chrome, URL, TextEncoder, crypto: globalThis.crypto, setTimeout, clearTimeout, structuredClone,
        console: { ...console, warn() {}, debug() {}, info() {}, log() {} },
        navigator: { language: "en-US" },
        AbortSignal: { timeout: (ms) => ({ timeout: ms }) },
        fetch: async (url, init = {}) => {
            seen.fetch.push({ url, method: init.method || "GET", body: init.body ? JSON.parse(init.body) : undefined, timeout: init.signal?.timeout });
            return respond(url, init);
        },
        // As in Chrome: the worker loads its libraries itself. A file
        // missing from the extension fails here, as it would there.
        importScripts: (...files) => files.forEach((f) => {
            seen.loaded.push(f);
            vm.runInContext(fs.readFileSync(path.join(EXT, f), "utf8"), ctx, { filename: f });
        }),
    };
    ctx.self = ctx;
    ctx.globalThis = ctx;
    vm.createContext(ctx);
    vm.runInContext(fs.readFileSync(path.join(EXT, "background.js"), "utf8"), ctx, { filename: "background.js" });

    // Sends one message as the browser does. Resolves to what the
    // listener returned and to the reply, if one came.
    const send = async (msg, ...from) => {
        const sender = from.length ? from[0] : { id: ME };
        let reply;
        const got = new Promise((resolve) => { reply = resolve; });
        const kept = listeners.message(msg, sender, reply);
        const none = new Promise((resolve) => setTimeout(() => resolve(undefined), 50));
        return { kept, reply: plain(await Promise.race([got, kept ? got : none])) };
    };
    return { send, seen, store, listeners, ctx };
}

test("the worker loads every library it names", () => {
    const { seen, ctx } = worker();
    assert.ok(seen.loaded.includes("lib/shared.js") && seen.loaded.includes("lib/history.js"));
    for (const name of ["PhishLensI18n", "PhishLensShared", "PhishLensHistory", "PhishLensLimeCache"]) {
        assert.equal(typeof ctx[name], "object", name);
    }
});

test("a message from anyone but this extension is ignored", async () => {
    const { send, seen } = worker();
    for (const sender of [{ id: "another-extension" }, {}, undefined, { id: "", url: "https://evil.example/" }]) {
        const { kept, reply } = await send({ type: "phishlens.analyse", payload: { raw_text: "x" } }, sender);
        assert.equal(kept, false);
        assert.equal(reply, undefined);
    }
    const { kept } = await send({ type: "phishlens.notify", title: "x" }, { id: "another-extension" });
    assert.equal(kept, false);
    assert.deepEqual(seen.fetch, []);
    assert.deepEqual(seen.notifications, []);
});

test("an unknown or missing message type gets no reply", async () => {
    const { send, seen } = worker();
    // "constructor" and "toString" exist on every object: they are not handlers.
    for (const msg of [{ type: "phishlens.nope" }, { type: "constructor" }, { type: "toString" }, {}, null, "phishlens.analyse"]) {
        const { kept, reply } = await send(msg);
        assert.equal(kept, false, JSON.stringify(msg));
        assert.equal(reply, undefined);
    }
    assert.deepEqual(seen.fetch, []);
});

test("a scan is posted to the server chosen in Settings", async () => {
    const { send, seen } = worker({ respond: () => answer({ verdict: "safe" }) });
    const payload = { raw_text: "Hello", client_context: { origin: "gmail" } };
    const { kept, reply } = await send({ type: "phishlens.analyse", payload });
    assert.equal(kept, true);
    assert.deepEqual(reply, { ok: true, data: { verdict: "safe" } });
    assert.deepEqual(seen.fetch, [{ url: `${CLOUD}/analyse`, method: "POST", body: payload, timeout: 60000 }]);

    const local = worker({ settings: { backend: "local" } });
    await local.send({ type: "phishlens.analyse_attachment", payload: { filename: "a.pdf" } });
    assert.equal(local.seen.fetch[0].url, "http://127.0.0.1:8000/analyse_attachment");

    const custom = worker({ settings: { backend: "custom", backend_custom_url: "HTTPS://mail.corp.example/phishlens//" } });
    await custom.send({ type: "phishlens.analyse", payload });
    assert.equal(custom.seen.fetch[0].url, "https://mail.corp.example/phishlens/analyse");
});

test("a server error comes back with its message and status", async () => {
    const detail = worker({ respond: () => answer({ detail: "Could not extract any text from this email." }, 400) });
    assert.deepEqual((await detail.send({ type: "phishlens.analyse", payload: {} })).reply,
        { ok: false, error: "Could not extract any text from this email.", status: 400 });

    const busy = worker({ respond: () => answer(null, 429) });
    const { reply } = await busy.send({ type: "phishlens.analyse", payload: {} });
    assert.equal(reply.ok, false);
    assert.equal(reply.status, 429);
    assert.match(reply.error, /Too many scans/);
});

test("a server that cannot be reached gives a readable error, not the browser's", async () => {
    for (const error of [new TypeError("Failed to fetch"), Object.assign(new Error("signal timed out"), { name: "TimeoutError" })]) {
        const { send } = worker({ respond: () => { throw error; } });
        const { reply } = await send({ type: "phishlens.analyse", payload: {} });
        assert.equal(reply.ok, false);
        assert.equal(reply.status, null);
        assert.doesNotMatch(reply.error, /Failed to fetch|timed out|bg_unreachable/);
        assert.ok(reply.error.length > 10);
    }
});

test("plain http to a remote server needs that exact address confirmed", async () => {
    const settings = { backend: "custom", backend_custom_url: "http://phishlens.corp.example:8000" };
    const refused = worker({ settings });
    const { reply } = await refused.send({ type: "phishlens.analyse", payload: {} });
    assert.equal(reply.ok, false);
    assert.deepEqual(refused.seen.fetch, []);

    const other = worker({ settings: { ...settings, backend_http_ok: "http://elsewhere.example:8000" } });
    assert.equal((await other.send({ type: "phishlens.analyse", payload: {} })).reply.ok, false);
    assert.deepEqual(other.seen.fetch, []);

    const confirmed = worker({ settings: { ...settings, backend_http_ok: "http://phishlens.corp.example:8000/" } });
    assert.equal((await confirmed.send({ type: "phishlens.analyse", payload: {} })).reply.ok, true);
    assert.equal(confirmed.seen.fetch[0].url, "http://phishlens.corp.example:8000/analyse");

    // inside the user's own network no confirmation is asked
    const lan = worker({ settings: { backend: "custom", backend_custom_url: "http://192.168.1.20:8000" } });
    assert.equal((await lan.send({ type: "phishlens.analyse", payload: {} })).reply.ok, true);
});

test("an address that is not http or https is refused", async () => {
    const { send, seen } = worker({ settings: { backend: "custom", backend_custom_url: "ftp://files.example" } });
    assert.equal((await send({ type: "phishlens.analyse", payload: {} })).reply.ok, false);
    const empty = worker({ settings: { backend: "custom", backend_custom_url: "  " } });
    assert.equal((await empty.send({ type: "phishlens.health" })).reply.ok, false);
    assert.deepEqual(seen.fetch.concat(empty.seen.fetch), []);
});

test("reports go to PhishLens Cloud whatever server scans", async () => {
    const { send, seen } = worker({ settings: { backend: "local" }, respond: () => answer({ ok: true, reference: "r-1" }) });
    const { reply } = await send({ type: "phishlens.feedback", payload: { kind: "false_positive" } });
    assert.equal(reply.data.reference, "r-1");
    assert.equal(seen.fetch[0].url, `${CLOUD}/feedback`);
});

test("an explanation is asked once, then comes from the local cache", async () => {
    const features = [{ token: "verify", weight: 0.4, supports: "phishing" }];
    const { send, seen } = worker({ respond: () => answer({ features }) });
    const payload = { raw_text: "Verify your account now" };
    assert.deepEqual((await send({ type: "phishlens.explain", payload })).reply, { ok: true, data: { features, cached: false } });
    assert.deepEqual((await send({ type: "phishlens.explain", payload })).reply, { ok: true, data: { features, cached: true } });
    assert.equal(seen.fetch.length, 1);
    await send({ type: "phishlens.explain", payload: { raw_text: "Another text entirely" } });
    assert.equal(seen.fetch.length, 2);
});

test("health asks the chosen server with a short timeout", async () => {
    const { send, seen } = worker({ respond: () => answer({ status: "ok", version: "1.2.3" }) });
    assert.deepEqual((await send({ type: "phishlens.health" })).reply, { ok: true, data: { status: "ok", version: "1.2.3" } });
    assert.deepEqual(seen.fetch, [{ url: `${CLOUD}/health`, method: "GET", body: undefined, timeout: 10000 }]);
    const down = worker({ respond: () => answer(null, 503) });
    assert.deepEqual((await down.send({ type: "phishlens.health" })).reply, { ok: false, error: "HTTP 503", status: null });
});

test("history changes from the pages go through the worker", async () => {
    const { send, ctx, seen } = worker();
    const entry = { source: "gmail", subject: "Hello", sender: "a@b.example", verdict: "safe", fused: 0.1 };
    const saved = await send({ type: "phishlens.history.save", entry });
    assert.equal(saved.reply.ok, true);
    const id = saved.reply.data;
    assert.ok(id);
    assert.equal((await send({ type: "phishlens.history.label", id, label: "correct" })).reply.ok, true);
    let all = await ctx.PhishLensHistory.getHistory();
    assert.equal(all.length, 1);
    assert.equal(all[0].label, "correct");
    assert.equal((await send({ type: "phishlens.history.clear" })).reply.ok, true);
    all = await ctx.PhishLensHistory.getHistory();
    assert.equal(all.length, 0);
    assert.deepEqual(seen.fetch, []);
});

test("a notification is cut to size and remembers its tab", async () => {
    const { send, seen, listeners } = worker();
    const { kept, reply } = await send(
        { type: "phishlens.notify", title: "T".repeat(500), message: "M".repeat(900) },
        { id: ME, tab: { id: 42, windowId: 3 } });
    assert.equal(kept, false);              // answered at once
    assert.deepEqual(reply, { ok: true });
    const [n] = seen.notifications;
    assert.match(n.id, /^pll-42-3-\d+$/);
    assert.equal(n.title.length, 120);
    assert.equal(n.message.length, 300);
    assert.equal(n.type, "basic");

    // a click brings that tab and its window back
    listeners.notificationClicked(n.id);
    assert.deepEqual(seen.cleared, [n.id]);
    assert.deepEqual(seen.tabs, [[42, { active: true }]]);
    assert.deepEqual(seen.windows, [[3, { focused: true }]]);

    // without a tab, or with an id that is not ours, nothing is focused
    await send({ type: "phishlens.notify" }, { id: ME });
    assert.match(seen.notifications[1].id, /^pll-x-\d+$/);
    assert.equal(seen.notifications[1].title, "PhishLens");
    listeners.notificationClicked(seen.notifications[1].id);
    listeners.notificationClicked("someone-else-1-2-3");
    assert.equal(seen.tabs.length, 1);
});

test("after an install or an update the open mail tabs get the scripts again", async () => {
    const { listeners, seen } = worker();
    listeners.installed({ reason: "chrome_update" });
    await new Promise((r) => setTimeout(r, 10));
    assert.deepEqual(seen.scripts, []);
    listeners.installed({ reason: "update" });
    await new Promise((r) => setTimeout(r, 10));
    // tab 8 is discarded, tab 9 fails, and the Outlook query is refused:
    // none of that stops the others
    assert.deepEqual(seen.scripts, [{ target: { tabId: 7 }, files: ["a.js", "b.js"] }]);
    assert.deepEqual(seen.css.map((c) => c.target.tabId), [7, 9]);
});
