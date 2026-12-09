// The popup's Insights view (popup/insights.js) in the small fake DOM:
// each history row has a visible button that removes it, and the tabs of
// the Upload view answer the arrow keys (popup/ui.js).
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const { pathToFileURL } = require("node:url");
const { Node, makeDocument } = require("./fake_dom");
const { installFakeChrome } = require("./helpers");

const EXT = path.join(__dirname, "..", "..", "extension");
const IDS = ["insights-empty", "insights-stats", "ratio-block", "top-tokens-block", "history-list", "stat-total",
    "stat-phishing-pct", "stat-avg-score", "ratio-safe-count", "ratio-phishing-count", "ratio-safe-fill",
    "ratio-phishing-fill", "top-tokens", "live-eval", "share-stats", "insights-btn", "insights-back",
    "export-csv-btn", "export-json-btn", "clear-history-btn"];

let entries;
let removed;
let asked;
let document;
let insights;
let ui;
test.before(async () => {
    installFakeChrome();
    document = makeDocument();
    Object.assign(globalThis, { document, Node, window: globalThis });
    for (const file of ["locales/en.js", "i18n.js", "shared.js", "constants.js", "dom.js"]) require(path.join(EXT, "lib", file));
    for (const id of IDS) {
        const node = document.createElement("div");
        node.id = id;
        document.body.append(node);
    }
    const block = document.createElement("div");
    block.className = "chart-block";
    const chart = document.createElement("div");
    chart.id = "daily-chart";
    block.append(chart);
    document.body.append(block);
    globalThis.PhishLensHistory = {
        getStats: async () => ({
            total: entries.length, phishing: 1, safe: entries.length - 1, phishingPct: 50, safePct: 50, avgScore: 0.5,
            days: [], topTokens: [], live: null,
        }),
        getHistory: async () => entries,
        statsRows: () => [],
    };
    globalThis.PhishLensApi = {
        history: {
            remove: async (id) => {
                removed.push(id);
                entries = entries.filter((e) => e.id !== id);
            },
        },
    };
    globalThis.confirm = (message) => {
        asked.push(message);
        return true;
    };
    ui = await import(pathToFileURL(path.join(EXT, "popup", "ui.js")).href);
    insights = await import(pathToFileURL(path.join(EXT, "popup", "insights.js")).href);
});

test.beforeEach(() => {
    entries = [
        { id: "a1", verdict: "phishing", subject: "Invoice", source: "gmail", ts: Date.now(), score: 0.9 },
        { id: "b2", verdict: "safe", subject: "Lunch", source: "gmail", ts: Date.now(), score: 0.1 },
    ];
    removed = [];
    asked = [];
});

const rows = () => document.getElementById("history-list").children;

test("every history row has a labelled button that removes it", async () => {
    await insights.renderInsights();
    assert.equal(rows().length, 2);
    const button = rows()[0].querySelector(".review-btn--remove");
    assert.equal(button.tagName, "BUTTON");
    assert.equal(button.getAttribute("type"), "button");
    assert.equal(button.textContent, "Remove");
    assert.equal(button.getAttribute("aria-label"), "Remove this entry from the history");
    // It is not part of the "Was this verdict right?" group.
    const group = rows()[0].querySelector(".history-item__review-group");
    assert.equal(group.getAttribute("role"), "group");
    assert.equal(group.querySelector(".review-btn--remove"), null);
    assert.equal(group.querySelectorAll(".review-btn").length, 2);

    let stopped = false;
    button.dispatch("click", { stopPropagation: () => { stopped = true; } });
    await new Promise((r) => setTimeout(r, 0));
    assert.deepEqual(asked, ["Remove this entry from history?"]);
    assert.deepEqual(removed, ["a1"]);
    assert.ok(stopped);
    assert.equal(rows().length, 1);
    assert.equal(rows()[0].dataset.id, "b2");
});

test("refusing the confirmation keeps the entry", async () => {
    await insights.renderInsights();
    globalThis.confirm = () => false;
    rows()[1].querySelector(".review-btn--remove").dispatch("click", { stopPropagation() {} });
    await new Promise((r) => setTimeout(r, 0));
    assert.deepEqual(removed, []);
    assert.equal(rows().length, 2);
});

test("arrow keys, Home and End move between tabs and wrap around", () => {
    const { tabIndexForKey } = ui;
    assert.equal(tabIndexForKey("ArrowRight", 0, 2), 1);
    assert.equal(tabIndexForKey("ArrowRight", 1, 2), 0);
    assert.equal(tabIndexForKey("ArrowLeft", 0, 2), 1);
    assert.equal(tabIndexForKey("ArrowLeft", 1, 2), 0);
    assert.equal(tabIndexForKey("ArrowDown", 0, 3), 1);
    assert.equal(tabIndexForKey("ArrowUp", 0, 3), 2);
    assert.equal(tabIndexForKey("Home", 2, 3), 0);
    assert.equal(tabIndexForKey("End", 0, 3), 2);
    for (const key of ["Enter", " ", "Tab", "a"]) assert.equal(tabIndexForKey(key, 0, 2), -1);
});

test("only the selected tab is a Tab stop in popup.html", () => {
    const html = require("node:fs").readFileSync(path.join(EXT, "popup", "popup.html"), "utf8");
    const tabs = html.match(/<button[^>]*role="tab"[^>]*>/g);
    assert.equal(tabs.length, 2);
    for (const tab of tabs) {
        assert.equal(/aria-selected="false"/.test(tab), /tabindex="-1"/.test(tab), tab);
    }
});
