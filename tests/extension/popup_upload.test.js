// The popup's Upload view (popup/upload.js) in the small fake DOM: the
// File and Paste tabs answer the keyboard through the listener the popup
// really installs, not only through the helper that computes the index.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const { pathToFileURL } = require("node:url");
const { Node, makeDocument } = require("./fake_dom");
const { installFakeChrome } = require("./helpers");

const EXT = path.join(__dirname, "..", "..", "extension");
const IDS = ["analyze-btn", "file-input", "paste-input", "paste-counter", "drop-zone", "drop-empty", "drop-filled",
    "drop-filename", "paste-clipboard-btn", "back-btn", "status",
    // read by result.js when the module loads
    "explain-panel", "explain-tokens", "explain-status"];

let document;
let tabs;
let panels;
let focused;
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
    // As in popup.html: File is selected, Paste is out of the Tab order.
    tabs = ["file", "paste"].map((name) => {
        const tab = document.createElement("button");
        tab.className = name === "file" ? "tab tab--active" : "tab";
        tab.id = `tab-${name}`;
        tab.dataset.tab = name;
        tab.setAttribute("role", "tab");
        tab.setAttribute("aria-selected", String(name === "file"));
        tab.tabIndex = name === "file" ? 0 : -1;
        tab.focus = () => { focused = tab; };
        document.body.append(tab);
        return tab;
    });
    panels = ["file", "paste"].map((name) => {
        const panel = document.createElement("div");
        panel.className = name === "file" ? "tab-panel tab-panel--active" : "tab-panel";
        panel.dataset.panel = name;
        document.body.append(panel);
        return panel;
    });
    document.getElementById("paste-input").value = "";
    const { initUpload } = await import(pathToFileURL(path.join(EXT, "popup", "upload.js")).href);
    initUpload();
});

// What a key press on a tab does, as the browser would deliver it.
function press(tab, key) {
    const ev = { key, prevented: false, preventDefault() { this.prevented = true; } };
    tab.dispatch("keydown", ev);
    return ev.prevented;
}
const selected = () => tabs.filter((b) => b.getAttribute("aria-selected") === "true").map((b) => b.dataset.tab);
const state = () => ({
    selected: selected(),
    stops: tabs.filter((b) => b.tabIndex === 0).map((b) => b.dataset.tab),
    active: tabs.filter((b) => b.classList.contains("tab--active")).map((b) => b.dataset.tab),
    panel: panels.filter((p) => p.classList.contains("tab-panel--active")).map((p) => p.dataset.panel),
    focus: focused?.dataset.tab,
});
const on = (name) => ({ selected: [name], stops: [name], active: [name], panel: [name], focus: name });

test("the arrow keys move between File and Paste and wrap around", () => {
    const [file, paste] = tabs;
    assert.ok(press(file, "ArrowRight"));
    assert.deepEqual(state(), on("paste"));
    assert.ok(press(paste, "ArrowRight"));          // wraps to the first
    assert.deepEqual(state(), on("file"));
    assert.ok(press(file, "ArrowLeft"));            // wraps to the last
    assert.deepEqual(state(), on("paste"));
    assert.ok(press(paste, "ArrowLeft"));
    assert.deepEqual(state(), on("file"));
    assert.ok(press(file, "ArrowDown"));
    assert.deepEqual(state(), on("paste"));
    assert.ok(press(paste, "ArrowUp"));
    assert.deepEqual(state(), on("file"));
});

test("Home and End go to the first and the last tab", () => {
    const [file, paste] = tabs;
    assert.ok(press(file, "End"));
    assert.deepEqual(state(), on("paste"));
    assert.ok(press(paste, "End"));                 // already there: focus stays
    assert.deepEqual(state(), on("paste"));
    assert.ok(press(paste, "Home"));
    assert.deepEqual(state(), on("file"));
});

test("other keys are left to the browser", () => {
    const [file] = tabs;
    focused = null;
    for (const key of ["Enter", " ", "Tab", "a", "Escape"]) assert.equal(press(file, key), false, key);
    assert.deepEqual(state(), { ...on("file"), focus: undefined });
});

test("a click selects a tab, and the Analyze button follows the tab's input", () => {
    const [file, paste] = tabs;
    const analyze = document.getElementById("analyze-btn");
    paste.dispatch("click");
    assert.deepEqual(selected(), ["paste"]);
    assert.equal(analyze.disabled, true);           // nothing pasted yet
    const input = document.getElementById("paste-input");
    input.value = "Please verify your account today or it will be closed.";
    input.dispatch("input");
    assert.equal(analyze.disabled, false);
    assert.equal(document.getElementById("paste-counter").textContent, String(input.value.length));
    file.dispatch("click");
    assert.deepEqual(selected(), ["file"]);
    assert.equal(analyze.disabled, true);           // no file chosen
});
