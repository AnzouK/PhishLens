// The content scripts of one manifest entry, loaded in manifest order in
// a sandbox with the small fake DOM (fake_dom.js) and a stand-in for
// chrome.*. Shared by the tests of the mail-page scripts.
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { Node, makeDocument } = require("./fake_dom");

const EXT = path.join(__dirname, "..", "..", "extension");
const manifest = JSON.parse(fs.readFileSync(path.join(EXT, "manifest.json"), "utf8"));

// The manifest entry whose first match pattern is for `host` (compared
// as a host name, never as a substring of the pattern).
function entryFor(host) {
    return manifest.content_scripts.find((e) => new URL(e.matches[0].replaceAll("*", "")).hostname === host);
}

function load(entry, { sendMessage } = {}) {
    const host = new URL(entry.matches[0].replaceAll("*", "")).hostname;
    const document = makeDocument();
    const ctx = {
        console: { ...console, log() {}, info() {}, debug() {} },
        setTimeout, clearTimeout, URL, TextEncoder, btoa, atob, Node, CSS: { escape: (s) => s },
        location: { hostname: host, hash: "#inbox", pathname: "/mail/u/0/", origin: "https://" + host },
        MutationObserver: class { observe() {} disconnect() {} },
        document,
        chrome: {
            runtime: { id: "test", sendMessage: sendMessage || (async () => ({ ok: false })), getManifest: () => ({ version: "test" }) },
            storage: { local: { get: (k, cb) => cb && cb({}), set: (o, cb) => cb && cb() }, onChanged: { addListener() {} } },
        },
        navigator: { language: "en-US" },
        addEventListener() {},
        getComputedStyle: () => ({ backgroundColor: "rgb(255, 255, 255)" }),
    };
    ctx.window = ctx;
    ctx.globalThis = ctx;
    ctx.self = ctx;
    vm.createContext(ctx);
    const before = new Set(Object.keys(ctx));
    for (const file of entry.js) {
        vm.runInContext(fs.readFileSync(path.join(EXT, file), "utf8"), ctx, { filename: file });
    }
    const added = Object.keys(ctx).filter((k) => !before.has(k));
    return { ctx, host, PL: ctx.PhishLensPage, added };
}

module.exports = { EXT, manifest, entryFor, load };
