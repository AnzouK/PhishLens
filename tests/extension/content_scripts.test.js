// Loads the content scripts of each manifest entry in manifest order, in
// a sandbox with a small fake DOM (fake_dom.js). Checks that they load
// without error, leak no name outside the PhishLens namespaces, define
// every function the other files call, and render text from emails as
// text. This catches a file missing from the manifest or loaded in the
// wrong order, which ESLint cannot see.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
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

const SHARED = ["showBanner", "showError", "attachExplanation", "explainInBackground", "setBtnLoading", "scanButton",
    "textOf", "linkTargetsOf", "attachFeedback", "saveScan", "observe", "alive"];
const GMAIL = ["scheduleScan", "runScan", "fetchOriginalMessage", "extractGmailAuthSignals",
    "installAttachmentButtons", "scheduleAutoScan", "paintAutoBadges", "loadAutoCache"];

// An open email as the scripts find it, a view with a message body.
function mailView(document) {
    const view = document.createElement("div");
    const body = document.createElement("div");
    body.className = "a3s aiL";
    view.append(body);
    document.body.append(view);
    return view;
}

const PHISHING = {
    verdict: "phishing", agents: { text: { phishing_probability: 0.9 } },
    sender_auth: {}, url_reputation: { checked: 1 },
};

for (const entry of manifest.content_scripts) {
    test(`content scripts for ${entry.matches[0]} load and render`, () => {
        const { PL, host, added } = load(entry);
        const want = SHARED.concat(host === "mail.google.com" ? GMAIL : ["olInject"]);
        assert.deepEqual(want.filter((n) => typeof PL[n] !== "function"), []);
        // Each file keeps its names to itself. Only the namespaces are global.
        assert.deepEqual(added.filter((k) => !/^PhishLens[A-Z]\w*$/.test(k)), []);
        const view = mailView(makeDocument());
        PL.showBanner(view, PHISHING);
        assert.equal(view.querySelectorAll(".pll-banner").length, 1);
    });
}

test("email text in a banner stays text", () => {
    const { PL, ctx } = load(manifest.content_scripts[0]);
    const view = mailView(ctx.document);
    const evil = '<img src=x onerror="alert(1)">';
    PL.showBanner(view, {
        ...PHISHING,
        forwarded: { detected: true, original_sender: evil },
        shared_links: { count: 1, services: [evil], urls: [evil] },
    });
    const banner = view.querySelector(".pll-banner");
    assert.ok(banner.textContent.includes(evil));
    assert.equal(banner.querySelectorAll("img").length, 0);
    PL.showError(view, new Error(evil));
    assert.equal(view.querySelectorAll(".pll-banner").length, 1);
    assert.ok(view.querySelector(".pll-banner").textContent.includes(evil));
});

test("a phishing or error banner is an alert, the others a status", () => {
    const { PL, ctx } = load(manifest.content_scripts[0]);
    const view = mailView(ctx.document);
    const SAFE = {
        verdict: "safe",
        agents: { text: { phishing_probability: 0.1 }, url: { phishing_probability: 0.1 }, metadata: { phishing_probability: 0.1 } },
        sender_auth: {}, url_reputation: { checked: 1 },
    };
    const role = () => view.querySelector(".pll-banner").getAttribute("role");
    PL.showBanner(view, PHISHING);
    assert.equal(role(), "alert");
    PL.showError(view, new Error("server down"));
    assert.equal(role(), "alert");
    PL.showBanner(view, SAFE);
    assert.equal(role(), "status");
    PL.showBanner(view, { ...SAFE, forwarded: { detected: true } });   // caution
    assert.equal(role(), "status");
    PL.showBanner(view, { verdict: "notice", title: "Privacy", error: "Text" });
    assert.equal(role(), "status");
});

test("banner chips are sorted bad, then warn, then good", () => {
    const { PL, ctx } = load(manifest.content_scripts[0]);
    const view = mailView(ctx.document);
    // Clean links (good) and a forward (warn) come before the DMARC
    // failure (bad) in the code; the banner shows them worst first.
    PL.showBanner(view, {
        ...PHISHING,
        forwarded: { detected: true },
        sender_auth: { dmarc: "fail" },
    });
    const kinds = view.querySelectorAll(".pll-chip").map((c) => c.className.replace("pll-chip pll-chip--", ""));
    assert.deepEqual(kinds, ["bad", "warn", "good"]);
});

test("a safe verdict with a red meter or an orange chip uses the caution style", () => {
    const { PL, ctx } = load(manifest.content_scripts[0]);
    const view = mailView(ctx.document);
    const SAFE = {
        verdict: "safe",
        agents: { text: { phishing_probability: 0.1 }, url: { phishing_probability: 0.1 }, metadata: { phishing_probability: 0.1 } },
        sender_auth: {}, url_reputation: { checked: 1 },
    };
    const kind = () => view.querySelector(".pll-banner").className.replace("pll-banner pll-banner--", "");
    const title = () => view.querySelector(".pll-banner__title").textContent;
    PL.showBanner(view, SAFE);
    assert.equal(kind(), "safe");
    assert.equal(title(), "This email looks safe");
    // A 76% wording meter (red) under a safe verdict.
    PL.showBanner(view, { ...SAFE, agents: { ...SAFE.agents, text: { phishing_probability: 0.76 } } });
    assert.equal(kind(), "caution");
    assert.equal(title(), "Probably safe, but check");
    assert.match(view.querySelector(".pll-banner__lead").textContent, /^Some signs are unusual\. Look at the details before you click or reply\./);
    assert.equal(view.querySelector(".pll-meter__fill--high").style.getPropertyValue("width"), "76%");
    // A warn chip (forwarded email).
    PL.showBanner(view, { ...SAFE, forwarded: { detected: true } });
    assert.equal(kind(), "caution");
    assert.ok(view.querySelector(".pll-chip--warn"));
    assert.match(view.querySelector(".pll-banner__lead").textContent, /forwarded email/);
    // Phishing stays danger.
    PL.showBanner(view, PHISHING);
    assert.equal(kind(), "danger");
});

test("the privacy notice is a neutral notice, not an error", async () => {
    const { PL, ctx } = load(manifest.content_scripts[0]);
    ctx.chrome.storage.local = { get: (keys, cb) => cb({}), set: () => {} };
    const view = mailView(ctx.document);
    PL.confirmCloudUse(view);
    await new Promise((r) => setTimeout(r, 0));
    const banner = view.querySelector(".pll-banner");
    assert.ok(banner.classList.contains("pll-banner--notice"));
    assert.ok(!banner.classList.contains("pll-banner--error"));
});

test("the explanation words are shown with their relative weight", () => {
    const { PL, ctx } = load(manifest.content_scripts[0]);
    const view = mailView(ctx.document);
    PL.showBanner(view, PHISHING);
    PL.attachExplanation(view, [
        { token: "verify", weight: 0.02, supports: "phishing" },
        { token: "1", weight: 0.5, supports: "phishing" },
        { token: "<b>", weight: 0.01, supports: "safe" },
    ], true);
    const tokens = view.querySelectorAll(".pll-tok");
    assert.deepEqual(tokens.map((n) => n.textContent), ["verify", "<b>"]);
    assert.equal(tokens[0].style.getPropertyValue("--pll-a"), "0.45");
    assert.ok(view.querySelector(".pll-cache-hint"));
});

test("a failed explanation says so instead of waiting forever", async () => {
    const { PL, ctx } = load(manifest.content_scripts[0], {
        sendMessage: async () => ({ ok: false, error: "Server unreachable." }),
    });
    const view = mailView(ctx.document);
    PL.showBanner(view, PHISHING);
    await PL.explainInBackground(view, { raw_text: "x" }, PHISHING, null);
    assert.match(view.querySelector(".pll-banner__tokens").textContent, /Server unreachable/);
});

test("automatic theme: banner colours follow the mail page", () => {
    const { PL, ctx } = load(manifest.content_scripts[0]);
    const theme = () => ctx.document.documentElement.getAttribute("data-phishlens-theme");
    ctx.getComputedStyle = () => ({ backgroundColor: "rgb(32, 33, 36)" });
    PL.applyTheme("auto");
    assert.equal(theme(), "dark");
    ctx.getComputedStyle = () => ({ backgroundColor: "rgb(255, 255, 255)" });
    PL.applyTheme("auto");
    assert.equal(theme(), "light");
    PL.applyTheme("dark");
    assert.equal(theme(), "dark");
});

test("before the first Cloud scan, the page shows where emails go", async () => {
    const { PL, ctx } = load(manifest.content_scripts[0]);
    const store = {};
    ctx.chrome.storage.local = {
        get: (keys, cb) => cb(Object.fromEntries(keys.filter((k) => k in store).map((k) => [k, store[k]]))),
        set: (obj) => Object.assign(store, obj),
    };
    const view = mailView(ctx.document);
    const answer = PL.confirmCloudUse(view);
    await new Promise((r) => setTimeout(r, 0));
    const banner = view.querySelector(".pll-banner");
    assert.match(banner.textContent, /PhishLens Cloud/);
    banner.querySelector(".pll-att-btn").dispatch("click");
    assert.equal(await answer, true);
    assert.equal(store.privacy_notice_seen, true);
    assert.equal(view.querySelectorAll(".pll-banner").length, 0);
    // After it has been seen there is no notice, and none with a local
    // server either.
    assert.equal(await PL.confirmCloudUse(view), true);
    delete store.privacy_notice_seen;
    store.backend = "local";
    assert.equal(await PL.confirmCloudUse(view), true);
});

test("a signed-by line in the email body is not Gmail's", () => {
    const entry = entryFor("mail.google.com");
    const { ctx, PL } = load(entry);
    const view = mailView(ctx.document);
    const row = (parent, label, value) => {
        const a = ctx.document.createElement("span");
        a.textContent = label;
        const b = ctx.document.createElement("span");
        b.textContent = value;
        parent.append(a, b);
    };
    row(view.querySelector(".a3s"), "signed-by:", "bank.example");
    assert.equal(PL.extractGmailAuthSignals(view, view).signedBy, null);
    row(view, "signed-by:", "real.example");
    assert.equal(PL.extractGmailAuthSignals(view, view).signedBy, "real.example");
});

test("hidden text and hidden links come after what the reader sees", () => {
    const entry = entryFor("mail.google.com");
    const { ctx, PL } = load(entry);
    const doc = ctx.document;
    const body = mailView(doc).querySelector(".a3s");
    const hidden = doc.createElement("div");
    hidden.getClientRects = () => [];
    hidden.append("meeting notes nobody sees");
    const decoys = [];
    for (let i = 0; i < 60; i++) {
        const a = doc.createElement("a");
        a.href = `https://big.example/${i}`;
        decoys.push(a);
    }
    hidden.append(...decoys);
    const p = doc.createElement("p");
    p.append("Verify your account");
    const link = doc.createElement("a");
    link.href = "https://evil.example/login";
    link.append("Verify");
    body.append(hidden, p, link);
    assert.equal(PL.textOf(body), "Verify your accountVerify\nmeeting notes nobody sees");
    const links = PL.linkTargetsOf(body);
    assert.equal(links[0], "https://evil.example/login");
    assert.equal(links.length, 50);
});

test("hidden parts of one letter each are moved too", () => {
    const entry = entryFor("mail.google.com");
    const { ctx, PL } = load(entry);
    const doc = ctx.document;
    const body = mailView(doc).querySelector(".a3s");
    for (const letter of "abc") {
        const span = doc.createElement("span");
        span.getClientRects = () => [];
        span.append(letter);
        body.append(span);
    }
    const p = doc.createElement("p");
    p.append("Verify your account");
    body.append(p);
    assert.equal(PL.textOf(body), "Verify your account\na\nb\nc");
    // the marks are removed once the text is read
    assert.equal(body.dump().includes("data-pll-hidden"), false);
});

test("display names lose invisible characters and stop at 200", () => {
    const entry = entryFor("mail.google.com");
    const { PL } = load(entry);
    assert.equal(PL.senderName("​".repeat(300) + "PayPal"), "PayPal");
    assert.equal(PL.senderName("x".repeat(500)).length, 200);
    assert.equal(PL.senderName("  "), null);
});

test("the style sheet of a hidden part is not read as words", () => {
    const entry = entryFor("mail.google.com");
    const { ctx, PL } = load(entry);
    const doc = ctx.document;
    const body = mailView(doc).querySelector(".a3s");
    const hidden = doc.createElement("div");
    hidden.getClientRects = () => [];
    const style = doc.createElement("style");
    style.append(".x { color: red }");
    hidden.append(style, "minutes of the meeting");
    const p = doc.createElement("p");
    p.append("Verify your account");
    body.append(hidden, p);
    assert.equal(PL.textOf(body), "Verify your account\nminutes of the meeting");
});

test("text drawn in a transparent colour counts as hidden", () => {
    const entry = entryFor("mail.google.com");
    const { ctx, PL } = load(entry);
    const el = ctx.document.createElement("span");
    ctx.getComputedStyle = () => ({ color: "rgba(0, 0, 0, 0)", opacity: "1", fontSize: "14px" });
    assert.equal(PL.isHidden(el), true);
    ctx.getComputedStyle = () => ({ color: "rgb(0, 0, 0)", opacity: "1", fontSize: "14px", clipPath: "inset(100%)" });
    assert.equal(PL.isHidden(el), true);
    ctx.getComputedStyle = () => ({ color: "rgb(0, 0, 0)", opacity: "1", fontSize: "14px", clipPath: "none" });
    assert.equal(PL.isHidden(el), false);
});

// Same cases as backend/tests/test_bypass_html.py. The server reads the
// inline style and the extension the computed one, and both must agree.
const HIDDEN_CASES = require(path.join(__dirname, "..", "fixtures", "hidden_cases.json")).cases;
for (const c of HIDDEN_CASES) {
    test(`hidden style case: ${c.name}`, () => {
        const entry = entryFor("mail.google.com");
        const { ctx, PL } = load(entry);
        const parent = ctx.document.createElement("div");
        const el = ctx.document.createElement("div");
        parent.append(el);
        el.getClientRects = () => (c.rects === 0 ? [] : [{ width: 300, height: 20 }]);
        el.getBoundingClientRect = () => c.box || { width: 300, height: 20 };
        const parentStyle = { backgroundColor: c.parentBackground || "rgba(0, 0, 0, 0)", backgroundImage: "none" };
        ctx.getComputedStyle = (n) => (n === parent ? parentStyle : c.computed);
        assert.equal(PL.isHidden(el), c.hidden);
    });
}

test("visible and hidden links are sent apart, visible ones first", () => {
    const entry = entryFor("mail.google.com");
    const { ctx, PL } = load(entry);
    const doc = ctx.document;
    const body = mailView(doc).querySelector(".a3s");
    const link = (href) => {
        const a = doc.createElement("a");
        a.href = href;
        a.append("link");
        return a;
    };
    const hidden = doc.createElement("div");
    hidden.getClientRects = () => [];
    for (let i = 0; i < 60; i++) hidden.append(link(`https://d${i}.example/`));
    body.append(link("https://docs.google.com/a"), link("https://docs.google.com/phish"), hidden);
    const groups = PL.linkGroupsOf(body);
    assert.deepEqual([...groups.visible], ["https://docs.google.com/a", "https://docs.google.com/phish"]);
    assert.equal(groups.hidden.length, 48);
});

test("Outlook reads the sender's address, not one in the name", () => {
    const entry = manifest.content_scripts.find((e) => e !== entryFor("mail.google.com"));
    const { PL } = load(entry);
    assert.equal(PL.senderAddress(['"support@gtbank.com" <scam@attacker.example>']), "scam@attacker.example");
    assert.equal(PL.senderAddress(["support@gtbank.com scam@attacker.example"]), "scam@attacker.example");
    assert.equal(PL.senderAddress(["Ana Silva"]), "");
});

test("anchors without an address do not hide the links after them", () => {
    const entry = entryFor("mail.google.com");
    const { ctx, PL } = load(entry);
    const doc = ctx.document;
    const body = mailView(doc).querySelector(".a3s");
    for (let i = 0; i < 2500; i++) {
        const a = doc.createElement("a");
        a.href = "#";
        body.append(a);
    }
    const real = doc.createElement("a");
    real.href = "https://evil.example/login";
    real.append("Verify");
    body.append(real);
    assert.deepEqual([...PL.linkGroupsOf(body).visible], ["https://evil.example/login"]);
});

test("Outlook takes the last address between angle brackets", () => {
    const entry = manifest.content_scripts.find((e) => e !== entryFor("mail.google.com"));
    const { PL } = load(entry);
    assert.equal(PL.senderAddress(['"PayPal <service@paypal.com>" <scam@attacker.example>']), "scam@attacker.example");
    assert.equal(PL.senderAddress(["support@gtbank.com", "Support", "scam@attacker.example"]), "scam@attacker.example");
});

test("a link whose only text is hidden counts as hidden", () => {
    const entry = entryFor("mail.google.com");
    const { ctx, PL } = load(entry);
    const doc = ctx.document;
    const body = mailView(doc).querySelector(".a3s");
    const decoy = doc.createElement("a");
    decoy.href = "https://d0.example/";
    const span = doc.createElement("span");
    span.getClientRects = () => [];
    span.append("Click here");
    decoy.append(span);
    const empty = doc.createElement("a");
    empty.href = "https://d1.example/";
    const real = doc.createElement("a");
    real.href = "https://evil.example/login";
    real.append("Verify");
    body.append(decoy, empty, real);
    const groups = PL.linkGroupsOf(body);
    assert.deepEqual([...groups.visible], ["https://evil.example/login"]);
    assert.deepEqual([...groups.hidden], ["https://d0.example/", "https://d1.example/"]);
});

test("dark section: white text visible, its dark text hidden", () => {
    const entry = entryFor("mail.google.com");
    const { ctx, PL } = load(entry);
    const doc = ctx.document;
    const body = mailView(doc).querySelector(".a3s");
    const section = doc.createElement("div");
    const p = doc.createElement("p");
    p.append("Your statement is ready");
    section.append("filler", p);
    body.append(section);
    const styles = new Map([
        [section, { color: "rgb(0, 0, 0)", backgroundColor: "rgb(17, 17, 17)", opacity: "1", fontSize: "14px", visibility: "visible" }],
        [p, { color: "rgb(255, 255, 255)", backgroundColor: "rgba(0, 0, 0, 0)", opacity: "1", fontSize: "14px", visibility: "visible" }],
    ]);
    ctx.getComputedStyle = (n) => styles.get(n) || { color: "rgb(0, 0, 0)", backgroundColor: "rgba(0, 0, 0, 0)", opacity: "1", fontSize: "14px", visibility: "visible" };
    const hidden = PL.hiddenParts(body);
    assert.equal(hidden.boxes.length, 0);
    assert.deepEqual([...hidden.texts], [section]);
    assert.equal(PL.textOf(body, hidden), "Your statement is ready\nfiller");
});

test("a link whose only picture is invisible counts as hidden", () => {
    const entry = entryFor("mail.google.com");
    const { ctx, PL } = load(entry);
    const doc = ctx.document;
    const body = mailView(doc).querySelector(".a3s");
    const decoy = doc.createElement("a");
    decoy.href = "https://d0.example/";
    const img = doc.createElement("img");
    decoy.append(img);
    const real = doc.createElement("a");
    real.href = "https://evil.example/login";
    real.append("Verify");
    body.append(decoy, real);
    const visible = { color: "rgb(0, 0, 0)", backgroundColor: "rgba(0, 0, 0, 0)", opacity: "1", fontSize: "14px", visibility: "visible" };
    ctx.getComputedStyle = (n) => (n === img ? { ...visible, visibility: "hidden" } : visible);
    assert.deepEqual([...PL.linkGroupsOf(body).visible], ["https://evil.example/login"]);
});

test("file names that reorder text show the reordering mark", () => {
    const shared = require(path.join(EXT, "lib", "shared.js"));
    assert.equal(shared.safeName("invoice‮fdp.exe"), "invoice␠fdp.exe");
    assert.equal(shared.safeName("report.pdf"), "report.pdf");
});

test("words a style sheet writes with ::before are read", () => {
    const entry = entryFor("mail.google.com");
    const { ctx, PL } = load(entry);
    const body = mailView(ctx.document).querySelector(".a3s");
    const p = ctx.document.createElement("p");
    p.append("Hello");
    body.append(p);
    const plain = { color: "rgb(0, 0, 0)", backgroundColor: "rgba(0, 0, 0, 0)", opacity: "1", fontSize: "14px", visibility: "visible", content: "normal" };
    ctx.getComputedStyle = (n, pseudo) => (n === p && pseudo === "::before" ? { ...plain, content: '"Verify your account now"' } : plain);
    assert.equal(PL.textOf(body), "Hello\nVerify your account now");
});

test("unreadable text is emptied for the reading, then put back", () => {
    const entry = entryFor("mail.google.com");
    const { ctx, PL } = load(entry);
    const body = mailView(ctx.document).querySelector(".a3s");
    const div = ctx.document.createElement("div");
    const inner = ctx.document.createElement("span");
    const deeper = ctx.document.createElement("span");
    deeper.append("deep text");
    inner.append(deeper);
    div.append("filler", inner);
    body.append(div);
    const plain = { color: "rgb(0, 0, 0)", backgroundColor: "rgba(0, 0, 0, 0)", opacity: "1", fontSize: "14px", visibility: "visible" };
    ctx.getComputedStyle = (n) => (n === div ? { ...plain, visibility: "hidden" } : plain);
    assert.equal(PL.textOf(body), "deep text\nfiller");
    assert.equal(div.textContent, "fillerdeep text");
});

test("display:contents shows its content", () => {
    const entry = entryFor("mail.google.com");
    const { ctx, PL } = load(entry);
    const body = mailView(ctx.document).querySelector(".a3s");
    const a = ctx.document.createElement("a");
    a.href = "https://evil.example/login";
    a.append("Sign in");
    a.getClientRects = () => [];
    body.append(a);
    const plain = { color: "rgb(0, 0, 0)", backgroundColor: "rgba(0, 0, 0, 0)", opacity: "1", fontSize: "14px", visibility: "visible" };
    ctx.getComputedStyle = (n) => (n === a ? { ...plain, display: "contents" } : plain);
    assert.deepEqual([...PL.linkGroupsOf(body).visible], ["https://evil.example/login"]);
});

test("an <area> counts only through a shown image using its map", () => {
    const entry = entryFor("mail.google.com");
    const { ctx, PL } = load(entry);
    const doc = ctx.document;
    const body = mailView(doc).querySelector(".a3s");
    const loose = doc.createElement("area");
    loose.href = "https://d0.example/";
    const map = doc.createElement("map");
    map.setAttribute("name", "m");
    const inMap = doc.createElement("area");
    inMap.href = "https://ok.example/";
    map.append(inMap);
    // As in a browser, <area> is display:none and <map> draws nothing.
    for (const n of [loose, map, inMap]) n.getClientRects = () => [];
    const img = doc.createElement("img");
    img.setAttribute("usemap", "#m");
    const plain = { color: "rgb(0, 0, 0)", backgroundColor: "rgba(0, 0, 0, 0)", opacity: "1", fontSize: "14px", visibility: "visible" };
    ctx.getComputedStyle = (n) => (n === loose ? { ...plain, display: "contents" } : plain);
    body.append(loose, map, img);
    const groups = PL.linkGroupsOf(body);
    assert.deepEqual([...groups.visible], ["https://ok.example/"]);
    assert.deepEqual([...groups.hidden], ["https://d0.example/"]);
});

test("::before words in the background colour are not read", () => {
    const entry = entryFor("mail.google.com");
    const { ctx, PL } = load(entry);
    const body = mailView(ctx.document).querySelector(".a3s");
    const p = ctx.document.createElement("p");
    p.append("Hello");
    body.append(p);
    const plain = { color: "rgb(0, 0, 0)", backgroundColor: "rgba(0, 0, 0, 0)", opacity: "1", fontSize: "14px", visibility: "visible", content: "normal" };
    ctx.getComputedStyle = (n, pseudo) => (n === p && pseudo === "::before" ? { ...plain, color: "rgb(255, 255, 255)", content: '"filler words"' } : plain);
    assert.equal(PL.textOf(body), "Hello");
});

test("an image map only counts through an image that can be seen", () => {
    const entry = entryFor("mail.google.com");
    const { ctx, PL } = load(entry);
    const doc = ctx.document;
    const body = mailView(doc).querySelector(".a3s");
    const map = doc.createElement("map");
    map.setAttribute("name", "m");
    const area = doc.createElement("area");
    area.href = "https://d0.example/";
    map.append(area);
    for (const n of [map, area]) n.getClientRects = () => [];
    const img = doc.createElement("img");
    img.setAttribute("usemap", "#m");
    body.append(map, img);
    const plain = { color: "rgb(0, 0, 0)", backgroundColor: "rgba(0, 0, 0, 0)", opacity: "1", fontSize: "14px", visibility: "visible" };
    ctx.getComputedStyle = (n) => (n === img ? { ...plain, visibility: "hidden" } : plain);
    assert.deepEqual([...PL.linkGroupsOf(body).visible], []);
});

test("a name cut after many invisible marks keeps the brand", () => {
    const entry = entryFor("mail.google.com");
    const { PL } = load(entry);
    assert.equal(PL.senderName("\u034f".repeat(300) + "PayPal"), "PayPal");
    assert.equal(PL.senderName("\ufe0f".repeat(300) + "PayPal"), "PayPal");
});

// The same cases as backend/tests/test_bypass_text.py (unicode_text).
const INVISIBLE_CASES = require(path.join(__dirname, "..", "fixtures", "invisible_cases.json")).cases;
test("invisible characters are removed as on the server", () => {
    const entry = entryFor("mail.google.com");
    const { PL } = load(entry);
    for (const c of INVISIBLE_CASES) assert.equal(PL.withoutInvisible(c.text), c.clean, JSON.stringify(c.text));
});

// The same cases as backend/tests/test_bypass_attachments.py (archive_analysis._ext).
const FILE_NAMES = require(path.join(__dirname, "..", "fixtures", "file_name_cases.json"));
test("file extensions and tile names are read as on the server", () => {
    const C = require(path.join(EXT, "lib", "constants.js"));
    for (const c of FILE_NAMES.names) assert.equal(C.fileExt(c.name), c.ext, JSON.stringify(c.name));
    const entry = entryFor("mail.google.com");
    const { PL } = load(entry);
    for (const c of FILE_NAMES.tiles) assert.equal(PL.tileName(c.text), c.name, JSON.stringify(c.text));
});

test("the Outlook sender is the address after the name", () => {
    const entry = entryFor("outlook.office.com");
    const { PL } = load(entry);
    assert.equal(PL.senderAddress(['"PayPal <service@paypal.com>" <"scam"@attacker.example>']), "scam@attacker.example");
    assert.equal(PL.senderAddress(['PayPal <service@paypal.com> <scam@attacker.example>']), "scam@attacker.example");
    // A quoted local part can hold an "@". The domain is after the last
    // one, as the server reads it (auth_headers.sender_domain).
    assert.equal(PL.senderAddress(['PayPal <"service@paypal.com"@attacker.example>']), "service@paypal.com@attacker.example");
    assert.equal(PL.senderAddress(['"support@gtbank.com" <scam@attacker.example>']), "scam@attacker.example");
    assert.equal(PL.senderAddress(["jane@corp.example"]), "jane@corp.example");
    assert.equal(PL.senderAddress(['"PayPal <service@paypal.com>"', "scam@attacker.example"]), "scam@attacker.example");
    assert.equal(PL.senderAddress(['"Jane <jane@gmail.com> (via Docs)" <drive@google.com>']), "drive@google.com");
    assert.equal(PL.senderAddress(['"support@gtbank.com"']), "support@gtbank.com");
});

test("a link around a drawn shape is shown, as on the server", () => {
    const entry = entryFor("mail.google.com");
    const { ctx, PL } = load(entry);
    const doc = ctx.document;
    const body = mailView(doc).querySelector(".a3s");
    const svg = doc.createElement("svg");
    const a = doc.createElement("a");
    a.setAttribute("href", "https://evil.example/login");
    a.href = "https://evil.example/login";
    const rect = doc.createElement("rect");
    rect.getBoundingClientRect = () => ({ width: 100, height: 30 });
    a.append(rect);
    svg.append(a);
    body.append(svg);
    const visible = { color: "rgb(0, 0, 0)", backgroundColor: "rgba(0, 0, 0, 0)", opacity: "1", fontSize: "14px", visibility: "visible" };
    ctx.getComputedStyle = () => visible;
    assert.deepEqual([...PL.linkGroupsOf(body).visible], ["https://evil.example/login"]);
});

test("SVG links and links after a flood of decoys are read", () => {
    const entry = entryFor("mail.google.com");
    const { ctx, PL } = load(entry);
    const doc = ctx.document;
    const body = mailView(doc).querySelector(".a3s");
    const svgLink = doc.createElement("a");
    svgLink.setAttribute("href", "https://evil.example/svg");
    Object.defineProperty(svgLink, "href", { value: { baseVal: " HTTPS://EVIL.example/svg ", animVal: "" } });
    svgLink.append("Open");
    body.append(svgLink);
    for (let i = 0; i < 300; i++) {
        const d = doc.createElement("a");
        d.href = "https://decoy.example/";
        d.append("d");
        body.append(d);
    }
    const real = doc.createElement("a");
    real.href = "https://evil.example/login";
    real.append("Verify");
    body.append(real);
    const visible = { color: "rgb(0, 0, 0)", backgroundColor: "rgba(0, 0, 0, 0)", opacity: "1", fontSize: "14px", visibility: "visible" };
    ctx.getComputedStyle = () => visible;
    const links = [...PL.linkGroupsOf(body).visible];
    assert.deepEqual(links.filter((u) => u.startsWith("https://evil.example/")).sort(), [
        "https://evil.example/login",
        "https://evil.example/svg",
    ]);
});

const COLLAPSE_CASES = require(path.join(__dirname, "..", "fixtures", "invisible_cases.json")).collapse;
test("runs of invisible characters are cut to one as on the server", () => {
    const shared = require(path.join(EXT, "lib", "shared.js"));
    for (const c of COLLAPSE_CASES) assert.equal(shared.collapseInvisible(c.text), c.collapsed, JSON.stringify(c.text));
});

test("two attachments whose names look alike get a card each", () => {
    const { ctx, PL } = load(entryFor("mail.google.com"));
    const view = mailView(ctx.document);
    const strip = ctx.document.createElement("div");
    strip.className = "aQH";
    view.append(strip);
    const [a, b] = ["\u0441\u0447\u0451\u0442.pdf", "\u53d1\u7968.pdf"].map((filename) => {
        const tile = ctx.document.createElement("div");
        strip.append(tile);
        return { filename, tile, emailView: view };
    });
    const cardA = PL.attachmentCardFor(a);
    const cardB = PL.attachmentCardFor(b);
    assert.notEqual(cardA, cardB);
    assert.equal(PL.attachmentCardFor(a), cardA);
    assert.equal(PL.attachmentCardFor({ ...b }), cardB);
});

test("auto scan rechecks changed threads and retries skips later", () => {
    const { PL } = load(entryFor("mail.google.com"));
    const now = 10 * 60 * 60 * 1000;
    const row = { id: "abc123def", print: "p1" };
    assert.equal(PL.autoScanNeeds(row, undefined, now), true);
    assert.equal(PL.autoScanNeeds(row, { verdict: "safe", print: "p1", ts: now }, now), false);
    assert.equal(PL.autoScanNeeds(row, { verdict: "safe", print: "p0", ts: now }, now), true);
    assert.equal(PL.autoScanNeeds(row, { verdict: "skipped", print: "p1", tries: 1, ts: now - 60_000 }, now), false);
    assert.equal(PL.autoScanNeeds(row, { verdict: "skipped", print: "p1", tries: 1, ts: now - 31 * 60_000 }, now), true);
    assert.equal(PL.autoScanNeeds(row, { verdict: "skipped", print: "p1", tries: 3, ts: 0 }, now), false);
});

test("plain http:// only inside the user's machine or network", () => {
    const shared = require(path.join(EXT, "lib", "shared.js"));
    for (const u of ["http://localhost:8000", "http://127.0.0.1:8000", "http://192.168.1.5:8000", "http://100.101.102.103:8000",
        "http://box.tail1234.ts.net:8000", "http://[fd12::1]:8000", "http://[fe80::1]:8000", "http://nas.local:8000", "https://example.com"]) {
        assert.equal(shared.isPlainRemoteUrl(u), false, u);
    }
    for (const u of ["http://example.com", "http://8.8.8.8:8000", "http://[2001:db8::1]:8000", "http://100.128.0.1"]) {
        assert.equal(shared.isPlainRemoteUrl(u), true, u);
    }
});

test("a subject reading \"via paypal.com\" is not taken for Gmail's via hint", () => {
    const { ctx, PL } = load(entryFor("mail.google.com"));
    const view = mailView(ctx.document);
    const subject = ctx.document.createElement("h2");
    subject.className = "hP";
    const words = ctx.document.createElement("span");
    words.textContent = "via paypal.com";
    subject.append(words);
    view.append(subject);
    assert.equal(PL.extractGmailAuthSignals(view, null).via, null);
    const hint = ctx.document.createElement("span");
    hint.textContent = "via sendgrid.net";
    view.append(hint);
    assert.equal(PL.extractGmailAuthSignals(view, null).via, "sendgrid.net");
});

test("a row pill does not change the row print (sender SafeBank)", async () => {
    const { ctx, PL } = load(entryFor("mail.google.com"));
    const doc = ctx.document;
    const el = (tag, cls, text) => {
        const n = doc.createElement(tag);
        if (cls) n.className = cls;
        if (text) n.append(text);
        return n;
    };
    const row = el("tr", "zA zE");
    const sender = el("span", "", "SafeBank");
    sender.setAttribute("email", "news@safebank.example");
    sender.setAttribute("name", "SafeBank");
    const idHolder = el("span");
    idHolder.setAttribute("data-legacy-thread-id", "18c0ffee12345678");
    const cell = el("div", "y6");
    cell.append(el("span", "bog", "Your statement"));
    row.append(sender, idHolder, cell, el("span", "y2", "Your monthly statement is ready"), el("span", "xW", "10:32"));
    doc.body.append(row);
    const print = PL.autoRowPrint(row);
    ctx.chrome.storage.local.get = (k, cb) => cb({ "autoScanCache.v5": {
        "18c0ffee12345678": { verdict: "safe", score: 0.05, print, ts: 1 },
    } });
    await PL.loadAutoCache();
    assert.equal(row.querySelectorAll(".pll-row-badge").length, 1);
    assert.equal(PL.autoRowPrint(row), print);
    PL.paintAutoBadges();
    assert.equal(row.querySelectorAll(".pll-row-badge").length, 1);
    // Gmail rewrites the date on its own, which keeps the same print.
    row.querySelector(".xW").textContent = "21 Nov";
    assert.equal(PL.autoRowPrint(row), print);
    // A reply changes the snippet and so the print.
    row.querySelector(".y2").textContent = "Thanks, received";
    assert.notEqual(PL.autoRowPrint(row), print);
});

test("tiles loaded in two waves are all scanned by one button", () => {
    const { ctx, PL } = load(entryFor("mail.google.com"));
    const doc = ctx.document;
    const view = mailView(doc);
    const head = doc.createElement("div");
    const subject = doc.createElement("h2");
    subject.className = "hP";
    subject.append("Invoices");
    head.append(subject);
    view.append(head);
    const strip = doc.createElement("div");
    strip.className = "aQH";
    view.append(strip);
    const addTile = (name) => {
        const tile = doc.createElement("div");
        tile.className = "aZo";
        tile.getBoundingClientRect = () => ({ width: 200, height: 150 });
        const a = doc.createElement("a");
        a.setAttribute("download", name);
        a.setAttribute("href", "https://mail.google.com/mail/u/0/?view=att");
        a.append(name);
        tile.append(a);
        strip.append(tile);
    };
    addTile("a.pdf");
    PL.installAttachmentButtons(view);
    addTile("b.pdf");
    PL.installAttachmentButtons(view);
    const buttons = view.querySelectorAll(".pll-scan-btn--all");
    assert.equal(buttons.length, 1);
    assert.deepEqual([...buttons[0]._pllTargets.map((f) => f.filename)], ["a.pdf", "b.pdf"]);
    assert.equal(buttons[0].querySelector(".pll-scan-btn__label").textContent, "Scan 2 attachments");
});

test("a tile loaded during a scan is scanned in the same run", async () => {
    const sent = [];
    let addTile = null;
    let view = null;
    let PLref = null;
    const sendMessage = async (msg) => {
        if (msg?.type !== "phishlens.analyse_attachment") return { ok: false };
        sent.push(msg.payload.filename);
        if (sent.length === 1) {
            addTile("late.pdf");
            PLref.installAttachmentButtons(view);
        }
        return { ok: false, error: "x" };
    };
    const { ctx, PL } = load(entryFor("mail.google.com"), { sendMessage });
    PLref = PL;
    ctx.chrome.storage.local.get = (k, cb) => cb && cb({ backend: "local" });
    ctx.fetch = async () => ({ ok: true, headers: { get: () => "3" }, arrayBuffer: async () => new Uint8Array([1, 2, 3]).buffer });
    const doc = ctx.document;
    view = mailView(doc);
    const head = doc.createElement("div");
    const subject = doc.createElement("h2");
    subject.className = "hP";
    subject.append("Invoices");
    head.append(subject);
    view.append(head);
    const strip = doc.createElement("div");
    strip.className = "aQH";
    view.append(strip);
    addTile = (name) => {
        const tile = doc.createElement("div");
        tile.className = "aZo";
        tile.getBoundingClientRect = () => ({ width: 200, height: 150 });
        const a = doc.createElement("a");
        a.setAttribute("download", name);
        a.setAttribute("href", "https://mail.google.com/mail/u/0/?view=att");
        a.href = "https://mail.google.com/mail/u/0/?view=att";
        a.append(name);
        tile.append(a);
        strip.append(tile);
    };
    addTile("first.pdf");
    PL.installAttachmentButtons(view);
    const btn = view.querySelector(".pll-scan-btn--all");
    btn.dispatch("click", { preventDefault() {}, stopPropagation() {} });
    const label = btn.querySelector(".pll-scan-btn__label");
    for (let i = 0; i < 100 && label.textContent !== "Attachments scanned"; i++) await new Promise((r) => setTimeout(r, 10));
    assert.deepEqual(sent, ["first.pdf", "late.pdf"]);
});

test("a tile loaded just after a scan gets a new button", async () => {
    const sent = [];
    const sendMessage = async (msg) => {
        if (msg?.type === "phishlens.analyse_attachment") sent.push(msg.payload.filename);
        return { ok: false, error: "x" };
    };
    const { ctx, PL } = load(entryFor("mail.google.com"), { sendMessage });
    ctx.chrome.storage.local.get = (k, cb) => cb && cb({ backend: "local" });
    ctx.fetch = async () => ({ ok: true, headers: { get: () => "3" }, arrayBuffer: async () => new Uint8Array([1, 2, 3]).buffer });
    const doc = ctx.document;
    const view = mailView(doc);
    const head = doc.createElement("div");
    const subject = doc.createElement("h2");
    subject.className = "hP";
    subject.append("Invoices");
    head.append(subject);
    view.append(head);
    const strip = doc.createElement("div");
    strip.className = "aQH";
    view.append(strip);
    const addTile = (name) => {
        const tile = doc.createElement("div");
        tile.className = "aZo";
        tile.getBoundingClientRect = () => ({ width: 200, height: 150 });
        const a = doc.createElement("a");
        a.setAttribute("download", name);
        a.setAttribute("href", "https://mail.google.com/mail/u/0/?view=att");
        a.href = "https://mail.google.com/mail/u/0/?view=att";
        a.append(name);
        tile.append(a);
        strip.append(tile);
    };
    addTile("first.pdf");
    PL.installAttachmentButtons(view);
    const btn = view.querySelector(".pll-scan-btn--all");
    btn.dispatch("click", { preventDefault() {}, stopPropagation() {} });
    const label = btn.querySelector(".pll-scan-btn__label");
    for (let i = 0; i < 100 && label.textContent !== "Attachments scanned"; i++) await new Promise((r) => setTimeout(r, 10));
    assert.equal(btn.dataset.pllDone, "1");
    // The finished button is still shown (removed 2.5 s later): the new
    // tile must not be added to it.
    addTile("late.pdf");
    PL.installAttachmentButtons(view);
    const buttons = view.querySelectorAll(".pll-scan-btn--all");
    assert.equal(buttons.length, 1);
    assert.notEqual(buttons[0], btn);
    assert.ok(!buttons[0].disabled);
    assert.deepEqual([...buttons[0]._pllTargets.map((f) => f.filename)], ["late.pdf"]);
    assert.equal(buttons[0].querySelector(".pll-scan-btn__label").textContent, "Scan attachment");
    assert.deepEqual(sent, ["first.pdf"]);
});

// A Gmail page with one attachment tile, Cloud backend, privacy notice not
// seen yet. Returns the scan-all button and the files sent.
function attachmentPage() {
    const sent = [];
    const sendMessage = async (msg) => {
        if (msg?.type === "phishlens.analyse_attachment") sent.push(msg.payload.filename);
        return { ok: false, error: "x" };
    };
    const { ctx, PL } = load(entryFor("mail.google.com"), { sendMessage });
    const store = {};
    ctx.chrome.storage.local.get = (keys, cb) => cb(Object.fromEntries([].concat(keys).filter((k) => k in store).map((k) => [k, store[k]])));
    ctx.chrome.storage.local.set = (obj) => Object.assign(store, obj);
    ctx.fetch = async () => ({ ok: true, headers: { get: () => "3" }, arrayBuffer: async () => new Uint8Array([1, 2, 3]).buffer });
    const doc = ctx.document;
    const view = mailView(doc);
    const subject = doc.createElement("h2");
    subject.className = "hP";
    subject.append("Invoice");
    view.append(subject);
    const strip = doc.createElement("div");
    strip.className = "aQH";
    view.append(strip);
    const tile = doc.createElement("div");
    tile.className = "aZo";
    tile.getBoundingClientRect = () => ({ width: 200, height: 150 });
    const a = doc.createElement("a");
    a.setAttribute("download", "first.pdf");
    a.setAttribute("href", "https://mail.google.com/mail/u/0/?view=att");
    a.href = "https://mail.google.com/mail/u/0/?view=att";
    a.append("first.pdf");
    tile.append(a);
    strip.append(tile);
    PL.installAttachmentButtons(view);
    let notices = 0;
    const confirm = PL.confirmCloudUse;
    PL.confirmCloudUse = (...args) => {
        notices += 1;
        return confirm(...args);
    };
    const btn = view.querySelector(".pll-scan-btn--all");
    const tick = () => new Promise((r) => setTimeout(r, 0));
    return { PL, view, btn, sent, tick, notices: () => notices };
}

test("two clicks on scan attachments open one privacy notice and one scan", async () => {
    const { view, btn, sent, tick, notices } = attachmentPage();
    const click = { preventDefault() {}, stopPropagation() {} };
    btn.dispatch("click", click);
    btn.dispatch("click", click);
    await tick();
    assert.equal(notices(), 1);
    assert.equal(view.querySelectorAll(".pll-banner").length, 1);
    assert.ok(btn.disabled);
    view.querySelector(".pll-banner .pll-att-btn").dispatch("click");
    const label = btn.querySelector(".pll-scan-btn__label");
    for (let i = 0; i < 100 && label.textContent !== "Attachments scanned"; i++) await new Promise((r) => setTimeout(r, 10));
    assert.deepEqual(sent, ["first.pdf"]);
});

test("a privacy notice closed or replaced lets the attachments be scanned later", async () => {
    const { PL, view, btn, sent, tick } = attachmentPage();
    btn.dispatch("click", { preventDefault() {}, stopPropagation() {} });
    await tick();
    view.querySelector(".pll-banner .pll-banner__close").dispatch("click");
    await tick();
    assert.ok(!btn.disabled);
    btn.dispatch("click", { preventDefault() {}, stopPropagation() {} });
    await tick();
    assert.ok(btn.disabled);
    // Another banner (an email scan's notice or result) takes its place.
    PL.showBanner(view, PHISHING);
    await tick();
    assert.ok(!btn.disabled);
    assert.deepEqual(sent, []);
});

test("without the text model the wording meter says not checked", () => {
    const { ctx, PL } = load(entryFor("mail.google.com"));
    const view = mailView(ctx.document);
    PL.showBanner(view, { ...PHISHING, verdict: "safe", text_agent_used: false });
    const wording = view.querySelectorAll(".pll-meter")[0];
    assert.equal(wording.querySelector(".pll-meter__off").textContent, "not checked");
    assert.match(wording.getAttribute("title"), /almost no text/);
    assert.equal(wording.querySelector(".pll-meter__v"), null);
});

test("the page text sent with the original keeps 20000 characters", () => {
    const { PL } = load(entryFor("mail.google.com"));
    assert.equal(PL.MAX_RAW_TEXT, 20000);
    assert.equal(PL.rawText("Subject", "a".repeat(30000)).length, 20000);
});

test("privacy links use the website's address without .html", () => {
    const shared = require(path.join(EXT, "lib", "shared.js"));
    assert.equal(shared.privacyUrl("en"), "https://phishlens.dev/privacy");
    assert.equal(shared.privacyUrl("fr"), "https://phishlens.dev/fr/privacy");
    const html = fs.readFileSync(path.join(EXT, "popup", "popup.html"), "utf8");
    const code = ["popup/popup.js", "content_scripts/banner.js"].map((f) => fs.readFileSync(path.join(EXT, f), "utf8")).join("\n");
    assert.doesNotMatch(html + code, /privacy\.html/);
});

test("the card of an attached email shows why it is shown with caution", () => {
    const { ctx, PL } = load(entryFor("mail.google.com"));
    const view = mailView(ctx.document);
    const card = ctx.document.createElement("div");
    view.append(card);
    const eml = (extra) => ({
        verdict: "safe",
        agents: { text: { phishing_probability: 0.1 }, url: { phishing_probability: 0.1 }, metadata: { phishing_probability: 0.1 } },
        sender_auth: {}, url_reputation: { checked: 0 },
        ...extra,
    });
    const chips = () => card.querySelectorAll(".pll-att-chip").map((c) => [c.className.replace("pll-att-chip pll-att-chip--", ""), c.textContent]);
    PL.renderAttachmentResult(card, eml({
        forwarded: { detected: true },
        shared_links: { count: 1, services: ["Google Drive"] },
        sender_auth: { dkim: "fail", spamhaus_dbl_listed: true, impersonation: { brand: "paypal", domain: "pay-pal.example" } },
    }), "fwd.eml");
    assert.ok(card.classList.contains("pll-att-banner--caution"));
    // Worst first, as in the banner.
    assert.deepEqual(chips().map(([kind]) => kind), ["bad", "bad", "bad", "warn", "warn"]);
    assert.match(card.querySelector(".pll-att-banner__sub").textContent, /^Email.*Some signs are unusual\. Look at the details before you click or reply\. This is a forwarded email/i);
    // A file uses the file wording.
    PL.renderAttachmentResult(card, { ...eml({}), agents: { text: { phishing_probability: 0.1 }, url: { phishing_probability: 0.1 } },
        attachment: { kind: "pdf", notable_features: ["contains_javascript"] } }, "a.pdf");
    assert.match(card.querySelector(".pll-att-banner__sub").textContent, /Look at the details before you open it\./);
    // A file's chips are sorted the same way: trusted parent (good), flags
    // (warn), threat-intel sources (bad) come out bad, warn, good.
    PL.renderAttachmentResult(card, { ...eml({}), parent_trusted: true,
        agents: { text: { phishing_probability: 0.1 }, url: { phishing_probability: 0.1 } },
        url_reputation: { checked: 1, malicious_count: 1, sources_hit: ["urlhaus"] },
        attachment: { kind: "pdf", notable_features: ["contains_javascript"] } }, "b.pdf");
    assert.deepEqual(chips().map(([kind]) => kind), ["bad", "warn", "good"]);
});

test("SPF failing next to a DMARC pass gives no chip and no caution", () => {
    const { ctx, PL } = load(manifest.content_scripts[0]);
    const view = mailView(ctx.document);
    PL.showBanner(view, {
        verdict: "safe",
        agents: { text: { phishing_probability: 0.1 }, url: { phishing_probability: 0.1 }, metadata: { phishing_probability: 0.1 } },
        sender_auth: { spf: "fail", dkim: "pass", dmarc: "pass" }, url_reputation: { checked: 0 },
    });
    assert.ok(view.querySelector(".pll-banner").classList.contains("pll-banner--safe"));
    assert.equal(view.querySelectorAll(".pll-chip--warn").length, 0);
});

test("a DMARC-verified sender gets the DMARC pill and reason, never Gmail's", () => {
    const { ctx, PL } = load(manifest.content_scripts[0]);
    const view = mailView(ctx.document);
    const auth = { dmarc_verified: true, spf: "pass", dkim: "pass", dmarc: "pass" };
    const SAFE = {
        verdict: "safe", trust_path: "dmarc_verified", sender_domain: "bank-notify.example",
        agents: { text: { phishing_probability: 0.1 }, url: { phishing_probability: 0.1 }, metadata: { phishing_probability: 0.1 } },
        sender_auth: auth, url_reputation: { checked: 1 },
    };
    const pill = () => view.querySelector(".pll-trusted");
    const lead = () => view.querySelector(".pll-banner__lead").textContent;
    PL.showBanner(view, SAFE);
    assert.equal(pill().textContent, "DMARC verified");
    assert.match(pill().getAttribute("title"), /DMARC: bank-notify\.example/);
    // Caution: a red wording meter, explained by the DMARC reason.
    PL.showBanner(view, { ...SAFE, agents: { ...SAFE.agents, text: { phishing_probability: 0.8 } } });
    assert.ok(view.querySelector(".pll-banner").classList.contains("pll-banner--caution"));
    assert.match(lead(), /^Some signs are unusual\. .* confirmed the sender's domain with DMARC/);
    assert.doesNotMatch(lead(), /Gmail/);
    // Phishing through the link rule: no claim of DKIM, no Gmail pill even
    // if an older server also reported the inbox flag.
    PL.showBanner(view, {
        ...SAFE, verdict: "phishing", forced_by: ["links_elsewhere"], links_elsewhere: true,
        link_alignment: { aligned: 0, other: 1 },
        agents: { ...SAFE.agents, text: { phishing_probability: 0.95 } },
        sender_auth: { ...auth, gmail_inbox_soft_verified: true },
    });
    assert.ok(view.querySelector(".pll-banner").classList.contains("pll-banner--danger"));
    assert.match(lead(), /^Its domain is genuine, but none of its links/);
    assert.doesNotMatch(lead(), /DKIM/);
    assert.equal(pill().textContent, "DMARC verified");
    assert.doesNotMatch(view.querySelector(".pll-banner").textContent, /Delivered by Gmail/);
});
