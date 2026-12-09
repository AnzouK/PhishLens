// The website's form script (site/app.js), run in a sandbox with the
// small fake DOM: the counters, a verdict with its meters and tags, the
// explanation words and an error are all built as nodes, and a text
// from the server stays text.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { makeDocument } = require("./fake_dom");

const ROOT = path.join(__dirname, "..", "..");
const EVIL = '<img src=x onerror="alert(1)">';
const IDS = ["status", "live-dot", "version", "live", "demo-form", "demo-text", "demo-file", "demo-text-error",
    "demo-file-error", "demo-submit", "demo-result", "drop-zone", "paste-btn", "drop-title", "drop-size",
    "website", "pane-text", "pane-file"];

const json = (body, status = 200) => ({ ok: status < 400, status, json: async () => body });

// Loads the page's scripts in page order. `answers` maps the end of a
// URL to what fetch returns for it.
async function load(answers) {
    const document = makeDocument();
    for (const id of IDS) {
        const node = document.createElement(id === "demo-form" ? "form" : "div");
        node.id = id;
        node.focus = () => {};
        node.value = "";
        document.body.append(node);
    }
    document.getElementById("demo-submit").textContent = "Check";
    // The two tabs of the form ("Paste text", "Upload a file").
    for (const id of ["tab-text", "tab-file"]) {
        const tab = document.createElement("button");
        tab.id = id;
        tab.className = "tab";
        document.body.append(tab);
    }
    const posted = [];
    const ctx = {
        document, URL, Promise, Intl, Date, Math, Number, String, JSON, Error, Set,
        location: { hostname: "phishlens.dev" },
        navigator: { clipboard: {} },
        AbortSignal: { timeout: () => undefined },
        // Reads a fake file ({ name, size, type, bytes }) as a data: URL.
        FileReader: class {
            readAsDataURL(f) {
                this.result = `data:${f.type || "application/octet-stream"};base64,${Buffer.from(f.bytes || "").toString("base64")}`;
                this.onload();
            }
        },
        fetch: async (url, init) => {
            if (init?.method === "POST") posted.push({ url: String(url), body: JSON.parse(init.body) });
            const key = Object.keys(answers).find((k) => String(url).endsWith(k));
            if (!key) throw new Error("offline");
            return answers[key];
        },
    };
    ctx.window = ctx;
    ctx.globalThis = ctx;
    ctx.PhishLensSite = { lang: "en", t: {} };
    vm.createContext(ctx);
    for (const file of ["extension/lib/shared.js", "extension/lib/constants.js", "site/app.js"]) {
        vm.runInContext(fs.readFileSync(path.join(ROOT, file), "utf8"), ctx, { filename: file });
    }
    await new Promise((r) => setTimeout(r, 0));
    const $ = (id) => document.getElementById(id);
    const submit = async (text) => {
        $("demo-text").value = text;
        await $("demo-form").listeners.submit[0]({ preventDefault() {} });
        await new Promise((r) => setTimeout(r, 0));
    };
    // Picks a file in the "Upload a file" tab and submits the form.
    const submitFile = async (file) => {
        $("tab-file").dispatch("click");
        $("demo-file").files = [file];
        $("demo-file").dispatch("change");
        await $("demo-form").listeners.submit[0]({ preventDefault() {} });
        await new Promise((r) => setTimeout(r, 0));
    };
    return { $, submit, submitFile, posted, out: $("demo-result") };
}

const RESULT = {
    verdict: "phishing", fused_score: 0.91, text_agent_used: true,
    agents: {
        text: { phishing_probability: 0.95 }, url: { phishing_probability: 0.2 },
        metadata: { phishing_probability: 0.5, checked: false },
    },
    sender_auth: { impersonation: { brand: EVIL, domain: EVIL } },
    url_reputation: { sources_hit: [EVIL] },
    shared_links: { count: 1, services: [EVIL] },
};
const TEXT = "Please verify your account today or it will be closed.";

test("the site's status and counters are built as nodes", async () => {
    const { $ } = await load({
        "/health": json({}),
        "/reputation/stats": json({ cache: { hits: 3, misses: 1, hit_rate: 0.75 }, gsb: { remaining: 9000, limit: 10000 },
            phishtank: { enabled: false }, urlhaus: { enabled: true } }),
    });
    assert.equal($("status").children[0].className, "dot dot--up");
    assert.equal($("status").textContent, " js_online");
    assert.equal($("live-dot").className, "dot dot--up");
    const cells = $("live").children;
    assert.equal(cells.length, 4);
    assert.deepEqual(cells.map((c) => c.children.map((x) => x.className)),
        [["big", "lbl"], ["big", "lbl"], ["big off", "lbl"], ["big", "lbl"]]);
    assert.equal(cells[0].children[0].textContent, "9,000");
    assert.equal(cells[1].children[0].textContent, "4");
});

test("an unreachable server shows offline and hides the counters", async () => {
    const { $ } = await load({});
    assert.equal($("status").children[0].className, "dot dot--down");
    assert.equal($("live").hidden, true);
});

test("a verdict is rendered as nodes and server text stays text", async () => {
    const { $, submit, out } = await load({
        "/analyse": json(RESULT),
        "/explain": json({ features: [
            { token: EVIL, weight: 0.4, supports: "phishing" }, { token: "meeting", weight: -0.1, supports: "safe" },
            { token: "to", weight: 0.3, supports: "phishing" }] }),
    });
    await submit(TEXT);
    assert.equal(out.querySelectorAll("img").length, 0);
    const verdict = out.children[0];
    assert.equal(verdict.className, "verdict verdict--bad");
    assert.equal(verdict.children[0].tagName, "SVG");
    assert.equal(verdict.children[0].children[0].getAttribute("href"), "#i-shield");
    assert.equal(verdict.textContent, "js_verdict_bad");

    // wording and links have a bar, the sender was not checked
    const meters = out.querySelectorAll(".meter");
    assert.equal(meters.length, 3);
    const fills = out.querySelectorAll(".meter__fill");
    assert.deepEqual(fills.map((f) => f.style.width), ["95%", "20%"]);
    assert.equal(fills[0].className, "meter__fill meter__fill--high");
    assert.equal(fills[1].className, "meter__fill");
    assert.equal(meters[2].querySelectorAll(".meter__off").length, 1);
    assert.deepEqual(out.querySelectorAll(".meter__v").map((v) => v.textContent), ["95%", "20%"]);

    const tags = out.querySelectorAll("li");
    assert.equal(tags.length, 3);
    assert.deepEqual(tags.map((li) => li.className), ["bad", "bad", "warn"]);

    // the words: short tokens are left out, the weight sets the colour
    const toks = $("lime").children;
    assert.deepEqual(toks.map((x) => [x.className, x.textContent]), [["tok tok--p", EVIL], ["tok tok--s", "meeting"]]);
    assert.equal(toks[0].style.getPropertyValue("--a"), "0.60");
    assert.equal($("demo-submit").textContent, "Check");
});

test("a server error is shown as text", async () => {
    const { submit, out } = await load({ "/analyse": json({ detail: EVIL }, 500) });
    await submit(TEXT);
    assert.equal(out.querySelectorAll("img").length, 0);
    assert.deepEqual(out.children.map((c) => [c.className, c.textContent]),
        [["verdict verdict--bad", "js_failed"], ["muted", EVIL]]);
});

// The list of supported files comes from extension/lib/constants.js (the
// site serves a copy): what the extension accepts, the form accepts.
const ATTACHMENT = { verdict: "safe", agents: { text: { phishing_probability: 0.1 }, url: { phishing_probability: 0.1 } },
    sender_auth: {}, url_reputation: {}, attachment: { kind: "html", notable_features: [] } };

for (const name of ["drawing.svg", "saved page.mht", "Template.DOTM", "archive.svgz", "page.xhtml"]) {
    test(`the form accepts ${name}`, async () => {
        const { $, submitFile, posted } = await load({ "/analyse_attachment": json(ATTACHMENT) });
        await submitFile({ name, size: 2048, type: "", bytes: "<svg/>" });
        assert.equal($("demo-file-error").textContent, "");
        assert.deepEqual(posted.map((p) => p.url.replace(/^.*(?=\/analyse)/, "")), ["/analyse_attachment"]);
        assert.deepEqual(posted[0].body, { content_b64: Buffer.from("<svg/>").toString("base64"), filename: name, mime_type: null });
    });
}

test("an .eml file goes to /analyse", async () => {
    const { $, submitFile, posted } = await load({ "/analyse": json(RESULT), "/explain": json({ features: [] }) });
    await submitFile({ name: "message.eml", size: 2048, type: "message/rfc822", bytes: "Subject: hi" });
    assert.equal($("demo-file-error").textContent, "");
    assert.equal(posted[0].url.endsWith("/analyse"), true);
    assert.deepEqual(posted[0].body, { raw_email_b64: Buffer.from("Subject: hi").toString("base64") });
});

for (const name of ["setup.exe", "notes.pages", "invoice.pdf.exe", "no extension", "drawing.svg.lnk"]) {
    test(`the form refuses ${name} and sends nothing`, async () => {
        const { $, submitFile, posted } = await load({ "/analyse_attachment": json(ATTACHMENT) });
        await submitFile({ name, size: 2048, type: "", bytes: "x" });
        assert.equal($("demo-file-error").textContent, "js_err_type");
        assert.equal($("drop-zone").getAttribute("aria-invalid"), "true");
        assert.deepEqual(posted, []);
    });
}

test("the file picker lists every supported extension, from constants.js", async () => {
    const { $ } = await load({});
    const { ATTACHMENT_EXTS } = require(path.join(ROOT, "extension", "lib", "constants.js"));
    const accept = $("demo-file").accept.split(",");
    assert.deepEqual(accept, [".eml", ...ATTACHMENT_EXTS.map((e) => "." + e)]);
    for (const ext of [".svg", ".mht", ".dotm"]) assert.ok(accept.includes(ext), ext);
    // The copy the site serves is the extension's file, byte for byte.
    assert.equal(fs.readFileSync(path.join(ROOT, "site", "constants.js"), "utf8"),
        fs.readFileSync(path.join(ROOT, "extension", "lib", "constants.js"), "utf8"));
});
