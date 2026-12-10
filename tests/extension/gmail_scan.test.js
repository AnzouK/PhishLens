// The Gmail scan button (content_scripts/gmail_scan.js, runScan): what
// is read from the open email and sent to the service worker, and what
// the page shows when there is nothing to scan or the server fails.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { entryFor, load } = require("./page_sandbox");

const TEXT = "Your parcel could not be delivered, confirm your address today.";
const REPLY = { ok: true, data: {
    verdict: "phishing", fused_score: 0.9, text_agent_used: false,
    agents: { text: { phishing_probability: 0.9 }, url: { phishing_probability: 0.6 }, metadata: { phishing_probability: 0.5 } },
    sender_auth: {}, url_reputation: { checked: 1 },
} };

// An open conversation: `messages` are { email, name, text, links }.
function page(messages, { reply = REPLY, storage = { backend: "local" }, attachments = false } = {}) {
    const sent = [];
    const { ctx, PL } = load(entryFor("mail.google.com"), {
        sendMessage: async (msg) => {
            sent.push(msg);
            if (msg.type === "phishlens.analyse") return typeof reply === "function" ? reply() : reply;
            return { ok: true, data: msg.type === "phishlens.history.save" ? "h1" : null };
        },
    });
    ctx.chrome.storage.local.get = (keys, cb) => cb({ ...storage });
    const doc = ctx.document;
    const el = (tag, cls, ...children) => {
        const n = doc.createElement(tag);
        if (cls) n.className = cls;
        n.append(...children);
        return n;
    };
    const view = el("div", "", el("h2", "hP", "Delivery problem"));
    view.setAttribute("role", "main");
    for (const m of messages) {
        const sender = el("span", "gD", m.name || "");
        if (m.email) sender.setAttribute("email", m.email);
        const body = el("div", "a3s aiL", m.text ?? TEXT);
        for (const href of m.links || []) {
            const a = el("a", "", "open");
            a.href = href;
            body.append(a);
        }
        view.append(el("div", "adn", sender, body));
    }
    let clicks = 0;
    if (attachments) {
        const all = el("button", "pll-scan-btn--all");
        all.click = () => { clicks++; };
        view.append(el("div", "aQH"), all);
    }
    doc.body.append(view);
    const btn = PL.scanButton({ label: "Scan", title: "Scan", onClick() {} });
    const analysed = () => sent.filter((m) => m.type === "phishlens.analyse").map((m) => m.payload);
    return { PL, view, btn, sent, analysed, doc, attachmentClicks: () => clicks };
}

test("a Gmail scan sends the text, the sender and the links of the open email", async () => {
    const { PL, view, btn, sent, analysed } = page([
        { email: "courier@parcel.example", name: "Parcel Service", links: ["https://track.example/confirm"] },
    ]);
    await PL.runScan(view, btn);
    const [payload] = analysed();
    assert.equal(payload.raw_text, TEXT + "open");
    assert.equal(payload.sender_email, "courier@parcel.example");
    assert.equal(payload.sender_name, "Parcel Service");
    assert.equal("raw_email_b64" in payload, false);
    const ctx = payload.client_context;
    assert.equal(ctx.origin, "gmail");
    assert.equal(ctx.subject, "Delivery problem");
    assert.equal(ctx.thread_messages, 1);
    assert.equal(ctx.gmail_in_inbox, true);
    assert.deepEqual([...ctx.link_urls], ["https://track.example/confirm"]);
    assert.deepEqual([...ctx.hidden_link_urls], []);
    assert.equal("headers_source" in ctx, false);

    // the verdict is on the page, the scan is in the history, the button is free again
    assert.equal(view.querySelectorAll(".pll-banner").length, 1);
    const saved = sent.find((m) => m.type === "phishlens.history.save");
    assert.equal(saved.entry.source, "gmail");
    assert.equal(saved.entry.sender, "courier@parcel.example");
    assert.equal(btn.disabled, false);
});

test("in a conversation the last message is read, sender included", async () => {
    const { PL, view, btn, analysed } = page([
        { email: "friend@known.example", name: "A Friend", text: "See you on Saturday, I will bring the cake as agreed." },
        { email: "stranger@elsewhere.example", name: "Stranger" },
    ]);
    await PL.runScan(view, btn);
    const [payload] = analysed();
    assert.equal(payload.raw_text, TEXT);
    assert.equal(payload.sender_email, "stranger@elsewhere.example");
    assert.equal(payload.client_context.thread_messages, 2);
});

test("an email with a few words and no link is not sent", async () => {
    const { PL, view, btn, sent, attachmentClicks } = page([{ email: "a@b.example", text: "Hi" }]);
    await PL.runScan(view, btn);
    assert.equal(sent.length, 0);
    assert.equal(view.querySelectorAll(".pll-banner").length, 1);
    assert.equal(attachmentClicks(), 0);
});

test("with no text but an attachment, the attachments are scanned instead", async () => {
    const { PL, view, btn, analysed, attachmentClicks } = page([{ email: "a@b.example", text: "" }], { attachments: true });
    await PL.runScan(view, btn);
    assert.equal(analysed().length, 0);
    assert.equal(attachmentClicks(), 1);
    assert.equal(view.querySelectorAll(".pll-banner").length, 1);
});

test("a short email with a link is scored, subject first, and its attachments too", async () => {
    const { PL, view, btn, analysed, attachmentClicks } = page(
        [{ email: "a@b.example", text: "Open", links: ["https://files.example/doc"] }], { attachments: true });
    await PL.runScan(view, btn);
    const [payload] = analysed();
    assert.equal(payload.raw_text, "Delivery problem\nOpenopen");
    assert.equal(attachmentClicks(), 1);
});

test("a server error is shown and frees the button", async () => {
    const { PL, view, btn } = page([{ email: "a@b.example" }], { reply: { ok: false, error: "Server answered 503", status: 503 } });
    await PL.runScan(view, btn);
    const banner = view.querySelector(".pll-banner");
    assert.match(banner.textContent, /Server answered 503/);
    assert.equal(btn.disabled, false);
});

test("nothing leaves before the Cloud notice is accepted", async () => {
    const { PL, view, btn, sent } = page([{ email: "a@b.example" }], { storage: {} });
    const scan = PL.runScan(view, btn);
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(sent.length, 0);
    view.querySelector(".pll-banner__close").dispatch("click");
    await scan;
    assert.equal(sent.length, 0);
});

// Two optional hints for rules the server keeps off by default
// (docs/operations.md, "Detection candidates"). Most scans send neither.
function link(view, text, href, doc) {
    const a = doc.createElement("a");
    a.href = href;
    a.append(text);
    view.querySelector(".a3s").append(a);
}

test("an ordinary scan sends no link text and no attachment extension", async () => {
    const { PL, view, btn, analysed, doc } = page([{ email: "a@b.example", links: ["https://track.example/confirm"] }]);
    link(view, "https://track.example/confirm", "https://track.example/confirm", doc);
    link(view, "shop.example", "https://www.shop.example/sale", doc);
    link(view, "bank.example", "https://secure.bank.example/", doc);
    await PL.runScan(view, btn);
    const ctx = analysed()[0].client_context;
    assert.equal("link_texts" in ctx, false);
    assert.equal("attachment_exts" in ctx, false);
});

test("a link shown as one address that opens another is sent with its text", async () => {
    const { PL, view, btn, analysed, doc } = page([{ email: "a@b.example" }]);
    link(view, " https://www.paypal.com/signin ", "https://evil.example/x", doc);
    link(view, "www.bank.example", "https://other.example/login", doc);
    link(view, "paypal.com", "mailto:someone@evil.example", doc);
    link(view, `long.example/${"p".repeat(300)}`, "https://evil.example/z", doc);
    await PL.runScan(view, btn);
    const texts = JSON.parse(JSON.stringify(analysed()[0].client_context.link_texts));
    assert.deepEqual(texts.slice(0, 2), [
        { text: "https://www.paypal.com/signin", url: "https://evil.example/x" },
        { text: "www.bank.example", url: "https://other.example/login" },
    ]);
    assert.equal(texts.length, 3);
    assert.equal(texts[2].text.length, 200);
});

// The server reads a domain inside a sentence too (eml_link_texts), so
// the page sends those links as well.
test("a link whose text holds an address that is not its target is sent", async () => {
    const { PL, view, btn, analysed, doc } = page([{ email: "a@b.example" }]);
    link(view, "Sign in at PayPal.com now", "https://evil.example/y", doc);
    link(view, "Go to www.bank.example or call us", "https://bank.example.evil.example/", doc);
    link(view, "Sign in at paypal.com", "https://www.paypal.com/signin", doc);          // where it says
    link(view, "Open your space on bank.example", "https://secure.bank.example/", doc);  // a part of it
    link(view, "Write to help@shop.example", "https://evil.example/mail", doc);          // an address, not a site
    link(view, "Version 2.0 is out", "https://evil.example/v", doc);
    link(view, "Click here", "https://evil.example/c", doc);
    await PL.runScan(view, btn);
    const texts = JSON.parse(JSON.stringify(analysed()[0].client_context.link_texts));
    assert.deepEqual(texts, [
        { text: "Sign in at PayPal.com now", url: "https://evil.example/y" },
        { text: "Go to www.bank.example or call us", url: "https://bank.example.evil.example/" },
    ]);
});

test("a long link text is cut like the server cuts it, before it is read", () => {
    const { PL, view, doc } = page([{ email: "a@b.example" }]);
    link(view, `${"word ".repeat(45)}paypal.com`, "https://evil.example/far", doc);   // the name is past 200 characters
    link(view, `paypal.com ${"word ".repeat(45)}`, "https://evil.example/near", doc);
    const texts = PL.linkTextsOf(view.querySelector(".a3s"));
    assert.equal(texts.length, 1);
    assert.equal(texts[0].url, "https://evil.example/near");
    assert.equal(texts[0].text.length, 200);
});

test("at most twenty link texts are sent, the server's own limit", () => {
    const { PL, view, doc } = page([{ email: "a@b.example" }]);
    for (let i = 0; i < 30; i++) link(view, `site${i}.example`, `https://evil.example/${i}`, doc);
    assert.equal(PL.linkTextsOf(view.querySelector(".a3s")).length, 20);
    assert.deepEqual([...PL.linkTextsOf(null)], []);
});

test("the name of a file as a link's text is not an address", () => {
    const { PL, view, doc } = page([{ email: "a@b.example" }]);
    const names = ["report.pdf", "invoice.docx", "app.py", "photo.jpg", "README.md", "index.html", "core.js", "Node.js", "archive.zip"];
    names.forEach((name, i) => link(view, name, `https://files.example/d/${i}`, doc));
    link(view, "Download report.pdf here", "https://files.example/d/x", doc);
    assert.deepEqual([...PL.linkTextsOf(view.querySelector(".a3s"))], []);
    // Written as an address, or on an ending kept as a domain, it is sent.
    link(view, "https://update.zip/now", "https://evil.example/1", doc);
    link(view, "www.report.pdf", "https://evil.example/2", doc);
    link(view, "claude.ai", "https://evil.example/3", doc);
    link(view, "paypal.com/invoice.pdf", "https://evil.example/4", doc);
    const sent = PL.linkTextsOf(view.querySelector(".a3s")).map((t) => t.text);
    assert.deepEqual([...sent], ["https://update.zip/now", "www.report.pdf", "claude.ai", "paypal.com/invoice.pdf"]);
});

test("file names and links the server leaves alone do not take the lure's place", () => {
    const { PL, view, doc } = page([{ email: "news@shop.example" }]);
    for (let i = 0; i < 25; i++) link(view, `report-${i}.pdf`, `https://files.example/${i}`, doc);
    // Targets on a click tracker or a known site, and texts that only
    // show the sender's own domain: sent after the others.
    for (let i = 0; i < 12; i++) link(view, `partner${i}.example`, `https://u${i}.ct.sendgrid.net/ls/click`, doc);
    for (let i = 0; i < 12; i++) link(view, `partner${i}.example`, `https://www.linkedin.com/company/p${i}`, doc);
    for (let i = 0; i < 12; i++) link(view, "www.shop.example", `https://t${i}.unlisted.example/c`, doc);
    link(view, "www.paypal.com", "https://evil.example/x", doc);
    const texts = PL.linkTextsOf(view.querySelector(".a3s"), "news@shop.example");
    assert.equal(texts.length, 20);
    assert.deepEqual({ ...texts[0] }, { text: "www.paypal.com", url: "https://evil.example/x" });
    // Without the sender, its own address over another host is a pair like any other.
    assert.notEqual(PL.linkTextsOf(view.querySelector(".a3s"))[0].text, "www.paypal.com");
});

test("a link text in full-width letters is sent as the address it shows", () => {
    const { PL, view, doc } = page([{ email: "a@b.example" }]);
    link(view, "\uff50\uff41\uff59\uff50\uff41\uff4c\uff0e\uff43\uff4f\uff4d", "https://evil.example/x", doc);
    const texts = PL.linkTextsOf(view.querySelector(".a3s"));
    assert.deepEqual({ ...texts[0] }, { text: "paypal.com", url: "https://evil.example/x" });
});

test("the same text over the same host is sent once", () => {
    const { PL, view, doc } = page([{ email: "a@b.example" }]);
    for (let i = 0; i < 30; i++) link(view, "site.example", `https://evil.example/${i}`, doc);
    link(view, "www.paypal.com", "https://evil.example/x", doc);
    const texts = PL.linkTextsOf(view.querySelector(".a3s"));
    assert.deepEqual([...texts.map((t) => t.text)], ["site.example", "www.paypal.com"]);
});

test("the end of an attachment's name is all that is read from it", () => {
    const { PL } = page([{ email: "a@b.example" }]);
    const cases = {
        "Invoice March.pdf": "pdf",
        "john.smith.pdf": "pdf",              // no part of the name
        "report.v2.final.DOCX": "docx",
        "invoice.pdf.exe": "pdf.exe",
        "photo.jpg   .js": "jpg.js",
        "archive.zip.scr": "scr",            // an archive is not a document; .scr speaks for itself
        "notes.rtf.vbs": "rtf.vbs",
        "list.csv.lnk": "csv.lnk",
        "message.eml.js": "eml.js",
        "report.docm.exe": "docm.exe",
        "sheet.xlsm.scr": "xlsm.scr",
        // A name that reorders its letters: shown as "invoicefdp.exe" and
        // "invoiceexe.pdf". The end alone would say "pdf" for the first.
        "invoice\u202eexe.pdf": "bidi:pdf",
        "invoice\u202efdp.exe\u202c": "bidi:exe",
        "report\u2067cod.pdf.exe": "bidi:pdf.exe",
        "invoice\u200b.pdf": "pdf",           // invisible, but nothing is reordered
        "README": "",
        "weird.ext with spaces": "",
        "notes.": "",
    };
    for (const [name, end] of Object.entries(cases)) assert.equal(PL.attachmentNameEnd(name), end, name);
});

test("a Gmail scan sends the extensions of the attachment tiles", async () => {
    const { PL, view, btn, analysed, doc, attachmentClicks } = page([{ email: "a@b.example" }], { attachments: true });
    const strip = view.querySelector(".aQH");
    for (const name of ["Invoice March.pdf 320 KB", "invoice.pdf.exe", "second.pdf", "scan\u202eexe.pdf 12 KB"]) {
        const tile = doc.createElement("span");
        tile.className = "aV3";
        tile.append(name);
        strip.append(tile);
    }
    await PL.runScan(view, btn);
    const ctx = analysed()[0].client_context;
    assert.deepEqual([...ctx.attachment_exts], ["pdf", "pdf.exe", "bidi:pdf"]);
    for (const end of ctx.attachment_exts) assert.ok(end.length <= 54, end);   // the server's limit per item
    // The attachment scan itself is triggered as before: not by this.
    assert.equal(attachmentClicks(), 0);
});

test("file names in front of a domain do not take its place in a link text", () => {
    const { PL, view, doc } = page([{ email: "a@b.example" }]);
    link(view, "a.pdf b.pdf c.pdf d.pdf e.pdf Sign in at paypal.com", "https://evil.example/files", doc);
    link(view, "evil.example evil.example evil.example evil.example evil.example paypal.com",
        "https://evil.example/again", doc);
    link(view, "paypal\u3002com", "https://evil.example/dot", doc);   // an ideographic full stop
    const texts = [...PL.linkTextsOf(view.querySelector(".a3s"))].map((t) => t.url);
    assert.deepEqual([...texts], [
        "https://evil.example/files", "https://evil.example/again", "https://evil.example/dot",
    ]);
});

test("a bare address is sent even after a sentence naming the same site and host", () => {
    const { PL, view, doc } = page([{ email: "a@b.example" }]);
    link(view, "Why paypal.com changed its fees", "https://evil.example/blog", doc);
    link(view, "https://www.paypal.com/signin", "https://evil.example/login", doc);
    link(view, "https://www.paypal.com/signin", "https://evil.example/login", doc);   // the same again
    const texts = JSON.parse(JSON.stringify(PL.linkTextsOf(view.querySelector(".a3s"))));
    assert.deepEqual(texts, [
        { text: "Why paypal.com changed its fees", url: "https://evil.example/blog" },
        { text: "https://www.paypal.com/signin", url: "https://evil.example/login" },
    ]);
});
