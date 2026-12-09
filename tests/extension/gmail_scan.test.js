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
    return { PL, view, btn, sent, analysed, attachmentClicks: () => clicks };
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
