// Outlook on the web (content_scripts/outlook.js): which message of a
// conversation is scanned and whose address is sent. The two functions
// under test (isDraft, currentMessage) are private to the file, so each
// test builds a small reading pane, clicks the scan button and reads the
// request that leaves for the service worker.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { entryFor, load } = require("./page_sandbox");

const TEXT = "Please review the attached budget before our meeting on Friday.";
const REPLY = { ok: true, data: {
    verdict: "safe", fused_score: 0.1, text_agent_used: false,
    agents: { text: { phishing_probability: 0.1 }, url: { phishing_probability: 0.1 }, metadata: { phishing_probability: 0.1 } },
    sender_auth: {}, url_reputation: { checked: 0 },
} };

// A reading pane with one card per message. `messages` are
// { from, fromLabel, text, draft: "editor" | "label", inside, before }
// objects; `before` builds the nodes put in front of the draft label.
function page(messages, { account, subject = "Budget review" } = {}) {
    const sent = [];
    const { ctx, PL } = load(entryFor("outlook.office.com"), {
        sendMessage: async (msg) => { sent.push(msg); return msg.type === "phishlens.analyse" ? REPLY : { ok: true, data: null }; },
    });
    // A local server: no privacy notice before the scan.
    ctx.chrome.storage.local.get = (keys, cb) => cb({ backend: "local" });
    const doc = ctx.document;
    const el = (tag, attrs = {}, ...children) => {
        const n = doc.createElement(tag);
        for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
        n.append(...children);
        return n;
    };
    const pane = el("div", { "data-app-section": "MailReadCompose" },
        el("div", {}, el("div", { role: "heading", id: "CONV_1_SUBJECT", title: subject }, subject)));
    messages.forEach((m, i) => {
        const card = el("div");
        if (m.before) card.append(...m.before(el));
        if (m.draft === "label") card.append(el("span", {}, m.label || "[Draft]"));
        if (m.from !== undefined || m.fromLabel) {
            const line = el("div", { id: `MSG_${i}_FROM` }, m.from || "");
            if (m.fromLabel) line.append(el("span", { "aria-label": m.fromName || "Ana Silva" }), el("span", { title: m.fromLabel }));
            card.append(line);
        }
        const body = el("div", { id: `UniqueMessageBody_${i}` }, m.text || TEXT);
        if (m.inside) body.append(el("div", { id: "MSG_99_FROM" }, m.inside));
        if (m.draft === "editor") body.append(el("div", { contenteditable: "true" }));
        // Outlook wraps the body a few levels deep inside the card.
        card.append(el("div", {}, el("div", {}, body)));
        pane.append(card);
    });
    if (account) doc.body.append(el("div", { role: "tree" }, el("div", { role: "treeitem", title: account })));
    doc.body.append(pane);
    const scan = async () => {
        PL.olInject();
        pane.querySelector(".pll-scan-btn--outlook").dispatch("click", { preventDefault() {}, stopPropagation() {} });
        for (let i = 0; i < 20 && !sent.some((m) => m.type === "phishlens.history.save"); i++) {
            await new Promise((r) => setTimeout(r, 0));
        }
        return sent.find((m) => m.type === "phishlens.analyse")?.payload;
    };
    return { PL, pane, sent, scan };
}

test("Outlook scans the last message with its own sender", async () => {
    const { scan, pane } = page([
        { from: "From: Ana Silva<ana@corp.example>", text: "First message of the conversation, sent on Monday." },
        { from: "Rui Costa<rui@partner.example>" },
    ]);
    const payload = await scan();
    assert.equal(payload.raw_text, TEXT);
    assert.equal(payload.sender_email, "rui@partner.example");
    assert.equal(payload.sender_name, "Rui Costa");
    assert.equal(payload.client_context.origin, "outlook");
    assert.equal(payload.client_context.subject, "Budget review");
    assert.equal(payload.client_context.thread_messages, 2);
    assert.equal("outlook_internal" in payload.client_context, false);
    assert.equal(pane.querySelectorAll(".pll-banner").length, 1);
});

test("the scan button is added once", () => {
    const { PL, pane } = page([{ from: "Ana Silva<ana@corp.example>" }]);
    PL.olInject();
    PL.olInject();
    assert.equal(pane.querySelectorAll(".pll-scan-btn--outlook").length, 1);
});

test("a draft with an editor is never the scanned message", async () => {
    const { scan } = page([
        { from: "Ana Silva<ana@corp.example>" },
        { draft: "editor", text: "My unfinished answer, which must stay on this computer." },
    ]);
    const payload = await scan();
    assert.equal(payload.raw_text, TEXT);
    assert.equal(payload.sender_email, "ana@corp.example");
    assert.equal(payload.client_context.thread_messages, 1);
});

for (const label of ["[Draft]", "[Brouillon]", "[Borrador]", "[Rascunho]", "[Entwurf]", "[Bozza]", "[Concept]"]) {
    test(`a message marked ${label} is a draft`, async () => {
        const { scan } = page([
            { from: "Ana Silva<ana@corp.example>" },
            { draft: "label", label, text: "My unfinished answer, which must stay on this computer." },
        ]);
        const payload = await scan();
        assert.equal(payload.raw_text, TEXT);
        assert.equal(payload.client_context.thread_messages, 1);
    });

    // The label counts around a message, not in it: an email that starts
    // with the word would otherwise be skipped, and the message before it
    // in the conversation scanned in its place.
    test(`a received message that starts with ${label} is scanned`, async () => {
        const text = `${label} Your account is on hold, confirm your password today to keep it.`;
        const { scan } = page([
            { from: "Ana Silva<ana@corp.example>", text: "First message of the conversation, sent on Monday." },
            { from: "Mallory<mallory@attacker.example>", text },
        ]);
        const payload = await scan();
        assert.equal(payload.raw_text, text);
        assert.equal(payload.sender_email, "mallory@attacker.example");
        assert.equal(payload.client_context.thread_messages, 2);
    });
}

test("the word Draft in a received message does not make it a draft", async () => {
    const text = "Here is the [Draft] of the contract we talked about last week.";
    const { scan } = page([{ from: "Ana Silva<ana@corp.example>", text }]);
    const payload = await scan();
    assert.equal(payload.raw_text, text);
    assert.equal(payload.client_context.thread_messages, 1);
});

test("the word Draft in an earlier message does not hide the next one", async () => {
    // The second message has no From line, so the search climbs to the
    // pane, which holds the first message too.
    const { scan } = page([
        { from: "Mallory<mallory@attacker.example>", text: "[Draft] First message of the conversation, sent on Monday." },
        {},
    ]);
    const payload = await scan();
    assert.equal(payload.raw_text, TEXT);
    assert.equal(payload.client_context.thread_messages, 2);
});

test("the text around a message is read without entering a message", () => {
    const { PL, pane } = page([{ draft: "label", label: "[Draft]", from: "Ana Silva<ana@corp.example>" }]);
    const isBody = (n) => n.matches('[id^="UniqueMessageBody"]');
    assert.equal(PL.olTextOutside(pane, isBody), "Budget review[Draft]Ana Silva<ana@corp.example>");
    assert.equal(PL.olTextOutside(pane, isBody, 6), "Budget");
    assert.ok(PL.olTextOutside(pane, () => false).includes(TEXT));
});

test("blank or unseen text before the label does not hide a draft", async () => {
    const before = (el) => [
        el("span", {}, " \n\t\u00a0".repeat(100)),
        el("span", {}, "\u200b\u00ad\u2060".repeat(150)),
        el("style", {}, ".card { color: red; } ".repeat(30)),
        el("script", {}, "var x = 1; ".repeat(40)),
        el("template", {}, "x".repeat(400)),
        el("div", { hidden: "" }, "y".repeat(400)),
    ];
    const { scan } = page([
        { from: "Ana Silva<ana@corp.example>" },
        { draft: "label", before, text: "My unfinished answer, which must stay on this computer." },
    ]);
    const payload = await scan();
    assert.equal(payload.raw_text, TEXT);
    assert.equal(payload.client_context.thread_messages, 1);
});

test("white space counts once and unseen elements not at all", () => {
    const { PL, pane } = page([{
        draft: "label", from: "Ana  Silva",
        before: (el) => [el("span", {}, "  a \n\n b\u200b"), el("style", {}, "p{}"), el("span", {}, "  c ")],
    }]);
    const card = pane.children[1];
    assert.equal(PL.olTextOutside(card, (n) => n.matches('[id^="UniqueMessageBody"]')), "a b c [Draft]Ana Silva");
});

test("the label is looked for in the first 300 characters seen, no further", async () => {
    const isBody = (n) => n.matches('[id^="UniqueMessageBody"]');
    const filler = (n) => (el) => [el("span", {}, "x".repeat(n))];
    // 293 characters and the 7 of "[Draft]" make 300: still read whole.
    let p = page([{ draft: "label", before: filler(293) }]);
    assert.equal(p.PL.olTextOutside(p.pane.children[1], isBody).length, 300);
    assert.ok(p.PL.olTextOutside(p.pane.children[1], isBody).endsWith("[Draft]"));
    assert.equal(await p.scan(), undefined);          // a draft: nothing is sent
    // One more and the label is cut: the message is scanned.
    p = page([{ draft: "label", before: filler(294) }]);
    assert.equal(p.PL.olTextOutside(p.pane.children[1], isBody).length, 300);
    assert.ok(p.PL.olTextOutside(p.pane.children[1], isBody).endsWith("[Draft"));
    assert.equal((await p.scan()).raw_text, TEXT);
});

test("a subject that starts with the label does not make a received message a draft", async () => {
    // No From line: the search climbs to the pane, which holds the subject.
    for (const messages of [[{}], [{ from: "Ana Silva<ana@corp.example>" }]]) {
        const { scan } = page(messages, { subject: "[Draft] Budget Q4" });
        const payload = await scan();
        assert.equal(payload.raw_text, TEXT);
        assert.equal(payload.client_context.subject, "[Draft] Budget Q4");
        assert.equal(payload.client_context.thread_messages, 1);
    }
});

test("a sender whose name starts with the label does not make the message a draft", async () => {
    const text = "Your mailbox is almost full, sign in today to keep receiving mail.";
    for (const label of ["[Draft]", "[Brouillon]"]) {
        const { scan } = page([
            { from: "Ana Silva<ana@corp.example>", text: "First message of the conversation, sent on Monday." },
            { from: `${label} Support<support@attacker.example>`, text },
        ]);
        const payload = await scan();
        assert.equal(payload.raw_text, text);
        assert.equal(payload.sender_email, "support@attacker.example");
        assert.equal(payload.sender_name, `${label} Support`);
        assert.equal(payload.client_context.thread_messages, 2);
    }
    // The name in a label of the From line (the avatar), as Outlook writes it.
    const { scan } = page([{ fromLabel: "Support<support@attacker.example>", fromName: "[Draft] Support", text }]);
    assert.equal((await scan()).raw_text, text);
});

test("a draft elsewhere in the conversation does not hide a message with no From line", async () => {
    const received = "The received message, which has no From line in this view.";
    for (const draft of ["label", "editor"]) {
        const { scan } = page([
            { draft, text: "My unfinished answer, which must stay on this computer." },
            { text: received },
        ]);
        const payload = await scan();
        assert.equal(payload.raw_text, received);
        assert.equal(payload.client_context.thread_messages, 1);
    }
});

test("the word Draft far into a received message is only text", async () => {
    const text = "Thank you for your patience. ".repeat(12) + "Here is the [Draft] of the contract.";
    const { scan } = page([{ from: "Ana Silva<ana@corp.example>", text }]);
    const payload = await scan();
    assert.equal(payload.raw_text, text);
});

test("a From line written inside an email is not the sender", async () => {
    const { scan } = page([
        { from: "Mallory<mallory@attacker.example>", inside: "Security Team<security@bank.example>" },
    ]);
    const payload = await scan();
    assert.equal(payload.sender_email, "mallory@attacker.example");
});

test("the From line of an earlier message is not lent to the last one", async () => {
    const { scan } = page([
        { from: "Ana Silva<ana@corp.example>", text: "First message of the conversation, sent on Monday." },
        {},
    ]);
    const payload = await scan();
    assert.equal(payload.raw_text, TEXT);
    assert.equal(payload.sender_email, null);
    assert.equal(payload.sender_name, null);
    // No From line at all is not "a colleague".
    assert.equal("outlook_internal" in payload.client_context, false);
});

test("a From line with a name only is a sender of the organisation", async () => {
    const { scan } = page([{ from: "From: Ana Silva" }], { account: "me@corp.example" });
    const payload = await scan();
    assert.equal(payload.sender_email, null);
    assert.equal(payload.sender_name, "Ana Silva");
    assert.equal(payload.client_context.outlook_internal, true);
    assert.equal(payload.client_context.org_domain, "corp.example");
});

test("the address is read from a label of the From line", async () => {
    const { scan } = page([{ from: "Ana Silva", fromLabel: "Ana Silva <ana@corp.example>" }]);
    const payload = await scan();
    assert.equal(payload.sender_email, "ana@corp.example");
    assert.equal("outlook_internal" in payload.client_context, false);
});

test("an empty message with no link is not sent", async () => {
    const { PL, pane, sent } = page([{ from: "Ana Silva<ana@corp.example>", text: "Hi" }]);
    PL.olInject();
    pane.querySelector(".pll-scan-btn--outlook").dispatch("click", { preventDefault() {}, stopPropagation() {} });
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(sent.length, 0);
    assert.equal(pane.querySelectorAll(".pll-banner").length, 1);
});
