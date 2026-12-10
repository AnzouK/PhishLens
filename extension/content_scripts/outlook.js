// Scan button and verdict banner (banner.js) for Outlook on the web.
// Selectors this file relies on (Outlook, 2026):
//   reading pane   [data-app-section="MailReadCompose"]
//   subject        [role="heading"][id^="CONV_"][id$="_SUBJECT"]
//   one message    body [id^="UniqueMessageBody"], sender [id^="MSG_"][id$="_FROM"]
// Outlook shows only the NAME of senders in the user's organisation; the
// address is read from the "From" line when there is one.
(function () {
"use strict";

const PL = globalThis.PhishLensPage;
const { t } = PhishLensI18n;

const SEL = Object.freeze({
    pane: '[data-app-section="MailReadCompose"]',
    subject: '[role="heading"][id^="CONV_"][id$="_SUBJECT"]',
    body: '[id^="UniqueMessageBody"]',
    from: '[id^="MSG_"][id$="_FROM"]',
});
const EMAIL_RE = /[\w.+-]+@[\w-]+(?:\.[\w-]+)+/;
const ANGLED_RE = /<\s*((?:"[^"<>]{0,200}"|[^<>\s"]{1,200})@[\w-]+(?:\.[\w-]+)+)\s*>/g;
// Drafts sit in the conversation too, with an editor. They are never
// scanned.
const DRAFT_RE = /\[(Draft|Brouillon|Borrador|Rascunho|Entwurf|Bozza|Concept)\]/i;

PL.olInject = function olInject() {
    if (!PL.alive()) return;
    const pane = document.querySelector(SEL.pane);
    const subject = pane?.querySelector(SEL.subject);
    if (!subject || subject.dataset.pllHooked === PL.instance || !pane.querySelector(SEL.body)) return;
    // Replace a button left by an older copy of the scripts.
    subject.parentElement?.querySelectorAll(".pll-scan-btn--outlook").forEach((b) => b.remove());
    subject.dataset.pllHooked = PL.instance;

    const btn = PL.scanButton({
        extraClass: "pll-scan-btn--outlook",
        label: t("scan_button"),
        title: t("scan_button_title"),
        onClick: (b) => olScan(pane, b),
    });
    // Outlook listens to pointer events on the header, so ours do not
    // propagate.
    for (const evt of ["pointerdown", "mousedown", "mouseup", "keydown"]) {
        btn.addEventListener(evt, (ev) => ev.stopPropagation());
    }
    subject.insertAdjacentElement("afterend", btn);
};

// Text of `root` in page order, without entering any element `skip`
// accepts, cut at `limit` characters. The "[Draft]" label is looked for
// around a message, never in a message: an email is free to start with
// that word, and it must still be scanned.
// The limit counts what a reader sees: runs of white space count for one
// space, invisible characters for nothing, and style sheets, scripts,
// templates and elements marked hidden are not read. Otherwise 300
// blanks before the label would push it past the limit.
const UNSEEN_TAGS = new Set(["STYLE", "SCRIPT", "TEMPLATE"]);
const UNSEEN_CHARS_RE = /[\u00ad\u200b-\u200d\u2060\ufeff]/g;
function textOutside(root, skip, limit = 300) {
    let out = "";
    const walk = (node) => {
        if (out.length >= limit) return;
        if (node.nodeType === 3) {
            const piece = node.data.replace(UNSEEN_CHARS_RE, "").replace(/\s+/g, " ");
            out += !out || out.endsWith(" ") ? piece.replace(/^ /, "") : piece;
            return;
        }
        if (node.nodeType !== 1 || UNSEEN_TAGS.has(node.tagName) || node.getAttribute("hidden") !== null || skip(node)) return;
        for (const child of node.childNodes) {
            walk(child);
            if (out.length >= limit) return;
        }
    };
    walk(root);
    return out.slice(0, limit);
}
PL.olTextOutside = textOutside;

function isDraft(body) {
    // The subject of the conversation and the From line are not read
    // either: the sender wrote them, and "[Draft] Budget" or a sender
    // named "[Draft] Support" would make a received message a draft,
    // which is never scanned.
    const notAround = (node) => node.matches(SEL.body) || node.matches(SEL.subject) || node.matches(SEL.from);
    let el = body;
    for (let i = 0; i < 8 && el && el !== document.body; i++) {
        el = el.parentElement;
        if (!el) break;
        // An element that holds another message is no longer this
        // message's card: a draft elsewhere in the conversation says
        // nothing about this one. A message without a From line used to
        // climb that far.
        if (el.querySelectorAll(SEL.body).length > 1) return false;
        if (el.querySelector('[contenteditable="true"]')) return true;
        if (DRAFT_RE.test(textOutside(el, notAround))) return true;
        if (el.querySelector(SEL.from)) return false;   // reached the message card
        if (el.matches(SEL.pane)) return false;         // nothing of the message is above
    }
    return false;
}

// Finds the sender's address in the From line. We take the last one in
// angle brackets, or else the last one written, and skip anything inside
// a quoted display name ('"PayPal <service@paypal.com>"' before
// "scam@attacker.example"). A quoted local part such as
// '<"service@paypal.com"@...>' loses its quotes and the domain is the one
// after the last "@". backend/auth_headers.sender_domains reads it the
// same way.
const QUOTED_NAME_RE = /"[^"]*"(?!\s*@)/g;
PL.senderAddress = function senderAddress(texts) {
    const parts = texts.map((x) => String(x || ""));
    const bare = parts.map((x) => x.replace(QUOTED_NAME_RE, " "));
    const angled = bare.flatMap((x) => [...x.matchAll(ANGLED_RE)].map((m) => m[1].replace(/["\s]/g, "")));
    if (angled.length) return angled[angled.length - 1];
    for (const list of [bare, parts]) {
        const all = list.flatMap((x) => x.match(new RegExp(EMAIL_RE.source, "g")) || []);
        if (all.length) return all[all.length - 1];
    }
    return "";
};

// The last expanded message of the conversation, drafts excluded, and
// its sender, taken from the last "From" line before its body.
function currentMessage(pane) {
    const all = [...pane.querySelectorAll(SEL.body)];
    const bodies = all.filter((b) => !isDraft(b));
    const body = bodies[bodies.length - 1] || null;
    // This message's From line comes before its body and after every
    // other body (otherwise it belongs to an earlier message). It must not
    // be inside a body, since an email can contain an element with that id.
    const before = (a, b) => !!(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);
    let from = null;
    for (const f of pane.querySelectorAll(SEL.from)) {
        if (!body || PL.inMessageBody(f) || !before(f, body)) continue;
        if (all.some((other) => other !== body && before(f, other) && before(other, body))) continue;
        from = f;
    }
    // The address may be in the text or in a label or title of any part
    // of the line. The first labelled part is often the avatar, which has
    // only the name, so every part is read.
    const texts = from ? [from.textContent || ""] : [];
    for (const el of from?.querySelectorAll("[aria-label], [title]") || []) {
        texts.push(el.getAttribute("aria-label") || "", el.getAttribute("title") || "");
    }
    const email = PL.senderAddress(texts);
    const fromText = (from?.textContent || "").replace(/^\s*(From|De|Von|Da|Van)\s*:\s*/i, "").trim();
    return {
        body,
        count: bodies.length,
        // "Internal" only when there is a From line and no address in it.
        foundFrom: !!from && !texts.some((x) => x.includes("@")),
        senderEmail: email.toLowerCase(),
        // "Name <address>" becomes "Name".
        senderName: fromText.replace(/<[^<>]*>\s*$/, "").trim(),
    };
}

// Domain of the signed-in account, from the folder pane ("name@org").
function accountDomain() {
    for (const el of document.querySelectorAll('[role="treeitem"][title*="@"], [role="tree"] [title*="@"]')) {
        const m = (el.getAttribute("title") || "").trim().match(/^[\w.+-]+@([\w-]+(?:\.[\w-]+)+)$/);
        if (m) return m[1].toLowerCase();
    }
    return null;
}

// An empty holder right after the subject bar. The banner goes before it.
function bannerSlot(pane) {
    let slot = pane.querySelector(".pll-ol-slot-anchor");
    if (slot) return slot;
    // The bar is the highest ancestor of the subject that does not contain
    // the messages.
    let bar = pane.querySelector(SEL.subject);
    while (bar?.parentElement && bar.parentElement !== pane && !bar.parentElement.querySelector(SEL.body)) {
        bar = bar.parentElement;
    }
    const holder = document.createElement("div");
    holder.className = "pll-ol-slot";
    slot = document.createElement("div");
    slot.className = "pll-ol-slot-anchor";
    holder.appendChild(slot);
    (bar || pane).insertAdjacentElement(bar ? "afterend" : "afterbegin", holder);
    return slot;
}

async function olScan(pane, btn) {
    const { body: bodyEl, count, senderEmail, senderName, foundFrom } = currentMessage(pane);
    const subjectEl = pane.querySelector(SEL.subject);
    const subject = subjectEl?.getAttribute("title") || subjectEl?.textContent?.trim() || "";
    const hidden = PL.hiddenParts(bodyEl);       // one walk for the text and the links
    const body = PL.textOf(bodyEl, hidden);
    const linkGroups = PL.linkGroupsOf(bodyEl, hidden);
    const linkTexts = PL.linkTextsOf(bodyEl, senderEmail);
    const links = [...linkGroups.visible, ...linkGroups.hidden];
    const anchor = bannerSlot(pane);

    if ((!body || body.length < PL.MIN_BODY) && !links.length) {
        PL.showBanner(pane, { verdict: "error", title: t("nothing_title"), error: t("nothing_lead_outlook") }, anchor);
        return;
    }
    if (!(await PL.confirmCloudUse(pane, anchor))) return;

    PL.setBtnLoading(btn, true);
    try {
        const payload = {
            raw_text: PL.rawText(subject, body),
            sender_email: senderEmail.slice(0, 512) || null,
            sender_name: PL.senderName(senderName),
            client_context: {
                origin: "outlook",
                subject,
                // A From line without an address means a sender in the
                // user's own organisation (soft path only, see
                // docs/architecture.md).
                ...(foundFrom && !senderEmail ? { outlook_internal: true, org_domain: accountDomain() } : {}),
                link_urls: linkGroups.visible,
                hidden_link_urls: linkGroups.hidden,
                thread_messages: count,
                ...(linkTexts.length ? { link_texts: linkTexts } : {}),
            },
        };
        const data = await PhishLensApi.analyse(payload);
        PL.showBanner(pane, { ...data, _threadMessages: count }, anchor);
        const historyId = await PL.saveScan(data, { source: "outlook", subject, sender: senderEmail || senderName });
        PL.attachFeedback(pane, data, { historyId, source: "outlook", subject, body, links });
        PL.explainInBackground(pane, payload, data, historyId);
    } catch (e) {
        PL.showError(pane, e, anchor);
    } finally {
        PL.setBtnLoading(btn, false);
    }
}

let queued = false;
PL.observe(() => {
    if (PL.shutdownIfDead() || queued) return;
    queued = true;
    setTimeout(() => { queued = false; PL.refreshTheme(); PL.olInject(); }, 300);
});
})();
