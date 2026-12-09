// Popup UI smoke tests. The popup is served over HTTP (ES modules do not
// load from file://), the chrome.* extension APIs are replaced by an
// in-memory stub, and every server call is intercepted, so the tests
// check the real popup code end to end without a backend or a browser
// profile with the extension installed.
"use strict";
const { test, expect } = require("@playwright/test");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");

const EXT = path.resolve(__dirname, "..", "..", "extension");
const API = "https://phishlens.dev";   // PhishLens Cloud, the default backend
const TYPES = {
    ".html": "text/html", ".js": "text/javascript", ".css": "text/css",
    ".png": "image/png", ".svg": "image/svg+xml", ".json": "application/json",
};

let server;
let base;

test.beforeAll(async () => {
    server = http.createServer((req, res) => {
        const rel = decodeURIComponent(new URL(req.url, "http://x").pathname);
        const file = path.join(EXT, rel);
        if (!file.startsWith(EXT)) { res.writeHead(403); return res.end(); }
        fs.readFile(file, (err, data) => {
            if (err) { res.writeHead(404); return res.end(); }
            res.writeHead(200, { "Content-Type": TYPES[path.extname(file)] || "application/octet-stream" });
            res.end(data);
        });
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    base = `http://127.0.0.1:${server.address().port}`;
});

test.afterAll(() => server.close());

function fakeChrome() {
    const store = {};
    window.chrome = {
        storage: {
            local: {
                get(keys, cb) {
                    const out = {};
                    for (const k of [].concat(keys || [])) if (k in store) out[k] = store[k];
                    if (cb) cb(out);
                    return Promise.resolve(out);
                },
                set(obj, cb) {
                    Object.assign(store, obj);
                    if (cb) cb();
                    return Promise.resolve();
                },
                remove(keys, cb) {
                    for (const k of [].concat(keys || [])) delete store[k];
                    if (cb) cb();
                    return Promise.resolve();
                },
            },
        },
        runtime: {
            // Stands in for background.js. The server calls become requests
            // to PhishLens Cloud, which the tests intercept.
            sendMessage: async (msg) => {
                window.__sent = (window.__sent || []).concat([msg]);
                if (msg?.type === "phishlens.feedback") return { ok: true, data: { reference: "a1b2c3d4e5f6" } };
                // In the extension background.js keeps the history. The same
                // library runs here.
                const H = window.PhishLensHistory;
                const history = {
                    "phishlens.history.save": () => H.saveScan(msg.entry),
                    "phishlens.history.update": () => H.updateScan(msg.id, msg.patch),
                    "phishlens.history.draft": () => H.saveDraft(msg.id, msg.text),
                    "phishlens.history.attachTokens": () => H.attachTokens(msg.id, msg.tokens),
                    "phishlens.history.label": () => H.setLabel(msg.id, msg.label),
                    "phishlens.history.remove": () => H.deleteScan(msg.id),
                    "phishlens.history.clear": () => H.clearHistory(),
                }[msg?.type];
                if (history) return { ok: true, data: await history() };
                const endpoint = { "phishlens.analyse": "/analyse", "phishlens.analyse_attachment": "/analyse_attachment",
                    "phishlens.explain": "/explain" }[msg?.type];
                if (!endpoint) return { ok: true, data: null };
                const resp = await fetch(`https://phishlens.dev${endpoint}`, {
                    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(msg.payload),
                });
                const data = await resp.json().catch(() => null);
                return resp.ok ? { ok: true, data } : { ok: false, error: data?.detail || `HTTP ${resp.status}` };
            },
            getManifest: () => ({ version: "test" }),
        },
    };
}

function analyseResponse(verdict) {
    const p = verdict === "phishing" ? 0.93 : 0.04;
    return {
        verdict,
        fused_score: p,
        high_confidence_override: verdict === "phishing",
        trust_path: "default",
        trusted_sender: false,
        sender_domain: null,
        sender_auth: {
            cryptographically_verified: false, gmail_inbox_soft_verified: false,
            spf: "none", dkim: "none", dmarc: "none", aligned: false,
            spamhaus_dbl_listed: false, reasons: [], score_delta: 0,
        },
        url_reputation: { checked: 0, malicious_count: 0, sources_hit: [], threat_types: [], verdicts: [] },
        language: { code: "en", confidence: 0.9 },
        agents: {
            text: { phishing_probability: p, verdict: verdict === "phishing" ? "Phishing" : "Safe" },
            url: { phishing_probability: 0.05, phishing_probability_raw: 0.05, verdict: "Safe" },
            metadata: { phishing_probability: 0.25, phishing_probability_raw: 0.25, verdict: "Safe" },
        },
    };
}

test.beforeEach(async ({ page }) => {
    await page.addInitScript(fakeChrome);
    await page.route(`${API}/explain`, (route) => route.fulfill({
        json: { features: [{ token: "verify", weight: 0.41, supports: "phishing" }] },
    }));
});

test("pasted text: phishing verdict and scores are rendered", async ({ page }) => {
    await page.route(`${API}/analyse`, (route) => route.fulfill({ json: analyseResponse("phishing") }));
    await page.goto(`${base}/popup/popup.html`);
    await page.click('.tab[data-tab="paste"]');
    await page.fill("#paste-input", "Your account is suspended. Verify your password now at http://x.tk/login");
    await page.click("#analyze-btn");
    await expect(page.locator("#verdict-label")).toHaveText("This email looks like phishing");
    await expect(page.locator("#text-score")).not.toHaveText("…");
});

test("pasted text: safe verdict", async ({ page }) => {
    await page.route(`${API}/analyse`, (route) => route.fulfill({ json: analyseResponse("safe") }));
    await page.goto(`${base}/popup/popup.html`);
    await page.click('.tab[data-tab="paste"]');
    await page.fill("#paste-input", "Hi team, the sprint review moved to Thursday at 3pm.");
    await page.click("#analyze-btn");
    await expect(page.locator("#verdict-label")).toHaveText("This email looks safe");
});

test("pasted text: a safe verdict with a red score is shown with caution", async ({ page }) => {
    const body = analyseResponse("safe");
    body.agents.text.phishing_probability = 0.76;
    await page.route(`${API}/analyse`, (route) => route.fulfill({ json: body }));
    await page.goto(`${base}/popup/popup.html`);
    await page.click('.tab[data-tab="paste"]');
    await page.fill("#paste-input", "Hi team, please confirm the new payment details before Friday.");
    await page.click("#analyze-btn");
    await expect(page.locator("#verdict-label")).toHaveText("Probably safe, but check");
    await expect(page.locator("#verdict-card")).toHaveClass(/verdict-card--caution/);
    await expect(page.locator("#verdict-sub")).toContainText("Some signs are unusual");
});

test("an Office attachment is sent to /analyse_attachment", async ({ page }) => {
    let sent = null;
    await page.route(`${API}/analyse_attachment`, async (route) => {
        sent = route.request().postDataJSON();
        const body = analyseResponse("phishing");
        body.attachment = {
            filename: "invoice.docm", kind: "docx", size_bytes: 12,
            notable_features: ["contains_macros"], feature_bonus: 0.45,
            extracted_urls_count: 0, qr_urls: [], ocr_used: false,
        };
        body.parent_trusted = false;
        await route.fulfill({ json: body });
    });
    await page.goto(`${base}/popup/popup.html`);
    await page.setInputFiles("#file-input", {
        name: "invoice.docm", mimeType: "application/octet-stream", buffer: Buffer.from("PK fake"),
    });
    await page.click("#analyze-btn");
    await expect(page.locator("#verdict-label")).toHaveText("This file looks like phishing");
    expect(sent.filename).toBe("invoice.docm");
    expect(typeof sent.content_b64).toBe("string");
});

test("the file picker accepts attachments after a first selection", async ({ page }) => {
    await page.goto(`${base}/popup/popup.html`);
    await page.setInputFiles("#file-input", { name: "a.eml", mimeType: "message/rfc822", buffer: Buffer.from("x") });
    const accept = await page.locator("#file-input").getAttribute("accept");
    for (const ext of [".eml", ".pdf", ".png", ".docx", ".xlsx", ".zip", ".ics"]) expect(accept).toContain(ext);
});

test("an encrypted archive gets a caution verdict, not \"looks safe\"", async ({ page }) => {
    await page.route(`${API}/analyse_attachment`, async (route) => {
        const body = analyseResponse("safe");
        body.attachment = {
            filename: "invoice.zip", kind: "archive", size_bytes: 12,
            notable_features: ["encrypted_archive"], feature_bonus: 0.35,
            extracted_urls_count: 0, entry_count: 1, encrypted: true,
        };
        await route.fulfill({ json: body });
    });
    await page.goto(`${base}/popup/popup.html`);
    await page.setInputFiles("#file-input", {
        name: "invoice.zip", mimeType: "application/zip", buffer: Buffer.from("PK fake"),
    });
    await page.click("#analyze-btn");
    await expect(page.locator("#verdict-label")).toHaveText("Could not look inside this file");
});

test("pasted text: language confirmation and a redacted report", async ({ page }) => {
    await page.route(`${API}/analyse`, (route) => route.fulfill({ json: analyseResponse("phishing") }));
    await page.goto(`${base}/popup/popup.html`);
    await page.click('.tab[data-tab="paste"]');
    await page.fill("#paste-input", "Dear Kalinda, your account 12345678 is locked. Verify at https://x.tk/login?u=kalinda now please.");
    await page.click("#analyze-btn");
    await expect(page.locator(".plr-lang")).toContainText("Language detected: English");
    await page.click('.plr-lang button:has-text("Not this language")');
    await page.selectOption(".plr-lang select", "fr");
    await expect(page.locator(".plr-lang")).toContainText("Noted: French");
    await page.click(".plr-link");
    const text = await page.locator(".plr-report__text").inputValue();
    expect(text).not.toContain("Kalinda");
    expect(text).not.toContain("12345678");
    expect(text).toContain("<URL:x.tk>");
    await expect(page.locator(".plr-report .plr-btn--strong")).toBeDisabled();
    await page.check(".plr-report__check input");
    await page.click(".plr-report .plr-btn--strong");
    await expect(page.locator(".plr-report")).toContainText("a1b2c3d4e5f6");
    await expect(page.locator(".plr-ref")).toHaveText("a1b2c3d4e5f6");
    await expect(page.locator('.plr-sent button:has-text("Copy")')).toBeVisible();
    const sent = await page.evaluate(() => window.__sent.find((m) => m.type === "phishlens.feedback").payload);
    expect(sent.kind).toBe("false_positive");
    expect(sent.lang_user).toBe("fr");
    expect(sent.text).not.toContain("Kalinda");
});


test("a scanned file can be reported by pasting its text, redacted on paste", async ({ page }) => {
    await page.route(`${API}/analyse`, (route) => route.fulfill({ json: analyseResponse("phishing") }));
    await page.goto(`${base}/popup/popup.html`);
    await page.setInputFiles("#file-input", {
        name: "mail.eml", mimeType: "message/rfc822", buffer: Buffer.from("Subject: hi\r\n\r\nHello there"),
    });
    await page.click("#analyze-btn");
    await page.click(".plr-link");
    const area = page.locator(".plr-report__text");
    await expect(area).toHaveValue("");
    await page.evaluate(() => {
        const dt = new DataTransfer();
        dt.setData("text/plain", "Dear Kalinda, call +44 20 7946 0958 today to confirm the meeting.");
        const box = document.querySelector(".plr-report__text");
        box.focus();
        box.dispatchEvent(new ClipboardEvent("paste", { clipboardData: dt, bubbles: true, cancelable: true }));
    });
    await expect(area).not.toHaveValue(/Kalinda|7946/);
    await expect(area).toHaveValue(/<PHONE>/);
    await page.check(".plr-report__check input");
    await page.click(".plr-report .plr-btn--strong");
    await expect(page.locator(".plr-report")).toContainText("a1b2c3d4e5f6");
    const sent = await page.evaluate(() => window.__sent.find((m) => m.type === "phishlens.feedback").payload);
    expect(sent.source).toBe("file");
});

test("insights: a scan marked wrong offers a report that stays open", async ({ page }) => {
    await page.goto(`${base}/popup/popup.html`);
    await page.evaluate(() => window.PhishLensHistory.saveScan({
        source: "gmail-auto", subject: "Invoice", verdict: "phishing", score: 0.9,
        agents: { text: 0.9, url: 0.1, metadata: 0.2 }, lang: "en",
    }));
    await page.click("#insights-btn");
    await page.click('.history-item .review-btn[data-label="wrong"]');
    await page.click(".history-item .review-report");
    const panel = page.locator(".history-item .plr-report");
    await expect(panel).toBeVisible();
    await page.waitForTimeout(300);
    await expect(panel).toBeVisible();
    await expect(page.locator('.history-item .review-btn[data-label="wrong"]')).toHaveClass(/review-btn--on/);
});

test("pasted text: the sender is shown as not checked", async ({ page }) => {
    await page.route(`${API}/analyse`, (route) => {
        const body = analyseResponse("safe");
        body.agents.metadata.checked = false;
        return route.fulfill({ json: body });
    });
    await page.goto(`${base}/popup/popup.html`);
    await page.click('.tab[data-tab="paste"]');
    await page.fill("#paste-input", "Hi team, the sprint review moved to Thursday at 3pm, same room.");
    await page.click("#analyze-btn");
    await expect(page.locator("#meta-score")).toHaveText("—");
    await expect(page.locator("#meta-hint")).toContainText("Not checked");
});

test("first run: the privacy notice says where emails go until dismissed", async ({ page }) => {
    await page.goto(`${base}/popup/popup.html`);
    const notice = page.locator("#privacy-notice");
    await expect(notice).toBeVisible();
    await expect(notice).toContainText("PhishLens Cloud");
    await expect(page.locator("#privacy-notice-link")).toHaveAttribute("href", "https://phishlens.dev/privacy");
    await page.click("#privacy-notice-ok");
    await expect(notice).toBeHidden();
    const seen = await page.evaluate(() => window.chrome.storage.local.get(["privacy_notice_seen"]));
    expect(seen.privacy_notice_seen).toBe(true);
});

test("first run: no privacy notice with a local server", async ({ page }) => {
    await page.addInitScript(() => window.chrome.storage.local.set({ backend: "local" }));
    await page.goto(`${base}/popup/popup.html`);
    await expect(page.locator("#view-upload")).toBeVisible();
    await expect(page.locator("#privacy-notice")).toBeHidden();
});

test("settings: the server permission is answered before the connection test", async ({ page }) => {
    await page.addInitScript(() => {
        window.chrome.storage.local.set({ backend: "local" });
        window.__order = [];
        window.chrome.permissions = {
            request: ({ origins }) => new Promise((resolve) => setTimeout(() => {
                window.__order.push(["permission", origins]);
                resolve(true);
            }, 100)),
        };
        const send = window.chrome.runtime.sendMessage;
        window.chrome.runtime.sendMessage = (msg) => {
            if (msg?.type === "phishlens.health") window.__order.push(["health"]);
            return send(msg);
        };
    });
    await page.goto(`${base}/popup/popup.html`);
    await page.click("#settings-btn");
    await page.click("#test-conn-btn");
    await expect(page.locator("#conn-status")).toHaveClass(/conn-status--ok/);
    const order = await page.evaluate(() => window.__order);
    expect(order).toEqual([["permission", ["http://127.0.0.1/*", "http://localhost/*"]], ["health"]]);
});

test("a DKIM-signed sender flagged by its links says why", async ({ page }) => {
    const res = analyseResponse("phishing");
    res.trust_path = "crypto_verified";
    res.links_elsewhere = true;
    res.sender_auth.cryptographically_verified = true;
    await page.route(`${API}/analyse`, (route) => route.fulfill({ json: res }));
    await page.goto(`${base}/popup/popup.html`);
    await page.click('.tab[data-tab="paste"]');
    await page.fill("#paste-input", "Your account will be closed, confirm your payment details at our secure page now.");
    await page.click("#analyze-btn");
    await expect(page.locator("#verdict-label")).toHaveText("This email looks like phishing");
    await expect(page.locator("#verdict-sub")).toContainText("none of its links lead to that domain");
});

test("the File and Paste tabs say which one is selected", async ({ page }) => {
    await page.goto(`${base}/popup/popup.html`);
    await expect(page.locator("#tab-file")).toHaveAttribute("aria-selected", "true");
    await expect(page.locator("#tab-paste")).toHaveAttribute("aria-selected", "false");
    await page.click("#tab-paste");
    await expect(page.locator("#tab-paste")).toHaveAttribute("aria-selected", "true");
    await expect(page.locator("#tab-file")).toHaveAttribute("aria-selected", "false");
    await expect(page.locator("#tab-paste")).toHaveAttribute("aria-controls", "panel-paste");
});

test("a forwarded email shown with caution says why and shows a warn badge", async ({ page }) => {
    const body = analyseResponse("safe");
    body.forwarded = { detected: true, original_sender: "boss@example.com" };
    await page.route(`${API}/analyse`, (route) => route.fulfill({ json: body }));
    await page.goto(`${base}/popup/popup.html`);
    await page.click('.tab[data-tab="paste"]');
    await page.fill("#paste-input", "Forwarded message: please review the attached schedule for next week.");
    await page.click("#analyze-btn");
    await expect(page.locator("#verdict-card")).toHaveClass(/verdict-card--caution/);
    await expect(page.locator("#verdict-sub")).toContainText("Forwarded email");
    await expect(page.locator("#meta-badges .badge--warn")).toHaveText("Forwarded: boss@example.com");
    await expect(page.locator('.agent[data-agent="text"]')).toHaveAttribute("data-level", "low");
});

test("the arrow keys, Home and End move between the File and Paste tabs", async ({ page }) => {
    await page.goto(`${base}/popup/popup.html`);
    const file = page.locator("#tab-file");
    const paste = page.locator("#tab-paste");
    // The selected tab is the only Tab stop, has the focus and shows its panel.
    const expectOn = async (on, off, panel) => {
        await expect(on).toBeFocused();
        await expect(on).toHaveAttribute("aria-selected", "true");
        await expect(on).toHaveAttribute("tabindex", "0");
        await expect(off).toHaveAttribute("aria-selected", "false");
        await expect(off).toHaveAttribute("tabindex", "-1");
        await expect(page.locator(`#panel-${panel}`)).toHaveClass(/tab-panel--active/);
        await expect(page.locator(`#panel-${panel === "file" ? "paste" : "file"}`)).not.toHaveClass(/tab-panel--active/);
    };
    await file.focus();
    await page.keyboard.press("ArrowRight");
    await expectOn(paste, file, "paste");
    await page.keyboard.press("ArrowRight");        // wraps to the first tab
    await expectOn(file, paste, "file");
    await page.keyboard.press("ArrowLeft");         // wraps to the last tab
    await expectOn(paste, file, "paste");
    await page.keyboard.press("Home");
    await expectOn(file, paste, "file");
    await page.keyboard.press("End");
    await expectOn(paste, file, "paste");
    await page.keyboard.press("ArrowUp");
    await expectOn(file, paste, "file");
    await page.keyboard.press("ArrowDown");
    await expectOn(paste, file, "paste");
    // A letter is not a tab key: nothing moves.
    await page.keyboard.press("a");
    await expectOn(paste, file, "paste");
});

test("insights: the Remove button deletes one entry after a confirmation", async ({ page }) => {
    await page.goto(`${base}/popup/popup.html`);
    await page.evaluate(async () => {
        const agents = { text: 0.9, url: 0.1, metadata: 0.2 };
        await window.PhishLensHistory.saveScan({ source: "gmail", subject: "Invoice overdue", verdict: "phishing", score: 0.9, agents, lang: "en" });
        await window.PhishLensHistory.saveScan({ source: "gmail", subject: "Lunch on Friday", verdict: "safe", score: 0.1, agents, lang: "en" });
    });
    await page.click("#insights-btn");
    const rows = page.locator("#history-list .history-item");
    await expect(rows).toHaveCount(2);
    const invoice = rows.filter({ hasText: "Invoice overdue" });
    const remove = invoice.locator(".review-btn--remove");
    await expect(remove).toHaveText("Remove");
    await expect(remove).toHaveAttribute("aria-label", "Remove this entry from the history");

    // Refusing the confirmation keeps the entry.
    const asked = [];
    page.once("dialog", (dialog) => { asked.push(dialog.message()); dialog.dismiss(); });
    await remove.click();
    await expect(rows).toHaveCount(2);

    page.once("dialog", (dialog) => { asked.push(dialog.message()); dialog.accept(); });
    await remove.click();
    await expect(rows).toHaveCount(1);
    await expect(rows.first()).toContainText("Lunch on Friday");
    await expect(page.locator("#history-list")).not.toContainText("Invoice overdue");
    expect(asked).toEqual(["Remove this entry from history?", "Remove this entry from history?"]);

    const left = await page.evaluate(async () => (await window.PhishLensHistory.getHistory()).map((e) => e.subject));
    expect(left).toEqual(["Lunch on Friday"]);
    const removals = await page.evaluate(() => window.__sent.filter((m) => m.type === "phishlens.history.remove").length);
    expect(removals).toBe(1);
});
