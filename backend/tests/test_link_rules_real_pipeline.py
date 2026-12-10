"""
The three link rules on real mail, through /analyse, with the real link agent.

HIGH_ABUSE_TLD_RULE, BRAND_IN_LINK_RULE and DECEPTIVE_LINK_TEXT_RULE were
first tested with the link score fixed at 0.95. On real HTML mail that
score never happens: structured_agents.url_agent only runs the trained
model on links written out in the text, and a link behind a button gets
the rule score (0.35 at most for an ordinary https link). The rules
never fired there.

So nothing here replaces url_agent. Each email is a real .eml built with
the standard library, or the text and the link targets a mail page
sends. `forest` stands in for the trained model FILE, which the tests do
not have: url_agent, the feature extractor and the split between
written and hidden links all run as on a server.
"""

from __future__ import annotations

import base64
from email.message import EmailMessage

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")  # TestClient transport

from fastapi.testclient import TestClient  # noqa: E402

from tests.conftest import import_extension_backend  # noqa: E402

eb = import_extension_backend()
import sender_trust as st  # noqa: E402
import settings  # noqa: E402
import structured_agents as sa  # noqa: E402
import text_model as tm  # noqa: E402
from feature_extraction import FeatureExtractor  # noqa: E402

CALM = "Your parcel could not be delivered today, choose a new delivery date."
CONFIDENT = 0.97


class _SureForest:
    """A trained link model that is sure of every link it is shown."""

    def get_prediction_with_confidence(self, _features):
        return {"phishing_probability": CONFIDENT}


@pytest.fixture
def on(monkeypatch):
    def switch(name: str):
        assert name in eb.DETECTION_CANDIDATES
        monkeypatch.setattr(settings, name, True)

    return switch


@pytest.fixture
def wording(monkeypatch):
    """Fix the score of the TEXT model only (it is not installed in CI)."""

    def fix(score: float):
        monkeypatch.setattr(tm, "text_agent", lambda _body: score)
        eb._RESULT_CACHE.clear()

    return fix


@pytest.fixture
def forest(monkeypatch):
    def install():
        monkeypatch.setattr(sa, "_URL_AGENT", _SureForest())
        monkeypatch.setattr(sa, "_FEATURE_EXTRACT", FeatureExtractor())

    return install


@pytest.fixture
def client(monkeypatch, wording):
    monkeypatch.setenv("REPUTATION_ENABLE_DBL", "0")
    monkeypatch.setattr(eb, "_REPUTATION_AVAILABLE", False)
    monkeypatch.setattr(sa, "_URL_AGENT", None)
    monkeypatch.setattr(sa, "_METADATA_AGENT", None)
    wording(0.01)
    yield TestClient(eb.app)
    eb._RESULT_CACHE.clear()


def signed(domain: str) -> str:
    return (
        f"dkim=pass header.i=@{domain}; spf=pass smtp.mailfrom={domain}; "
        f"dmarc=pass header.from={domain}"
    )


def spf_aligned(domain: str) -> str:
    """DMARC passed through SPF, with a signature of the mailer's own domain."""
    return (
        f"dkim=pass header.i=@mailer.example; spf=pass smtp.mailfrom={domain}; "
        f"dmarc=pass header.from={domain}"
    )


def html_mail(
    html: str, *, sender: str = "Delivery <info@unknownco.example>", auth: str | None = None
) -> dict:
    msg = EmailMessage()
    msg["From"] = sender
    msg["Subject"] = "Your parcel"
    if auth:
        msg["Authentication-Results"] = f"mx.google.com; {auth}"
    msg.set_content(f"<html><body><p>{CALM}</p>{html}</body></html>", subtype="html")
    return {"raw_email_b64": base64.b64encode(msg.as_bytes()).decode()}


def button(href: str, text: str = "Choose a date") -> str:
    return f'<p><a href="{href}">{text}</a></p>'


def scan(client, **request) -> dict:
    eb._RESULT_CACHE.clear()
    r = client.post("/analyse", json=request)
    assert r.status_code == 200, r.text
    return r.json()


def link_score(res: dict) -> float:
    return res["agents"]["url"]["phishing_probability"]


IN_INBOX = {"client_context": {"origin": "gmail", "gmail_in_inbox": True}}


# The link agent itself, as the rules meet it
def test_a_link_behind_a_button_never_gets_the_score_of_the_trained_model(client, forest):
    forest()
    written = scan(client, **html_mail("<p>Open https://parcel-desk.site/open now.</p>"))
    assert link_score(written) == CONFIDENT and written["agents"]["url"]["source"] == "model"
    hidden = scan(client, **html_mail(button("https://parcel-desk.site/open")))
    assert link_score(hidden) < 0.40 and hidden["agents"]["url"]["source"] == "rules"
    assert hidden["link_alignment"]["links"] == 1


# HIGH_ABUSE_TLD_RULE
# The phishing the November benchmark missed: calm wording (0.01), a link
# WRITTEN in the text that the trained model is sure about, on .site.
NOVEMBER = {
    "raw_text": CALM + " https://parcel-desk.site/open",
    "sender_email": "info@unknownco.example",
}


def test_abuse_tld_off_the_november_miss_is_still_missed(client, forest):
    forest()
    res = scan(client, **NOVEMBER)
    assert res["trust_path"] == "default" and link_score(res) == CONFIDENT
    assert res["verdict"] == "safe" and res["forced_by"] == []


def test_abuse_tld_on_the_november_miss_is_caught(client, forest, on):
    forest()
    on("HIGH_ABUSE_TLD_RULE")
    res = scan(client, **NOVEMBER)
    assert res["verdict"] == "phishing" and res["forced_by"] == ["high_abuse_tld"]
    # The same email as a .eml, the link written in the HTML text.
    res = scan(client, **html_mail("<p>Open https://parcel-desk.site/open now.</p>"))
    assert res["verdict"] == "phishing" and res["forced_by"] == ["high_abuse_tld"]


def test_abuse_tld_on_a_hidden_link_needs_another_sign_than_the_link_score(client, forest, on):
    """The link of the November miss behind a button: the trained model
    does not see it, so the rule reads the address and the wording."""
    forest()
    on("HIGH_ABUSE_TLD_RULE")
    bare = html_mail(button("https://parcel-desk.site/open"))
    res = scan(client, **bare)
    assert link_score(res) < 0.85
    # Known limit: calm wording, a hidden link and nothing in its address.
    assert res["verdict"] == "safe" and res["forced_by"] == []
    for href in (
        "https://parcel-desk.site/login",  # the word of a sign-in page
        "https://secure-parcel.site/a",
        "https://paypal-parcel.site/a",  # a brand the domain does not own
        "http://parcel-desk.site/open",  # plain http, a concrete rule sign
    ):
        res = scan(client, **html_mail(button(href)))
        assert link_score(res) < 0.85, href
        assert res["verdict"] == "phishing" and res["forced_by"] == ["high_abuse_tld"], href


def test_abuse_tld_on_a_hidden_link_with_phishing_wording_is_caught(client, on, wording):
    on("HIGH_ABUSE_TLD_RULE")
    bare = html_mail(button("https://parcel-desk.site/open"))
    wording(0.55)
    res = scan(client, **bare)
    assert res["fused_score"] < 0.5  # the scores alone would not decide
    assert res["verdict"] == "phishing" and res["forced_by"] == ["high_abuse_tld"]
    wording(0.49)
    assert scan(client, **bare)["verdict"] == "safe"


def test_abuse_tld_on_needs_the_tld_and_no_link_to_the_sender(client, on, wording):
    on("HIGH_ABUSE_TLD_RULE")
    wording(0.55)
    elsewhere = html_mail(button("https://parcel-desk.example/login"))
    assert scan(client, **elsewhere)["verdict"] == "safe"
    own = html_mail(
        button("https://parcel-desk.site/login") + button("https://unknownco.example/help", "Help")
    )
    res = scan(client, **own)
    assert res["link_alignment"]["aligned"] == 1 and res["verdict"] == "safe"


def test_abuse_tld_on_only_for_a_sender_nothing_proves(client, on, wording):
    on("HIGH_ABUSE_TLD_RULE")
    wording(0.45)
    lure = button("https://parcel-desk.site/login")
    res = scan(client, **html_mail(lure, auth=signed("unknownco.example")))
    assert res["trust_path"] == "crypto_verified" and res["forced_by"] == []
    res = scan(client, **html_mail(lure, auth=spf_aligned("unknownco.example")))
    assert res["trust_path"] == "dmarc_verified" and res["forced_by"] == []
    page = {
        "raw_text": CALM,
        "sender_email": "info@unknownco.example",
        "client_context": {**IN_INBOX["client_context"], "link_urls": ["https://a.site/login"]},
    }
    res = scan(client, **page)
    assert res["trust_path"] == "gmail_inbox_soft" and res["forced_by"] == []
    del page["client_context"]["gmail_in_inbox"]
    res = scan(client, **page)
    assert res["trust_path"] == "default" and res["forced_by"] == ["high_abuse_tld"]


def test_abuse_tld_on_a_signed_shop_on_dot_shop_that_links_to_itself_is_safe(client, on, wording):
    on("HIGH_ABUSE_TLD_RULE")
    wording(0.55)
    html = (
        button("https://my-little.shop/account/orders/1042", "See your order")
        + button("https://my-little.shop/login", "Sign in")
        + button("https://my-little.shop/unsubscribe", "Unsubscribe")
    )
    res = scan(
        client,
        **html_mail(
            html, sender="My Little Shop <hello@my-little.shop>", auth=signed("my-little.shop")
        ),
    )
    assert res["trust_path"] == "crypto_verified" and res["link_alignment"]["aligned"] == 3
    assert res["verdict"] == "safe" and res["forced_by"] == []


def test_abuse_tld_on_an_unsigned_newsletter_on_dot_online_that_links_to_itself_is_safe(
    client, forest, on, wording
):
    on("HIGH_ABUSE_TLD_RULE")
    html = (
        "<p>Read it on https://weekly-garden.online/issues/212 or in your account.</p>"
        + button("https://weekly-garden.online/account/login", "Your account")
        + button("https://weekly-garden.online/unsubscribe?u=77", "Unsubscribe")
    )
    mail = html_mail(html, sender="Weekly Garden <news@weekly-garden.online>")
    # Every sign the rule can add to the domain is there in turn: the
    # word of a sign-in page in a link, pressing wording, then a
    # confident link score. The links go to the sender, so none counts.
    wording(0.55)
    res = scan(client, **mail)
    assert res["trust_path"] == "default"
    assert res["link_alignment"]["aligned"] == 3 and res["link_alignment"]["other"] == 0
    assert res["verdict"] == "safe" and res["forced_by"] == []
    forest()
    wording(0.20)
    res = scan(client, **mail)
    assert link_score(res) == CONFIDENT
    assert res["verdict"] == "safe" and res["forced_by"] == []


# BRAND_IN_LINK_RULE
BRAND_LURE = button("https://paypal-secure.example/signin", "Review your account")


def test_brand_in_link_off_is_not_looked_for(client):
    res = scan(client, **html_mail(BRAND_LURE))
    assert res["verdict"] == "safe" and "brand_in_link" not in res


@pytest.mark.parametrize(
    "html",
    [BRAND_LURE, "<p>Review it at https://paypal-secure.example/signin today.</p>"],
    ids=["hidden", "written"],
)
def test_brand_in_link_on_decides_whatever_the_link_score(client, on, html):
    on("BRAND_IN_LINK_RULE")
    res = scan(client, **html_mail(html))
    assert res["trust_path"] == "default" and link_score(res) < 0.85
    assert res["brand_in_link"] == "paypal"
    assert res["verdict"] == "phishing" and res["forced_by"] == ["brand_in_link"]


def test_brand_in_link_on_decides_in_gmails_inbox(client, on):
    on("BRAND_IN_LINK_RULE")
    page = {
        "raw_text": CALM,
        "sender_email": "info@unknownco.example",
        "client_context": {
            **IN_INBOX["client_context"],
            "hidden_link_urls": ["https://micr0soft-login.example/a"],
        },
    }
    res = scan(client, **page)
    assert res["trust_path"] == "gmail_inbox_soft" and res["brand_in_link"] == "microsoft"
    assert res["verdict"] == "phishing" and res["forced_by"] == ["brand_in_link"]


@pytest.mark.parametrize(
    "auth,path", [(signed, "crypto_verified"), (spf_aligned, "dmarc_verified")]
)
def test_brand_in_link_on_a_proven_sender_only_for_links_that_go_elsewhere(client, on, auth, path):
    on("BRAND_IN_LINK_RULE")
    # A signed sender that sends its readers to a look-alike of a brand.
    res = scan(client, **html_mail(BRAND_LURE, auth=auth("unknownco.example")))
    assert res["trust_path"] == path
    assert res["verdict"] == "phishing" and res["forced_by"] == ["brand_in_link"]
    # A signed sender whose OWN domain holds the name (a reseller, a
    # partner) and who links to itself: shown, not decided here. Whether
    # that domain is an impostor is IMPERSONATION_DOMAIN_RULE's question.
    own = html_mail(
        button("https://paypal-partner.example/offers", "See the offers"),
        sender="Offers <news@paypal-partner.example>",
        auth=auth("paypal-partner.example"),
    )
    res = scan(client, **own)
    assert res["trust_path"] == path and res["brand_in_link"] == "paypal"
    assert res["verdict"] == "safe" and res["forced_by"] == []


def test_brand_in_link_on_never_for_a_trusted_sender(client, on):
    on("BRAND_IN_LINK_RULE")
    trusted = sorted(st.TRUSTED_DOMAINS)[0]
    res = scan(
        client, **html_mail(BRAND_LURE, sender=f"News <news@{trusted}>", auth=signed(trusted))
    )
    assert res["trust_path"] == "trusted_sender" and res["brand_in_link"] == "paypal"
    assert res["verdict"] == "safe" and res["forced_by"] == []


def test_brand_in_link_on_real_links_are_left_alone(client, on):
    on("BRAND_IN_LINK_RULE")
    html = (
        button("https://www.paypal.com/signin", "PayPal")
        + button("https://u123.ct.sendgrid.net/ls/click?upn=paypal", "Offer")
        + button("https://apple-orchard.example/visit", "Visit the orchard")
        + button("https://example.org/paypal-guide", "Guide")
    )
    res = scan(client, **html_mail(html))
    assert res["brand_in_link"] is None and res["verdict"] == "safe"


# DECEPTIVE_LINK_TEXT_RULE
SHOWS_PAYPAL = button("https://evil.example/x", "https://www.paypal.com/signin")


def test_deceptive_text_off_is_not_looked_for(client):
    res = scan(client, **html_mail(SHOWS_PAYPAL))
    assert res["verdict"] == "safe" and "deceptive_link_text" not in res


@pytest.mark.parametrize(
    "text", ["https://www.paypal.com/signin", "www.paypal.com", "Sign in at paypal.com"]
)
def test_deceptive_text_on_decides_whatever_the_link_score(client, on, text):
    on("DECEPTIVE_LINK_TEXT_RULE")
    res = scan(client, **html_mail(button("https://evil.example/x", text)))
    assert res["trust_path"] == "default" and link_score(res) < 0.85
    assert res["deceptive_link_text"] is True
    assert res["verdict"] == "phishing" and res["forced_by"] == ["deceptive_link_text"]


def test_deceptive_text_on_decides_in_gmails_inbox_from_what_the_page_sends(client, on):
    on("DECEPTIVE_LINK_TEXT_RULE")
    page = {
        "raw_text": CALM,
        "sender_email": "info@unknownco.example",
        "client_context": {
            **IN_INBOX["client_context"],
            "link_urls": ["https://evil.example/x"],
            "link_texts": [{"text": "www.paypal.com", "url": "https://evil.example/x"}],
        },
    }
    res = scan(client, **page)
    assert res["trust_path"] == "gmail_inbox_soft" and res["deceptive_link_text"] is True
    assert res["verdict"] == "phishing" and res["forced_by"] == ["deceptive_link_text"]
    page["client_context"]["link_texts"] = [{"text": "Open", "url": "https://evil.example/x"}]
    res = scan(client, **page)
    assert res["deceptive_link_text"] is False and res["verdict"] == "safe"


@pytest.mark.parametrize(
    "auth,path", [(signed, "crypto_verified"), (spf_aligned, "dmarc_verified")]
)
def test_deceptive_text_on_a_proven_sender_only_for_links_that_go_elsewhere(client, on, auth, path):
    on("DECEPTIVE_LINK_TEXT_RULE")
    res = scan(client, **html_mail(SHOWS_PAYPAL, auth=auth("unknownco.example")))
    assert res["trust_path"] == path
    assert res["verdict"] == "phishing" and res["forced_by"] == ["deceptive_link_text"]
    # A signed shop that shows its own address over a click tracker
    # nobody listed, and one whose link opens its own site: flagged in
    # the answer, never decided.
    for html in (
        button("https://clicks.unlisted-tracker.example/c/1", "www.unknownco.example"),
        button("https://unknownco.example/paypal-checkout", "paypal.com"),
    ):
        res = scan(client, **html_mail(html, auth=auth("unknownco.example")))
        assert res["trust_path"] == path and res["deceptive_link_text"] is True, html
        assert res["verdict"] == "safe" and res["forced_by"] == [], html


def test_deceptive_text_on_never_for_a_trusted_sender(client, on):
    on("DECEPTIVE_LINK_TEXT_RULE")
    trusted = sorted(st.TRUSTED_DOMAINS)[0]
    res = scan(
        client, **html_mail(SHOWS_PAYPAL, sender=f"News <news@{trusted}>", auth=signed(trusted))
    )
    assert res["trust_path"] == "trusted_sender" and res["deceptive_link_text"] is True
    assert res["verdict"] == "safe" and res["forced_by"] == []


def test_deceptive_text_on_honest_links_are_left_alone(client, on):
    on("DECEPTIVE_LINK_TEXT_RULE")
    html = (
        button("https://www.paypal.com/signin", "https://www.paypal.com/signin")
        + button("https://support.paypal.com/help", "paypal.com")
        + button("https://u123.ct.sendgrid.net/ls/click?upn=x", "www.unknownco.example")
        + button("https://evil.example/x", "Click here")
    )
    res = scan(client, **html_mail(html))
    assert res["deceptive_link_text"] is False and res["verdict"] == "safe"


def test_the_three_rules_off_change_nothing_on_these_emails(client, forest):
    forest()
    for request in (
        NOVEMBER,
        html_mail(button("https://paypal-parcel.site/login")),
        html_mail(BRAND_LURE, auth=signed("unknownco.example")),
        html_mail(SHOWS_PAYPAL),
    ):
        res = scan(client, **request)
        assert res["verdict"] == "safe" and res["forced_by"] == []
        assert not {"brand_in_link", "deceptive_link_text"} & set(res)
