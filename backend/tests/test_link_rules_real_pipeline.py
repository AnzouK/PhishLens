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


def test_abuse_tld_on_a_hidden_link_needs_another_sign_than_the_link_score(
    client, forest, on, wording
):
    """The link of the November miss behind a button: the trained model
    does not see it, so the rule reads the address and the wording."""
    forest()
    on("HIGH_ABUSE_TLD_RULE")
    bare = html_mail(button("https://parcel-desk.site/open"))
    res = scan(client, **bare)
    assert link_score(res) < 0.85
    # Known limit: calm wording, a hidden link and nothing in its address.
    assert res["verdict"] == "safe" and res["forced_by"] == []
    # What real links do not show decides with the domain.
    for href in (
        "https://paypal-parcel.site/a",  # a brand the domain does not own
        "https://parcel-desk.com@parcel-desk.site/a",  # "name@" before the host
        "https://xn--prcel-desk-x9a.site/a",  # punycode
    ):
        res = scan(client, **html_mail(button(href)))
        assert res["verdict"] == "phishing" and res["forced_by"] == ["high_abuse_tld"], href
    # A word of a sign-in page, or plain http, does not: shared shop
    # links show both. The word counts with wording a little pressing.
    for href in (
        "https://parcel-desk.site/login",
        "https://secure-parcel.site/a",
        "http://parcel-desk.site/open",
    ):
        wording(0.01)
        res = scan(client, **html_mail(button(href)))
        assert link_score(res) < 0.85, href
        assert res["verdict"] == "safe" and res["forced_by"] == [], href
    for href in ("https://parcel-desk.site/login", "https://secure-parcel.site/a"):
        wording(settings.ABUSE_TLD_TEXT_MIN)
        res = scan(client, **html_mail(button(href)))
        assert res["fused_score"] < 0.5 and link_score(res) < 0.85, href
        assert res["verdict"] == "phishing" and res["forced_by"] == ["high_abuse_tld"], href
    wording(0.45)
    res = scan(client, **html_mail(button("http://parcel-desk.site/open")))
    assert res["verdict"] == "safe" and res["forced_by"] == []


WEBMAIL_FRIEND = "Camille <camille@gmail.com>"


@pytest.mark.parametrize("link", ["https://ma-boutique.shop/compte", "http://site.pro/a"])
def test_abuse_tld_on_a_shared_shop_link_with_calm_wording_is_safe(client, on, link):
    """A person on a webmail who shares a shop's address. Nothing proves
    the sender here (text pasted, or a mail page that shows no
    signature), so the rule runs; neither plain http nor "compte" is
    enough with calm wording. No trained link model in this test, as on
    a server that only has the rules."""
    on("HIGH_ABUSE_TLD_RULE")
    for request in (
        {
            "raw_text": f"Regarde ce que j'ai trouve pour ton anniversaire {link}",
            "sender_email": "camille@gmail.com",
        },
        html_mail(button(link, "Regarde"), sender=WEBMAIL_FRIEND),
        html_mail(f"<p>Regarde {link}</p>", sender=WEBMAIL_FRIEND),
    ):
        res = scan(client, **request)
        assert res["trust_path"] == "default" and res["link_alignment"]["aligned"] == 0
        assert res["verdict"] == "safe" and res["forced_by"] == []


def test_abuse_tld_on_a_shared_link_the_trained_model_is_sure_of_is_still_forced(
    client, forest, on
):
    """The known cost, stated: a link WRITTEN in the text that the first
    trained model is sure of is the shape of the November miss, whoever
    sends it. That model is sure of most written links with a path
    (docs/evaluation.md), so the rule cannot tell the two apart; the
    benchmark on real mail counts what that costs, and the same link
    behind a button is left alone."""
    forest()
    on("HIGH_ABUSE_TLD_RULE")
    link = "https://ma-boutique.shop/compte"
    res = scan(client, **html_mail(f"<p>Regarde {link}</p>", sender=WEBMAIL_FRIEND))
    assert link_score(res) == CONFIDENT
    assert res["verdict"] == "phishing" and res["forced_by"] == ["high_abuse_tld"]
    res = scan(client, **html_mail(button(link, "Regarde"), sender=WEBMAIL_FRIEND))
    assert link_score(res) < 0.85
    assert res["verdict"] == "safe" and res["forced_by"] == []


def test_abuse_tld_on_the_score_of_another_link_is_not_lent_to_the_cheap_one(client, forest, on):
    """A written link the model is sure of, on an ordinary domain, and a
    plain link on .shop behind a button: the email's link score is high,
    the .shop link's own is not."""
    forest()
    on("HIGH_ABUSE_TLD_RULE")
    html = "<p>Notes: https://forum.example/t/1042/notes</p>" + button(
        "https://my-little.shop/products/blue-mug", "The mug"
    )
    res = scan(client, **html_mail(html))
    assert link_score(res) == CONFIDENT
    assert res["verdict"] == "safe" and res["forced_by"] == []


def test_abuse_tld_on_a_hidden_link_with_phishing_wording_is_caught(client, on, wording):
    on("HIGH_ABUSE_TLD_RULE")
    bare = html_mail(button("https://parcel-desk.site/open"))
    wording(0.55)
    res = scan(client, **bare)
    assert res["fused_score"] < 0.5  # the scores alone would not decide
    assert res["verdict"] == "phishing" and res["forced_by"] == ["high_abuse_tld"]
    wording(0.49)
    assert scan(client, **bare)["verdict"] == "safe"


def test_abuse_tld_on_needs_the_tld(client, on, wording):
    on("HIGH_ABUSE_TLD_RULE")
    wording(0.55)
    elsewhere = html_mail(button("https://parcel-desk.example/login"))
    assert scan(client, **elsewhere)["verdict"] == "safe"


@pytest.mark.parametrize(
    "sender,decoy",
    [
        # The From: is on the lure's own domain.
        ("Delivery <info@parcel-desk.site>", ""),
        # The From: borrows a real shop's domain, with one link to it.
        ("Delivery <info@unknownco.example>", "https://unknownco.example/help"),
    ],
    ids=["from on the cheap domain", "a link to the borrowed domain"],
)
def test_abuse_tld_on_a_link_to_an_unproven_from_does_not_switch_the_rule_off(
    client, on, wording, sender, decoy
):
    """Nothing proves the From: on this path: whoever writes the mail
    chooses it, and can add a link to it."""
    on("HIGH_ABUSE_TLD_RULE")
    wording(0.55)
    html = button("https://parcel-desk.site/login") + (button(decoy, "Help") if decoy else "")
    res = scan(client, **html_mail(html, sender=sender))
    assert res["trust_path"] == "default" and res["link_alignment"]["aligned"] == 1
    assert res["verdict"] == "phishing" and res["forced_by"] == ["high_abuse_tld"]


def test_abuse_tld_on_the_november_miss_from_its_own_cheap_domain_is_caught(client, forest, on):
    forest()
    on("HIGH_ABUSE_TLD_RULE")
    request = {**NOVEMBER, "sender_email": "info@parcel-desk.site"}
    res = scan(client, **request)
    assert res["trust_path"] == "default" and res["link_alignment"]["aligned"] == 1
    assert res["verdict"] == "phishing" and res["forced_by"] == ["high_abuse_tld"]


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


def test_abuse_tld_on_an_unsigned_newsletter_on_dot_online_that_links_to_itself(
    client, forest, on, wording
):
    """Nothing proves this sender, so its links to itself excuse nothing
    (the test above). It is safe as long as no second sign is there:
    calm wording, links behind buttons, and "account/login" in one of
    them is not enough with calm wording."""
    on("HIGH_ABUSE_TLD_RULE")
    html = (
        button("https://weekly-garden.online/issues/212", "Read the issue")
        + button("https://weekly-garden.online/account/login", "Your account")
        + button("https://weekly-garden.online/unsubscribe?u=77", "Unsubscribe")
    )
    mail = html_mail(html, sender="Weekly Garden <news@weekly-garden.online>")
    forest()
    for calm in (0.01, 0.20, 0.29):
        wording(calm)
        res = scan(client, **mail)
        assert res["trust_path"] == "default"
        assert res["link_alignment"]["aligned"] == 3 and res["link_alignment"]["other"] == 0
        assert res["verdict"] == "safe" and res["forced_by"] == [], calm
    # What it costs, stated: with wording a little pressing the word
    # counts, and a link WRITTEN in the text gets the trained model's
    # score like any other. A newsletter that signs its mail is on a
    # signed path, where this rule does not run.
    wording(settings.ABUSE_TLD_TEXT_MIN)
    assert scan(client, **mail)["forced_by"] == ["high_abuse_tld"]
    wording(0.01)
    written = html_mail(
        "<p>Read it on https://weekly-garden.online/issues/212</p>",
        sender="Weekly Garden <news@weekly-garden.online>",
    )
    res = scan(client, **written)
    assert link_score(res) == CONFIDENT and res["forced_by"] == ["high_abuse_tld"]
    signed_mail = html_mail(
        "<p>Read it on https://weekly-garden.online/issues/212</p>",
        sender="Weekly Garden <news@weekly-garden.online>",
        auth=signed("weekly-garden.online"),
    )
    wording(0.45)
    res = scan(client, **signed_mail)
    assert res["trust_path"] == "crypto_verified"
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


SIGNED_PATHS = [(signed, "crypto_verified"), (spf_aligned, "dmarc_verified")]


@pytest.mark.parametrize("auth,path", SIGNED_PATHS)
def test_brand_in_link_on_a_proven_sender_only_for_links_that_go_elsewhere(client, on, auth, path):
    on("BRAND_IN_LINK_RULE")
    # A signed sender that sends its readers to a look-alike of a brand,
    # on a page called "signin".
    res = scan(client, **html_mail(BRAND_LURE, auth=auth("unknownco.example")))
    assert res["trust_path"] == path
    assert res["verdict"] == "phishing" and res["forced_by"] == ["brand_in_link"]
    # A signed sender whose OWN domain holds the name (a reseller, a
    # partner) and who links to itself: shown, not decided here. Whether
    # that domain is an impostor is IMPERSONATION_DOMAIN_RULE's question.
    own = html_mail(
        button("https://paypal-partner.example/signin", "See the offers"),
        sender="Offers <news@paypal-partner.example>",
        auth=auth("paypal-partner.example"),
    )
    res = scan(client, **own)
    assert res["trust_path"] == path and res["brand_in_link"] == "paypal"
    assert res["verdict"] == "safe" and res["forced_by"] == []


THIRD_PARTIES = [
    "https://apple-service.example/repairs/book",
    "https://paypay.example/campaign",
    "https://www.amazon-support.example/",
]


@pytest.mark.parametrize("auth,path", SIGNED_PATHS)
@pytest.mark.parametrize("link", THIRD_PARTIES)
def test_brand_in_link_on_a_signed_newsletter_that_cites_a_third_party_is_safe(
    client, on, wording, auth, path, link
):
    """A repair shop called apple-service, a payment company one letter
    from PayPal: a signed newsletter links to them. The name alone no
    longer decides for a proven sender."""
    on("BRAND_IN_LINK_RULE")
    mail = html_mail(button(link, "Our partner"), auth=auth("unknownco.example"))
    res = scan(client, **mail)
    assert res["trust_path"] == path and res["brand_in_link"]
    assert res["verdict"] == "safe" and res["forced_by"] == []
    wording(0.49)
    assert scan(client, **mail)["forced_by"] == []
    # With wording that looks like phishing it decides.
    wording(0.5)
    res = scan(client, **mail)
    assert res["fused_score"] < res_threshold(path)
    assert res["verdict"] == "phishing" and "brand_in_link" in res["forced_by"]


def res_threshold(path: str) -> float:
    return {p.name: p.threshold for p in (settings.PATH_CRYPTO, settings.PATH_DMARC)}[path]


@pytest.mark.parametrize("auth,path", SIGNED_PATHS)
@pytest.mark.parametrize(
    "link",
    [
        "https://apple-service.example/account/verify",  # a word of a sign-in page
        "https://paypay.example/login",
        "https://apple-service.top/repairs",  # a cheap top-level domain
    ],
)
def test_brand_in_link_on_a_signed_sender_with_a_sign_in_the_address_decides(
    client, on, auth, path, link
):
    on("BRAND_IN_LINK_RULE")
    res = scan(client, **html_mail(button(link, "Open"), auth=auth("unknownco.example")))
    assert res["trust_path"] == path
    assert res["verdict"] == "phishing" and res["forced_by"] == ["brand_in_link"]


@pytest.mark.parametrize("auth,path", SIGNED_PATHS)
def test_brand_in_link_on_a_signed_sender_with_a_deceptive_text_decides(client, on, auth, path):
    on("BRAND_IN_LINK_RULE")
    on("DECEPTIVE_LINK_TEXT_RULE")
    # The link text is Apple's address, the target a look-alike.
    html = button("https://apple-service.example/repairs", "www.apple.com")
    res = scan(client, **html_mail(html, auth=auth("unknownco.example")))
    assert res["trust_path"] == path
    assert res["forced_by"] == ["brand_in_link", "deceptive_link_text"]


@pytest.mark.parametrize("auth,path", SIGNED_PATHS)
def test_brand_in_link_on_a_signed_sender_a_brand_named_in_a_sentence_is_not_a_second_sign(
    client, on, auth, path
):
    """An article about PayPal's fees and a partner called apple-service
    in the same signed newsletter: neither decides, nor do both."""
    on("BRAND_IN_LINK_RULE")
    on("DECEPTIVE_LINK_TEXT_RULE")
    html = button("https://blog.example/post", "Why paypal.com changed its fees") + button(
        "https://apple-service.example/repairs/book", "Our partner"
    )
    res = scan(client, **html_mail(html, auth=auth("unknownco.example")))
    assert res["trust_path"] == path
    assert res["brand_in_link"] == "apple" and res["deceptive_link_text"] is True
    assert res["verdict"] == "safe" and res["forced_by"] == []


@pytest.mark.parametrize("link", THIRD_PARTIES[:2])
def test_brand_in_link_on_an_unproven_sender_the_name_still_decides_alone(client, on, link):
    """For a sender nothing proves the rule is as before: the name in
    the link's domain decides with calm wording."""
    on("BRAND_IN_LINK_RULE")
    res = scan(client, **html_mail(button(link, "Our partner")))
    assert res["trust_path"] == "default"
    assert res["verdict"] == "phishing" and res["forced_by"] == ["brand_in_link"]
    page = {
        "raw_text": CALM,
        "sender_email": "info@unknownco.example",
        "client_context": {**IN_INBOX["client_context"], "hidden_link_urls": [link]},
    }
    res = scan(client, **page)
    assert res["trust_path"] == "gmail_inbox_soft"
    assert res["verdict"] == "phishing" and res["forced_by"] == ["brand_in_link"]


def test_brand_in_link_on_an_ordinary_word_needs_a_bait_word_on_every_path(client, on):
    on("BRAND_IN_LINK_RULE")
    html = (
        button("https://apple-orchard.example/visit", "Visit the orchard")
        + button("https://steam-cleaning.example/quote", "Get a quote")
        + button("https://market-outlook.example/2027", "Outlook 2027")
    )
    for auth in (None, signed("unknownco.example")):
        res = scan(client, **html_mail(html, auth=auth))
        assert res["brand_in_link"] is None and res["verdict"] == "safe"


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


@pytest.mark.parametrize("auth,path", SIGNED_PATHS)
def test_deceptive_text_on_a_proven_sender_that_shows_its_own_address_is_safe(
    client, on, auth, path
):
    on("DECEPTIVE_LINK_TEXT_RULE")
    res = scan(client, **html_mail(SHOWS_PAYPAL, auth=auth("unknownco.example")))
    assert res["trust_path"] == path
    assert res["verdict"] == "phishing" and res["forced_by"] == ["deceptive_link_text"]
    # A signed shop that shows its own address over a click tracker
    # nobody listed: flagged in the answer, never decided.
    html = button("https://clicks.unlisted-tracker.example/c/1", "www.unknownco.example")
    res = scan(client, **html_mail(html, auth=auth("unknownco.example")))
    assert res["trust_path"] == path and res["deceptive_link_text"] is True
    assert res["verdict"] == "safe" and res["forced_by"] == []


@pytest.mark.parametrize("auth,path", SIGNED_PATHS)
@pytest.mark.parametrize(
    "html",
    [
        button("https://attacker.example/login", "https://www.paypal.com/signin"),
        button("https://attacker.example/x", "www.paypal.com"),
        button("https://attacker.example/paypal-checkout", "paypal.com"),
    ],
)
def test_deceptive_text_on_a_signed_sender_that_shows_a_brand_over_its_own_page_is_caught(
    client, on, auth, path, html
):
    """Signed by attacker.example, proven to be attacker.example, and
    showing PayPal's address over its own page: the signature proves
    who lies, not that the link is honest."""
    on("DECEPTIVE_LINK_TEXT_RULE")
    mail = html_mail(
        html, sender="Service <service@attacker.example>", auth=auth("attacker.example")
    )
    res = scan(client, **mail)
    assert res["trust_path"] == path and res["link_alignment"]["aligned"] == 1
    assert res["verdict"] == "phishing" and res["forced_by"] == ["deceptive_link_text"]


UNLISTED_TRACKER = button("https://clicks.unlisted-tracker.example/c/1", "www.unknownco.example")


@pytest.mark.parametrize("inbox", [False, True], ids=["default", "gmail_inbox_soft"])
def test_deceptive_text_on_an_unsigned_shop_that_shows_its_own_address_is_safe(
    client, on, wording, inbox
):
    """www.shop.example over a click tracker nobody listed, from a shop
    whose mail nothing proves: its own address is not someone else's."""
    on("DECEPTIVE_LINK_TEXT_RULE")
    target = "https://clicks.unlisted-tracker.example/c/1"
    if inbox:
        request = {
            "raw_text": CALM,
            "sender_email": "info@unknownco.example",
            "client_context": {
                **IN_INBOX["client_context"],
                "link_urls": [target],
                "link_texts": [{"text": "www.unknownco.example", "url": target}],
            },
        }
    else:
        request = html_mail(UNLISTED_TRACKER)
    res = scan(client, **request)
    assert res["trust_path"] == ("gmail_inbox_soft" if inbox else "default")
    assert res["deceptive_link_text"] is True
    assert res["verdict"] == "safe" and res["forced_by"] == []
    # Nothing proves that From: either, so the wording is still heard.
    wording(0.5)
    res = scan(client, **request)
    assert res["forced_by"] == ["deceptive_link_text"]


@pytest.mark.parametrize("inbox", [False, True], ids=["default", "gmail_inbox_soft"])
@pytest.mark.parametrize(
    "sender,shown",
    [
        ("PayPal <service@paypal.com>", "www.paypal.com"),
        ("service@paypal.com", "https://www.paypal.com/signin"),
        ("Chronopost <suivi@chronopost.fr>", "chronopost.fr"),
    ],
)
def test_deceptive_text_on_a_spoofed_brand_from_that_shows_the_brand_is_caught(
    client, on, inbox, sender, shown
):
    """From: paypal.com, "paypal.com" over evil.example, nothing proves
    the sender: the From: excuses nothing when it is a brand's."""
    on("DECEPTIVE_LINK_TEXT_RULE")
    target = "https://evil.example/x"
    if inbox:
        request = {
            "raw_text": CALM,
            "sender_email": sender,
            "client_context": {
                **IN_INBOX["client_context"],
                "link_urls": [target],
                "link_texts": [{"text": shown, "url": target}],
            },
        }
    else:
        request = html_mail(button(target, shown), sender=sender)
    res = scan(client, **request)
    assert res["trust_path"] == ("gmail_inbox_soft" if inbox else "default")
    assert res["verdict"] == "phishing" and "deceptive_link_text" in res["forced_by"]


def test_deceptive_text_on_an_unsigned_from_that_shows_itself_over_a_sign_in_page_is_caught(
    client, on
):
    on("DECEPTIVE_LINK_TEXT_RULE")
    for target in ("https://evil.example/login", "https://collect.top/c/1"):
        res = scan(client, **html_mail(button(target, "www.unknownco.example")))
        assert res["trust_path"] == "default"
        assert res["verdict"] == "phishing" and res["forced_by"] == ["deceptive_link_text"]


EDITORIAL = [
    button("https://blog.example/post", "Why paypal.com changed its fees"),
    button("https://deals.example/today", "Save at amazon.com"),
]


@pytest.mark.parametrize("html", EDITORIAL)
@pytest.mark.parametrize("auth", [None, signed], ids=["default", "crypto_verified"])
def test_deceptive_text_on_a_brand_named_in_a_sentence_does_not_decide_alone(
    client, on, wording, html, auth
):
    on("DECEPTIVE_LINK_TEXT_RULE")
    mail = html_mail(html, auth=auth("unknownco.example") if auth else None)
    res = scan(client, **mail)
    assert res["deceptive_link_text"] is True
    assert res["verdict"] == "safe" and res["forced_by"] == []
    wording(0.49)
    assert scan(client, **mail)["forced_by"] == []
    wording(0.5)
    assert "deceptive_link_text" in scan(client, **mail)["forced_by"]


@pytest.mark.parametrize(
    "html",
    [
        button("https://blog.example/post", "Sign in at paypal.com"),
        button("https://blog.example/post", "Connectez-vous sur chronopost.fr"),
        button("https://blog.example/account/verify", "Why paypal.com changed its fees"),
        button("https://paypal-fees.top/post", "Why paypal.com changed its fees"),
        button("https://blog.example/post", "paypal.com"),
        button("https://blog.example/post", "www.paypal.com."),
        button("https://blog.example/post", "PayPal: www.paypal.com"),
        button("https://blog.example/post", "Go to paypal.com"),
    ],
)
def test_deceptive_text_on_a_brand_in_a_sentence_with_one_more_sign_decides(client, on, html):
    on("DECEPTIVE_LINK_TEXT_RULE")
    res = scan(client, **html_mail(html))
    assert res["verdict"] == "phishing" and res["forced_by"] == ["deceptive_link_text"]


def test_deceptive_text_on_file_names_as_link_texts_are_left_alone(client, on):
    on("DECEPTIVE_LINK_TEXT_RULE")
    html = "".join(
        button("https://files.example/d/" + str(i), name)
        for i, name in enumerate(
            ["report.pdf", "invoice.docx", "app.py", "photo.jpg", "README.md", "index.html"]
            + ["core.js", "Node.js"]
        )
    )
    res = scan(client, **html_mail(html))
    assert res["deceptive_link_text"] is False and res["verdict"] == "safe"


def test_deceptive_text_on_invisible_characters_before_the_name_do_not_hide_it(client, on):
    on("DECEPTIVE_LINK_TEXT_RULE")
    html = button("https://evil.example/x", "\u200b" * 200 + "paypal.com")
    res = scan(client, **html_mail(html))
    assert res["verdict"] == "phishing" and res["forced_by"] == ["deceptive_link_text"]


def test_deceptive_text_on_honest_links_before_the_lure_do_not_hide_it(client, on):
    on("DECEPTIVE_LINK_TEXT_RULE")
    honest = "".join(
        button(f"https://unknownco.example/p/{i}", f"https://unknownco.example/p/{i}")
        + button(f"https://files.example/{i}", f"report-{i}.pdf")
        for i in range(150)
    )
    res = scan(client, **html_mail(honest + SHOWS_PAYPAL))
    assert res["verdict"] == "phishing" and res["forced_by"] == ["deceptive_link_text"]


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
