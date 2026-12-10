"""
The second set of detection candidates (settings.py, candidate_rules.py).

As in test_detection_candidates.py, every rule is tested in both states:
off, the answer of the release is unchanged and nothing more is read in
the email; on, the rule does what the table of docs/operations.md says.
"""

from __future__ import annotations

import base64
import io
import re
from email.message import EmailMessage

import numpy as np
import pytest
from bs4 import BeautifulSoup

pytest.importorskip("fastapi")
pytest.importorskip("httpx")  # TestClient transport

from fastapi.testclient import TestClient  # noqa: E402

from tests.conftest import import_extension_backend  # noqa: E402

eb = import_extension_backend()
import candidate_rules as cr  # noqa: E402
import fusion  # noqa: E402
import known_domains  # noqa: E402
import sender_trust as st  # noqa: E402
import settings  # noqa: E402
import structured_agents as sa  # noqa: E402
import text_model as tm  # noqa: E402
from link_alignment import footer_link, link_profile, links_elsewhere_only  # noqa: E402

SECOND_SET = eb.DETECTION_CANDIDATES[6:]
# The fields of an /analyse answer in the release. A candidate that is on
# may add its own; with every candidate off there are exactly these.
RELEASE_FIELDS = {
    "verdict",
    "fused_score",
    "high_confidence_override",
    "forced_by",
    "trust_path",
    "trusted_sender",
    "sender_domain",
    "forwarded",
    "shared_links",
    "link_alignment",
    "links_elsewhere",
    "text_agent_used",
    "language",
    "sender_auth",
    "url_reputation",
    "agents",
    "auth_source",
    "cached",
}
RELEASE_LINK_COUNTS = {"links", "aligned", "well_known", "cloud", "tracking", "other"}
WORDS = "Your invoice for this month is ready, open it to see the amount due."


@pytest.fixture
def on(monkeypatch):
    def switch(name: str, value=True):
        assert name in SECOND_SET
        monkeypatch.setattr(settings, name, value)

    return switch


@pytest.fixture
def scores(monkeypatch):
    """Fix the text and link scores of the next scans."""

    def fix(text: float = 0.02, url: float | None = None):
        monkeypatch.setattr(tm, "text_agent", lambda _body: text)
        if url is not None:
            monkeypatch.setattr(sa, "url_agent", lambda _urls, body_text="": url)
        eb._RESULT_CACHE.clear()

    return fix


@pytest.fixture
def client(monkeypatch, scores):
    monkeypatch.setenv("REPUTATION_ENABLE_DBL", "0")
    monkeypatch.setattr(eb, "_REPUTATION_AVAILABLE", False)
    monkeypatch.setattr(sa, "_URL_AGENT", None)
    monkeypatch.setattr(sa, "_METADATA_AGENT", None)
    scores()
    yield TestClient(eb.app)
    eb._RESULT_CACHE.clear()


def post(client, **scan) -> dict:
    eb._RESULT_CACHE.clear()
    r = client.post("/analyse", json=scan)
    assert r.status_code == 200, r.text
    return r.json()


def eml(
    *,
    sender: str = "Billing <billing@unknownco.example>",
    html: str = f"<p>{WORDS}</p>",
    reply_to: str | None = None,
    auth: str | None = None,
    files: dict[str, bytes] | None = None,
    inline: list[bytes] | None = None,
) -> str:
    msg = EmailMessage()
    msg["From"] = sender
    msg["Subject"] = "Your invoice"
    if reply_to:
        msg["Reply-To"] = reply_to
    if auth:
        msg["Authentication-Results"] = f"mx.google.com; {auth}"
    msg.set_content(html, subtype="html")
    for image in inline or []:
        msg.add_related(image, maintype="image", subtype="png", cid="<qr@x>")
    for name, data in (files or {}).items():
        msg.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return base64.b64encode(msg.as_bytes()).decode()


# Every setting off
def test_the_second_set_is_off_by_default():
    assert SECOND_SET == (
        "HIGH_ABUSE_TLD_RULE",
        "BRAND_IN_LINK_RULE",
        "DECEPTIVE_LINK_TEXT_RULE",
        "INLINE_QR_RULE",
        "USER_CONTENT_LINK_RULE",
        "RISKY_ATTACHMENT_NAME_RULE",
        "ALIGNED_IGNORES_FOOTER_LINKS",
        "FREE_REPLY_TO_RULE",
        "EXTRA_BRANDS",
        "TEXT_MAX_LENGTH",
        "TEXT_LANG_CALIBRATION",
    )
    assert not any(getattr(settings, name) for name in SECOND_SET)
    assert not eb._candidate_rules_on()


def test_off_nothing_more_is_read_and_the_answer_has_the_fields_of_the_release(client, monkeypatch):
    """Any call into candidate_rules fails this test: with the settings
    off, a scan must not get that far."""

    def not_called(*_a, **_k):
        raise AssertionError("a candidate rule ran with its setting off")

    for name in (
        "inline_qr_urls",
        "eml_link_texts",
        "eml_attachment_names",
        "eml_inline_images",
        "client_link_texts",
        "names_from_extensions",
        "deceptive_link_texts",
        "brand_in_links",
        "high_abuse_tld",
        "high_abuse_backed",
        "not_to",
        "user_page_link",
        "risky_attachment_names",
        "free_reply_to",
    ):
        monkeypatch.setattr(cr, name, not_called)
    monkeypatch.setattr(eb, "_candidates", not_called)
    raw = eml(
        html='<p>Sign in at <a href="https://evil.example/x">https://www.paypal.com/signin</a></p>',
        reply_to="collect@gmail.com",
        files={"invoice.pdf.exe": b"MZ"},
    )
    context = {
        "link_texts": [{"text": "paypal.com", "url": "https://evil.example/x"}],
        "attachment_exts": ["pdf.exe"],
    }
    for scan in (
        {"raw_email_b64": raw},
        {"raw_email_b64": raw, "client_context": context},
        {"raw_text": WORDS + " https://paypal-secure.site/a", "sender_email": "a@b.example"},
        {"raw_text": WORDS, "client_context": {"origin": "gmail", **context}},
    ):
        res = post(client, **scan)
        assert set(res) == RELEASE_FIELDS
        assert set(res["link_alignment"]) == RELEASE_LINK_COUNTS


def test_off_the_paths_and_the_brand_table_are_those_of_the_release():
    for path in (
        settings.PATH_DEFAULT,
        settings.PATH_INBOX_SOFT,
        settings.PATH_CRYPTO,
        settings.PATH_DMARC,
        settings.PATH_TRUSTED,
        settings.PATH_OUTLOOK_INTERNAL,
    ):
        assert fusion.with_candidates(path, []) is path
    assert st._brands() is known_domains.BRANDS
    assert st._domain_names() is st._DOMAIN_NAMES
    assert not set(known_domains.EXTRA_BRANDS) & set(known_domains.BRANDS)


def test_health_lists_the_new_candidates_that_are_on(client, on):
    on("HIGH_ABUSE_TLD_RULE")
    on("TEXT_MAX_LENGTH", 512)
    assert client.get("/health").json()["detection_candidates"] == [
        "HIGH_ABUSE_TLD_RULE",
        "TEXT_MAX_LENGTH",
    ]


def test_the_new_hints_of_the_page_are_bounded_and_optional():
    ctx = eb.ClientContext(
        link_texts=[{"text": "t" * 5000, "url": "https://a.example/" + "p" * 5000, "more": 1}] * 40,
        attachment_exts=["x" * 200] * 40,
    )
    assert len(ctx.link_texts) == 20 and len(ctx.attachment_exts) == 20
    # The text is kept longer than what is read, so that the server can
    # remove invisible characters before it cuts (cr.link_text).
    assert len(ctx.link_texts[0].text) == 2000 and len(ctx.link_texts[0].url) == 2048
    assert len(cr.link_text(ctx.link_texts[0].text)) == cr.MAX_LINK_TEXT_CHARS
    assert len(ctx.attachment_exts[0]) == 54
    assert eb.ClientContext().link_texts is None
    assert "link_texts" not in eb._sent(eb.ClientContext(origin="gmail"))


def test_a_hint_enters_the_cache_key_only_when_its_rule_is_on(client, scores, on):
    """An extension that sends the two hints and one that does not share
    the cached answer of an email while no rule reads them."""
    plain = {
        "raw_text": WORDS,
        "sender_email": "a@b.example",
        "client_context": {"origin": "gmail"},
    }
    hints = {
        "link_texts": [{"text": "www.paypal.com", "url": "https://evil.example/x"}],
        "attachment_exts": ["pdf.exe"],
    }
    hinted = {**plain, "client_context": {**plain["client_context"], **hints}}

    def cached(scan) -> bool:
        return client.post("/analyse", json=scan).json()["cached"]

    scores(text=0.05)
    assert eb._unread_hints() == {"link_texts", "attachment_exts"}
    assert not cached(plain) and cached(hinted) and cached(plain)
    # One rule on: its hint decides, so it is part of the key; the other
    # hint is still left out.
    on("DECEPTIVE_LINK_TEXT_RULE")
    eb._RESULT_CACHE.clear()
    assert eb._unread_hints() == {"attachment_exts"}
    assert not cached(plain)
    with_text = {**plain, "client_context": {**plain["client_context"], **hints}}
    del with_text["client_context"]["attachment_exts"]
    assert not cached(with_text) and cached(hinted)
    on("RISKY_ATTACHMENT_NAME_RULE")
    eb._RESULT_CACHE.clear()
    assert eb._unread_hints() == frozenset()
    assert not cached(with_text) and not cached(hinted) and cached(hinted)


# HIGH_ABUSE_TLD_RULE
# What the rule decides on real mail, with the real link agent, is in
# test_link_rules_real_pipeline.py. Here: the paths and the pure parts.
def test_abuse_tld_on_only_the_default_path():
    for path in (
        settings.PATH_INBOX_SOFT,
        settings.PATH_CRYPTO,
        settings.PATH_DMARC,
        settings.PATH_TRUSTED,
        settings.PATH_OUTLOOK_INTERNAL,
    ):
        assert fusion.with_candidates(path, ["HIGH_ABUSE_TLD_RULE"]) is path
    assert fusion.with_candidates(settings.PATH_DEFAULT, ["HIGH_ABUSE_TLD_RULE"]).forcing == (
        *settings.PATH_DEFAULT.forcing,
        "high_abuse_tld",
    )


def test_abuse_tld_sign_needs_a_second_sign():
    path = fusion.with_candidates(settings.PATH_DEFAULT, ["HIGH_ABUSE_TLD_RULE"])

    def forced(p_text=0.01, p_url=0.10, text_used=True, **kw):
        verdict = fusion.decide_email(
            p_text, p_url, 0.15, text_used=text_used, path=path, rep=fusion.Reputation(), **kw
        )
        return verdict.forced_by

    assert forced(high_abuse_tld=True) == ()
    # A second sign alone is nothing.
    assert forced(high_abuse_backed=True) == ()
    assert forced(high_abuse_credential=True, p_text=0.4) == ()
    assert forced(high_abuse_scored=True) == ()
    assert forced(high_abuse_tld=True, high_abuse_backed=True) == ("high_abuse_tld",)
    assert forced(high_abuse_tld=True, p_text=0.5) == ("high_abuse_tld",)
    assert forced(high_abuse_tld=True, p_text=0.49) == ()
    assert forced(high_abuse_tld=True, p_text=0.9, text_used=False) == ()
    # A word of a sign-in page is half a sign: it takes wording too.
    assert settings.ABUSE_TLD_TEXT_MIN == 0.3
    assert forced(high_abuse_tld=True, high_abuse_credential=True) == ()
    assert forced(high_abuse_tld=True, high_abuse_credential=True, p_text=0.29) == ()
    assert forced(high_abuse_tld=True, high_abuse_credential=True, p_text=0.3) == (
        "high_abuse_tld",
    )
    assert (
        forced(high_abuse_tld=True, high_abuse_credential=True, p_text=0.4, text_used=False) == ()
    )
    # The score of those links, not the score of the email: another
    # link of the email would lend its own.
    assert forced(high_abuse_tld=True, high_abuse_scored=True) == ("high_abuse_tld",)
    assert forced(high_abuse_tld=True, p_url=0.97) == ()
    assert forced(p_text=0.6, p_url=0.97) == ()


def test_abuse_tlds_are_not_a_strong_link_sign():
    assert (
        frozenset(
            [
                "site",
                "top",
                "xyz",
                "icu",
                "cfd",
                "sbs",
                "cyou",
                "buzz",
                "rest",
                "shop",
                "online",
                "store",
                "vip",
                "live",
                "pro",
                "loan",
            ]
        )
        == known_domains.HIGH_ABUSE_TLDS
    )
    assert not known_domains.HIGH_ABUSE_TLDS & known_domains.SUSPICIOUS_TLDS
    assert not sa.strong_link_sign(["https://account-review.site/open"])
    assert sa.url_heuristic(["https://my.shop/a"]) == 0.0


def test_abuse_tld_reads_the_host_a_browser_opens():
    assert cr.high_abuse_tld(["https://a.site/x"])
    assert cr.high_abuse_tld(["https://paypal.com@a.TOP/x"])
    assert not cr.high_abuse_tld(["https://a.site.example/x"])
    assert not cr.high_abuse_tld(["https://a.example/x.site"])
    assert not cr.high_abuse_tld([])
    assert cr.abuse_tld_links(["https://a.example/x", "https://b.shop/y"]) == ["https://b.shop/y"]


def test_abuse_tld_signs_are_read_in_the_address_of_that_link():
    """Two kinds: what real links do not show (backed), and a word of a
    sign-in page, which a shared shop link shows too (credential)."""
    for url in (
        "https://paypal-billing.xyz/a",  # a brand the domain does not own
        "https://paypa1.icu/",
        "https://user@parcel-desk.site/a",
        "https://xn--prcel-desk-x9a.site/a",
    ):
        assert cr.high_abuse_backed([url]), url
    for urls in (
        ["https://parcel-desk.site/open"],
        ["https://parcel-desk.site/"],
        ["https://parcel-desk.site/login"],  # a word is not such a sign
        ["https://ma-boutique.shop/compte"],
        ["http://site.pro/a"],  # nor is plain http
        ["https://my-little.shop/products/blue-mug"],
        ["https://paypal-billing.example/a"],  # the brand is on another link
        ["https://parcel-desk.site/open", "https://user@other.example/login"],
        [],
    ):
        assert not cr.high_abuse_backed(urls), urls
    for url in (
        "https://parcel-desk.site/login",
        "https://parcel-desk.site/a?next=verify",
        "https://secure-parcel.top/a",  # in the host
        "https://account-review.site/open",
        "https://ma-boutique.shop/compte",
    ):
        assert cr.high_abuse_credential([url]), url
    for urls in (
        ["https://parcel-desk.site/open"],
        ["http://site.pro/a"],
        ["https://parcel-desk.example/login"],  # the word is on another link
        ["https://parcel-desk.site/open", "http://other.example/login"],
        [],
    ):
        assert not cr.high_abuse_credential(urls), urls


def test_the_links_that_do_not_go_to_a_domain():
    urls = ["https://shop.example/a", "https://mail.shop.example/b", "https://other.example/c"]
    assert cr.not_to(urls, "shop.example") == ["https://other.example/c"]
    assert cr.not_to(urls, "") == urls
    assert cr.sender_org("Shop <news@mail.shop.example>") == "shop.example"
    assert cr.sender_org("") == ""


# BRAND_IN_LINK_RULE
def test_the_two_link_rules_decide_on_four_paths_and_never_for_a_trusted_sender():
    for name, sign in (
        ("BRAND_IN_LINK_RULE", "brand_in_link"),
        ("DECEPTIVE_LINK_TEXT_RULE", "deceptive_link_text"),
    ):
        for path in (
            settings.PATH_DEFAULT,
            settings.PATH_INBOX_SOFT,
            settings.PATH_CRYPTO,
            settings.PATH_DMARC,
        ):
            assert fusion.with_candidates(path, [name]).forcing == (*path.forcing, sign)
        for path in (settings.PATH_TRUSTED, settings.PATH_OUTLOOK_INTERNAL):
            assert fusion.with_candidates(path, [name]) is path
    # Each is a sign by itself: no link score, no wording.
    path = fusion.with_candidates(settings.PATH_DEFAULT, ["BRAND_IN_LINK_RULE"])
    verdict = fusion.decide_email(
        0.01, 0.05, 0.0, text_used=True, path=path, rep=fusion.Reputation(), brand_in_link=True
    )
    assert verdict.is_phishing and verdict.forced_by == ("brand_in_link",)
    plain = fusion.decide_email(
        0.01,
        0.05,
        0.0,
        text_used=True,
        path=settings.PATH_DEFAULT,
        rep=fusion.Reputation(),
        brand_in_link=True,
        deceptive_link_text=True,
    )
    assert not plain.is_phishing and plain.forced_by == ()


def test_brand_in_link_leaves_the_brands_known_sites_and_click_tracking_alone():
    assert cr.brand_in_links(["https://paypa1.example/a"]) == "paypal"
    assert cr.brand_in_links(["https://x.example/a", "https://netflix-billing.example"]) == (
        "netflix"
    )
    for url in (
        "https://www.paypal.com/signin",
        "https://paypal.fr/",
        "https://github.com/paypal/sdk",
        "https://example.org/paypal-secure",  # in the path, not the domain
        "https://paypal.sendgrid.net/ls/click",  # a customer name at a mailer
        "https://192.0.2.7/paypal",
        "https://steam-cleaning.example.invalid.",
    ):
        assert cr.brand_in_links([url]) is None, url
    assert cr.brand_in_links(["https://paypal.sendgrid.net/ls/click"]) is None
    assert cr.brand_in_links([]) is None


# DECEPTIVE_LINK_TEXT_RULE
def test_the_domain_a_link_text_shows():
    for text, domain in (
        ("https://www.paypal.com/signin", "paypal.com"),
        ("www.unknown-shop.example", "unknown-shop.example"),
        ("HTTP://Secure.Bank.co.uk/a?b=c", "bank.co.uk"),
        ("Sign in at paypal.com now", "paypal.com"),
        ("pay\u200bpal.com", "paypal.com"),
    ):
        assert cr.shown_domain(text) == domain, text
    for text in (
        "Click here",
        "",
        "Version 2.0 is out",
        "See report.final for details",  # not a known site inside a sentence
        "billing@paypal.com",
        "a" * 5000,
    ):
        assert cr.shown_domain(text) == "", text


def test_a_link_shown_as_one_site_that_opens_another_is_deceptive():
    evil = "https://evil.example/x"
    assert cr.deceptive_link_texts([("https://www.paypal.com/signin", evil)]) == [evil]
    assert cr.deceptive_link_texts([("Sign in at paypal.com", evil), ("paypal.com", evil)]) == [
        evil
    ]
    honest = [
        ("https://www.paypal.com/signin", "https://www.paypal.com/signin"),
        ("paypal.com", "https://support.paypal.com/help"),  # same organisation
        ("microsoft.com", "https://login.office.com/"),  # two domains of one brand
        ("www.shop.example", "https://u123.ct.sendgrid.net/ls/click?upn=x"),  # click tracking
        ("www.shop.example", "https://eur01.safelinks.protection.outlook.com/?url=x"),
        ("www.shop.example", "https://www.linkedin.com/company/shop"),  # a known site
        ("Click here", evil),
        ("www.shop.example", "mailto:hello@other.example"),
    ]
    assert cr.deceptive_link_texts(honest) == []


def test_for_a_proven_sender_a_link_that_shows_its_own_domain_is_left_alone():
    evil = "https://evil.example/x"
    tracker = "https://clicks.unlisted-tracker.example/c/1"
    pairs = [("www.shop.example", tracker), ("paypal.com", "https://shop.example/x")]
    assert cr.deceptive_link_texts(pairs) == [tracker, "https://shop.example/x"]
    # Its own address over a tracker nobody listed: left alone. Another
    # site's address over a page of its own: that is the lure itself.
    assert cr.deceptive_link_texts(pairs, "shop.example") == ["https://shop.example/x"]
    assert cr.deceptive_link_texts([*pairs, ("paypal.com", evil)], "shop.example") == [
        "https://shop.example/x",
        evil,
    ]
    found = cr.deceptive_links(pairs, "shop.example", proven=True)
    assert found.decides == ("https://shop.example/x",) and found.with_wording == ()


def test_a_signed_attacker_that_shows_a_brand_over_its_own_page_decides():
    """The sender is proven to be attacker.example, and writes PayPal's
    address over its own page: `own` only excuses the links that SHOW
    the sender's domain, never those that open it."""
    lure = [("https://www.paypal.com/signin", "https://attacker.example/login")]
    for proven in (True, False):
        found = cr.deceptive_links(lure, "attacker.example", proven=proven)
        assert found.decides == ("https://attacker.example/login",), proven


def test_an_unproven_from_only_excuses_its_own_address_when_nobody_imitates_it():
    tracker = "https://clicks.unlisted-tracker.example/c/1"
    shop = [("www.shop.example", tracker)]
    # Nothing proves the sender: its own address over a tracker nobody
    # listed no longer decides, it counts with the wording.
    found = cr.deceptive_links(shop, "shop.example", proven=False)
    assert found.decides == () and found.with_wording == (tracker,)
    assert cr.deceptive_links(shop).decides == (tracker,)
    assert cr.deceptive_links(shop, "other.example").decides == (tracker,)
    # A word of a sign-in page or a cheap domain in the target still decides.
    for target in ("https://evil.example/login", "https://collect.top/c/1"):
        found = cr.deceptive_links([("www.shop.example", target)], "shop.example")
        assert found.decides == (target,), target
    # A From: that borrows a brand, a known site or an allowlisted
    # domain excuses nothing: showing that domain is the lure.
    evil = "https://evil.example/x"
    trusted = sorted(st.TRUSTED_DOMAINS)[0]
    for domain in ("paypal.com", "wikipedia.org", "chronopost.fr", trusted):
        found = cr.deceptive_links([(f"www.{domain}", evil)], domain, proven=False)
        assert found.decides == (evil,), domain


def test_a_brand_address_inside_a_sentence_needs_one_more_sign():
    post_ = "https://blog.example/post"
    for text in (
        "Why paypal.com changed its fees",
        "Save at amazon.com",
        "The latest update from microsoft.com",
        "Lire notre comparatif de chronopost.fr et de ses concurrents",
    ):
        found = cr.deceptive_links([(text, post_)])
        assert found.decides == () and found.with_wording == (post_,), text
        assert not cr.login_phrase(text), text
    # A short instruction to sign in, English or French.
    for text in (
        "Sign in at paypal.com",
        "Log in to paypal.com now",
        "Confirm your account on paypal.com",
        "Connectez-vous sur chronopost.fr",
        "V\u00e9rifiez votre compte sur ameli.fr",
        "Acc\u00e9dez \u00e0 votre espace ameli.fr",
    ):
        assert cr.login_phrase(text), text
        assert cr.deceptive_links([(text, post_)]).decides == (post_,), text
    # The same words in a long sentence are not an instruction.
    long = "Our readers asked how to sign in at paypal.com after the changes of last month"
    assert not cr.login_phrase(long)
    assert cr.deceptive_links([(long, post_)]).with_wording == (post_,)
    # A sign in the target: a word of a sign-in page, a cheap domain.
    for target in ("https://blog.example/account/verify", "https://paypal-fees.top/post"):
        found = cr.deceptive_links([("Why paypal.com changed its fees", target)])
        assert found.decides == (target,), target
    # A whole address decides whatever the rest.
    assert cr.deceptive_links([("paypal.com", post_)]).decides == (post_,)
    assert cr.deceptive_links([("https://www.paypal.com/fees", post_)]).decides == (post_,)


@pytest.mark.parametrize(
    "text",
    [
        "www.paypal.com.",
        "(paypal.com)",
        "\u2192 www.paypal.com",
        "paypal.com \u00bb",
        "PayPal: www.paypal.com",
        "PayPal - paypal.com/signin",
        "[ https://www.paypal.com/signin ]",
    ],
)
def test_punctuation_or_the_sites_own_name_do_not_make_a_sentence_of_an_address(text):
    """Or a full stop after "www.paypal.com" would turn the address into
    a sentence, which needs one more sign."""
    evil = "https://evil.example/x"
    assert cr.shown_site(text) == ("paypal.com", True)
    assert cr.deceptive_links([(text, evil)]).decides == (evil,)


@pytest.mark.parametrize(
    "text",
    [
        "https://paypal.com:443/x",
        "https://www.paypal.com@evil.example/",
        "paypal.com:443",
        "\uff50\uff41\uff59\uff50\uff41\uff4c\uff0e\uff43\uff4f\uff4d",  # full-width letters
        "\u0440\u0430ypal.com",  # Cyrillic "ra" for "pa"
        "paypal\u2024com",  # a one-dot leader for the dot
    ],
)
def test_an_address_in_one_piece_or_in_look_alike_letters_is_still_an_address(text):
    evil = "https://evil.example/x"
    assert cr.shown_site(text) == ("paypal.com", True)
    assert cr.deceptive_links([(text, evil)]).decides == (evil,)
    assert cr.deceptive_links([(text, "https://www.paypal.com/signin")]).decides == ()


def test_an_unknown_address_with_punctuation_around_it_is_still_read():
    assert cr.shown_site("www.shop.example.") == ("shop.example", True)
    assert cr.shown_site("(shop.example)") == ("shop.example", True)
    assert cr.shown_site("...") == ("", False) and cr.shown_site(" . ") == ("", False)
    # Another word next to a brand's address makes it a sentence again.
    assert cr.shown_site("Amazon deals: amazon.com") == ("amazon.com", False)


def test_names_written_before_the_brands_do_not_hide_it():
    evil = "https://evil.example/login"
    text = "a.example b.example c.example d.example e.example f.example then paypal.com"
    assert cr.shown_site(text) == ("paypal.com", False)
    assert cr.deceptive_links([(text, evil)]).decides == (evil,)


def test_a_short_instruction_to_go_to_a_site_says_where_the_link_leads():
    post_ = "https://blog.example/post"
    for text in ("Go to paypal.com", "Visit amazon.com today", "Rendez-vous sur ameli.fr"):
        assert cr.login_phrase(text), text
        assert cr.deceptive_links([(text, post_)]).decides == (post_,), text


def nested(depth: int, text: str = "") -> str:
    return "".join(f'<a href="https://n{i}.example/">' for i in range(depth)) + text


def test_links_written_inside_one_another_are_read_as_a_browser_shows_them():
    """A browser ends a link where the next begins; the parser nests
    them. Each link is read up to the next one, so 3,000 links left
    open cost no more than 3,000 closed ones and hide nothing."""
    import time

    evil = "https://evil.example/x"
    html = (
        f"<p>{WORDS}</p>" + nested(3000, "<span>x</span>" * 20) + f'<a href="{evil}">paypal.com</a>'
    )
    raw = base64.b64decode(eml(html=html))
    started = time.monotonic()
    pairs = cr.eml_link_texts(raw)
    assert time.monotonic() - started < 5
    assert pairs == [("paypal.com", evil)]
    # An outer link does not borrow the text of the one written inside it.
    inner = '<a href="https://blog.example/a">Read more <a href="https://www.paypal.com/">paypal.com</a></a>'
    assert cr.eml_link_texts(base64.b64decode(eml(html=inner))) == []


def test_a_link_text_is_joined_as_a_browser_shows_it():
    evil = "https://evil.example/x"

    def under(html: str) -> str:
        return cr.link_text(cr._text_under(BeautifulSoup(html, "html.parser").a, 100)[0])

    # Inline tags do not separate: the reader sees "paypal.com".
    assert under("<a>pay<b>pal</b>.com</a>") == "paypal.com"
    assert under("<a>pay<span></span>pal.com</a>") == "paypal.com"
    assert under("<a> one <b>two</b><!-- no --> three </a>") == "one two three"
    # A new line does.
    assert under("<a>paypal.com<br>Sign in</a>") == "paypal.com sign in"
    assert under("<a><div>paypal.com</div><div>Sign in</div></a>") == "paypal.com sign in"
    assert cr._text_under(BeautifulSoup("<a>one<b>two</b>three</a>", "html.parser").a, 2)[1] == 3
    for html in (
        "pay<b>pal</b>.com",
        "pay<span></span>pal.com",
        "<font>www.</font>paypal<i>.com</i>",
    ):
        raw = base64.b64decode(eml(html=f'<p>{WORDS}</p><a href="{evil}">{html}</a>'))
        assert cr.deceptive_links(cr.eml_link_texts(raw)).decides == (evil,), html


FILE_NAMES = [
    "report.pdf",
    "invoice.docx",
    "app.py",
    "photo.jpg",
    "README.md",
    "index.html",
    "core.js",
    "Node.js",
    "archive.zip",
    "holiday.mov",
    "install.sh",
    "main.rs",
    "budget-2026.final.xlsx",
]


@pytest.mark.parametrize("name", FILE_NAMES)
def test_a_file_name_is_not_a_domain(name):
    evil = "https://files.example/d/1"
    assert cr.shown_site(name) == ("", False)
    assert cr.mismatch(name, evil) is None
    assert not cr.deceptive_links([(name, evil), (f"Download {name} here", evil)])
    # Written as an address, it is one again.
    lower = name.lower()
    assert cr.shown_site(f"https://{lower}")[1] is True
    assert cr.shown_site(f"www.{lower}") == (cr.org_domain(f"www.{lower}"), True)
    assert cr.deceptive_links([(f"https://{lower}/x", evil)]).decides == (evil,)


def test_endings_that_are_domains_before_they_are_files():
    """Decided one by one in candidate_rules (_EXTS_KEPT_AS_DOMAINS)."""
    evil = "https://evil.example/x"
    for text in ("paypal.com", "claude.ai", "github.io", "allegro.pl", "notion.so", "cash.app"):
        assert cr.shown_site(text)[1] is True, text
        assert cr.deceptive_links([(text, evil)]).decides == (evil,), text
    assert not {"com", "app", "io", "ai", "pl", "so"} & cr.FILE_NAME_EXTS
    assert {"zip", "mov", "py", "sh", "md", "rs", "cc"} <= cr.FILE_NAME_EXTS
    # A file behind a real address is that address.
    assert cr.shown_site("paypal.com/invoice.pdf") == ("paypal.com", True)
    assert cr.shown_site("Get it at paypal.com/invoice.pdf") == ("paypal.com", False)
    # Every extension the attachment rules know is a file name here.
    import archive_analysis

    known = archive_analysis.DOCUMENT_EXTS | archive_analysis.EXECUTABLE_EXTS
    for ext in known | archive_analysis.SCRIPT_EXTS | archive_analysis.ARCHIVE_EXTS:
        if ext.isalpha() and len(ext) >= 2 and ext not in cr._EXTS_KEPT_AS_DOMAINS:
            assert ext in cr.FILE_NAME_EXTS, ext


def test_invisible_characters_and_spaces_do_not_push_a_name_past_the_cut():
    evil = "https://evil.example/x"
    for filler in ("\u200b" * 200, "\u200b" * 5000, " " * 300, "\u00a0" * 300, "\u2060 " * 150):
        text = filler + "paypal.com"
        assert cr.link_text(text) == "paypal.com", repr(filler[:3])
        assert cr.shown_site(text) == ("paypal.com", True)
        assert cr.client_link_texts([{"text": text, "url": evil}]) == [("paypal.com", evil)]
    assert len(cr.link_text("a" * 5000)) == cr.MAX_LINK_TEXT_CHARS


def test_the_page_reads_link_texts_with_the_limits_and_shapes_of_the_server():
    """extension/content_scripts/core.js (linkTextsOf) against shown_domain."""
    from pathlib import Path

    js = (Path(eb.__file__).parents[1] / "extension" / "content_scripts" / "core.js").read_text(
        encoding="utf-8"
    )
    assert f"const MAX_LINK_TEXTS = {cr.MAX_LINK_TEXTS};" in js
    assert f"const MAX_LINK_TEXT_CHARS = {cr.MAX_LINK_TEXT_CHARS};" in js
    sent = eb.ClientContext(link_texts=[{"text": "t" * 500, "url": "u"}] * 50).link_texts
    assert len(sent) == cr.MAX_LINK_TEXTS
    # The file names and the targets left alone: the same sets.
    import link_alignment

    consts = (Path(eb.__file__).parents[1] / "extension" / "lib" / "constants.js").read_text(
        encoding="utf-8"
    )

    def words(name: str) -> set[str]:
        block = re.search(rf"const {name} = Object\.freeze\(\(([^;]+?)\)\.split", consts).group(1)
        return set(re.findall(r"[a-z0-9.-]+", block.replace('" +', " ").replace('"', " ")))

    assert words("FILE_NAME_EXTS") == cr.FILE_NAME_EXTS
    assert words("QUIET_LINK_HOSTS") == (
        link_alignment.TRACKING | known_domains.REDIRECT_HOSTS | known_domains.WELL_KNOWN
    )
    # The same two patterns, where JavaScript writes "/" as "\/".
    plain = js.replace("\\/", "/")
    assert f"DOMAIN_IN_TEXT_RE = /{cr._DOMAIN_IN_TEXT_RE.pattern}/g;" in plain
    assert f"ADDRESS_TEXT_RE = /{cr._ADDRESS_TEXT_RE.pattern}/;" in plain


def test_the_pairs_of_the_page_are_untrusted():
    sent = [
        {"text": "paypal.com", "url": "https://evil.example/x"},
        {"text": "paypal.com", "url": "javascript:alert(1)"},
        {"text": 5, "url": "https://evil.example/y"},
        "paypal.com",
        None,
        *({"text": "a.example", "url": f"https://b.example/{i}"} for i in range(50)),
    ]
    pairs = cr.client_link_texts(sent)
    assert pairs[0] == ("paypal.com", "https://evil.example/x")
    assert len(pairs) == cr.MAX_LINK_TEXTS
    assert cr.client_link_texts(None) == [] and cr.client_link_texts("x") == []


def test_honest_links_and_file_names_do_not_use_the_places_of_the_list():
    """Only a link that shows another site counts towards the limits."""
    evil = "https://evil.example/x"
    padding = [
        *({"text": f"shop.example/p/{i}", "url": f"https://shop.example/p/{i}"} for i in range(12)),
        *({"text": f"report-{i}.pdf", "url": f"https://files.example/{i}"} for i in range(12)),
        *({"text": "www.shop.example", "url": f"https://x.sendgrid.net/{i}"} for i in range(12)),
    ]
    assert cr.client_link_texts([*padding, {"text": "paypal.com", "url": evil}]) == [
        ("paypal.com", evil)
    ]
    # The same in a .eml: 300 honest links and file names, then the lure.
    links = "".join(
        f'<a href="https://shop.example/p/{i}">https://shop.example/p/{i}</a>'
        f'<a href="https://files.example/{i}">report-{i}.pdf</a>'
        for i in range(150)
    )
    raw = base64.b64decode(eml(html=f'<p>{WORDS}</p>{links}<a href="{evil}">paypal.com</a>'))
    assert cr.eml_link_texts(raw) == [("paypal.com", evil)]
    assert cr.deceptive_links(cr.eml_link_texts(raw)).decides == (evil,)
    # The work on a .eml is capped whatever it holds.
    many = "".join(f'<a href="https://b.example/{i}">a{i}.example</a>' for i in range(400))
    raw = base64.b64decode(eml(html=f"<p>{WORDS}</p>{many}"))
    assert len(cr.eml_link_texts(raw)) == cr.MAX_LINK_TEXTS * 10


def test_a_eml_link_text_is_cleaned_before_it_is_cut():
    evil = "https://evil.example/x"
    for filler in ("\u200b" * 200, "&nbsp;" * 300, "\u200b" * 3000):
        raw = base64.b64decode(eml(html=f'<p>{WORDS}</p><a href="{evil}">{filler}paypal.com</a>'))
        assert cr.eml_link_texts(raw) == [("paypal.com", evil)], filler[:6]


# INLINE_QR_RULE
def qr_png(payload: str) -> bytes:
    """A QR code as generators write it: black and white, one bit per
    pixel. A few hundred bytes, sent as it is."""
    cv2 = pytest.importorskip("cv2")
    pytest.importorskip("PIL")
    from PIL import Image

    code = cv2.QRCodeEncoder_create().encode(payload)
    big = cv2.resize(code, (290, 290), interpolation=cv2.INTER_NEAREST)
    framed = cv2.copyMakeBorder(big, 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=255)
    out = io.BytesIO()
    Image.fromarray(framed).convert("1").save(out, "PNG", optimize=True)
    return out.getvalue()


def picture(width: int, height: int, mode: str = "RGB") -> bytes:
    """A logo or a banner: noise, so that it weighs like a real one."""
    from PIL import Image

    rng = np.random.default_rng(width * 31 + height)
    shape = (height, width, 3) if mode == "RGB" else (height, width)
    out = io.BytesIO()
    Image.fromarray(rng.integers(0, 255, shape, dtype=np.uint8), mode).save(out, "PNG")
    return out.getvalue()


QR_TARGET = "https://qr-landing.site/signin"


def test_a_real_qr_code_is_well_under_two_kilobytes():
    image = qr_png(QR_TARGET)
    assert cr.QR_MIN_BYTES == 300 < len(image) < 1000


def test_inline_qr_off_images_are_not_opened(client, scores, monkeypatch):
    import ocr

    monkeypatch.setattr(ocr, "decode_qr", lambda _img: pytest.fail("decoded with the rule off"))
    monkeypatch.setattr(ocr, "image_header", lambda _raw: pytest.fail("read with the rule off"))
    scores(text=0.05)
    res = post(client, raw_email_b64=eml(inline=[qr_png(QR_TARGET)]))
    assert "inline_qr_urls" not in res and res["link_alignment"]["links"] == 0


def test_inline_qr_on_the_link_of_the_code_joins_the_links_of_the_email(client, scores, on):
    on("INLINE_QR_RULE")
    scores(text=0.05)
    image = qr_png(QR_TARGET)
    res = post(client, raw_email_b64=eml(inline=[image]))
    assert res["inline_qr_urls"] == [QR_TARGET]
    assert res["link_alignment"]["links"] == 1 and res["link_alignment"]["other"] == 1
    # The same code written in the HTML as a data: image.
    data_uri = "data:image/png;base64," + base64.b64encode(image).decode()
    res = post(client, raw_email_b64=eml(html=f'<p>{WORDS}</p><img src="{data_uri}">'))
    assert res["inline_qr_urls"] == [QR_TARGET]
    # No image, and a scan without the .eml: an empty list, or no field.
    assert post(client, raw_email_b64=eml())["inline_qr_urls"] == []
    assert "inline_qr_urls" not in post(client, raw_text=WORDS)


@pytest.mark.parametrize(
    "before",
    [
        [(600, 120), (32, 32), (468, 60)],  # a banner, an icon, a banner
        [(120, 120), (96, 96), (200, 200)],  # three square logos in colour
        [(120, 120), (600, 120), (96, 96), (200, 200), (64, 64), (300, 250)],
    ],
    ids=["banners", "square logos", "six pictures"],
)
def test_inline_qr_on_pictures_before_the_code_do_not_hide_it(client, scores, on, before):
    on("INLINE_QR_RULE")
    scores(text=0.05)
    images = [picture(w, h) for w, h in before] + [qr_png(QR_TARGET)]
    res = post(client, raw_email_b64=eml(inline=images))
    assert res["inline_qr_urls"] == [QR_TARGET]


def test_inline_qr_on_the_link_is_checked_like_any_other(client, scores, on, monkeypatch):
    on("INLINE_QR_RULE")
    on("HIGH_ABUSE_TLD_RULE")
    scores(text=0.05)  # the real link agent: a QR link is never a written one
    res = post(client, raw_email_b64=eml(inline=[qr_png(QR_TARGET)]))
    assert res["agents"]["url"]["phishing_probability"] < 0.85
    # ".site" and "signin" in the address: with calm wording that is not
    # enough, as for a link behind a button.
    assert res["verdict"] == "safe" and res["forced_by"] == []
    scores(text=settings.ABUSE_TLD_TEXT_MIN)
    res = post(client, raw_email_b64=eml(inline=[qr_png(QR_TARGET)]))
    assert res["agents"]["url"]["phishing_probability"] < 0.85
    assert res["verdict"] == "phishing" and res["forced_by"] == ["high_abuse_tld"]


def test_inline_images_are_bounded():
    def message(images, files=None):
        return base64.b64decode(eml(inline=images, files=files))

    ok = b"\x89PNG" + b"x" * 400
    assert cr.eml_inline_images(message([ok] * 20)) == [ok] * cr.QR_MAX_INSPECTED
    assert cr.eml_inline_images(message([b"tiny", b"x" * (cr.QR_MAX_BYTES + 1)])) == []
    # An image sent as a file to download is the attachment scan's.
    msg = EmailMessage()
    msg["From"] = "a@b.example"
    msg.set_content("hello")
    msg.add_attachment(ok, maintype="image", subtype="png", filename="scan.png")
    assert cr.eml_inline_images(msg.as_bytes()) == []
    assert cr.eml_inline_images(b"not an email at all") == []


def test_the_decoder_opens_three_images_chosen_by_their_header():
    assert (cr.QR_MAX_DECODES, cr.QR_MAX_INSPECTED) == (3, 12)
    headers = {
        b"banner": (600, 120, "RGB"),
        b"logo": (120, 120, "RGB"),
        b"photo": (1200, 1100, "RGB"),
        b"code": (370, 370, "1"),
        b"grey": (200, 210, "L"),
        b"pixel": (1, 1, "P"),
        b"poster": (4000, 4000, "L"),
        b"broken": None,
    }
    order = [b"banner", b"logo", b"photo", b"pixel", b"poster", b"broken", b"grey", b"code"]
    # Square with few colours first, then square, in the order of the email.
    assert cr.qr_candidates(order, headers.get) == [b"grey", b"code", b"logo"]
    assert cr.qr_candidates([b"banner", b"pixel", b"poster", b"broken"], headers.get) == [b"banner"]
    # Past the twelfth image nothing is looked at.
    assert cr.qr_candidates([b"banner"] * 12 + [b"code"], headers.get) == [b"banner"] * 3
    assert cr.qr_candidates([], headers.get) == []


def test_inline_qr_decodes_at_most_three_images_and_stops_at_the_deadline(monkeypatch):
    pytest.importorskip("cv2")
    import ocr

    raw = base64.b64decode(eml(inline=[picture(100 + i, 100 + i, "L") for i in range(8)]))
    opened = []
    monkeypatch.setattr(ocr, "decode_qr", lambda img: opened.append(img.size) or [])
    assert cr.inline_qr_urls(raw) == []
    assert opened == [(100, 100), (101, 101), (102, 102)]
    opened.clear()
    monkeypatch.setattr(cr, "QR_SECONDS", 0.0)
    assert cr.inline_qr_urls(raw) == [] and opened == []


def test_inline_qr_skips_what_is_not_a_readable_image(monkeypatch):
    pytest.importorskip("cv2")
    from PIL import Image

    spacer = io.BytesIO()
    Image.new("RGB", (1, 1)).save(spacer, "PNG")
    assert len(spacer.getvalue()) < cr.QR_MIN_BYTES  # left out by its size already
    small = io.BytesIO()
    Image.fromarray(np.random.default_rng(1).integers(0, 255, (30, 30, 3), dtype=np.uint8)).save(
        small, "PNG"
    )
    assert len(small.getvalue()) >= cr.QR_MIN_BYTES
    raw = base64.b64decode(eml(inline=[small.getvalue(), b"x" * 5000]))
    import ocr

    monkeypatch.setattr(ocr, "decode_qr", lambda _img: pytest.fail("a 30x30 image was decoded"))
    assert cr.inline_qr_urls(raw) == []
    assert ocr.image_header(b"x" * 5000) is None
    assert ocr.image_header(small.getvalue()) == (30, 30, "RGB")


# USER_CONTENT_LINK_RULE
FORM = {
    "raw_text": "Your mailbox is almost full. Confirm your password on this form: "
    "https://forms.office.com/r/AbCdEf",
    "sender_email": "it-desk@unknownco.example",
}
IN_INBOX = {"client_context": {"origin": "gmail", "gmail_in_inbox": True}}


@pytest.mark.parametrize("context", [{}, IN_INBOX])
def test_user_content_off_wording_under_the_override_does_not_decide(client, scores, context):
    scores(text=0.75)
    res = post(client, **FORM, **context)
    assert res["verdict"] == "safe" and res["forced_by"] == []


@pytest.mark.parametrize(
    "context,path", [({}, "default"), (IN_INBOX, "gmail_inbox_soft")], ids=["default", "inbox"]
)
def test_user_content_on_a_public_form_with_phishing_wording_is_flagged(
    client, scores, on, context, path
):
    on("USER_CONTENT_LINK_RULE")
    scores(text=0.75)
    res = post(client, **FORM, **context)
    assert res["trust_path"] == path
    assert res["verdict"] == "phishing" and res["forced_by"] == ["user_content_link"]
    scores(text=0.69)
    assert post(client, **FORM, **context)["verdict"] == "safe"
    scores(text=0.75)
    other = {**FORM, "raw_text": FORM["raw_text"].split("https://")[0] + "https://a.example/f"}
    assert post(client, **other, **context)["verdict"] == "safe"


def test_user_content_on_leaves_the_proven_senders_and_outlook_internal_alone(on):
    for path in (
        settings.PATH_CRYPTO,
        settings.PATH_DMARC,
        settings.PATH_TRUSTED,
        settings.PATH_OUTLOOK_INTERNAL,
    ):
        assert fusion.with_candidates(path, ["USER_CONTENT_LINK_RULE"]) is path
    # With the cloud rule of the first set: both signs on the inbox path.
    both = fusion.with_candidates(settings.PATH_INBOX_SOFT_CLOUD, ["USER_CONTENT_LINK_RULE"])
    assert both.forcing == ("safe_browsing", "cloud_file_link", "user_content_link")
    assert (both.name, both.threshold) == ("gmail_inbox_soft", settings.PATH_INBOX_SOFT.threshold)


def test_user_pages_are_the_publishing_hosts_not_the_redirectors():
    for url in (
        "https://forms.office.com/r/x",
        "https://sites.google.com/view/x",
        "https://docs.google.com/forms/d/e/x/viewform",
        "https://contoso.sharepoint.com/:f:/g/x",
        "https://sway.cloud.microsoft/x",
        "https://my.canva.site/x",
        "https://x.notion.site/y",
    ):
        assert cr.user_page_link([url]), url
    for url in (
        "https://t.co/abc",
        "https://lnkd.in/abc",
        "https://l.facebook.com/l.php?u=x",
        "https://eur01.safelinks.protection.outlook.com/?url=x",
        "https://www.canva.com/design/x",
        "https://notforms.office.com.example/x",
    ):
        assert not cr.user_page_link([url]), url
    assert known_domains.REDIRECT_HOSTS < known_domains.USER_CONTENT_HOSTS


def test_user_content_sign_needs_a_text_that_was_read():
    path = fusion.with_candidates(settings.PATH_DEFAULT, ["USER_CONTENT_LINK_RULE"])

    def decide(p_text=0.75, **kw):
        args = {"text_used": True, "path": path, "user_content_link": True, **kw}
        return fusion.decide_email(p_text, 0.1, 0.1, rep=fusion.summarize_reputation([]), **args)

    assert decide().forced_by == ("user_content_link",)
    assert decide(p_text=settings.USER_CONTENT_TEXT_MIN).is_phishing
    assert not decide(text_used=False).is_phishing
    assert not decide(user_content_link=False).is_phishing
    assert not decide(path=settings.PATH_DEFAULT).is_phishing


# RISKY_ATTACHMENT_NAME_RULE
def test_what_attachment_names_say():
    for names, flags in (
        (["invoice.pdf"], []),
        (["photo.jpg", "notes.docx", "data.zip"], []),
        (["invoice.pdf.exe"], ["double_extension", "program"]),
        (["setup.msi"], ["program"]),
        (["run.js"], ["script"]),
        (["Invoice.LNK"], ["shortcut"]),
        (["backup.iso"], ["disk_image"]),
        (["statement.html"], ["web_page"]),
        (["logo.svg", "page.htm", "saved.mht"], ["web_page"]),
        (["invoice\u202efdp.exe"], ["double_extension", "program"]),
        (["invoice.exe ."], ["program"]),
        ([], []),
    ):
        assert cr.risky_attachment_names(names) == flags, names
    assert cr.attachment_risk([]) == ""
    assert cr.attachment_risk(["web_page"]) == "page"
    assert cr.attachment_risk(["web_page", "script"]) == "runs"


def test_names_are_rebuilt_from_the_extensions_the_page_sends():
    sent = ["pdf", "PDF.EXE", " html ", "a/b", "x" * 60, "", 7, None, "tar.gz.exe"]
    assert cr.names_from_extensions(sent) == ["file.pdf", "file.pdf.exe", "file.html"]
    assert cr.names_from_extensions("pdf") == []
    assert len(cr.names_from_extensions(["pdf"] * 99)) == cr.MAX_ATTACHMENT_NAMES


def test_a_name_that_reorders_its_letters_reaches_the_server_as_a_mark(client, scores, on):
    """The page strips the characters that reverse a name to read its
    extension: "invoice" + U+202E + "exe.pdf" would arrive as "pdf"."""
    assert cr.names_from_extensions(["bidi:pdf", "BIDI:pdf.exe", "bidi:", "bidi:../x", "pdf"]) == [
        "file\u202e.pdf",
        "file\u202e.pdf.exe",
        "file.pdf",
    ]
    assert cr.risky_attachment_names(cr.names_from_extensions(["bidi:pdf"])) == ["double_extension"]
    assert cr.risky_attachment_names(cr.names_from_extensions(["pdf"])) == []
    on("RISKY_ATTACHMENT_NAME_RULE")
    scores(text=0.05)
    scan = {
        "raw_text": WORDS,
        "sender_email": "service@unknownco.example",
        "client_context": {"origin": "gmail", "attachment_exts": ["bidi:pdf"]},
    }
    res = post(client, **scan)
    assert res["risky_attachments"] == ["double_extension"]
    assert res["verdict"] == "phishing" and res["forced_by"] == ["risky_attachment"]
    # The same name in a .eml, where the server reads it whole.
    res = post(client, raw_email_b64=eml(files={"invoice\u202eexe.pdf": b"MZ"}))
    assert res["risky_attachments"] == ["double_extension"]


def test_the_page_and_the_server_agree_on_documents_and_on_reordering_characters():
    """extension/lib/constants.js against backend/archive_analysis.py."""
    import re
    from pathlib import Path

    import archive_analysis

    root = Path(eb.__file__).parents[1]
    js = (root / "extension" / "lib" / "constants.js").read_text(encoding="utf-8")
    block = re.search(r"const DOCUMENT_EXTS = Object\.freeze\(\(([^;]+?)\)\.split", js).group(1)
    assert set(re.findall(r"[a-z0-9]+", block)) == archive_analysis.DOCUMENT_EXTS
    assert {"rtf", "csv", "eml", "docm", "xlsm", "pptm"} <= archive_analysis.DOCUMENT_EXTS
    bidi = re.search(r"const BIDI_RE = /\[([^\]]+)\]/;", js).group(1)
    assert bidi == "\\u200e\\u200f\\u202a-\\u202e\\u2066-\\u2069"
    spelt_out = (
        "\u200e\u200f" + "".join(map(chr, range(0x202A, 0x202F))) + "\u2066\u2067\u2068\u2069"
    )
    assert set(spelt_out) == archive_analysis._BIDI
    scan = (root / "extension" / "content_scripts" / "gmail_scan.js").read_text(encoding="utf-8")
    assert f'const BIDI_MARK = "{cr.BIDI_MARK}";' in scan
    # An item of attachment_exts keeps 54 characters: the longest end
    # (two extensions of 24 and a dot) with the mark in front.
    longest = cr.BIDI_MARK + "x" * 24 + "." + "y" * 24
    assert eb.ClientContext(attachment_exts=[longest + "zzz"]).attachment_exts == [longest]
    assert cr.names_from_extensions([longest]) == ["file\u202e." + longest[len(cr.BIDI_MARK) :]]


ENCODED_NAME = "=?UTF-8?B?ZmFjdHVyZS5wZGYuZXhl?="  # facture.pdf.exe


def _mail_with_file(header_name: str) -> bytes:
    return (
        b"From: a@b.example\r\nSubject: x\r\nMIME-Version: 1.0\r\n"
        b'Content-Type: multipart/mixed; boundary="b"\r\n\r\n'
        b"--b\r\nContent-Type: text/plain\r\n\r\nhello\r\n"
        b"--b\r\nContent-Type: application/octet-stream\r\n"
        b'Content-Disposition: attachment; filename="' + header_name.encode() + b'"\r\n\r\nMZ\r\n'
        b"--b--\r\n"
    )


def test_an_encoded_file_name_is_decoded_by_the_lenient_parser_too(monkeypatch):
    from email import message_from_bytes as parse
    from email import policy

    raw = _mail_with_file(ENCODED_NAME)
    assert cr.eml_attachment_names(raw) == ["facture.pdf.exe"]
    # The lenient parser returns the words as written: no extension.
    lenient = parse(raw, policy=policy.compat32)
    assert [p.get_filename() for p in lenient.walk()][-1] == ENCODED_NAME
    assert cr._part_names(lenient, strict=False) == ["facture.pdf.exe"]

    # The standard parser fails on a name: the message is read again.
    def standard_fails(data, policy):
        if policy is not lenient.policy:
            raise ValueError("a header the standard parser rejects")
        return parse(data, policy=policy)

    monkeypatch.setattr(cr, "message_from_bytes", standard_fails)
    assert cr.eml_attachment_names(raw) == ["facture.pdf.exe"]
    assert cr.risky_attachment_names(cr.eml_attachment_names(raw)) == [
        "double_extension",
        "program",
    ]


def test_decoding_a_file_name_never_fails():
    assert cr._decoded_name("plain.pdf") == "plain.pdf"
    assert cr._decoded_name("=?ISO-8859-1?Q?re=E7u.pdf.exe?=") == "reçu.pdf.exe"
    assert cr._decoded_name("=?UTF-8?B?ZmFj?= =?UTF-8?B?dHVyZS5leGU=?=") == "facture.exe"
    for odd in ("=?nope?B?!!!?=", "=?UTF-8?B?", "=?", "a=?b"):
        assert isinstance(cr._decoded_name(odd), str)


def test_risky_attachment_off_names_are_not_read(client, scores):
    scores(text=0.60)
    res = post(client, raw_email_b64=eml(files={"invoice.pdf.exe": b"MZ", "form.html": b"<p>"}))
    assert res["verdict"] == "safe" and "risky_attachments" not in res


def test_risky_attachment_on_a_name_that_runs_something_decides(client, scores, on):
    on("RISKY_ATTACHMENT_NAME_RULE")
    scores(text=0.05)
    res = post(client, raw_email_b64=eml(files={"invoice.pdf.exe": b"MZ"}))
    assert res["risky_attachments"] == ["double_extension", "program"]
    assert res["verdict"] == "phishing" and res["forced_by"] == ["risky_attachment"]
    res = post(client, raw_email_b64=eml(files={"report.pdf": b"%PDF"}))
    assert res["risky_attachments"] == [] and res["verdict"] == "safe"


def test_risky_attachment_on_an_attached_page_needs_the_wording_too(client, scores, on):
    on("RISKY_ATTACHMENT_NAME_RULE")
    raw = eml(files={"statement.html": b"<form>"})
    scores(text=0.30)
    res = post(client, raw_email_b64=raw)
    assert res["risky_attachments"] == ["web_page"]
    assert res["verdict"] == "safe" and res["forced_by"] == []
    scores(text=0.60)
    res = post(client, raw_email_b64=raw)
    assert res["verdict"] == "phishing" and res["forced_by"] == ["risky_attachment"]


def test_risky_attachment_on_reads_the_extensions_of_the_page(client, scores, on):
    on("RISKY_ATTACHMENT_NAME_RULE")
    scores(text=0.05)
    scan = {
        "raw_text": WORDS,
        "sender_email": "billing@unknownco.example",
        "client_context": {"origin": "gmail", "gmail_in_inbox": True, "attachment_exts": ["iso"]},
    }
    res = post(client, **scan)
    assert res["trust_path"] == "gmail_inbox_soft"
    assert res["risky_attachments"] == ["disk_image"]
    assert res["verdict"] == "phishing" and res["forced_by"] == ["risky_attachment"]
    scan["client_context"]["attachment_exts"] = ["pdf", "docx"]
    assert post(client, **scan)["verdict"] == "safe"


def test_risky_attachment_on_a_proven_sender_is_flagged_only(client, scores, on):
    on("RISKY_ATTACHMENT_NAME_RULE")
    scores(text=0.05)
    signed = (
        "dkim=pass header.i=@unknownco.example; spf=pass smtp.mailfrom=unknownco.example; "
        "dmarc=pass header.from=unknownco.example"
    )
    res = post(client, raw_email_b64=eml(auth=signed, files={"tool.exe": b"MZ"}))
    assert res["trust_path"] == "crypto_verified"
    assert res["risky_attachments"] == ["program"]
    assert res["verdict"] == "safe" and res["forced_by"] == []


# ALIGNED_IGNORES_FOOTER_LINKS
SENDER = "News <news@attacker-news.example>"
UNSUBSCRIBE = "https://attacker-news.example/unsubscribe?u=1"
LURE = "https://login-portal.example/signin"


def test_footer_links():
    for url in (
        UNSUBSCRIBE,
        "https://unsubscribe.shop.example/u/1",
        "https://shop.example/email/preferences",
        "https://shop.example/privacy-policy",
        "https://shop.example/fr/mentions-legales",
        "https://shop.example/se-desinscrire?id=1",
        "https://shop.example/legal/terms",
        "https://shop.example/CGV",
        "https://shop.example/opt-out",
        # A query or a fragment straight after the host, with no "/".
        "https://shop.example?unsubscribe=1",
        "https://www.shop.example?action=opt-out&u=7",
        "https://shop.example#privacy",
        "https://user@shop.example:8443?unsubscribe=1",
        "HTTPS://Shop.Example?Unsubscribe=1",
    ):
        assert footer_link(url), url
    for url in (
        "https://shop.example/",
        "https://shop.example/account/signin",
        "https://shop.example/orders/123",
        "https://privacy.example/",  # the organisation's own name
        "https://shop.example/terminal",
        "https://shop.example/unsubtle",
        "https://shop.example?page=orders",
        "https://shop.example",
        "https://unsubscribe@shop.example/orders",  # a user name is not the address
    ):
        assert not footer_link(url), url


def test_footer_off_an_unsubscribe_link_counts_as_a_link_to_the_sender():
    counts = link_profile([UNSUBSCRIBE, LURE], SENDER)
    assert set(counts) == RELEASE_LINK_COUNTS
    assert counts["aligned"] == 1 and not links_elsewhere_only(counts)


def test_footer_on_it_no_longer_hides_links_that_lead_elsewhere(on):
    on("ALIGNED_IGNORES_FOOTER_LINKS")
    counts = link_profile([UNSUBSCRIBE, LURE], SENDER)
    assert counts["aligned"] == 0 and counts["footer"] == 1 and counts["links"] == 2
    assert links_elsewhere_only(counts)
    # A real link to the sender's site still counts.
    counts = link_profile([UNSUBSCRIBE, LURE, "https://attacker-news.example/offers"], SENDER)
    assert counts["aligned"] == 1 and not links_elsewhere_only(counts)
    # Someone else's unsubscribe link is not the sender's footer.
    counts = link_profile(["https://other.example/unsubscribe"], SENDER)
    assert counts["footer"] == 0 and counts["other"] == 1


def test_footer_decides_on_the_signed_path_only_when_on(client, scores, on):
    signed = (
        "dkim=pass header.i=@attacker-news.example; spf=pass "
        "smtp.mailfrom=attacker-news.example; dmarc=pass header.from=attacker-news.example"
    )
    html = f'<p>{WORDS}</p><a href="{LURE}">Sign in</a><a href="{UNSUBSCRIBE}">Unsubscribe</a>'
    raw = eml(sender=SENDER, auth=signed, html=html)
    scores(text=0.60)
    res = post(client, raw_email_b64=raw)
    assert res["trust_path"] == "crypto_verified" and res["verdict"] == "safe"
    on("ALIGNED_IGNORES_FOOTER_LINKS")
    res = post(client, raw_email_b64=raw)
    assert res["verdict"] == "phishing" and res["forced_by"] == ["links_elsewhere"]
    assert res["link_alignment"]["footer"] == 1 and res["links_elsewhere"] is True


# FREE_REPLY_TO_RULE
def test_a_reply_to_on_a_free_mailbox():
    def free(sender, reply_to):
        return cr.free_reply_to({"from": sender, "reply-to": reply_to})

    assert free("Billing <billing@corp.example>", "collect.payments@gmail.com")
    assert free("billing@corp.example", "Accounts <x@proton.me>")
    assert not free("ana@gmail.com", "ana@outlook.com")  # a person with two mailboxes
    assert not free("billing@corp.example", "support@corp.example")
    assert not free("billing@corp.example", "x@other-company.example")
    assert not free("billing@corp.example", "x@gmail.com.evil.example")
    assert not cr.free_reply_to({"from": "billing@corp.example"})
    assert not cr.free_reply_to({"reply-to": "x@gmail.com"})


def test_free_reply_to_off_counts_as_any_other_reply_to(client, scores):
    scores(text=0.60)
    res = post(client, raw_email_b64=eml(reply_to="collect.payments@gmail.com"))
    assert res["verdict"] == "safe" and "free_reply_to" not in res
    assert res["agents"]["metadata"]["phishing_probability"] == pytest.approx(0.70)


def test_free_reply_to_on_adds_to_the_sender_score_under_phishing_wording(client, scores, on):
    on("FREE_REPLY_TO_RULE")
    raw = eml(reply_to="collect.payments@gmail.com")
    scores(text=0.60)
    res = post(client, raw_email_b64=raw)
    assert res["free_reply_to"] is True
    assert res["agents"]["metadata"]["phishing_probability"] == pytest.approx(1.0)
    assert res["verdict"] == "phishing" and res["forced_by"] == ["confident_sender"]
    # Calm wording: shown, but the score is left alone.
    scores(text=0.40)
    res = post(client, raw_email_b64=raw)
    assert res["free_reply_to"] is True and res["verdict"] == "safe"
    assert res["agents"]["metadata"]["phishing_probability"] == pytest.approx(0.70)
    # Replies to another company: the rule of the release, nothing more.
    scores(text=0.60)
    res = post(client, raw_email_b64=eml(reply_to="x@other-company.example"))
    assert res["free_reply_to"] is False and res["verdict"] == "safe"


def test_free_reply_to_on_never_lifts_the_sender_score_of_a_trusted_sender(client, scores, on):
    """The rule ran after the ceiling of a trusted sender and took its
    sender score from 0.05 to 0.50."""
    trusted = sorted(st.TRUSTED_DOMAINS)[0]
    signed = (
        f"dkim=pass header.i=@{trusted}; spf=pass smtp.mailfrom={trusted}; "
        f"dmarc=pass header.from={trusted}"
    )
    raw = eml(sender=f"Billing <billing@{trusted}>", auth=signed, reply_to="team.billing@gmail.com")
    scores(text=0.60)
    off = post(client, raw_email_b64=raw)
    assert off["trust_path"] == "trusted_sender"
    on("FREE_REPLY_TO_RULE")
    res = post(client, raw_email_b64=raw)
    assert res["trust_path"] == "trusted_sender" and res["free_reply_to"] is True
    assert res["agents"]["metadata"]["phishing_probability"] <= settings.TRUSTED_META_CEILING
    assert res["agents"]["metadata"] == off["agents"]["metadata"]
    assert res["fused_score"] == off["fused_score"] and res["verdict"] == off["verdict"] == "safe"
    # A signed sender that is not on the allowlist is still concerned.
    other = (
        "dkim=pass header.i=@unknownco.example; spf=pass smtp.mailfrom=unknownco.example; "
        "dmarc=pass header.from=unknownco.example"
    )
    res = post(client, raw_email_b64=eml(auth=other, reply_to="team.billing@gmail.com"))
    assert res["trust_path"] == "crypto_verified"
    assert res["agents"]["metadata"]["phishing_probability"] >= settings.FREE_REPLY_TO_WEIGHT


# EXTRA_BRANDS
EXTRA_IMPOSTORS = {
    "URSSAF <contact@cotisations-info.example>": "urssaf",
    "Doctolib <rdv@sante-rappel.example>": "doctolib",
    "SNCF Connect <billets@voyage-info.example>": "sncf",
    "Votre conseiller CIC <x@banque-info.example>": "cic",
    "LCL <x@banque-info.example>": "lcl",
    "Revolut <x@card-review.example>": "revolut",
    "FCMB <alerts@bank-notice.example>": "fcmb",
    "Wema Bank <alerts@bank-notice.example>": "wema bank",
    "Sterling Bank <alerts@bank-notice.example>": "sterling bank",
}
EXTRA_OWN = [
    "URSSAF <ne-pas-repondre@info.urssaf.fr>",
    "Urssaf <x@acoss.fr>",
    "Doctolib <no-reply@doctolib.fr>",
    "Doctolib <no-reply@email.doctolib.com>",
    "SNCF Connect <x@mail.sncf-connect.com>",
    "SNCF Connect <x@mail.sncfconnect.com>",
    "SNCF <x@info.sncf.com>",
    "SNCF Connect <x@connect.sncf>",
    "SNCF Voyageurs <x@info.sncf-voyageurs.com>",
    "SNCF <x@oui.sncf>",
    "OUIGO by SNCF <ne-pas-repondre@pasngr.ouigo.com>",
    "CIC <x@cic.fr>",
    "LCL <x@securite.lcl.fr>",
    "Revolut <no-reply@revolut.com>",
    "FCMB <customerservice@fcmb.com>",
    "Wema Bank <purpleconnect@wemabank.com>",
    "Sterling Bank <customercare@sterling.ng>",
]


@pytest.mark.parametrize("header", [*EXTRA_IMPOSTORS, *EXTRA_OWN])
def test_extra_brands_off_these_names_are_not_brands(header):
    assert st.impersonated_brand(header) is None


@pytest.mark.parametrize("header,brand", EXTRA_IMPOSTORS.items())
def test_extra_brands_on_the_name_over_another_address_is_impersonation(header, brand, on):
    on("EXTRA_BRANDS")
    assert st.impersonated_brand(header) == brand


@pytest.mark.parametrize("header", EXTRA_OWN)
def test_extra_brands_on_their_own_domains_are_theirs(header, on):
    on("EXTRA_BRANDS")
    assert st.impersonated_brand(header) is None


def test_extra_brands_leave_ordinary_words_and_the_first_table_alone(on):
    on("EXTRA_BRANDS")
    for header in (
        "Wise Owl Books <hello@wise-owl.example>",  # Wise is left out on purpose
        "Fidelity <x@invest.example>",
        "The sterling team <x@corp.example>",  # "sterling bank" is the name
        "Cic and co <x@corp.example>",  # three letters need capitals
        "Ana Silva <ana@corp.example>",
    ):
        assert st.impersonated_brand(header) is None, header
    assert st.impersonated_brand("PayPal <x@evil.example>") == "paypal"
    assert st.impersonated_brand("PayPal <service@paypal.com>") is None
    assert list(st._brands())[: len(known_domains.BRANDS)] == list(known_domains.BRANDS)


UK_SUBSIDIARIES = ["GTBank <info@gtbankuk.com>", "Zenith Bank <info@mail.zenith-bank.co.uk>"]


@pytest.mark.parametrize("header", UK_SUBSIDIARIES)
def test_uk_subsidiaries_belong_to_their_bank_whatever_the_settings(header, on, monkeypatch):
    """Two false alarms of the rule that is always on, like usps.gov:
    the banks' own United Kingdom domains are in BRANDS."""
    assert st.impersonated_brand(header) is None
    on("EXTRA_BRANDS")
    monkeypatch.setattr(settings, "BRAND_CCTLD_STRICT", True)
    assert st.impersonated_brand(header) is None


def test_uk_subsidiaries_own_one_domain_each_not_a_label(on):
    """Written out as whole domains, they open nothing: the label on any
    other ending is still an impostor, and it is not a name the domain
    rules look for one letter away."""
    for extra in (False, True):
        on("EXTRA_BRANDS", extra)
        assert st.impersonated_brand("GTBank <info@gtbankuk.example>") == "gtbank"
        assert st.impersonated_brand("GTBank <info@gtbankuk.net>") == "gtbank"
        assert st.impersonated_brand("GTBank <info@gtbankuk.com.evil.example>") == "gtbank"
        assert st.impersonated_brand("Zenith Bank <info@zenith-bank.example>") == "zenith bank"
        assert st.impersonated_brand("Zenith Bank <info@zenith-bank.com>") == "zenith bank"
        names = {n for group in st._domain_names().values() for n in group}
        assert "gtbankuk" not in names and "zenith-bank" not in names
        assert st.brand_in_domain("gtbankuk.example") is None
        assert st.brand_in_domain("gtbanuk.example") is None
    assert "gtbankuk.com" in known_domains.BRANDS["gtbank"]
    assert "zenith-bank.co.uk" in known_domains.BRANDS["zenith bank"]
    assert not hasattr(known_domains, "EXTRA_BRAND_DOMAINS")


@pytest.mark.parametrize("header", ["Airtel <x@airtel.in>", "Airtel <care@mail.airtel.in>"])
def test_airtel_in_india_is_airtel_whatever_the_settings(header, on, monkeypatch):
    """A false alarm of the rule that is always on: Airtel writes to its
    customers in India from airtel.in."""
    assert st.impersonated_brand(header) is None
    on("EXTRA_BRANDS")
    monkeypatch.setattr(settings, "BRAND_CCTLD_STRICT", True)
    assert st.impersonated_brand(header) is None


def test_airtel_owns_that_one_indian_domain_and_no_other(on, monkeypatch):
    """Written out as a whole domain: the country code is not given to
    every brand, and the dotted entry is not a name looked for in domains."""
    assert "in" not in st._HOME_CCTLDS
    assert st.impersonated_brand("Airtel <x@airtel-in.example>") == "airtel"
    assert st.impersonated_brand("Airtel <x@airtel.in.evil.example>") == "airtel"
    assert st.impersonated_brand("PayPal <x@paypal.in>") == "paypal"
    for extra in (False, True):
        on("EXTRA_BRANDS", extra)
        names = {n for group in st._domain_names().values() for n in group}
        assert "airtel.in" not in names and not any("." in n for n in names)
        assert st._domain_names()["airtel"] == {"airtel"}
    monkeypatch.setattr(settings, "IMPERSONATION_DOMAIN_RULE", True)
    assert st.impersonated_brand("Service <x@airtel-in.example>") == "airtel"
    assert st.impersonated_brand("Service <x@airtel.in>") is None


def test_sterling_is_a_display_name_only(on):
    on("EXTRA_BRANDS")
    names = {n for group in st._domain_names().values() for n in group}
    assert "sterling" not in names and "sterlingbank" in names
    for domain in (
        "sterling-capital.example",
        "sterling-silver.example",
        "sterling-secure.example",
        "stirling.example",
        "stirling-council.example",
        "stirlingbank.example",
    ):
        assert st.brand_in_domain(domain) is None, domain
    assert st.brand_in_domain("sterlingbank-login.example") == "sterling bank"
    assert st.impersonated_brand("Sterling Bank <x@sterling-capital.example>") == "sterling bank"
    assert st.impersonated_brand("Sterling Bank <customercare@sterling.ng>") is None


def test_extra_brands_on_artel_and_revolt_are_not_airtel_and_revolut(on):
    for extra in (False, True):
        on("EXTRA_BRANDS", extra)
        for domain in (
            "artel.example",
            "artel-group.example",
            "revolt.example",
            "revolute.example",
        ):
            assert st.brand_in_domain(domain) is None, (domain, extra)
    assert st.brand_in_domain("revolut-secure.example") == "revolut"
    assert st.brand_in_domain("airtel-login.example") == "airtel"


def test_mondial_relay_has_its_name_in_luxembourg(monkeypatch):
    monkeypatch.setattr(settings, "BRAND_CCTLD_STRICT", True)
    assert st.impersonated_brand("Mondial Relay <info@mondialrelay.lu>") is None
    assert st.impersonated_brand("Mondial Relay <info@mondialrelay.de>") == "mondial relay"


def test_extra_brands_decide_the_verdict_only_when_on(client, on):
    scan = {
        "raw_text": WORDS,
        "sender_email": "contact@cotisations-info.example",
        "sender_name": "URSSAF",
    }
    off = post(client, **scan)
    assert off["verdict"] == "safe" and off["sender_auth"]["impersonation"] is None
    on("EXTRA_BRANDS")
    res = post(client, **scan)
    assert res["verdict"] == "phishing" and res["forced_by"] == ["confident_sender"]
    assert res["sender_auth"]["impersonation"]["brand"] == "urssaf"


def test_extra_brands_also_feed_the_rules_that_read_a_domain(on):
    assert st.brand_in_domain("doctolib-rdv.example") is None
    assert cr.shown_domain("Sign in at revolut.com") == ""
    on("EXTRA_BRANDS")
    assert st.brand_in_domain("doctolib-rdv.example") == "doctolib"
    assert st.brand_in_domain("sncf-voyageurs-remboursement.example") == "sncf"
    assert st.brand_in_domain("ouigo-billets.example") is None  # five letters, not a name
    assert st.brand_in_domain("doctolib.fr") is None
    assert cr.shown_domain("Sign in at revolut.com") == "revolut.com"


# TEXT_MAX_LENGTH
def test_text_max_length_is_a_number_of_tokens_up_to_512(monkeypatch):
    for value, expected in (
        ("512", 512),
        ("384", 384),
        ("0", 0),
        ("", 0),
        ("9999", 512),
        ("-5", 0),
        ("many", 0),
        ("1.5", 0),
    ):
        monkeypatch.setenv("SOME_LENGTH", value)
        assert settings._tokens("SOME_LENGTH", 512) == expected, value
    monkeypatch.delenv("SOME_LENGTH")
    assert settings._tokens("SOME_LENGTH", 512) == 0


def test_text_max_length_off_the_models_own_number_is_used(tmp_path):
    assert tm.read_meta(tmp_path)["max_length"] == settings.MAX_LEN == 256
    (tmp_path / tm.META_FILE).write_text('{"max_length": 128, "temperature": 1.3}')
    assert tm.read_meta(tmp_path)["max_length"] == 128


def test_text_max_length_on_replaces_the_models_number(tmp_path, on):
    on("TEXT_MAX_LENGTH", 512)
    assert tm.read_meta(tmp_path)["max_length"] == 512
    (tmp_path / tm.META_FILE).write_text('{"max_length": 128, "temperature": 1.3}')
    meta = tm.read_meta(tmp_path)
    assert meta["max_length"] == 512 and meta["temperature"] == 1.3


# TEXT_LANG_CALIBRATION
PER_LANGUAGE = {
    "en": {"temperature": 1.2, "override_threshold": 0.9, "n": 900},
    "fr": {"temperature": 2.0, "override_threshold": 0.95, "n": 400},
    "other": {"temperature": 1.5, "override_threshold": 0.8, "n": 60},
}
FRENCH = "Bonjour, votre colis est en attente. Merci de confirmer votre adresse pour la livraison."
ENGLISH = "Hello, your parcel is waiting. Please confirm your address so that we can deliver it."


@pytest.fixture
def model(monkeypatch):
    """A loaded model whose metadata can hold a per-language block, and
    the temperature each scoring was asked with."""
    meta = {"normalize": False, "max_length": 256, "temperature": 1.3, "override_threshold": 0.7}
    monkeypatch.setattr(
        tm, "STATE", {"tokenizer": None, "model": None, "device": "cpu", "meta": meta}
    )
    asked: list[float] = []

    def proba(_tok, _model, _device, used, texts):
        asked.append(used["temperature"])
        return np.array([[0.4, 0.6]] * len(texts))

    monkeypatch.setattr(tm, "_proba", proba)
    return meta, asked


def test_lang_calibration_off_the_block_is_not_read(model, monkeypatch):
    meta, asked = model
    meta["per_language"] = PER_LANGUAGE
    import language

    monkeypatch.setattr(language, "detect_language", lambda _t: pytest.fail("language looked up"))
    assert tm.text_agent(FRENCH) == pytest.approx(0.6) and asked == [1.3]
    assert tm.override_threshold() == 0.7 and tm.override_threshold("fr") == 0.7
    assert tm.language_values("fr") == {}


def test_lang_calibration_on_each_language_gets_its_values(model, on):
    meta, asked = model
    meta["per_language"] = PER_LANGUAGE
    on("TEXT_LANG_CALIBRATION")
    tm.text_agent(FRENCH)
    tm.text_agent(ENGLISH)
    tm.text_agent("Hallo, Ihr Paket wartet. Bitte bestätigen Sie Ihre Adresse für die Lieferung.")
    assert asked == [2.0, 1.2, 1.5]
    assert tm.override_threshold("fr") == 0.95 and tm.override_threshold("en") == 0.9
    assert tm.override_threshold("de") == 0.8 and tm.override_threshold("und") == 0.8
    # A caller that gives no language keeps the model's usual threshold.
    assert tm.override_threshold() == 0.7


def test_lang_calibration_on_a_model_without_the_block_is_unchanged(model, on, monkeypatch):
    _meta, asked = model
    on("TEXT_LANG_CALIBRATION")
    import language

    monkeypatch.setattr(language, "detect_language", lambda _t: pytest.fail("language looked up"))
    tm.text_agent(FRENCH)
    assert asked == [1.3] and tm.override_threshold("fr") == 0.7


@pytest.mark.parametrize(
    "block",
    [
        "yes",
        [],
        {"fr": "hot"},
        {"fr": {"temperature": "2", "override_threshold": None}},
        {"fr": {"temperature": 0, "override_threshold": 7}},
        {"fr": {"temperature": True, "override_threshold": 0.2}},
        {"en": {"temperature": 1.2}},  # no entry for French, none for "other"
    ],
)
def test_lang_calibration_on_a_block_that_cannot_be_used_is_ignored(model, on, block):
    meta, asked = model
    meta["per_language"] = block
    on("TEXT_LANG_CALIBRATION")
    tm.text_agent(FRENCH)
    assert asked == [1.3] and tm.override_threshold("fr") == 0.7


def test_lang_calibration_on_one_usable_value_is_enough(model, on):
    meta, asked = model
    meta["per_language"] = {"fr": {"override_threshold": 0.92}}
    on("TEXT_LANG_CALIBRATION")
    tm.text_agent(FRENCH)
    assert asked == [1.3] and tm.override_threshold("fr") == 0.92


def test_lang_calibration_decides_with_the_threshold_of_the_language(
    client, scores, on, monkeypatch
):
    meta = {"normalize": False, "max_length": 256, "temperature": 1.0, "override_threshold": 0.7}
    monkeypatch.setattr(tm, "STATE", {"meta": {**meta, "per_language": PER_LANGUAGE}})
    scan = {"raw_text": FRENCH, "sender_email": "info@unknownco.example"}
    scores(text=0.90)
    res = post(client, **scan)
    assert res["verdict"] == "phishing" and res["forced_by"] == ["confident_text"]
    on("TEXT_LANG_CALIBRATION")
    res = post(client, **scan)  # French needs 0.95 with this model
    assert res["language"]["code"] == "fr"
    assert res["verdict"] == "safe" and res["forced_by"] == []
    scores(text=0.96)
    assert post(client, **scan)["forced_by"] == ["confident_text"]


def split_words(text: str) -> str:
    """A zero-width space inside every word of two letters or more: the
    text shows the same and holds no word of any language as written."""
    return " ".join(w[:1] + "\u200b" + w[1:] if len(w) > 1 else w for w in text.split())


def test_lang_calibration_reads_one_language_for_the_temperature_and_the_threshold(
    client, scores, on, monkeypatch
):
    """text_agent read the language of the text as shown, /analyse that
    of the text as written: a padded French text got the French
    temperature and the threshold of "other"."""
    import language

    padded = split_words(FRENCH)
    assert language.detect_language(padded)["code"] != "fr"
    assert tm.reading_language(padded) == tm.reading_language(FRENCH) == "fr"
    meta = {"normalize": False, "max_length": 256, "temperature": 1.0, "override_threshold": 0.7}
    monkeypatch.setattr(tm, "STATE", {"meta": {**meta, "per_language": PER_LANGUAGE}})
    on("TEXT_LANG_CALIBRATION")
    scan = {"raw_text": padded, "sender_email": "info@unknownco.example"}
    scores(text=0.90)  # over the 0.8 of "other", under the 0.95 of French
    res = post(client, **scan)
    assert res["verdict"] == "safe" and res["forced_by"] == []
    scores(text=0.96)
    assert post(client, **scan)["forced_by"] == ["confident_text"]


def test_lang_calibration_the_text_agent_and_the_callers_ask_for_the_same_reading(
    model, on, monkeypatch
):
    meta, asked = model
    meta["per_language"] = PER_LANGUAGE
    on("TEXT_LANG_CALIBRATION")
    read: list[str] = []
    import language

    real = language.detect_language
    monkeypatch.setattr(language, "detect_language", lambda t: read.append(t) or real(t))
    padded = split_words(FRENCH)
    tm.text_agent(padded)
    assert set(asked) == {2.0}  # the French temperature
    assert tm.override_threshold(tm.reading_language(padded)) == 0.95
    assert set(read) == {FRENCH}  # always the text as shown


def attachment(client, text: str) -> dict:
    eb._RESULT_CACHE.clear()
    r = client.post(
        "/analyse_attachment",
        json={"content_b64": base64.b64encode(text.encode()).decode(), "filename": "note.txt"},
    )
    assert r.status_code == 200, r.text
    return r.json()


@pytest.mark.parametrize("pad", [False, True], ids=["plain", "padded"])
def test_lang_calibration_decides_an_attachment_with_the_threshold_of_its_language(
    client, scores, on, monkeypatch, pad
):
    meta = {"normalize": False, "max_length": 256, "temperature": 1.0, "override_threshold": 0.7}
    monkeypatch.setattr(tm, "STATE", {"meta": {**meta, "per_language": PER_LANGUAGE}})
    text = split_words(FRENCH) if pad else FRENCH
    scores(text=0.90)
    off = attachment(client, text)
    assert off["verdict"] == "phishing" and off["high_confidence_override"] is True
    on("TEXT_LANG_CALIBRATION")
    res = attachment(client, text)  # French needs 0.95 with this model
    assert res["verdict"] == "safe" and res["high_confidence_override"] is False
    scores(text=0.96)
    assert attachment(client, text)["high_confidence_override"] is True
    # English keeps its own threshold, 0.9.
    scores(text=0.92)
    assert attachment(client, ENGLISH)["high_confidence_override"] is True


@pytest.mark.parametrize(
    "shown",
    [
        "\uff50\uff41\uff59\uff50\uff41\uff4c\uff0e\uff43\uff4f\uff4d",  # full-width, dot included
        "paypal\u2024com",  # a one-dot leader for the dot
        "paypal\u3002com",  # an ideographic full stop
    ],
)
def test_a_dot_that_only_looks_like_one_is_read_in_an_eml_too(shown):
    """The ordinary dot only exists once the text is cleaned: the .eml
    reader must not drop the link before that."""
    evil = "https://evil.example/x"
    raw = base64.b64decode(eml(html=f'<a href="{evil}">{shown}</a>'))
    pairs = cr.eml_link_texts(raw)
    assert [url for _text, url in pairs] == [evil]
    assert cr.deceptive_links(pairs).decides == (evil,)


def test_a_bare_address_decides_even_after_a_mention_of_the_same_target():
    """An article-style mention first, the lure second, same target: the
    second link decides, whatever the order."""
    evil = "https://evil.example/x"
    mention = ("Why paypal.com changed its fees", evil)
    bare = ("https://www.paypal.com/signin", evil)
    for pairs in ([mention, bare], [bare, mention]):
        found = cr.deceptive_links(pairs)
        assert found.decides == (evil,) and found.with_wording == (), pairs
    assert cr.deceptive_links([mention]).with_wording == (evil,)
