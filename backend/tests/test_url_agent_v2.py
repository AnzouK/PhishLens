"""
The second URL agent (URL_AGENT_V2, structured_agents.py, url_features_v2.py).

Off by default. On, a model trained on the features of url_features_v2.py
scores every link of an email, hidden ones included, in place of the
first forest. The model here is a small real one, trained in the test on
a few dozen addresses and written with the same function as the
published agents: nothing is mocked between the .skops file and the
answer of /analyse.
"""

from __future__ import annotations

import base64
import logging
import re
from email.message import EmailMessage
from pathlib import Path

import numpy as np
import pytest

pytest.importorskip("sklearn")
pytest.importorskip("skops")
pytest.importorskip("fastapi")
pytest.importorskip("httpx")  # TestClient transport

from fastapi.testclient import TestClient  # noqa: E402
from sklearn.ensemble import RandomForestClassifier  # noqa: E402
from sklearn.preprocessing import StandardScaler  # noqa: E402

from tests.conftest import import_extension_backend  # noqa: E402

eb = import_extension_backend()
import agent_io  # noqa: E402
import settings  # noqa: E402
import structured_agents as sa  # noqa: E402
import text_model as tm  # noqa: E402
import url_features_v2 as fx  # noqa: E402

LEGIT = [
    "https://www.example.org/",
    "https://news.example.org/2026/12/garden-notes",
    "https://shop.example.com/products/blue-mug?utm_source=newsletter",
    "https://docs.example.net/guide/getting-started",
    "https://example.co.uk/about/team",
    "https://university.example.edu/courses/biology-101",
    "https://blog.example.io/posts/release-notes-4-2",
    "https://www.example.fr/magasins/paris-15",
    "https://support.example.com/hc/en-us/articles/360001",
    "https://weekly-garden.example/issues/212",
    "https://my-little.example/orders/1042/tracking",
    "https://example.de/kontakt",
]
PHISHING = [
    "http://paypal-secure-login.top/verify/account",
    "https://secure-update-billing.xyz/login.php?id=83hd7",
    "http://192.0.2.44/webscr/signin",
    "https://micr0soft-account-verify.site/auth/confirm",
    "https://x7k2q9zt4.cfd/wallet/unlock",
    "http://apple.id-confirm.icu/password/recover",
    "https://netflix-billing-update.online/account/suspend",
    "https://a8f3.buzz/secure/login?next=verify",
    "http://user@validate-account.click/signin",
    "https://dhl-parcel-confirm.vip/invoice/update.html",
    "https://chronopost-suivi-colis.sbs/login/verify",
    "http://bank-login-secure.loan/auth/password",
]
LURE = "https://netflix-account-verify.icu/login/confirm"


# Phishing addresses with nothing but a random name on a cheap domain,
# for a model that learned that shape too (the last test of this file).
RANDOM_CHEAP = [
    "https://q7x2k9v4.site/a",
    "https://z8f3k1w6.site/b/c",
    "https://k2j9x4q7.top/open",
    "https://w5v8z3k1.xyz/r/1",
    "https://x9q2k7j4.site/go",
    "https://j4k8w2z6.icu/p",
    "https://v3x7q9k2.site/d/e",
    "https://k8z2j5x1.cfd/open",
]


def write_model(
    path,
    *,
    names=None,
    version=fx.FEATURES_VERSION,
    width=None,
    digest=fx.TABLES_DIGEST,
    more_phishing=(),
):
    """A small real model on LEGIT and PHISHING, as a .skops agent file."""
    phishing = [*PHISHING, *more_phishing]
    rows = np.array([fx.vector(u) for u in LEGIT + phishing] * 3)
    if width:
        rows = rows[:, :width]
    labels = np.array(([0] * len(LEGIT) + [1] * len(phishing)) * 3)
    scaler = StandardScaler().fit(rows)
    model = RandomForestClassifier(n_estimators=25, random_state=0).fit(
        scaler.transform(rows), labels
    )
    history = {} if version is None else {"features_version": version}
    if digest is not None:
        history["tables_digest"] = digest
    agent_io.dump_skops_state(
        {
            "model": model,
            "scaler": scaler,
            "feature_names": list(fx.FEATURE_NAMES if names is None else names),
            "training_history": history,
        },
        path,
    )
    return path


@pytest.fixture
def agents(monkeypatch):
    """No first model, no download: only what a test puts in place."""
    monkeypatch.setattr(sa, "_hf_fetch", lambda filename: None)
    for name in ("_URL_AGENT", "_METADATA_AGENT", "_FEATURE_EXTRACT", "_URL_AGENT_V2"):
        monkeypatch.setattr(sa, name, None)
    monkeypatch.delenv("URL_AGENT_PATH", raising=False)
    monkeypatch.delenv("URL_AGENT_V2_PATH", raising=False)


@pytest.fixture
def v2(agents, tmp_path, monkeypatch):
    """The setting on, the model file in place and loaded."""
    monkeypatch.setenv("URL_AGENT_V2_PATH", str(write_model(tmp_path / "url_agent_v2.skops")))
    monkeypatch.setattr(settings, "URL_AGENT_V2", True)
    sa.load()
    assert sa.url_v2_ready()


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("REPUTATION_ENABLE_DBL", "0")
    monkeypatch.setattr(eb, "_REPUTATION_AVAILABLE", False)
    monkeypatch.setattr(tm, "text_agent", lambda _body: 0.05)
    eb._RESULT_CACHE.clear()
    yield TestClient(eb.app)
    eb._RESULT_CACHE.clear()


def html_mail(html: str) -> dict:
    msg = EmailMessage()
    msg["From"] = "Delivery <info@unknownco.example>"
    msg["Subject"] = "Your parcel"
    msg.set_content(
        f"<html><body><p>Your parcel is waiting.</p>{html}</body></html>", subtype="html"
    )
    return {"raw_email_b64": base64.b64encode(msg.as_bytes()).decode()}


def scan(client, **request) -> dict:
    eb._RESULT_CACHE.clear()
    r = client.post("/analyse", json=request)
    assert r.status_code == 200, r.text
    return r.json()


HIDDEN = html_mail(f'<p><a href="{LURE}">Choose a date</a></p>')


# The features
N = len(fx.FEATURE_NAMES)


def test_the_features_are_the_contract_of_the_model():
    assert fx.FEATURES_VERSION == 3 and N == 38
    assert len(set(fx.FEATURE_NAMES)) == N
    for url in (*LEGIT, *PHISHING, "", "not an address", "https://[bad", "x" * 5000, "https://"):
        values = fx.features(url)
        assert list(values) == fx.FEATURE_NAMES
        assert all(isinstance(v, float) and v == v for v in values.values()), url
        assert fx.vector(url) == [values[n] for n in fx.FEATURE_NAMES]
    lure = fx.features(LURE)
    assert lure["tld_high_abuse"] == 1.0 and lure["brand_outside_own_domain"] == 1.0
    assert lure["bait_words"] >= 3 and lure["is_https"] == 1.0
    assert fx.features("https://www.netflix.com/login")["brand_outside_own_domain"] == 0.0
    assert fx.org_domain("a.b.example.co.uk") == "example.co.uk"
    # A feature that would teach "marketing parameters mean a safe link".
    assert "has_tracking_params" not in fx.FEATURE_NAMES
    assert "risky_path_ext" not in fx.FEATURE_NAMES


def test_the_features_read_the_brands_and_tables_of_the_rules():
    """One list of brands for the rules and for the model. A name added
    to known_domains.py widens what a feature sees, and TABLES_DIGEST
    says that the tables are no longer those of a trained model."""
    import known_domains
    import sender_trust

    assert fx.ALL_BRANDS == {**known_domains.BRANDS, **known_domains.EXTRA_BRANDS}
    assert fx.CHEAP_TLDS == known_domains.HIGH_ABUSE_TLDS | known_domains.SUSPICIOUS_TLDS
    assert sender_trust._BAIT_WORDS <= fx.BAIT_WORDS and fx.SIGN_IN_WORDS <= fx.BAIT_WORDS
    assert re.fullmatch(r"[0-9a-f]{16}", fx.TABLES_DIGEST)
    # Brands of the EXTRA_BRANDS setting count with the setting off: a
    # feature does not depend on how a server is set.
    assert settings.EXTRA_BRANDS is False
    assert fx.features("https://revolut-secure.example/")["brand_in_registered_label"] == 1.0
    # The file has no table of its own for them.
    source = Path(fx.__file__).read_text(encoding="utf-8")
    assert '"paypal":' not in source and '"bit.ly"' not in source
    # Everything is imported when the file is loaded: the training kit
    # loads it with the backend's folder on the path for that moment only.
    body = source.split("FEATURES_VERSION = ", 1)[1]
    assert not re.search(r"^\s+(?:import|from) ", body, flags=re.MULTILINE)


def feature(url: str, name: str) -> float:
    return fx.features(url)[name]


@pytest.mark.parametrize(
    "written",
    [
        "HTTPS:evil.tk/a",
        "https:\\\\evil.tk\\a",
        "https://%65vil.tk/a",
        "https://evil\u3002tk/a",
        "https://evil.tk./a",
        "  https://EVIL.TK/a",
    ],
)
def test_an_address_is_read_as_a_browser_reads_it(written):
    values, plain = fx.features(written), fx.features("https://evil.tk/a")
    # All but the two numbers read in the address as written.
    as_written = ("url_length", "percent_encoded")
    assert {k: v for k, v in values.items() if k not in as_written} == {
        k: v for k, v in plain.items() if k not in as_written
    }
    assert values["host_length"] == 7.0 and values["tld_high_abuse"] == 1.0
    assert values["is_https"] == 1.0 and values["path_depth"] == 1.0


def test_the_host_is_the_one_the_browser_opens():
    values = fx.features("https://www.paypal.com:443@evil.example/signin")
    assert values["has_userinfo"] == 1.0 and values["host_length"] == len("evil.example")
    assert fx.features("evil.tk/x")["is_https"] == 0.0
    assert fx.features("http://3232235777/a")["has_ip_host"] == 1.0


NOT_A_BRAND = [
    ("https://blog.example/amelioration-continue", "ameli"),
    ("https://amelioration.example/", "ameli"),
    ("https://pineapple.example/recipes", "apple"),
    ("https://blog.example/pineapple-cake", "apple"),
    ("https://market-outlook.example/2027", "outlook"),
    ("https://news.example/market-outlook", "outlook"),
    ("https://outlook.corp.example/owa", "outlook used by a company"),
    ("https://shop.example/p?utm_source=google&utm_campaign=paypal", "marketing values"),
    ("https://shop.example/p?ref=amazon&source=facebook&gclid=netflix", "marketing values"),
    ("https://ups-and-downs.example/blog", "ups"),
    ("https://blog.example/apple-pie", "apple"),
    ("https://www.youtube.com/google", "a brand on a brand's own site"),
    ("https://www.paypal.com/signin", "the brand's own domain"),
]


@pytest.mark.parametrize("url,why", NOT_A_BRAND)
def test_a_brand_is_a_whole_token_and_never_a_marketing_value(url, why):
    values = fx.features(url)
    for name in (
        "brand_outside_own_domain",
        "brand_in_registered_label",
        "brand_lookalike_label",
        "brand_in_subdomain",
        "brand_in_path",
    ):
        assert values[name] == 0.0, (name, why)


def test_where_a_brand_stands_in_an_address():
    label = fx.features("https://paypal-secure.example/a")
    assert label["brand_in_registered_label"] == 1.0 and label["brand_in_subdomain"] == 0.0
    sub = fx.features("https://paypal.com.evil.example/a")
    assert sub["brand_in_subdomain"] == 1.0 and sub["brand_in_registered_label"] == 0.0
    assert sub["tld_token_in_subdomain"] == 1.0 and sub["brand_outside_own_domain"] == 1.0
    gouv = fx.features("https://impots.gouv.fr.evil.top/")
    assert gouv["brand_in_subdomain"] == 1.0 and gouv["tld_token_in_subdomain"] == 1.0
    like = fx.features("https://micr0soft-account.example/a")
    assert like["brand_lookalike_label"] == 1.0 and like["brand_in_registered_label"] == 0.0
    path = fx.features("https://evil.example/paypal/login")
    assert path["brand_in_path"] == 1.0 and path["brand_outside_own_domain"] == 0.0
    assert feature("https://evil.example/r?next=paypal", "brand_in_path") == 1.0
    # An ordinary word or a short name counts next to a sign-in word.
    assert feature("https://apple.id-confirm.example/", "brand_in_subdomain") == 1.0
    assert feature("https://evil.example/apple-id/x", "brand_in_path") == 1.0
    assert feature("https://dhl-suivi-colis.example/", "brand_in_registered_label") == 1.0
    assert feature("https://dhl-fans.example/", "brand_in_registered_label") == 0.0
    # A country site is not a top-level domain inside a subdomain.
    assert feature("https://fr.shop.example/", "tld_token_in_subdomain") == 0.0
    assert feature("https://www.fr.shop.example/", "tld_token_in_subdomain") == 0.0


@pytest.mark.parametrize(
    "url,count",
    [
        ("https://blog.example/author/jane", 0),  # "auth" is not in "author"
        ("https://news.example/weekly-update", 0),
        ("https://news.example/security-news-digest", 0),
        ("https://shop.example/p?utm_content=login-account-verify", 0),
        ("https://shop.example/product?id=4", 0),
        ("https://evil.example/account-update", 2),
        ("https://evil.example/verify-your-account", 2),
        ("https://evil.example/login.php", 1),
        ("https://secure-login.example/", 2),
        ("https://news.security/", 0),  # a top-level domain is not a word of the address
        ("https://evil.example/a?next=verify", 1),
        # French
        ("https://evil.example/connexion", 1),
        ("https://evil.example/compte/securite", 2),
        ("https://evil.example/suivi-colis", 2),
        ("https://evil.example/livraison/facture", 2),
        ("https://evil.example/remboursement-paiement", 2),
    ],
)
def test_bait_words_are_counted_as_whole_tokens_in_groups_made_of_them(url, count):
    assert feature(url, "bait_words") == float(count)


def test_a_download_and_a_web_page_are_two_features():
    for ext in ("exe", "msi", "scr", "apk", "iso", "lnk", "vbs", "js", "hta", "zip", "sh", "elf"):
        values = fx.features(f"https://evil.example/files/update.{ext}")
        assert values["exec_download_ext"] == 1.0 and values["web_page_ext"] == 0.0, ext
    for ext in ("php", "html", "htm"):
        values = fx.features(f"https://evil.example/files/update.{ext}?a=1")
        assert values["web_page_ext"] == 1.0 and values["exec_download_ext"] == 0.0, ext
    plain = fx.features("https://evil.example/files/v1.2/notes")
    assert plain["web_page_ext"] == 0.0 and plain["exec_download_ext"] == 0.0


def test_the_shape_of_the_registered_label():
    assert feature("https://garden.example/", "label_vowel_ratio") == pytest.approx(2 / 6)
    assert feature("https://xkqzt.example/", "label_vowel_ratio") == 0.0
    assert feature("https://192.0.2.7/", "label_vowel_ratio") == 0.0
    assert feature("https://garden.example/", "label_letter_digit_switches") == 0.0
    assert feature("https://a1b2c3.example/", "label_letter_digit_switches") == 5.0
    assert feature("https://shop24.example/", "label_letter_digit_switches") == 1.0
    assert feature("https://my-shop-24.example/", "label_letter_digit_switches") == 0.0


# The setting off
def test_off_the_file_is_not_looked_for_and_the_first_agent_is_unchanged(
    agents, tmp_path, monkeypatch
):
    assert settings.URL_AGENT_V2 is False
    monkeypatch.setenv("URL_AGENT_V2_PATH", str(write_model(tmp_path / "url_agent_v2.skops")))
    asked = []
    resolve = sa._resolve_agent_file
    monkeypatch.setattr(
        sa, "_resolve_agent_file", lambda stem, env: asked.append(stem) or resolve(stem, env)
    )
    sa.load()
    assert asked == ["url_agent"] and not sa.url_v2_ready()
    assert sa.url_agent([LURE]) == sa.url_heuristic([LURE])


def test_off_health_and_analyse_are_those_of_the_release(agents, client):
    health = client.get("/health").json()
    assert "url_agent_v2" not in health and health["agents"]["url"] == "rules"
    res = scan(client, **HIDDEN)
    assert res["agents"]["url"]["source"] == "rules"
    assert res["agents"]["url"]["phishing_probability"] == sa.url_heuristic([LURE])
    assert res["verdict"] == "safe"


# The setting on
def test_on_every_link_is_scored_hidden_or_written(v2, client):
    assert client.get("/health").json()["url_agent_v2"] == "in_service"
    assert client.get("/health").json()["agents"]["url"] == "model_v2"
    for request in (
        HIDDEN,
        html_mail(f"<p>Go to {LURE} today.</p>"),
        {
            "raw_text": "Your parcel is waiting.",
            "sender_email": "info@unknownco.example",
            "client_context": {"origin": "gmail", "hidden_link_urls": [LURE]},
        },
    ):
        res = scan(client, **request)
        assert res["agents"]["url"]["source"] == "model_v2"
        assert res["agents"]["url"]["phishing_probability"] >= 0.85, request
    # The link score alone still does not decide (fusion.decide_email):
    # it needs a threat-intel hit or a strong link sign.
    assert scan(client, **HIDDEN)["forced_by"] == []
    calm = scan(
        client,
        **html_mail('<p><a href="https://news.example.org/2026/12/garden-notes">Read</a></p>'),
    )
    assert calm["agents"]["url"]["phishing_probability"] < 0.5 and calm["verdict"] == "safe"
    assert (
        scan(client, raw_text="No link at all in this message.")["agents"]["url"]["source"]
        == "none"
    )


def test_on_the_first_forest_is_no_longer_asked(v2, monkeypatch):
    class Forest:
        def get_prediction_with_confidence(self, _features):
            raise AssertionError("the first forest was asked")

    monkeypatch.setattr(sa, "_URL_AGENT", Forest())
    monkeypatch.setattr(sa, "_FEATURE_EXTRACT", object())
    assert sa.url_agent([LURE], body_text=f"open {LURE}") >= 0.85
    assert sa.url_agent([]) == 0.05


def test_on_the_score_never_goes_under_the_rules_and_known_sites_keep_them(v2):
    ip = "http://192.0.2.7/a"
    assert sa.url_agent([ip]) >= sa.url_heuristic([ip])
    known = "https://www.paypal.com/signin?country.x=FR&locale.x=fr_FR&verify=account-update-login"
    assert sa.v2_links([known]) == []
    assert sa.url_agent([known]) == sa.url_heuristic([known]) <= 0.10


def test_on_the_links_scored_are_bounded_one_per_host_first():
    many = [f"https://news.example.org/issue/{i}" for i in range(40)]
    picked = sa.v2_links([*many, LURE, "https://other.example/a", LURE])
    assert len(picked) == sa.URL_V2_MAX_LINKS == 30
    assert picked[:3] == [many[0], LURE, "https://other.example/a"]
    assert picked[3:] == many[1:28]
    assert sa.v2_links([]) == []


def test_on_a_failure_while_scoring_falls_back_to_the_first_agent(v2, monkeypatch, caplog):
    monkeypatch.setattr(
        sa._URL_AGENT_V2, "predict_proba", lambda _rows: (_ for _ in ()).throw(ValueError("boom"))
    )
    with caplog.at_level(logging.WARNING, logger="phishlens.structured_agents"):
        assert sa.url_agent([LURE]) == sa.url_heuristic([LURE])
    assert "url_agent v2 failed" in caplog.text


# The setting on, without a model the server can use
def test_on_without_the_file_a_warning_and_the_first_agent(agents, client, monkeypatch, caplog):
    monkeypatch.setattr(settings, "URL_AGENT_V2", True)
    with caplog.at_level(logging.WARNING, logger="phishlens.structured_agents"):
        sa.load()
    assert not sa.url_v2_ready()
    assert "URL_AGENT_V2 is on but url_agent_v2.skops was not found" in caplog.text
    health = client.get("/health").json()
    assert health["url_agent_v2"] == "not_loaded" and health["agents"]["url"] == "rules"
    res = scan(client, **HIDDEN)
    assert res["agents"]["url"]["source"] == "rules"
    assert res["agents"]["url"]["phishing_probability"] == sa.url_heuristic([LURE])


@pytest.mark.parametrize(
    "fault,said",
    [
        (
            {"names": fx.FEATURE_NAMES[:-1], "width": N - 1},
            f"its {N - 1} features are not the {N}",
        ),
        ({"names": [*fx.FEATURE_NAMES[1:], fx.FEATURE_NAMES[0]]}, "in the same order"),
        ({"width": N - 1}, f"expects {N - 1} features, not {N}"),
        ({"version": 2}, "features version 2"),
        ({"version": None}, "features version None"),
    ],
    ids=["one feature short", "another order", "one column short", "older version", "no version"],
)
def test_on_a_model_trained_on_other_features_is_refused(
    agents, tmp_path, monkeypatch, caplog, fault, said
):
    path = write_model(tmp_path / "url_agent_v2.skops", **fault)
    monkeypatch.setenv("URL_AGENT_V2_PATH", str(path))
    monkeypatch.setattr(settings, "URL_AGENT_V2", True)
    with caplog.at_level(logging.WARNING, logger="phishlens.structured_agents"):
        sa.load()
    assert not sa.url_v2_ready()
    assert "is refused" in caplog.text and said in caplog.text
    assert sa.url_agent([LURE]) == sa.url_heuristic([LURE])


@pytest.mark.parametrize("digest", ["0123456789abcdef", None], ids=["other tables", "none"])
def test_on_a_model_trained_with_other_tables_is_used_and_the_log_says_so(
    agents, tmp_path, monkeypatch, caplog, digest
):
    """A brand added to known_domains.py since the training: the
    features mean the same, so the model stays in service."""
    path = write_model(tmp_path / "url_agent_v2.skops", digest=digest)
    monkeypatch.setenv("URL_AGENT_V2_PATH", str(path))
    monkeypatch.setattr(settings, "URL_AGENT_V2", True)
    with caplog.at_level(logging.WARNING, logger="phishlens.structured_agents"):
        sa.load()
    assert sa.url_v2_ready()
    assert "trained with other brand and host tables" in caplog.text
    assert "should be retrained" in caplog.text


def test_on_the_same_tables_nothing_is_logged(v2, caplog):
    with caplog.at_level(logging.WARNING, logger="phishlens.structured_agents"):
        sa.load()
    assert sa.url_v2_ready() and "tables" not in caplog.text


@pytest.mark.parametrize("pickle_allowed", [False, True])
@pytest.mark.parametrize("name", ["url_agent_v2.joblib", "url_agent_v2.pkl", "url_agent_v2"])
def test_on_a_local_file_that_is_not_skops_is_refused_even_with_pickle_allowed(
    agents, tmp_path, monkeypatch, caplog, pickle_allowed, name
):
    """URL_AGENT_V2_PATH must end with .skops. The file here is a real
    pickle of a real model: with AGENTS_ALLOW_PICKLE=1 the first agent
    would load such a file, the second never does."""
    import joblib

    good = write_model(tmp_path / "url_agent_v2.skops")
    state = agent_io.load_skops_state(good)
    path = tmp_path / name
    joblib.dump(state, path)
    monkeypatch.setenv("URL_AGENT_V2_PATH", str(path))
    monkeypatch.setattr(settings, "URL_AGENT_V2", True)
    monkeypatch.setattr(sa, "AGENTS_ALLOW_PICKLE", pickle_allowed)
    opened = []
    monkeypatch.setattr(joblib, "load", lambda *a, **k: opened.append(a) or state)
    with caplog.at_level(logging.WARNING, logger="phishlens.structured_agents"):
        sa.load()
    assert not sa.url_v2_ready() and opened == []
    assert "is not a .skops file" in caplog.text and "never read as a pickle" in caplog.text
    assert sa.url_agent([LURE]) == sa.url_heuristic([LURE])
    # The same content under the right name loads.
    monkeypatch.setenv("URL_AGENT_V2_PATH", str(good))
    sa.load()
    assert sa.url_v2_ready()


def test_on_click_tracking_links_are_left_to_the_rules(v2):
    tracked = [
        "https://u123.ct.sendgrid.net/ls/click?upn=u001.x7k2q9zt4-verify-account-login",
        "https://shop.us1.list-manage.com/track/click?u=83hd7&id=secure-login",
        "https://tsp1-brevo.net/tr/cl/x7k2q9zt4_account_update",
    ]
    assert sa.v2_links(tracked) == []
    assert sa.url_agent(tracked) == sa.url_heuristic(tracked)
    # A look-alike of a tracker is not one, and a lure among them is scored.
    fake = "https://tsp1-brevo.net.evil.example/tr/cl/x"
    assert sa.v2_links([*tracked, fake, LURE]) == [fake, LURE]
    assert sa.url_agent([*tracked, LURE]) >= 0.85


def pdf_with_link(url: str) -> bytes:
    """A one-page PDF with one sentence and one clickable link."""
    pypdf = pytest.importorskip("pypdf")
    from pypdf.generic import (
        ArrayObject,
        DictionaryObject,
        NameObject,
        NumberObject,
        TextStringObject,
    )

    writer = pypdf.PdfWriter()
    page = writer.add_blank_page(width=300, height=200)
    annotation = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Annot"),
            NameObject("/Subtype"): NameObject("/Link"),
            NameObject("/Rect"): ArrayObject([NumberObject(n) for n in (20, 20, 200, 60)]),
            NameObject("/A"): DictionaryObject(
                {NameObject("/S"): NameObject("/URI"), NameObject("/URI"): TextStringObject(url)}
            ),
        }
    )
    page[NameObject("/Annots")] = ArrayObject([writer._add_object(annotation)])
    import io

    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


def test_on_the_links_of_an_attachment_are_scored_by_the_second_agent_too(
    agents, client, tmp_path, monkeypatch
):
    """/analyse_attachment calls the same url_agent: with the setting on,
    a link inside a document gets the second agent's score, where the
    first only scored links written in the document's text."""
    request = {
        "content_b64": base64.b64encode(pdf_with_link(LURE)).decode(),
        "filename": "notice.pdf",
    }

    def attachment() -> dict:
        eb._RESULT_CACHE.clear()
        r = client.post("/analyse_attachment", json=request)
        assert r.status_code == 200, r.text
        return r.json()

    off = attachment()
    assert off["attachment"]["extracted_urls_count"] == 1
    assert off["agents"]["url"]["phishing_probability"] == sa.url_heuristic([LURE])
    assert off["verdict"] == "safe"
    monkeypatch.setenv("URL_AGENT_V2_PATH", str(write_model(tmp_path / "url_agent_v2.skops")))
    monkeypatch.setattr(settings, "URL_AGENT_V2", True)
    sa.load()
    on = attachment()
    assert on["agents"]["url"]["phishing_probability"] >= 0.85
    # The fused score of an attachment is half its link score: it moves,
    # and here it crosses the threshold. The link score still does not
    # FORCE a verdict without a concrete sign (fusion.url_confirmed).
    assert on["fused_score"] > off["fused_score"] + 0.3
    assert on["verdict"] == "phishing" and on["high_confidence_override"] is False


def test_on_the_file_follows_the_conventions_of_the_other_agents(agents, tmp_path, monkeypatch):
    """Local path first, then the agents cache, then Hugging Face, under
    the name url_agent_v2.skops; the type allowlist; never a pickle."""
    import model_cache

    monkeypatch.setattr(settings, "URL_AGENT_V2", True)
    name = model_cache.folder_name(sa.HF_AGENTS_REPO, sa.HF_AGENTS_REVISION)
    cache = tmp_path / "cache"
    (cache / name).mkdir(parents=True)
    write_model(cache / name / "url_agent_v2.skops")
    monkeypatch.setattr(sa, "AGENTS_CACHE_DIR", cache)
    monkeypatch.setattr(sa, "AGENTS_DIR", tmp_path / "agents")
    sa.load()
    assert sa.url_v2_ready()
    assert (tmp_path / "agents" / name / "url_agent_v2.skops").is_file()

    # Nothing in the cache: Hugging Face is asked for that name, and a
    # pickle is never asked for, even with AGENTS_ALLOW_PICKLE.
    asked = []
    monkeypatch.setattr(sa, "AGENTS_CACHE_DIR", None)
    monkeypatch.setattr(sa, "AGENTS_ALLOW_PICKLE", True)
    monkeypatch.setattr(sa, "_hf_fetch", lambda filename: asked.append(filename))
    sa.load()
    assert not sa.url_v2_ready()
    assert "url_agent_v2.skops" in asked and "url_agent_v2.joblib" not in asked


def test_on_a_file_with_a_type_outside_the_allowlist_is_refused(agents, tmp_path, monkeypatch):
    import skops.io as sio

    path = tmp_path / "url_agent_v2.skops"
    sio.dump(
        {"model": logging.Formatter(), "scaler": None, "feature_names": fx.FEATURE_NAMES}, str(path)
    )
    monkeypatch.setenv("URL_AGENT_V2_PATH", str(path))
    monkeypatch.setattr(settings, "URL_AGENT_V2", True)
    sa.load()
    assert not sa.url_v2_ready()


# With HIGH_ABUSE_TLD_RULE
PLAIN_CHEAP = "https://k4q9x7z2.site/open"  # no brand, no word of a sign-in page, https


def test_with_the_abuse_tld_rule_a_hidden_cheap_link_is_judged_on_its_own_score(
    agents, client, tmp_path, monkeypatch
):
    """URL_AGENT_V2 and HIGH_ABUSE_TLD_RULE together, on a link behind a
    button, with calm wording (0.05) and nothing in the address.

    The outcome, stated: the rule reads the score the link agent gives
    to the cheap links themselves, and the second agent scores hidden
    links. So the email is forced when THAT model gives the link 0.85
    or more, and left alone under it. With the rule alone such a link
    is never caught (the first model does not see it); with the second
    agent the rule is as good, and as wrong, as that model is on cheap
    domains, which is why the two are measured together.
    """
    monkeypatch.setattr(settings, "HIGH_ABUSE_TLD_RULE", True)
    monkeypatch.setattr(settings, "URL_AGENT_V2", True)
    mail = html_mail(f'<p><a href="{PLAIN_CHEAP}">Choose a date</a></p>')
    assert not any(w in PLAIN_CHEAP for w in ("login", "verif", "account", "secur", "http:"))

    # A model that saw no such address: 0.85 is not reached, safe.
    monkeypatch.setenv("URL_AGENT_V2_PATH", str(write_model(tmp_path / "url_agent_v2.skops")))
    sa.load()
    res = scan(client, **mail)
    assert res["trust_path"] == "default" and res["agents"]["url"]["source"] == "model_v2"
    assert sa.url_agent([PLAIN_CHEAP]) < 0.85
    assert res["verdict"] == "safe" and res["forced_by"] == []

    # A model that learned random names on cheap domains: forced, though
    # the wording is calm and the fused score is under the threshold.
    other = tmp_path / "other"
    other.mkdir()
    path = write_model(other / "url_agent_v2.skops", more_phishing=RANDOM_CHEAP)
    monkeypatch.setenv("URL_AGENT_V2_PATH", str(path))
    sa.load()
    res = scan(client, **mail)
    assert sa.url_agent([PLAIN_CHEAP]) >= 0.85
    assert res["fused_score"] < res_threshold()
    assert res["verdict"] == "phishing" and res["forced_by"] == ["high_abuse_tld"]
    # That same model leaves an ordinary shop on such a domain alone.
    shop = html_mail('<p><a href="https://my-little.shop/products/blue-mug">The mug</a></p>')
    res = scan(client, **shop)
    assert sa.url_agent(["https://my-little.shop/products/blue-mug"]) < 0.85
    assert res["verdict"] == "safe" and res["forced_by"] == []
    # Without the rule the score alone decides nothing, as before.
    monkeypatch.setattr(settings, "HIGH_ABUSE_TLD_RULE", False)
    res = scan(client, **mail)
    assert res["verdict"] == "safe" and res["forced_by"] == []


def res_threshold() -> float:
    return settings.PATH_DEFAULT.threshold
