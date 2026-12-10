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


def write_model(path, *, names=None, version=fx.FEATURES_VERSION, width=None):
    """A small real model on LEGIT and PHISHING, as a .skops agent file."""
    rows = np.array([fx.vector(u) for u in LEGIT + PHISHING] * 3)
    if width:
        rows = rows[:, :width]
    labels = np.array(([0] * len(LEGIT) + [1] * len(PHISHING)) * 3)
    scaler = StandardScaler().fit(rows)
    model = RandomForestClassifier(n_estimators=25, random_state=0).fit(
        scaler.transform(rows), labels
    )
    history = {} if version is None else {"features_version": version}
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
def test_the_features_are_the_contract_of_the_model():
    assert fx.FEATURES_VERSION == 2 and len(fx.FEATURE_NAMES) == 32
    assert len(set(fx.FEATURE_NAMES)) == 32
    for url in (*LEGIT, *PHISHING, "", "not an address", "https://[bad", "x" * 5000):
        values = fx.features(url)
        assert list(values) == fx.FEATURE_NAMES
        assert all(isinstance(v, float) and v == v for v in values.values()), url
        assert fx.vector(url) == [values[n] for n in fx.FEATURE_NAMES]
    lure = fx.features(LURE)
    assert lure["tld_high_abuse"] == 1.0 and lure["brand_outside_own_domain"] == 1.0
    assert lure["bait_words"] >= 3 and lure["is_https"] == 1.0
    assert fx.features("https://www.netflix.com/login")["brand_outside_own_domain"] == 0.0
    assert fx.org_domain("a.b.example.co.uk") == "example.co.uk"


def test_the_features_keep_their_own_tables_apart_from_the_rules():
    """A brand added to known_domains.py for a rule must not move the
    numbers a trained model was fitted on."""
    source = Path(fx.__file__).read_text(encoding="utf-8")
    imported = set(re.findall(r"^(?:from|import)\s+([\w.]+)", source, flags=re.MULTILINE))
    assert imported == {"__future__", "ipaddress", "math", "re", "collections", "urllib.parse"}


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
        ({"names": fx.FEATURE_NAMES[:-1], "width": 31}, "its 31 features are not the 32"),
        ({"names": [*fx.FEATURE_NAMES[1:], fx.FEATURE_NAMES[0]]}, "in the same order"),
        ({"width": 31}, "expects 31 features, not 32"),
        ({"version": 1}, "features version 1"),
        ({"version": None}, "features version None"),
    ],
    ids=["one feature short", "another order", "matrix of 31", "older version", "no version"],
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
