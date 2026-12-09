"""
The analysis log (ANALYSIS_LOG=1): one JSON line per analysis, made of
fixed keys and fixed words only, and nothing when the setting is off.
"""

from __future__ import annotations

import base64
import json
import logging
import time

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

from tests.conftest import import_extension_backend  # noqa: E402

eb = import_extension_backend()
import settings  # noqa: E402
import structured_agents as sa  # noqa: E402
import text_model as tm  # noqa: E402

# Everything in this email that must never reach the log.
SUBJECT = "Zquarterly invoice 88417"
SENDER = "paula.zimmer@zexample-sender.test"
LINK = "https://zlogin.zexample-link.test/zpath?ztoken=1"
BODY = f"Hello Zebedee, please open {LINK} and confirm the zpayment today."
EMAIL = (
    f"From: Paula Zimmer <{SENDER}>\r\nTo: someone@zexample-rcpt.test\r\n"
    f"Subject: {SUBJECT}\r\nReceived: from zmail.zexample-sender.test ([203.0.113.77])\r\n"
    f"Content-Type: text/plain\r\n\r\n{BODY}\r\n"
).encode()
SECRETS = ("zquarterly", "88417", "zimmer", "zexample", "zlogin", "zpath", "ztoken", "zebedee")
SECRETS += ("zpayment", "203.0.113", "zreport")


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("REPUTATION_ENABLE_DBL", "0")
    monkeypatch.setattr(eb, "_REPUTATION_AVAILABLE", False)
    monkeypatch.setattr(eb, "PROXY_SECRET", "")
    monkeypatch.setattr(sa, "_URL_AGENT", None)
    monkeypatch.setattr(sa, "_METADATA_AGENT", None)
    monkeypatch.setattr(tm, "text_agent", lambda _body: 0.02)
    monkeypatch.setattr(tm, "explain", lambda _text: [{"word": "zpayment", "weight": 0.4}])
    eb._RESULT_CACHE.clear()
    yield TestClient(eb.app)
    eb._RESULT_CACHE.clear()


@pytest.fixture
def lines(monkeypatch, caplog):
    """The parsed lines of the analysis log, with the setting on."""
    monkeypatch.setattr(eb, "ANALYSIS_LOG", True)
    caplog.set_level(logging.INFO, logger="phishlens.analysis")

    def read() -> list[dict]:
        return [
            json.loads(r.getMessage()) for r in caplog.records if r.name == "phishlens.analysis"
        ]

    return read


def _email_request() -> dict:
    return {
        "raw_email_b64": base64.b64encode(EMAIL).decode(),
        "client_context": {"link_urls": [LINK], "sender_email": SENDER},
    }


def _check(line: dict) -> None:
    assert set(line) <= set(eb.ANALYSIS_LOG_KEYS)
    text = json.dumps(line).lower()
    for secret in SECRETS:
        assert secret not in text


def test_it_is_off_by_default(client, caplog):
    assert settings.ANALYSIS_LOG is False
    caplog.set_level(logging.INFO, logger="phishlens.analysis")
    assert client.post("/analyse", json=_email_request()).status_code == 200
    assert not [r for r in caplog.records if r.name == "phishlens.analysis"]


def test_analyse_writes_one_line_of_allowed_keys(client, lines):
    assert client.post("/analyse", json=_email_request()).status_code == 200
    (line,) = lines()
    _check(line)
    assert line["endpoint"] == "/analyse"
    assert line["verdict"] in ("phishing", "safe")
    assert line["trust_path"] == "default"
    assert line["auth_source"] in ("headers", "none")
    assert line["forced_by"] == []
    assert line["cached"] is False
    assert isinstance(line["duration_ms"], int)


def test_a_cached_answer_is_logged_as_cached(client, lines):
    client.post("/analyse", json=_email_request())
    client.post("/analyse", json=_email_request())
    first, second = lines()
    _check(second)
    assert (first["cached"], second["cached"]) == (False, True)
    assert second["verdict"] == first["verdict"]


def test_what_forced_the_verdict_is_named(client, lines, monkeypatch):
    monkeypatch.setattr(tm, "text_agent", lambda _body: 0.99)
    client.post("/analyse", json={"raw_text": BODY})
    (line,) = lines()
    _check(line)
    assert line["verdict"] == "phishing"
    assert line["forced_by"] == ["confident_text"]


def test_explain_has_no_verdict(client, lines):
    assert client.post("/explain", json={"raw_text": BODY}).status_code == 200
    assert client.post("/explain", json={"raw_text": BODY}).status_code == 200
    first, second = lines()
    for line in (first, second):
        _check(line)
        assert set(line) == {"endpoint", "cached", "duration_ms"}
        assert line["endpoint"] == "/explain"
    assert (first["cached"], second["cached"]) == (False, True)


def test_attachment_line_has_no_file_name(client, lines):
    if not eb._ATTACHMENTS_AVAILABLE:
        pytest.skip("attachment analysis not available")
    page = f"<html><body><p>{BODY}</p><a href='{LINK}'>zlogin</a></body></html>".encode()
    r = client.post(
        "/analyse_attachment",
        json={
            "content_b64": base64.b64encode(page).decode(),
            "filename": "zreport-88417.html",
            "mime_type": "text/html",
        },
    )
    assert r.status_code == 200
    (line,) = lines()
    _check(line)
    assert line["endpoint"] == "/analyse_attachment"
    assert line["trust_path"] == "default"
    assert "auth_source" not in line


def test_a_refused_request_writes_nothing(client, lines):
    assert client.post("/analyse", json={"raw_text": "   "}).status_code == 400
    assert lines() == []


def test_values_outside_the_fixed_lists_are_dropped():
    """Even if a response field held something else one day."""
    line = eb._analysis_line(
        "/analyse",
        time.monotonic(),
        {
            "verdict": "safe",
            "trust_path": "zexample-sender.test",
            "auth_source": SENDER,
            "forced_by": ["safe_browsing", LINK],
            "sender_domain": "zexample-sender.test",
        },
    )
    _check(line)
    assert line["verdict"] == "safe"
    assert "trust_path" not in line and "auth_source" not in line
    assert line["forced_by"] == ["safe_browsing"]


def test_model_cache_appears_once_the_model_is_loaded(monkeypatch):
    monkeypatch.setitem(tm.STATE, "from_cache", True)
    assert eb._analysis_line("/explain", time.monotonic())["model_cache"] is True
    monkeypatch.delitem(tm.STATE, "from_cache")
    assert "model_cache" not in eb._analysis_line("/explain", time.monotonic())
