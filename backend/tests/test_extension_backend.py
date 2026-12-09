"""
Endpoint tests for the PhishLens API (extension_backend.py) and the
modules it wires: email_parsing, sender_trust, structured_agents.

The DistilBERT model is never loaded: TestClient is used without a
`with` block, so the lifespan hook does not run, and `text_agent` is
patched to return a fixed probability. The URL reputation cascade and
the Spamhaus DNS lookup are switched off. What is left is exactly the
logic we want to pin: request parsing, the heuristic agents, the trust
paths (trusted sender / crypto verified / Gmail inbox soft / default),
and the attachment scoring rules.
"""

from __future__ import annotations

import base64

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")  # TestClient transport

from fastapi.testclient import TestClient  # noqa: E402

from tests.conftest import import_extension_backend  # noqa: E402

eb = import_extension_backend()
import email_parsing as ep  # noqa: E402
import sender_trust as st  # noqa: E402
import structured_agents as sa  # noqa: E402
import text_model as tm  # noqa: E402


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


@pytest.fixture(autouse=True)
def _fresh_result_cache():
    """Each test patches the agents differently: never reuse a result.
    The rate limits are reset by conftest._fresh_rate_limits."""
    eb._RESULT_CACHE.clear()
    yield
    eb._RESULT_CACHE.clear()


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("REPUTATION_ENABLE_DBL", "0")
    monkeypatch.setattr(eb, "_REPUTATION_AVAILABLE", False)
    monkeypatch.setattr(sa, "_URL_AGENT", None)
    monkeypatch.setattr(sa, "_METADATA_AGENT", None)
    monkeypatch.setattr(tm, "text_agent", lambda _body: 0.02)
    return TestClient(eb.app)


def text_score(monkeypatch, p: float):
    monkeypatch.setattr(tm, "text_agent", lambda _body: p)


# Small pure helpers
class TestHelpers:
    def test_sender_domain(self):
        assert st.sender_domain('"Bank" <alerts@GTBank.com>') == "gtbank.com"
        assert st.sender_domain("") is None
        assert st.sender_domain("no-at-sign") is None

    def test_trusted_domain_and_subdomain(self):
        assert st.is_trusted_domain("gtbank.com")
        assert st.is_trusted_domain("mail.gtbank.com")
        assert not st.is_trusted_domain("gtbank.com.evil.tld")
        assert not st.is_trusted_domain("gmail.com")
        assert not st.is_trusted_domain(None)

    def test_verdict_label(self):
        assert eb._verdict_label(0.5) == "Phishing"
        assert eb._verdict_label(0.49) == "Safe"

    def test_parse_eml_extracts_body_urls_headers(self):
        raw = (
            b"From: a@b.com\r\nSubject: hi\r\nContent-Type: text/plain\r\n\r\n"
            b"see https://example.com/x please"
        )
        body, urls, headers = ep.parse_eml(raw)
        assert "please" in body
        assert urls == ["https://example.com/x"]
        assert headers["subject"] == "hi"

    def test_synthesized_auth_only_for_gmail(self):
        assert st.synthesize_auth_results({"origin": "outlook"}, "a@b.com") == ""
        assert st.synthesize_auth_results({"origin": "gmail"}, "a@b.com") == ""

    def test_synthesized_auth_aligned_gives_dmarc_pass(self):
        ctx = {"origin": "gmail", "gmail_signed_by": "mail.paypal.com"}
        h = st.synthesize_auth_results(ctx, "service@paypal.com")
        assert "dkim=pass" in h
        assert "dmarc=pass" in h

    def test_synthesized_auth_misaligned_no_dmarc(self):
        ctx = {"origin": "gmail", "gmail_signed_by": "evil.tld"}
        h = st.synthesize_auth_results(ctx, "service@paypal.com")
        assert "dkim=pass" in h
        assert "dmarc=pass" not in h


# Heuristic agents
class TestHeuristicAgents:
    def test_url_agent_no_urls_is_low(self, monkeypatch):
        monkeypatch.setattr(sa, "_URL_AGENT", None)
        assert sa.url_agent([]) == pytest.approx(0.05)

    def test_url_agent_ip_url_is_high(self, monkeypatch):
        monkeypatch.setattr(sa, "_URL_AGENT", None)
        assert sa.url_agent(["http://10.0.0.1/login"]) >= 0.7

    def test_trained_url_agent_skipped_without_urls(self, monkeypatch):
        # Without a link the trained model has nothing to score: whatever
        # it would answer, the URL score stays low.
        class AlwaysPhishy:
            def get_prediction_with_confidence(self, _feats):
                return {"phishing_probability": 0.9}

        monkeypatch.setattr(sa, "_URL_AGENT", AlwaysPhishy())
        monkeypatch.setattr(sa, "_FEATURE_EXTRACT", object())
        assert sa.url_agent([], body_text="Meeting moved to 3pm.") == pytest.approx(0.05)

    def test_link_free_text_is_safe_with_trained_url_agent(self, client, monkeypatch):
        class AlwaysPhishy:
            def get_prediction_with_confidence(self, _feats):
                return {"phishing_probability": 0.9}

        class NoFeatures:
            def extract_url_features(self, _text):
                return {}

        monkeypatch.setattr(sa, "_URL_AGENT", AlwaysPhishy())
        monkeypatch.setattr(sa, "_FEATURE_EXTRACT", NoFeatures())
        r = client.post("/analyse", json={"raw_text": "Hi team, the meeting moved to 3pm."})
        j = r.json()
        assert j["agents"]["url"]["phishing_probability"] == pytest.approx(0.05)
        assert j["verdict"] == "safe"

    def test_metadata_display_name_impersonation(self, monkeypatch):
        monkeypatch.setattr(sa, "_METADATA_AGENT", None)
        score = sa.metadata_agent({"from": "PayPal Support <support@evil.tld>"})
        # +0.15 (no auth header) +0.35 (brand in display name, not in domain)
        assert score == pytest.approx(0.50)

    def test_metadata_real_brand_not_penalised(self, monkeypatch):
        monkeypatch.setattr(sa, "_METADATA_AGENT", None)
        score = sa.metadata_agent(
            {"from": "PayPal <service@paypal.com>", "authentication-results": "spf=pass"}
        )
        assert score == pytest.approx(0.0)

    def test_metadata_reply_to_mismatch(self, monkeypatch):
        monkeypatch.setattr(sa, "_METADATA_AGENT", None)
        score = sa.metadata_agent(
            {"from": "a@x.com", "reply-to": "b@y.com", "authentication-results": "spf=pass"}
        )
        assert score == pytest.approx(0.45)

    @pytest.mark.parametrize(
        "sender, reply_to",
        [
            ("news@example.com", "support@help.example.com"),
            ("billing@mail.shop.co.uk", "care@shop.co.uk"),
            ("a@Example.com", "b@example.COM"),
        ],
    )
    def test_metadata_reply_to_in_the_same_organisation(self, monkeypatch, sender, reply_to):
        monkeypatch.setattr(sa, "_METADATA_AGENT", None)
        score = sa.metadata_agent(
            {"from": sender, "reply-to": reply_to, "authentication-results": "spf=pass"}
        )
        assert score == pytest.approx(0.0)

    @pytest.mark.parametrize(
        "sender, reply_to",
        [
            # two customers of one registry or one shared host are two organisations
            ("billing@shop.co.uk", "care@other.co.uk"),
            ("a@alice.github.io", "b@mallory.github.io"),
            ("service@paypal.com", "service@paypal.com.evil.example"),
            ("", "b@y.com"),
        ],
    )
    def test_metadata_reply_to_in_another_organisation(self, monkeypatch, sender, reply_to):
        monkeypatch.setattr(sa, "_METADATA_AGENT", None)
        score = sa.metadata_agent(
            {"from": sender, "reply-to": reply_to, "authentication-results": "spf=pass"}
        )
        assert score == pytest.approx(0.45)

    def test_metadata_huge_from_header_is_fast(self, monkeypatch):
        # A crafted From: must not hang the heuristic (CodeQL
        # py/polynomial-redos).
        monkeypatch.setattr(sa, "_METADATA_AGENT", None)
        evil = '"' + "!" + " " * 50_000 + "<x@y.z>"
        assert 0.0 <= sa.metadata_agent({"from": evil}) <= 1.0


# Simple endpoints
class TestSimpleEndpoints:
    def test_health_says_starting_until_the_model_is_loaded(self, client, monkeypatch):
        # 200 either way: the keep-warm job only looks at the code
        monkeypatch.setattr(tm, "STATE", {})
        r = client.get("/health")
        assert r.status_code == 200
        assert r.json()["status"] == "starting"
        assert r.json()["agents"]["text"] == "not_loaded" and r.json()["version"]

    def test_health_says_ok_once_the_model_is_loaded(self, client, monkeypatch):
        monkeypatch.setattr(tm, "STATE", {"meta": {}, "source": "owner/model", "name": "m"})
        r = client.get("/health")
        assert r.status_code == 200
        assert r.json()["status"] == "ok" and r.json()["agents"]["text"] == "model"

    def test_health_answers_head(self, client):
        # uptime monitors probe with HEAD; a 405 shows the server as down
        for path in ("/health", "/"):
            r = client.head(path)
            assert r.status_code == 200
            assert r.content == b""

    def test_reputation_stats_when_disabled(self, client):
        r = client.get("/reputation/stats")
        assert r.status_code == 200
        assert r.json()["enabled"] is False


# Request limits and error responses
class TestLimitsAndErrors:
    def test_oversized_text_field_is_refused(self, client):
        r = client.post("/analyse", json={"raw_text": "a" * (eb.MAX_TEXT_CHARS + 1)})
        assert r.status_code == 422

    def test_declared_huge_body_is_refused_before_parsing(self, client):
        r = client.post(
            "/analyse",
            content=b"{}",
            headers={
                "content-type": "application/json",
                "content-length": str(eb.MAX_BODY_BYTES + 1),
            },
        )
        assert r.status_code == 413

    def test_internal_error_details_are_not_returned(self, client, monkeypatch):
        def boom(_body):
            raise RuntimeError("secret internal path /home/user/app/model")

        monkeypatch.setattr(tm, "text_agent", boom)
        r = client.post("/analyse", json={"raw_text": "Hello there, see you tomorrow."})
        assert r.status_code == 500
        assert "secret" not in r.text and "reference" in r.json()["detail"]

    def test_bad_eml_error_is_generic(self, client):
        r = client.post("/analyse", json={"raw_email_b64": "!!!not-base64!!!"})
        assert r.status_code == 400 and "base64" in r.json()["detail"]


# /analyse
class TestAnalyse:
    def test_requires_a_payload(self, client):
        r = client.post("/analyse", json={})
        assert r.status_code == 400

    def test_blank_text_rejected(self, client):
        r = client.post("/analyse", json={"raw_text": "   "})
        assert r.status_code == 400

    def test_garbage_base64_rejected(self, client):
        r = client.post("/analyse", json={"raw_email_b64": "!!!not-base64!!!"})
        assert r.status_code == 400

    def test_benign_text_is_safe(self, client):
        r = client.post("/analyse", json={"raw_text": "Hi team, meeting moved to 3pm."})
        assert r.status_code == 200
        j = r.json()
        assert j["verdict"] == "safe"
        assert j["trust_path"] == "default"
        assert set(j["agents"]) == {"text", "url", "metadata"}
        assert j["url_reputation"]["checked"] == 0

    def test_confident_text_agent_forces_phishing(self, client, monkeypatch):
        text_score(monkeypatch, 0.97)
        r = client.post("/analyse", json={"raw_text": "Verify your account now"})
        j = r.json()
        assert j["verdict"] == "phishing"
        assert j["high_confidence_override"] is True

    def test_trusted_sender_softens_text_agent(self, client, monkeypatch):
        text_score(monkeypatch, 0.97)
        r = client.post(
            "/analyse",
            json={
                "raw_text": "Your debit alert. Verify your account balance.",
                "sender_email": "alerts@gtbank.com",
                "client_context": {"origin": "gmail", "gmail_signed_by": "gtbank.com"},
            },
        )
        j = r.json()
        assert j["trusted_sender"] is True
        assert j["sender_domain"] == "gtbank.com"
        assert j["trust_path"] == "trusted_sender"
        assert j["verdict"] == "safe"

    def test_forged_allowlisted_sender_is_not_trusted(self, client, monkeypatch):
        # The From: text alone never unlocks the allowlist: a forged bank
        # address must not get the softest path.
        text_score(monkeypatch, 0.97)
        j = client.post(
            "/analyse",
            json={
                "raw_text": "Your debit alert. Verify your account balance.",
                "sender_email": "alerts@gtbank.com",
            },
        ).json()
        assert j["trusted_sender"] is False
        assert j["trust_path"] == "default"
        assert j["verdict"] == "phishing"

    def test_allowlist_needs_aligned_signature(self, client, monkeypatch):
        text_score(monkeypatch, 0.97)
        j = client.post(
            "/analyse",
            json={
                "raw_text": "Your debit alert. Verify your account balance.",
                "sender_email": "alerts@gtbank.com",
                "client_context": {"origin": "gmail", "gmail_signed_by": "attacker.example"},
            },
        ).json()
        assert j["trusted_sender"] is False
        assert j["verdict"] == "phishing"

    def test_gsb_hit_overrides_allowlist(self, client, monkeypatch):
        # A Safe Browsing hit forces the verdict on every path, the
        # allowlisted sender's included.
        import types

        async def fake_check_urls(urls, client=""):
            return [
                {
                    "url": u,
                    "malicious": True,
                    "score": 1.0,
                    "sources": ["google_safe_browsing"],
                    "threat_types": ["SOCIAL_ENGINEERING"],
                }
                for u in urls
            ]

        monkeypatch.setattr(eb, "_REPUTATION_AVAILABLE", True)
        monkeypatch.setattr(
            eb,
            "_reputation",
            types.SimpleNamespace(check_urls=fake_check_urls, fully_checked=lambda v: True),
            raising=False,
        )
        text_score(monkeypatch, 0.10)
        r = client.post(
            "/analyse",
            json={
                "raw_text": "Your statement: https://gtbank-secure.example/login",
                "sender_email": "alerts@gtbank.com",
                "client_context": {"origin": "gmail", "gmail_signed_by": "gtbank.com"},
            },
        )
        j = r.json()
        assert j["trust_path"] == "trusted_sender"
        assert j["url_reputation"]["sources_hit"] == ["google_safe_browsing"]
        assert j["verdict"] == "phishing"

    def test_gmail_inbox_soft_path(self, client, monkeypatch):
        text_score(monkeypatch, 0.90)
        r = client.post(
            "/analyse",
            json={
                "raw_text": "Please confirm your email address to continue.",
                "sender_email": "hello@unknownco.com",
                "client_context": {"origin": "gmail", "gmail_in_inbox": True},
            },
        )
        j = r.json()
        assert j["sender_auth"]["gmail_inbox_soft_verified"] is True
        assert j["trust_path"] == "gmail_inbox_soft"
        assert j["verdict"] == "safe"

    def test_same_text_without_gmail_context_is_phishing(self, client, monkeypatch):
        text_score(monkeypatch, 0.90)
        r = client.post(
            "/analyse",
            json={
                "raw_text": "Please confirm your email address to continue.",
                "sender_email": "hello@unknownco.com",
            },
        )
        assert r.json()["verdict"] == "phishing"

    def test_crypto_verified_path(self, client, monkeypatch):
        text_score(monkeypatch, 0.90)
        r = client.post(
            "/analyse",
            json={
                "raw_text": "Your statement is ready.",
                # not in TRUSTED_DOMAINS, so only the DKIM alignment can save it
                "sender_email": "billing@acme-corp.io",
                "client_context": {
                    "origin": "gmail",
                    "gmail_signed_by": "acme-corp.io",
                    "gmail_mailed_by": "mail.acme-corp.io",
                },
            },
        )
        j = r.json()
        assert j["sender_auth"]["cryptographically_verified"] is True
        assert j["trust_path"] == "crypto_verified"
        assert j["verdict"] == "safe"

    def test_full_eml_spoof_is_phishing(self, client, monkeypatch):
        text_score(monkeypatch, 0.30)
        eml = (
            b"From: PayPal Security <alert@paypa1-support.xyz>\r\n"
            b"Reply-To: collector@evil.example\r\n"
            b"Subject: Verify your account\r\n"
            b"Authentication-Results: mx.example.com; spf=fail smtp.mailfrom=paypa1-support.xyz;"
            b" dkim=fail header.d=paypa1-support.xyz; dmarc=fail header.from=paypa1-support.xyz\r\n"
            b"Content-Type: text/plain\r\n\r\n"
            b"Click http://paypa1-support.xyz/login to avoid suspension.\r\n"
        )
        r = client.post("/analyse", json={"raw_email_b64": b64(eml)})
        assert r.status_code == 200
        j = r.json()
        assert j["verdict"] == "phishing"
        assert j["agents"]["metadata"]["phishing_probability"] >= 0.85


# /analyse_attachment
LOGIN_PAGE = (
    b"<html><body><form action='http://attacker.tld/login'>"
    b"<input type='password' name='p'></form></body></html>"
)
NOTES_PAGE = b"<html><body><p>Minutes of the board meeting, action items below.</p></body></html>"


class TestAnalyseAttachment:
    def test_an_office_file_holding_a_program_lists_it(self, client):
        import io
        import zipfile

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("[Content_Types].xml", "")
            zf.writestr("word/document.xml", "<w:document/>")
            zf.writestr("invoice.pdf.exe", "MZ")
        r = client.post(
            "/analyse_attachment",
            json={"content_b64": b64(buf.getvalue()), "filename": "report.docx"},
        )
        att = r.json()["attachment"]
        assert att["kind"] == "docx"
        assert att["entries"] == ["invoice.pdf.exe"]
        assert {"name": "invoice.pdf.exe", "reasons": ["fake extension", "program"]} in att[
            "suspicious_files"
        ]
        assert "_all_entries" not in att

    def test_unsupported_type_is_400(self, client):
        r = client.post(
            "/analyse_attachment",
            json={"content_b64": b64(b"PK\x03\x04garbage"), "filename": "x.docx"},
        )
        assert r.status_code == 400

    def test_html_login_page_is_phishing(self, client, monkeypatch):
        text_score(monkeypatch, 0.10)
        r = client.post(
            "/analyse_attachment",
            json={
                "content_b64": b64(LOGIN_PAGE),
                "filename": "invoice.html",
                "mime_type": "text/html",
            },
        )
        assert r.status_code == 200
        j = r.json()
        assert j["verdict"] == "phishing"
        assert "contains_password_field" in j["attachment"]["notable_features"]

    def test_trusted_parent_does_not_hide_login_page(self, client, monkeypatch):
        text_score(monkeypatch, 0.10)
        r = client.post(
            "/analyse_attachment",
            json={
                "content_b64": b64(LOGIN_PAGE),
                "filename": "invoice.html",
                "mime_type": "text/html",
                "parent_email": {"gmail_delivered": True},
            },
        )
        j = r.json()
        assert j["parent_trusted"] is True
        assert j["verdict"] == "phishing"

    def test_trusted_parent_absorbs_text_false_positive(self, client, monkeypatch):
        text_score(monkeypatch, 0.90)
        payload = {
            "content_b64": b64(NOTES_PAGE),
            "filename": "notes.html",
            "mime_type": "text/html",
        }
        untrusted = client.post("/analyse_attachment", json=payload).json()
        trusted = client.post(
            "/analyse_attachment", json={**payload, "parent_email": {"gmail_delivered": True}}
        ).json()
        assert untrusted["verdict"] == "phishing"
        assert trusted["verdict"] == "safe"

    def test_macro_document_forces_phishing_even_from_trusted_parent(self, client, monkeypatch):
        import io
        import zipfile

        text_score(monkeypatch, 0.05)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("[Content_Types].xml", "<Types/>")
            z.writestr(
                "word/document.xml",
                '<w:document xmlns:w="x"><w:body><w:p><w:r><w:t>Enable content</w:t>'
                "</w:r></w:p></w:body></w:document>",
            )
            z.writestr("word/vbaProject.bin", b"x")
        r = client.post(
            "/analyse_attachment",
            json={
                "content_b64": b64(buf.getvalue()),
                "filename": "invoice.docm",
                "parent_email": {"gmail_delivered": True},
            },
        )
        assert r.status_code == 200
        j = r.json()
        assert j["attachment"]["dropper_techniques"] == ["contains_macros"]
        assert j["verdict"] == "phishing"


# /metrics (only when the Prometheus instrumentator is installed)
class TestMetrics:
    def test_metrics_exposes_verdict_counter(self, client):
        pytest.importorskip("prometheus_fastapi_instrumentator")
        client.post("/analyse", json={"raw_text": "Hello there"})
        r = client.get("/metrics")
        assert r.status_code == 200
        assert "phishlens_verdicts_total" in r.text


# Link targets sent by the Gmail extension (client_context.link_urls)
class TestLinkUrls:
    def test_client_links_are_filtered_and_deduped(self):
        out = ep.rank_links(
            ep.client_links(
                [
                    "https://a.example/x",
                    "javascript:alert(1)",
                    "mailto:x@y.z",
                    42,
                    "http://b.example/" + "p" * 3000,
                    " https://c.example/login ",
                ]
            ),
            ["https://a.example/x"],
        )
        # A very long link is cut at 2048 characters, not dropped.
        assert out == [
            "https://a.example/x",
            ("http://b.example/" + "p" * 3000)[:2048],
            "https://c.example/login",
        ]

    def test_client_links_are_capped_and_must_be_a_list(self):
        many = [f"https://h{i}.example/" for i in range(200)]
        assert len(ep.client_links(many)) == eb.MAX_LINK_URLS
        assert ep.client_links("https://b.example/") == []

    def test_hidden_link_reaches_url_agent(self, client, monkeypatch):
        seen = {}

        def fake_url_agent(urls, body_text=""):
            seen["urls"] = list(urls)
            return 0.0

        monkeypatch.setattr(sa, "url_agent", fake_url_agent)
        client.post(
            "/analyse",
            json={
                "raw_text": "Your parcel is waiting. Click here to schedule delivery.",
                "client_context": {
                    "origin": "gmail",
                    "link_urls": ["https://parcel-redelivery.example/track"],
                },
            },
        )
        assert seen["urls"] == ["https://parcel-redelivery.example/track"]


# Forwarded emails, near-empty bodies, shared-file links, archives
class TestForwardsAndArchives:
    def test_forwarded_from_trusted_sender_gets_no_discount(self, client, monkeypatch):
        text_score(monkeypatch, 0.95)
        body = (
            "FYI, is this real?\n\n---------- Forwarded message ---------\n"
            "From: GTBank <alerts@gtbank-secure.xyz>\n"
            "Your account is suspended, verify your identity immediately."
        )
        j = client.post(
            "/analyse",
            json={
                "raw_text": body,
                "sender_email": "colleague@gtbank.com",
                "client_context": {"origin": "gmail", "gmail_in_inbox": True},
            },
        ).json()
        assert j["forwarded"] == {"detected": True, "original_sender": "alerts@gtbank-secure.xyz"}
        assert j["trust_path"] == "default"
        assert j["trusted_sender"] is False
        assert j["verdict"] == "phishing"

    def test_detect_forwarded_variants(self):
        assert (
            ep.detect_forwarded("-------- Message transféré --------\nDe : <a@b.fr>")[
                "original_sender"
            ]
            == "a@b.fr"
        )
        assert ep.detect_forwarded("Begin forwarded message:\n\nFrom: x@y.io")["detected"]
        assert ep.detect_forwarded("hello", "TR: facture")["detected"]
        assert not ep.detect_forwarded("hello", "Re: meeting")["detected"]

    def test_short_text_is_left_out_of_fusion(self, client, monkeypatch):
        text_score(monkeypatch, 0.99)  # would trigger the override alone
        j = client.post("/analyse", json={"raw_text": "Invoice attached"}).json()
        assert j["text_agent_used"] is False
        assert j["high_confidence_override"] is False
        assert j["verdict"] == "safe"

    def test_shared_links_reported(self, client):
        j = client.post(
            "/analyse",
            json={
                "raw_text": "Please review the document I shared with you today, thanks.",
                "client_context": {
                    "link_urls": [
                        "https://docs.google.com/forms/d/e/x/viewform",
                        "https://www.dropbox.com/s/abc/file.pdf",
                    ]
                },
            },
        ).json()
        assert j["shared_links"]["services"] == ["Google Forms", "Dropbox"]

    def test_encrypted_zip_scored(self, client, monkeypatch):
        import io
        import zipfile

        text_score(monkeypatch, 0.05)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("run.js", "x")
        j = client.post(
            "/analyse_attachment",
            json={
                "content_b64": b64(buf.getvalue()),
                "filename": "invoice.zip",
                "parent_email": {"gmail_delivered": True},
            },
        ).json()
        assert j["attachment"]["kind"] == "archive"
        assert j["attachment"]["dropper_techniques"] == ["script_in_archive"]
        assert j["verdict"] == "phishing"


def test_reply_prefixes_before_a_forward_prefix_count():
    for subject in ("Re: Fwd: invoice", "AW: WG: Rechnung", "SV: SV: Fw: faktura", "RE:FWD: x"):
        assert ep.detect_forwarded("hello", subject)["detected"], subject
    for subject in ("Re: meeting", "AW: Termin", "Re: forward planning", "Fwdx: no"):
        assert not ep.detect_forwarded("hello", subject)["detected"], subject


def _eml_with_forward_at(offset: int) -> tuple[str, str]:
    lead = ("Hello team, please review the quarterly figures before Friday. " * 200)[:offset]
    body = (
        lead
        + "\n---------- Forwarded message ---------\n"
        + "From: GTBank <alerts@gtbank-secure.xyz>\n"
        + "Your account is suspended, verify your identity immediately.\n"
    )
    eml = (
        b"From: colleague@gtbank.com\r\nSubject: quarterly\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n\r\n" + body.encode()
    )
    return base64.b64encode(eml).decode(), lead


def test_short_page_text_keeps_eml_forward_marker(client, monkeypatch):
    text_score(monkeypatch, 0.2)
    eml_b64, lead = _eml_with_forward_at(4500)
    req = eb.AnalyseRequest(raw_email_b64=eml_b64, raw_text=lead[:4000])
    body, _u, headers, _raw = eb._resolve_email(req)
    assert "Forwarded message" not in body
    assert headers[ep.FORWARDED_ELSEWHERE] == "alerts@gtbank-secure.xyz"
    j = client.post(
        "/analyse",
        json={
            "raw_email_b64": eml_b64,
            "raw_text": lead[:4000],
            "sender_email": "colleague@gtbank.com",
        },
    ).json()
    assert j["forwarded"] == {"detected": True, "original_sender": "alerts@gtbank-secure.xyz"}


def test_page_text_is_capped_server_side():
    req = eb.AnalyseRequest(raw_text="word " * 10_000)
    body, _u, headers, _raw = eb._resolve_email(req)
    assert len(body) <= eb.MAX_PAGE_TEXT_CHARS
    eml_b64, _lead = _eml_with_forward_at(100)
    req = eb.AnalyseRequest(raw_email_b64=eml_b64, raw_text="Some page words here. " * 2000)
    body, _u, _h, _raw = eb._resolve_email(req)
    assert len(body) <= eb.MAX_PAGE_TEXT_CHARS
    marker_late = "x " * 15_000 + "\n---------- Forwarded message ---------\nFrom: a@b.example\n"
    _b, _u, headers, _raw = eb._resolve_email(eb.AnalyseRequest(raw_text=marker_late))
    assert headers[ep.FORWARDED_ELSEWHERE] == "a@b.example"


def test_health_purges_expired_cache_entries_hourly(client, monkeypatch):
    now = [5000.0]
    monkeypatch.setattr(eb.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(eb, "_last_purge", 0.0)
    purged = []
    monkeypatch.setattr(eb._RESULT_CACHE, "purge_expired", lambda: purged.append(now[0]))
    for step in (0, 600, 600, 2400, 600):
        now[0] += step
        assert client.get("/health").status_code == 200
    assert purged == [5000.0, 8600.0]


def test_links_past_the_scored_text_are_kept():
    late = "word " * 6_000 + "Pay here: https://evil.tk/pay now."
    _b, urls, _h, _raw = eb._resolve_email(eb.AnalyseRequest(raw_text=late))
    assert "https://evil.tk/pay" in urls
    eml_b64, _lead = _eml_with_forward_at(100)
    req = eb.AnalyseRequest(raw_email_b64=eml_b64, raw_text=late)
    body, urls, _h, _raw = eb._resolve_email(req)
    assert "evil.tk" not in body and "https://evil.tk/pay" in urls


def test_fwd_subject_keeps_left_out_marker_sender(client, monkeypatch):
    text_score(monkeypatch, 0.2)
    eml_b64, lead = _eml_with_forward_at(4500)
    eml = base64.b64decode(eml_b64).replace(b"Subject: quarterly", b"Subject: Fwd: quarterly")
    j = client.post(
        "/analyse",
        json={
            "raw_email_b64": b64(eml),
            "raw_text": lead[:4000],
            "sender_email": "colleague@gtbank.com",
        },
    ).json()
    assert j["forwarded"] == {"detected": True, "original_sender": "alerts@gtbank-secure.xyz"}


def test_a_message_cannot_set_the_forward_hint_itself():
    headers = ep.header_dict([(ep.FORWARDED_ELSEWHERE, "1"), ("From", "a@b.example")])
    assert ep.FORWARDED_ELSEWHERE not in headers


def test_forwarded_sender_parsing_is_bounded():
    body = "---------- Forwarded message ---------\nFrom: " + "a" * 200_000
    assert ep.detect_forwarded(body) == {"detected": True, "original_sender": None}


def test_eml_html_href_targets_are_extracted():
    eml = (
        b"From: a@b.co\r\nSubject: hi\r\nMIME-Version: 1.0\r\n"
        b"Content-Type: multipart/alternative; boundary=X\r\n\r\n"
        b"--X\r\nContent-Type: text/plain\r\n\r\nClick here to verify\r\n"
        b"--X\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n"
        b'<a href=3D"https://evil.example/login">Click here</a>\r\n--X--\r\n'
    )
    _body, urls, _headers = ep.parse_eml(eml)
    assert urls == ["https://evil.example/login"]


def test_html_to_text_drops_css_and_scripts():
    html = (
        "<html><head><style>.itinerarytable{font:25px roboto}</style></head>"
        '<body><h1 class="heading">Your flight</h1><p>Check &amp; confirm</p>'
        "<script>var x = 1</script></body></html>"
    )
    text = ep.html_to_text(html)
    assert "Your flight" in text and "Check & confirm" in text
    for noise in ("25px", "roboto", "itinerarytable", "var x"):
        assert noise not in text


class TestShowOriginal:
    EML = (
        b"From: Bank <alerts@bank.example>\r\nSubject: Statement ready\r\n"
        b"Authentication-Results: mx.google.com; dkim=pass header.i=@bank.example\r\n"
        b"Content-Type: text/plain\r\n\r\nYour monthly statement is ready to view online.\r\n"
    )

    def test_trained_meta_model_skipped_for_gmail_show_original(self, client, monkeypatch):
        calls = []

        def fake_meta(headers, raw_email=None):
            calls.append(raw_email)
            return 0.1

        monkeypatch.setattr(sa, "metadata_agent", fake_meta)
        monkeypatch.setattr(eb, "METADATA_MODEL_ENABLED", True)
        client.post("/analyse", json={"raw_email_b64": b64(self.EML)})
        client.post(
            "/analyse",
            json={
                "raw_email_b64": b64(self.EML),
                "client_context": {"origin": "gmail", "headers_source": "gmail_show_original"},
            },
        )
        assert calls[0] is not None and calls[1] is None

    def test_attachment_only_eml_is_scored(self, client):
        eml = (
            b"From: a@b.example\r\nSubject: Invoice\r\nMIME-Version: 1.0\r\n"
            b"Content-Type: multipart/mixed; boundary=X\r\n\r\n--X\r\n"
            b"Content-Type: application/pdf\r\nContent-Disposition: attachment; filename=a.pdf\r\n\r\n"
            b"--X--\r\n"
        )
        r = client.post("/analyse", json={"raw_email_b64": b64(eml)})
        assert r.status_code == 200
        assert r.json()["text_agent_used"] is False


class TestLinkScoringAndSenderPaths:
    def test_hidden_links_get_rules_not_the_trained_model(self, monkeypatch):
        class RF:
            def get_prediction_with_confidence(self, feats):
                return {"phishing_probability": 0.95}

        class FX:
            @staticmethod
            def extract_url_features(text):
                return {}

        monkeypatch.setattr(sa, "_URL_AGENT", RF())
        monkeypatch.setattr(sa, "_FEATURE_EXTRACT", FX())
        text = "Your CI run failed. View results."
        # hidden, harmless link: rules only
        assert sa.url_agent(["https://github.com/AnzouK/PhishLens/actions/runs/1"], text) < 0.2
        # hidden, risky link: the rules still catch it
        assert sa.url_agent(["http://192.168.0.1/login-verify"], text) >= 0.7
        # a link written in the text: the trained model decides
        assert sa.url_agent(["https://x.example/a"], "see https://x.example/a") == 0.95

    def test_page_text_wins_over_eml_text_part(self, client, monkeypatch):
        seen = {}

        def fake_text(body):
            seen["body"] = body
            return 0.1

        monkeypatch.setattr(tm, "text_agent", fake_text)
        eml = (
            b"From: a@b.example\r\nSubject: CI\r\nContent-Type: text/plain\r\n\r\n"
            b"View results: https://github.com/x/y/actions/runs/1\r\n"
        )
        client.post(
            "/analyse", json={"raw_email_b64": b64(eml), "raw_text": "Run failed. View results"}
        )
        assert seen["body"] == "CI\nRun failed. View results"

    def test_eml_prefers_rendered_html_part(self):
        eml = (
            b"From: a@b.co\r\nSubject: CI\r\nMIME-Version: 1.0\r\n"
            b"Content-Type: multipart/alternative; boundary=X\r\n\r\n"
            b"--X\r\nContent-Type: text/plain\r\n\r\nView results: https://github.com/x/y/actions/runs/1\r\n"
            b'--X\r\nContent-Type: text/html\r\n\r\n<p>Run failed. <a href="https://github.com/x/y/actions/runs/1">View results</a></p>\r\n'
            b"--X--\r\n"
        )
        body, urls, _h = ep.parse_eml(eml)
        assert body == "Run failed. View results"
        assert urls == ["https://github.com/x/y/actions/runs/1"]


class TestUrlOverrideNeedsConfirmation:
    def _rf(self, monkeypatch, p):
        monkeypatch.setattr(sa, "url_agent", lambda urls, body_text="": p)

    def test_clean_link_alone_does_not_force_phishing(self, client, monkeypatch):
        text_score(monkeypatch, 0.10)
        self._rf(monkeypatch, 0.95)
        j = client.post(
            "/analyse",
            json={
                "raw_text": "The agenda for Monday is at https://github.com/AnzouK/PhishLens/wiki today."
            },
        ).json()
        assert j["high_confidence_override"] is False
        assert j["verdict"] == "safe"

    def test_risky_link_still_forces_phishing(self, client, monkeypatch):
        text_score(monkeypatch, 0.10)
        self._rf(monkeypatch, 0.95)
        j = client.post(
            "/analyse",
            json={
                "raw_text": "Please confirm your details at http://192.168.10.5/login before Monday."
            },
        ).json()
        assert j["high_confidence_override"] is True
        assert j["verdict"] == "phishing"


class TestOutlookInternal:
    BODY = "Dear student, please find your attendance details below and have a fruitful day."

    def test_internal_sender_of_allowlisted_org_not_trusted(self, client, monkeypatch):
        # "Internal" is read from the page (no address shown), not proven:
        # the soft path, never the allowlist's.
        text_score(monkeypatch, 0.99)
        j = client.post(
            "/analyse",
            json={
                "raw_text": self.BODY,
                "client_context": {
                    "origin": "outlook",
                    "outlook_internal": True,
                    "org_domain": "gtbank.com",
                },
            },
        ).json()
        assert j["trust_path"] == "outlook_internal"
        assert j["trusted_sender"] is False

    def test_internal_claim_ignored_when_an_address_was_found(self, client, monkeypatch):
        text_score(monkeypatch, 0.99)
        j = client.post(
            "/analyse",
            json={
                "raw_text": self.BODY,
                "sender_email": "x@unknown.example",
                "client_context": {"origin": "outlook", "outlook_internal": True},
            },
        ).json()
        assert j["trust_path"] == "default"
        assert j["verdict"] == "phishing"

    def test_internal_sender_soft_path(self, client, monkeypatch):
        text_score(monkeypatch, 0.99)
        j = client.post(
            "/analyse",
            json={
                "raw_text": self.BODY,
                "client_context": {
                    "origin": "outlook",
                    "outlook_internal": True,
                    "org_domain": "example-university.edu",
                },
            },
        ).json()
        assert j["trust_path"] == "outlook_internal"
        assert j["sender_auth"]["outlook_internal"] is True
        assert j["verdict"] == "safe"

    def test_outlook_external_unknown_gets_no_discount(self, client, monkeypatch):
        text_score(monkeypatch, 0.99)
        j = client.post(
            "/analyse",
            json={
                "raw_text": self.BODY,
                "sender_email": "x@unknown.example",
                "client_context": {"origin": "outlook"},
            },
        ).json()
        assert j["trust_path"] == "default"
        assert j["verdict"] == "phishing"

    def test_bad_org_domain_ignored(self, client, monkeypatch):
        text_score(monkeypatch, 0.10)
        j = client.post(
            "/analyse",
            json={
                "raw_text": self.BODY,
                "client_context": {
                    "origin": "outlook",
                    "outlook_internal": True,
                    "org_domain": "not a domain",
                },
            },
        ).json()
        assert j["sender_domain"] is None


def test_is_hostname():
    assert st.is_hostname("nileuniversity.edu.ng")
    assert not st.is_hostname("not a domain")
    assert not st.is_hostname("localhost")
    assert not st.is_hostname("a..b")
    assert not st.is_hostname("-" * 300 + ".com")


# Result cache
class TestResultCache:
    BODY = "Your account is suspended, verify your payment details immediately at our page."

    def test_second_identical_scan_is_cached(self, client, monkeypatch):
        calls = []
        monkeypatch.setattr(tm, "text_agent", lambda b: calls.append(b) or 0.9)
        first = client.post("/analyse", json={"raw_text": self.BODY}).json()
        second = client.post("/analyse", json={"raw_text": self.BODY}).json()
        assert first["cached"] is False and second["cached"] is True
        assert second["verdict"] == first["verdict"]
        assert second["fused_score"] == first["fused_score"]
        assert len(calls) == 1

    def test_auto_scan_flag_shares_the_entry(self, client):
        ctx = {"origin": "gmail", "auto_scan": True}
        client.post("/analyse", json={"raw_text": self.BODY, "client_context": ctx})
        r = client.post(
            "/analyse",
            json={"raw_text": self.BODY, "client_context": {"origin": "gmail", "auto_scan": False}},
        )
        assert r.json()["cached"] is True

    def test_different_email_is_not_cached(self, client):
        client.post("/analyse", json={"raw_text": self.BODY})
        r = client.post("/analyse", json={"raw_text": self.BODY + " Thanks."})
        assert r.json()["cached"] is False

    def test_cache_can_be_turned_off(self, client, monkeypatch):
        monkeypatch.setattr(eb._RESULT_CACHE, "ttl", 0)
        client.post("/analyse", json={"raw_text": self.BODY})
        assert client.post("/analyse", json={"raw_text": self.BODY}).json()["cached"] is False

    def test_stats_report_the_cache(self, client):
        eb._stats_cache.clear()
        client.post("/analyse", json={"raw_text": self.BODY})
        client.post("/analyse", json={"raw_text": self.BODY})
        stats = client.get("/reputation/stats").json()["result_cache"]
        assert stats["hits"] == 1 and stats["entries"] == 1 and stats["ttl_hours"] == 24
        # kept for a while: the website asks on every visit
        client.post("/analyse", json={"raw_text": self.BODY})
        assert client.get("/reputation/stats").json()["result_cache"]["hits"] == 1
        eb._stats_cache.clear()


# Which files inside an archive are the problem
class TestArchiveFileReport:
    def _zip(self, files):
        import io
        import zipfile

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for n, d in files.items():
                zf.writestr(n, d)
        return buf.getvalue()

    def test_risky_names_and_phishing_text_are_named(self, client, monkeypatch):
        text_score(monkeypatch, 0.93)
        raw = self._zip(
            {
                "invoice.pdf.exe": "MZ",
                "notes.txt": "Your account is suspended, verify your payment now",
                "photo.txt": "x",
            }
        )
        r = client.post(
            "/analyse_attachment", json={"content_b64": b64(raw), "filename": "docs.zip"}
        )
        a = r.json()["attachment"]
        files = {f["name"]: f["reasons"] for f in a["suspicious_files"]}
        assert files["invoice.pdf.exe"] == ["fake extension", "program"]
        assert files["notes.txt"] == ["phishing wording"]
        assert "photo.txt" not in files
        # private fields never leave the server
        assert all(not k.startswith("_") for f in a["inner_files"] for k in f)

    def test_clean_archive_names_nothing(self, client):
        raw = self._zip({"report.txt": "Minutes of the team meeting on Monday."})
        r = client.post("/analyse_attachment", json={"content_b64": b64(raw), "filename": "m.zip"})
        assert r.json()["attachment"]["suspicious_files"] == []

    def test_non_archive_has_no_report(self, client):
        r = client.post(
            "/analyse_attachment",
            json={"content_b64": b64(b"hello there team"), "filename": "a.txt"},
        )
        assert r.json()["attachment"]["suspicious_files"] == []


# Alignment from Gmail's signed-by, and which checks ran
class TestGmailSignedByAlignment:
    def test_synthetic_header_no_dmarc_pass_across_organisations(self):
        h = st.synthesize_auth_results(
            {"origin": "gmail", "gmail_signed_by": "attacker.co.uk"}, "billing@paypal.co.uk"
        )
        assert "dkim=pass header.i=@attacker.co.uk" in h and "dmarc=pass" not in h

    def test_synthetic_header_dmarc_pass_same_organisation(self):
        h = st.synthesize_auth_results(
            {"origin": "gmail", "gmail_signed_by": "mail.paypal.co.uk"}, "billing@paypal.co.uk"
        )
        assert "dmarc=pass header.from=paypal.co.uk" in h

    def test_foreign_signed_by_does_not_give_crypto_trust(self, client):
        r = client.post(
            "/analyse",
            json={
                "raw_text": "Your account is on hold, confirm your details to keep using online banking.",
                "sender_email": "alerts@firstbank.com.ng",
                "client_context": {
                    "origin": "gmail",
                    "gmail_signed_by": "attacker.com.ng",
                    "gmail_in_inbox": True,
                },
            },
        ).json()
        assert r["sender_auth"]["cryptographically_verified"] is False
        assert r["trust_path"] != "crypto_verified"
        assert r["auth_source"] == "gmail_ui"


class TestAgentProvenance:
    def test_health_lists_agent_sources(self, client):
        h = client.get("/health").json()
        assert h["status"] in {"ok", "starting"}
        assert set(h["agents"]) == {"text", "url", "metadata"}
        assert h["agents"]["url"] in {"model", "rules"}
        assert h["version"]
        if h["text_model"] is not None:
            assert h["text_model"]["name"] and h["text_model"]["source"]

    def test_analyse_reports_rules_when_models_missing(self, client):
        r = client.post(
            "/analyse",
            json={"raw_text": "Meeting notes are at https://example.com/notes for the team."},
        ).json()
        assert r["agents"]["url"]["source"] == "rules"  # client fixture unloads the RFs
        assert r["agents"]["metadata"]["source"] == "rules"
        assert r["agents"]["text"]["source"] == "model"
        assert r["auth_source"] == "none"

    def test_analyse_reports_the_language(self, client):
        r = client.post(
            "/analyse",
            json={
                "raw_text": "Bonjour, votre colis est bloqué. Merci de payer les frais pour que nous "
                "puissions le livrer dans les plus brefs délais."
            },
        ).json()
        assert r["language"]["code"] == "fr" and r["language"]["confidence"] > 0.5


# The hints of client_context and parent_email are typed and bounded.
TEXT = "Hello team, the meeting moves to Thursday at ten. See you there."

# What each client sends today (extension/content_scripts/*.js; the
# website and the popup send no client_context).
GMAIL_CONTEXT = {
    "origin": "gmail",
    "subject": "Meeting moved",
    "headers_source": "gmail_show_original",
    "gmail_signed_by": "example.com",
    "gmail_mailed_by": None,
    "gmail_via": None,
    "gmail_in_inbox": True,
    "link_urls": ["https://example.com/agenda"],
    "hidden_link_urls": [],
    "thread_messages": 3,
}
AUTO_SCAN_CONTEXT = {
    "origin": "gmail",
    "subject": "Meeting moved",
    "headers_source": "gmail_show_original",
    "gmail_in_inbox": False,
    "auto_scan": True,
}
OUTLOOK_CONTEXT = {
    "origin": "outlook",
    "subject": "Meeting moved",
    "outlook_internal": True,
    "org_domain": "example.com",
    "link_urls": [],
    "hidden_link_urls": ["https://example.com/pixel"],
    "thread_messages": 1,
}
GMAIL_PARENT = {"sender_email": "a@example.com", "subject": "Invoice", "gmail_delivered": True}


class TestTypedHints:
    @pytest.mark.parametrize(
        "ctx",
        [GMAIL_CONTEXT, AUTO_SCAN_CONTEXT, OUTLOOK_CONTEXT, {"headers_source": "attachment"}, {}],
    )
    def test_todays_client_context_is_accepted(self, client, ctx):
        payload = {
            "raw_text": TEXT,
            "sender_email": "a@example.com",
            "sender_name": "A",
            "client_context": ctx,
        }
        assert client.post("/analyse", json=payload).status_code == 200
        # every key sent is a known one: nothing is silently dropped
        assert set(eb._sent(eb.AnalyseRequest(**payload).client_context)) == set(ctx)

    @pytest.mark.parametrize("parent", [GMAIL_PARENT, {"sender_email": None, "subject": None}, {}])
    def test_todays_parent_email_is_accepted(self, client, parent):
        r = client.post(
            "/analyse_attachment",
            json={
                "content_b64": b64(b"<html><body>hello</body></html>"),
                "filename": "a.html",
                "mime_type": None,
                "parent_email": parent,
            },
        )
        assert r.status_code == 200
        assert r.json()["parent_email"] == (parent or None)
        assert set(eb._sent(eb.ParentEmail(**parent))) == set(parent)

    def test_unknown_hints_are_ignored(self, client):
        ctx = {**GMAIL_CONTEXT, "a_future_hint": {"nested": [1, 2, 3]}}
        assert (
            client.post("/analyse", json={"raw_text": TEXT, "client_context": ctx}).status_code
            == 200
        )
        assert "a_future_hint" not in eb._sent(eb.ClientContext(**ctx))

    @pytest.mark.parametrize(
        "ctx",
        [
            {"origin": "g" * 33},
            {"headers_source": "x" * 65},
            {"gmail_signed_by": "a" * 256},
            {"org_domain": "a" * 256},
            {"gmail_in_inbox": "true"},
            {"outlook_internal": 1},
            {"link_urls": "https://example.com/"},
            {"link_urls": [1, 2]},
            {"thread_messages": -1},
            {"subject": ["not", "text"]},
            "not an object",
        ],
    )
    def test_oversized_or_mistyped_context_is_refused(self, client, ctx):
        r = client.post("/analyse", json={"raw_text": TEXT, "client_context": ctx})
        assert r.status_code == 422

    @pytest.mark.parametrize(
        "parent",
        [{"gmail_delivered": "yes"}, {"trusted_sender": 1}, {"subject": {"a": 1}}, ["list"]],
    )
    def test_mistyped_parent_email_is_refused(self, client, parent):
        r = client.post(
            "/analyse_attachment",
            json={"content_b64": b64(b"<html>hello</html>"), "parent_email": parent},
        )
        assert r.status_code == 422

    def test_what_the_email_controls_is_cut_not_refused(self, client):
        # a 422 here would let a long subject or thousands of links make
        # the scan fail instead of being judged
        ctx = {
            "origin": "gmail",
            "subject": "s" * 50_000,
            "link_urls": [f"https://h{i}.example/" + "p" * 30_000 for i in range(3)]
            + [f"https://h{i}.example/" for i in range(3, 5000)],
        }
        assert (
            client.post("/analyse", json={"raw_text": TEXT, "client_context": ctx}).status_code
            == 200
        )
        kept = eb.ClientContext(**ctx)
        assert len(kept.subject) == 2000 and len(kept.link_urls) == 2000
        assert len(kept.link_urls[0]) == 20_000

    @pytest.mark.parametrize("pad", [" " * 5000, "\n\t " * 2000, "\u00a0" * 3000])
    def test_padding_cannot_push_a_forward_prefix_out_of_the_subject(self, client, pad):
        # Outlook's subject is a title attribute, sent untrimmed.
        subject = pad + "Fwd:" + pad + "Your invoice"
        assert eb.ClientContext(subject=subject).subject == "Fwd: Your invoice"
        assert eb.ParentEmail(subject=subject).subject == "Fwd: Your invoice"
        r = client.post(
            "/analyse",
            json={"raw_text": TEXT, "client_context": {"origin": "outlook", "subject": subject}},
        )
        assert r.status_code == 200 and r.json()["forwarded"]["detected"] is True

    def test_a_subject_keeps_its_words_and_a_non_string_is_still_refused(self):
        assert eb.ClientContext(subject="  Meeting   moved\nto Friday ").subject == (
            "Meeting moved to Friday"
        )
        assert eb.ClientContext(subject=None).subject is None
        assert eb.ClientContext(subject="").subject == ""
        with pytest.raises(ValueError):
            eb.ClientContext(subject=["Fwd:"])

    def test_parent_fields_are_cut(self):
        kept = eb.ParentEmail(sender_email="a" * 5000, subject="s" * 5000)
        assert len(kept.sender_email) == 512 and len(kept.subject) == 2000

    def test_only_sent_hints_reach_the_scoring(self):
        req = eb.AnalyseRequest(
            raw_text=TEXT, client_context={"origin": "gmail", "gmail_via": None}
        )
        assert eb._sent(req.client_context) == {"origin": "gmail", "gmail_via": None}
        assert eb._sent(None) == {}

    def test_auto_scan_still_shares_the_cache_entry(self):
        a = eb.AnalyseRequest(raw_text=TEXT, client_context={"origin": "gmail"})
        b = eb.AnalyseRequest(raw_text=TEXT, client_context={"origin": "gmail", "auto_scan": True})
        assert eb.make_key("analyse", a.model_dump()) == eb.make_key("analyse", b.model_dump())


# One small instance: a few heavy requests at a time, the rest told to come back.
class TestBusyServer:
    HTML = {"content_b64": b64(b"<html><body>hello there</body></html>"), "filename": "a.html"}

    def test_explain_over_the_limit_gets_503_with_retry_after(self, client, monkeypatch):
        slots = eb._Slots(1)
        monkeypatch.setattr(eb, "_EXPLAIN_SLOTS", slots)
        monkeypatch.setattr(tm, "explain", lambda text: [{"token": "verify", "weight": 0.4}])
        slots.take()  # an explanation is running
        r = client.post("/explain", json={"raw_text": TEXT})
        assert r.status_code == 503 and r.headers["retry-after"] == "5"
        assert "busy" in r.json()["detail"]
        slots.release()
        r = client.post("/explain", json={"raw_text": TEXT})
        assert r.status_code == 200 and r.json()["features"][0]["token"] == "verify"

    def test_cached_explanation_is_served_even_when_busy(self, client, monkeypatch):
        slots = eb._Slots(1)
        monkeypatch.setattr(eb, "_EXPLAIN_SLOTS", slots)
        monkeypatch.setattr(tm, "explain", lambda text: [])
        assert client.post("/explain", json={"raw_text": TEXT}).status_code == 200
        slots.take()
        assert client.post("/explain", json={"raw_text": TEXT}).status_code == 200

    def test_failed_explanation_frees_its_slot(self, client, monkeypatch):
        monkeypatch.setattr(eb, "_EXPLAIN_SLOTS", eb._Slots(1))

        def boom(text):
            raise RuntimeError("model fell over")

        monkeypatch.setattr(tm, "explain", boom)
        assert client.post("/explain", json={"raw_text": TEXT}).status_code == 500
        monkeypatch.setattr(tm, "explain", lambda text: [])
        assert client.post("/explain", json={"raw_text": TEXT}).status_code == 200

    def test_attachment_over_the_limit_gets_503_with_retry_after(self, client, monkeypatch):
        slots = eb._Slots(2)
        monkeypatch.setattr(eb, "_ATTACHMENT_SLOTS", slots)
        slots.take()
        assert client.post("/analyse_attachment", json=self.HTML).status_code == 200
        slots.take()  # two analyses are running
        r = client.post("/analyse_attachment", json=self.HTML)
        assert r.status_code == 503 and r.headers["retry-after"] == "5"
        slots.release()
        assert client.post("/analyse_attachment", json=self.HTML).status_code == 200

    def test_refused_attachment_frees_its_slot(self, client, monkeypatch):
        monkeypatch.setattr(eb, "_ATTACHMENT_SLOTS", eb._Slots(1))
        bad = {"content_b64": "not base64!", "filename": "a.pdf"}
        assert client.post("/analyse_attachment", json=bad).status_code == 400
        assert client.post("/analyse_attachment", json=self.HTML).status_code == 200

    def test_zero_means_no_limit(self):
        slots = eb._Slots(0)
        for _ in range(50):
            slots.take()
        slots.release()

    def test_default_limits(self):
        import settings

        assert settings.MAX_CONCURRENT_EXPLAIN == 2 and settings.MAX_CONCURRENT_ATTACHMENT == 2


def test_the_client_address_reaches_the_reputation_check(client, monkeypatch):
    """Both scoring endpoints give the address the rate limits use to the
    Safe Browsing budget per client."""
    import types

    seen = []

    async def fake_check_urls(urls, client=""):
        seen.append(client)
        return []

    monkeypatch.setattr(eb, "_REPUTATION_AVAILABLE", True)
    monkeypatch.setattr(
        eb,
        "_reputation",
        types.SimpleNamespace(check_urls=fake_check_urls, fully_checked=lambda v: True),
        raising=False,
    )
    r = client.post("/analyse", json={"raw_text": "The report is at https://example.org/report"})
    assert r.status_code == 200
    page = b"<html><body><a href='https://example.org/form'>open the form</a></body></html>"
    r = client.post(
        "/analyse_attachment",
        json={"content_b64": b64(page), "filename": "page.html", "mime_type": "text/html"},
    )
    assert r.status_code == 200
    # TestClient's address, the one slowapi's get_remote_address returns.
    assert seen == ["testclient", "testclient"]


def test_a_scan_cut_by_the_client_budget_is_not_served_from_the_result_cache(
    client, monkeypatch, tmp_path
):
    """End to end on /analyse, with the real reputation engine and a fake
    Safe Browsing: once the client's hourly budget is spent, the answer
    says so and is computed again on the next scan."""
    import reputation as rep

    async def no_dbl(_domain):
        return None

    class Gsb:
        sent: list[str] = []

        async def check_batch(self, urls):
            self.sent.extend(urls)
            return {}

    gsb = Gsb()
    engine = rep.ReputationEngine.__new__(rep.ReputationEngine)
    engine.cache = rep.Cache(str(tmp_path / "cache.db"))
    engine.quota = rep.GsbQuota(limit=100, buffer=10)
    engine.gsb, engine.phishtank, engine.urlhaus = gsb, None, None
    engine.budget = rep.ClientBudget(1)
    engine._hits = engine._misses = 0
    monkeypatch.setattr(rep, "_HTTPX_AVAILABLE", True)
    monkeypatch.setattr(rep, "_spamhaus_dbl", no_dbl)
    monkeypatch.setattr(rep, "_ENGINE", engine)
    monkeypatch.setattr(eb, "_reputation", rep, raising=False)
    monkeypatch.setattr(eb, "_REPUTATION_AVAILABLE", True)
    runs = []
    monkeypatch.setattr(tm, "text_agent", lambda _body: runs.append(1) or 0.02)

    def scan(link):
        r = client.post("/analyse", json={"raw_text": f"The minutes of the meeting: {link}"})
        assert r.status_code == 200
        return r.json()

    # Within the budget: Safe Browsing saw the link, the answer is cached.
    first = scan("https://one.example.org/minutes")
    assert first["url_reputation"]["gsb_budget_skipped"] == 0
    assert scan("https://one.example.org/minutes")["cached"] is True
    assert len(runs) == 1 and gsb.sent == ["https://one.example.org/minutes"]

    # Budget spent: the link goes to the other sources only.
    cut = scan("https://two.example.org/minutes")
    assert cut["cached"] is False
    assert cut["url_reputation"]["checked"] == 1
    assert cut["url_reputation"]["gsb_budget_skipped"] == 1
    assert cut["url_reputation"]["verdicts"][0]["gsb_skipped"] == "client_budget"
    again = scan("https://two.example.org/minutes")
    assert again["cached"] is False and len(runs) == 3
    assert gsb.sent == ["https://one.example.org/minutes"]

    # A new hour for that client: checked in full, and cached from then on.
    engine.budget = rep.ClientBudget(5)
    full = scan("https://two.example.org/minutes")
    assert full["cached"] is False and full["url_reputation"]["gsb_budget_skipped"] == 0
    assert scan("https://two.example.org/minutes")["cached"] is True
    assert len(runs) == 4
