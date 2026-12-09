"""
Link annotations of a PDF: a button with no visible address.

The PDFs are generated here. reportlab writes plain objects; pikepdf
(when installed) rewrites the same file with compressed object streams,
where a byte search for /URI finds nothing.
"""

from __future__ import annotations

import io
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

pytest.importorskip("pdfplumber")

import attachment_analysis as aa

LINK = "https://login.example-pay.test/verify"


def _pdf(links: list[str]) -> bytes:
    canvas = pytest.importorskip("reportlab.pdfgen.canvas")
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pageCompression=0)
    c.drawString(72, 720, "Your invoice is ready. Press the button below.")
    for i, url in enumerate(links):
        c.linkURL(url, (72, 600 - 30 * i, 200, 620 - 30 * i))
    c.save()
    return buf.getvalue()


def _compressed(raw: bytes) -> bytes:
    pikepdf = pytest.importorskip("pikepdf")
    out = io.BytesIO()
    with pikepdf.open(io.BytesIO(raw)) as pdf:
        pdf.save(out, object_stream_mode=pikepdf.ObjectStreamMode.generate)
    return out.getvalue()


def test_link_annotation_is_read():
    doc = aa.analyse_pdf(_pdf([LINK]), "invoice.pdf")
    assert doc["extracted_urls"] == [LINK]
    assert "contains_link_annotation" in doc["notable_features"]


def test_link_in_a_compressed_object_stream_is_read():
    raw = _compressed(_pdf([LINK]))
    # The byte search alone would miss it: that is the point of the test.
    assert b"/URI" not in raw
    doc = aa.analyse_pdf(raw, "invoice.pdf")
    assert doc["extracted_urls"] == [LINK]
    assert "contains_link_annotation" in doc["notable_features"]


def test_same_link_twice_is_listed_once():
    doc = aa.analyse_pdf(_pdf([LINK, LINK, LINK + "?x=1"]), "invoice.pdf")
    assert doc["extracted_urls"] == [LINK, LINK + "?x=1"]


def test_links_are_capped():
    links = [f"https://example.test/{i}" for i in range(aa.MAX_EXTRACTED_URLS + 30)]
    doc = aa.analyse_pdf(_pdf(links), "invoice.pdf")
    assert len(doc["extracted_urls"]) == aa.MAX_EXTRACTED_URLS


class _Page:
    def __init__(self, hyperlinks):
        self.hyperlinks = hyperlinks


def test_page_links_ignore_what_is_not_a_web_address():
    links: list[str] = []
    page = _Page(
        [
            {"uri": "mailto:someone@example.test"},
            {"uri": None},
            {"uri": b"https://bytes.example.test/a"},
            {"uri": "javascript:alert(1)"},
            "not a dict",
            {"uri": "https://ok.example.test/"},
        ]
    )
    aa._page_links(page, links)
    assert links == ["https://bytes.example.test/a", "https://ok.example.test/"]


def test_a_broken_annotation_keeps_the_text(monkeypatch):
    class Broken:
        def extract_text(self):
            return "hello"

        @property
        def hyperlinks(self):
            raise ValueError("bad annotation")

    class Pdf:
        pages = [Broken()]

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(aa.pdfplumber, "open", lambda *_a, **_k: Pdf())
    assert aa._pdf_text_layer(b"%PDF-") == (["hello"], 1, 1, [])
