"""
Link annotations of a PDF: a button with no visible address.

The PDFs are generated here. reportlab writes plain objects. The file
with a compressed object stream (PDF 1.5), where a byte search for /URI
finds nothing, is written by hand below so the test needs no extra
package.
"""

from __future__ import annotations

import io
import sys
import zlib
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


def _objstm_pdf(link: str) -> bytes:
    """A one-page PDF 1.5 whose objects sit in a compressed object stream.

    Layout: object 4 is the page content (a stream cannot live inside an
    object stream), objects 1, 2, 3, 5 and 6 (catalog, pages, page, font,
    link annotation) are packed into object stream 7, and object 8 is the
    cross-reference stream that a file with object streams must use.
    """
    packed = {
        1: b"<< /Type /Catalog /Pages 2 0 R >>",
        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R"
        b" /Resources << /Font << /F1 5 0 R >> >> /Annots [6 0 R] >>",
        5: b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        6: b"<< /Type /Annot /Subtype /Link /Rect [72 600 200 620] /Border [0 0 0]"
        b" /A << /S /URI /URI (" + link.encode("latin-1") + b") >> >>",
    }
    # Object stream: "number offset" pairs, then the objects themselves.
    pairs, bodies = [], b""
    for num, body in packed.items():
        pairs.append(b"%d %d" % (num, len(bodies)))
        bodies += body + b"\n"
    index = b" ".join(pairs) + b"\n"
    objstm = zlib.compress(index + bodies)

    content = b"BT /F1 12 Tf 72 720 Td (Your invoice is ready. Press the button below.) Tj ET"
    out = b"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n"
    offsets = {}
    offsets[4] = len(out)
    out += (
        b"4 0 obj\n<< /Length %d >>\nstream\n" % len(content) + content + b"\nendstream\nendobj\n"
    )
    offsets[7] = len(out)
    out += (
        b"7 0 obj\n<< /Type /ObjStm /N %d /First %d /Filter /FlateDecode /Length %d >>\nstream\n"
        % (len(packed), len(index), len(objstm))
        + objstm
        + b"\nendstream\nendobj\n"
    )
    offsets[8] = len(out)

    # One row per object number 0..8, fields of 1, 4 and 2 bytes:
    # type 0 = free, type 1 = byte offset, type 2 = (object stream, index).
    def row(kind: int, a: int, b: int) -> bytes:
        return bytes([kind]) + a.to_bytes(4, "big") + b.to_bytes(2, "big")

    rows = [row(0, 0, 65535)]
    order = list(packed)
    for num in range(1, 9):
        rows.append(row(2, 7, order.index(num)) if num in packed else row(1, offsets[num], 0))
    xref = zlib.compress(b"".join(rows))
    out += (
        b"8 0 obj\n<< /Type /XRef /Size 9 /W [1 4 2] /Root 1 0 R /Filter /FlateDecode /Length %d >>\nstream\n"
        % len(xref)
        + xref
        + b"\nendstream\nendobj\n"
    )
    out += b"startxref\n%d\n%%%%EOF\n" % offsets[8]
    return out


def test_link_annotation_is_read():
    doc = aa.analyse_pdf(_pdf([LINK]), "invoice.pdf")
    assert doc["extracted_urls"] == [LINK]
    assert "contains_link_annotation" in doc["notable_features"]


def test_link_in_a_compressed_object_stream_is_read():
    raw = _objstm_pdf(LINK)
    # The byte search alone would miss it: that is the point of the test.
    assert b"/URI" not in raw and b"/ObjStm" in raw
    urls: list[str] = []
    aa._add_uri_annotations(raw, urls)
    assert urls == []
    doc = aa.analyse_pdf(raw, "invoice.pdf")
    assert doc["extracted_urls"] == [LINK]
    assert doc["page_count"] == 1 and doc["pages_read"] == 1
    assert "Your invoice is ready" in doc["extracted_text"]
    assert "contains_link_annotation" in doc["notable_features"]


def test_the_handwritten_object_stream_file_is_read_through_its_xref_stream():
    """The parser must find the objects by the cross-reference stream.

    pdfminer falls back to scanning the bytes for "N 0 obj" when the
    cross-reference is broken, and that scan cannot see inside an object
    stream: a wrong offset here would fail, not pass by accident.
    """
    from pdfminer.pdfdocument import PDFDocument, PDFXRefFallback, PDFXRefStream
    from pdfminer.pdfparser import PDFParser

    doc = PDFDocument(PDFParser(io.BytesIO(_objstm_pdf(LINK))))
    assert [type(x) for x in doc.xrefs] == [PDFXRefStream]
    assert not any(isinstance(x, PDFXRefFallback) for x in doc.xrefs)
    annot = doc.getobj(6)
    assert annot["A"]["URI"] == LINK.encode()
    assert doc.getobj(4).get_data().startswith(b"BT /F1 12 Tf")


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


def test_clickable_links_come_before_written_addresses():
    """Many addresses written in the text must not push the button past the cap."""
    canvas = pytest.importorskip("reportlab.pdfgen.canvas")
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pageCompression=0)
    n = aa.MAX_EXTRACTED_URLS + 20
    for i in range(n):
        if i and i % 50 == 0:
            c.showPage()
        c.setFont("Helvetica", 8)
        c.drawString(40, 780 - 14 * (i % 50), f"https://filler{i}.example.test/page")
    c.linkURL(LINK, (72, 40, 200, 60))
    c.save()
    doc = aa.analyse_pdf(buf.getvalue(), "brochure.pdf")
    assert len(doc["extracted_urls"]) == aa.MAX_EXTRACTED_URLS
    assert doc["extracted_urls"][0] == LINK
    assert doc["extracted_urls"][1] == "https://filler0.example.test/page"


class _FakePage:
    def __init__(self, text, links):
        self.text, self.links, self.text_reads = text, links, 0

    def extract_text(self):
        self.text_reads += 1
        return self.text

    @property
    def hyperlinks(self):
        return [{"uri": u} for u in self.links]


class _FakePdf:
    def __init__(self, pages):
        self.pages = pages

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_links_are_read_on_pages_after_the_text_budget(monkeypatch):
    full = "x" * aa.MAX_EXTRACTED_TEXT
    pages = [_FakePage(full, []), _FakePage("more text", []), _FakePage("more text", [LINK])]
    monkeypatch.setattr(aa.pdfplumber, "open", lambda *_a, **_k: _FakePdf(pages))
    chunks, pages_read, page_count, links = aa._pdf_text_layer(b"%PDF-")
    assert chunks == [full] and pages_read == 1 and page_count == 3
    assert links == [LINK]
    # No more text is laid out once the budget is full.
    assert [p.text_reads for p in pages] == [1, 0, 0]


def test_links_stop_at_the_page_limit_and_at_the_url_cap(monkeypatch):
    full = "x" * aa.MAX_EXTRACTED_TEXT
    pages = [_FakePage(full, [])] + [
        _FakePage("", [f"https://p{i}.example.test/"]) for i in range(aa.PDF_PAGE_LIMIT + 5)
    ]
    monkeypatch.setattr(aa.pdfplumber, "open", lambda *_a, **_k: _FakePdf(pages))
    links = aa._pdf_text_layer(b"%PDF-")[3]
    assert len(links) == aa.PDF_PAGE_LIMIT - 1
    assert links[-1] == f"https://p{aa.PDF_PAGE_LIMIT - 2}.example.test/"

    many = [f"https://a{i}.example.test/" for i in range(aa.MAX_EXTRACTED_URLS)]

    class Counting(_FakePage):
        seen = 0

        @property
        def hyperlinks(self):
            Counting.seen += 1
            return super().hyperlinks

    pages = [Counting(full, many), Counting("", [LINK]), Counting("", [LINK])]
    monkeypatch.setattr(aa.pdfplumber, "open", lambda *_a, **_k: _FakePdf(pages))
    assert aa._pdf_text_layer(b"%PDF-")[3] == many
    assert Counting.seen == 1
