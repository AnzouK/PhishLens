"""
parse_eml reads the text and the links of an HTML part from one parse
(email_parsing._HtmlPart). These tests pin that the result is exactly
what html_to_text and html_link_groups give on their own, each from its
own parse, and that the document is parsed once.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import email_parsing as ep
from tests.conftest import shared_cases

_PAGES = {
    "plain": "<p>Hello, the report is <a href='https://example.org/report'>here</a>.</p>",
    "hidden link first": (
        "<div style='display:none'><a href='https://decoy.example/a'>x</a></div>"
        "<p>Pay the invoice <a href='https://pay.example/now'>now</a></p>"
    ),
    "style sheet and generated words": (
        "<html><head><style>.h{display:none}.b::before{content:'Verify your account'}"
        "</style><title>t</title></head><body><p class='b'>today</p>"
        "<p class='h'>hidden words <a href='https://hidden.example/'>h</a></p>"
        "<a href='https://seen.example/'>seen</a></body></html>"
    ),
    "unreadable text is wrapped": (
        "<div style='background:#000'><p style='color:#fff'>light on dark</p>"
        "<p style='color:#000'>dark on dark <a href='https://dark.example/'>d</a></p></div>"
    ),
    "image map": (
        "<img src='a.png' usemap='#m'><map name='m'><area href='https://area.example/'></map>"
        "<map name='n'><area href='https://unused.example/'></map>"
    ),
    "line breaks and blocks": (
        "<div>one<br>two</div><table><tr><td>cell</td></tr></table>"
        "---------- Forwarded message ---------<br>From: a@example.org"
    ),
    "scripts and frames": (
        "<script>var a='https://script.example/'</script><iframe><a href='https://frame.example/'>"
        "f</a></iframe><noscript>no script</noscript><p>text</p>"
    ),
    "same link twice, svg link": (
        "<a href='https://twice.example/'>a</a><a href='https://twice.example/'>b</a>"
        "<svg><a xlink:href='https://svg.example/'><text>s</text></a></svg>"
    ),
    "written address": "<p>Go to https://written.example/page or <a href='//slash.example/x'>x</a></p>",
    "empty": "",
    "no link": "<p>Only words here, nothing to click.</p>",
}
# Every way of hiding the extension and the server agree on, around a
# link and some words.
_PAGES.update(
    {
        f"shared case: {c['name']}": (
            "<p>seen <a href='https://seen.example/'>s</a></p>"
            f"<div style=\"{c['style']}\">words <a href='https://case.example/'>c</a></div>"
        )
        for c in shared_cases("hidden_cases.json")["cases"]
        if '"' not in c["style"]
    }
)
assert len(_PAGES) > 40


def _single(html: str) -> bytes:
    head = "From: a <a@example.org>\r\nSubject: s\r\nMIME-Version: 1.0\r\n"
    return (head + "Content-Type: text/html; charset=utf-8\r\n\r\n" + html).encode()


def _multipart(html: str) -> bytes:
    head = "From: a <a@example.org>\r\nSubject: s\r\nMIME-Version: 1.0\r\n"
    return (
        head
        + 'Content-Type: multipart/alternative; boundary="B"\r\n\r\n'
        + "--B\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nplain https://plain.example/p\r\n"
        + "--B\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
        + html
        + "\r\n--B--\r\n"
    ).encode()


@pytest.mark.parametrize("name", sorted(_PAGES))
@pytest.mark.parametrize("build", [_single, _multipart])
def test_one_parse_gives_what_two_parses_gave(name, build):
    raw = build(_PAGES[name])
    body, urls, _headers = ep.parse_eml(raw)

    # The same email read the long way: the part's own content, the text
    # from one parse and the links from another.
    from email import message_from_bytes, policy

    msg = message_from_bytes(raw, policy=policy.default)
    part = next(p for p in msg.walk() if p.get_content_type() == "text/html")
    html = part.get_content()
    text = ep.html_to_text(html)
    if not text.strip() and build is _multipart:
        text = next(p for p in msg.walk() if p.get_content_type() == "text/plain").get_content()
    assert body == text.strip()
    assert urls == ep.rank_links(*ep.html_link_groups(html), ep.urls_in_text(text))


def test_an_html_part_is_parsed_once(monkeypatch):
    parses = []
    real = ep.BeautifulSoup

    def counting(*a, **k):
        parses.append(1)
        return real(*a, **k)

    monkeypatch.setattr(ep, "BeautifulSoup", counting)
    body, urls, _ = ep.parse_eml(_multipart(_PAGES["hidden link first"]))
    assert len(parses) == 1
    assert body == "Pay the invoice now\nx"
    assert urls[0] == "https://pay.example/now" and "https://decoy.example/a" in urls


def test_two_different_html_parts_are_each_parsed_once(monkeypatch):
    parses = []
    real = ep.BeautifulSoup
    monkeypatch.setattr(ep, "BeautifulSoup", lambda *a, **k: parses.append(1) or real(*a, **k))
    raw = _multipart(_PAGES["plain"]).replace(
        b"\r\n--B--",
        b"\r\n--B\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
        b"<a href='https://second.example/'>second</a>\r\n--B--",
    )
    _body, urls, _ = ep.parse_eml(raw)
    assert len(parses) == 2
    assert "https://example.org/report" in urls and "https://second.example/" in urls


def test_the_text_of_a_part_read_for_its_links_alone_is_not_worked_out(monkeypatch):
    texts = []
    real = ep._soup_text
    monkeypatch.setattr(ep, "_soup_text", lambda *a: texts.append(1) or real(*a))
    raw = _multipart(_PAGES["plain"]).replace(
        b"\r\n--B--",
        b"\r\n--B\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
        b"<a href='https://second.example/'>second</a>\r\n--B--",
    )
    body, urls, _ = ep.parse_eml(raw)
    assert len(texts) == 1
    assert body == "Hello, the report is here ."
    assert "https://second.example/" in urls
    # Asked twice, the text is worked out once, and a failure is kept.
    part = ep._HtmlPart(_PAGES["plain"])
    assert part.text() == part.text() == "Hello, the report is here ."
    assert len(texts) == 2
    monkeypatch.setattr(ep, "_soup_text", lambda *a: 1 / 0)
    part = ep._HtmlPart(_PAGES["plain"])
    for _ in range(2):
        with pytest.raises(ZeroDivisionError):
            part.text()
    assert part.link_groups() == (["https://example.org/report"], [])


def test_a_failed_text_reading_keeps_the_links_and_the_other_way_round(monkeypatch):
    def broken(*_a, **_k):
        raise ValueError("boom")

    raw = _multipart(_PAGES["plain"])
    monkeypatch.setattr(ep, "_soup_text", broken)
    body, urls, _ = ep.parse_eml(raw)
    # As when html_to_text failed: the plain part is the text, the HTML
    # links are still read.
    assert body == "plain https://plain.example/p"
    assert urls == ["https://example.org/report", "https://plain.example/p"]
    monkeypatch.undo()

    monkeypatch.setattr(ep, "_soup_link_groups", broken)
    body, urls, _ = ep.parse_eml(raw)
    assert body == "Hello, the report is here ."
    assert urls == []


def test_a_caller_cannot_change_the_kept_links():
    part = ep._HtmlPart(_PAGES["hidden link first"])
    visible, hidden = part.link_groups()
    visible.append("https://added.example/")
    hidden.clear()
    assert part.link_groups() == (["https://pay.example/now"], ["https://decoy.example/a"])
