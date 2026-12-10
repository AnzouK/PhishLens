"""
PhishLens: the second set of detection candidates.

Every function here belongs to one setting of settings.py that is off by
default, and the server only calls it when that setting is on: none of
this runs on a request otherwise. What each rule changes, its risk and
what to measure before switching it on are in docs/operations.md
("Detection candidates").

The readers of a raw .eml at the end parse the message a second time.
That cost is paid only by a server that switched the rule on, and it
keeps email_parsing.parse_eml, which every scan uses, as it is.
"""

from __future__ import annotations

import base64
import binascii
import logging
import re
import time
from email import message_from_bytes, policy
from email.header import decode_header, make_header
from typing import Any

from bs4 import BeautifulSoup

from auth_headers import org_domain, sender_domain
from email_parsing import _MAX_PARSED, absolute_http, without_inline_data
from known_domains import (
    FREE_MAIL_DOMAINS,
    HIGH_ABUSE_TLDS,
    REDIRECT_HOSTS,
    USER_PAGE_HOSTS,
    WELL_KNOWN,
)
from link_alignment import TRACKING, ip_host, link_host, well_known_link
from sender_trust import _brand_owns, _brands, brand_in_domain
from settings import URL_OVERRIDE_RULE_MIN
from structured_agents import url_heuristic
from unicode_text import without_invisible

logger = logging.getLogger("phishlens.candidates")


def _on_host(host: str, hosts: frozenset[str]) -> bool:
    return any(host == h or host.endswith("." + h) for h in hosts)


def _tld(host: str) -> str:
    return host.rsplit(".", 1)[-1] if "." in host else ""


# HIGH_ABUSE_TLD_RULE
# What a page that asks for a password is usually called, in the host or
# the path of its address.
_CREDENTIAL_WORDS_RE = re.compile(
    r"log-?in|sign-?in|verif|account|compte|password|secur|confirm|update|billing|wallet",
    re.IGNORECASE,
)


def abuse_tld_links(urls: list[str]) -> list[str]:
    """The links on a top-level domain of HIGH_ABUSE_TLDS, known sites aside."""
    return [u for u in urls if _tld(link_host(u)) in HIGH_ABUSE_TLDS and not well_known_link(u)]


def high_abuse_tld(urls: list[str], aligned: int) -> bool:
    """Return True when a link is on a top-level domain of HIGH_ABUSE_TLDS
    and no link goes to the sender's own domain (`aligned`, from
    link_profile).

    A shop or a newsletter on .shop or .online links to itself, so it is
    left alone, whether its mail is signed or not. The caller also asks
    for an unproven sender and for a second sign (fusion.decide_email).
    """
    return not aligned and bool(abuse_tld_links(urls))


def high_abuse_backed(urls: list[str]) -> bool:
    """Return True when a link on such a domain carries a second sign in
    its own address: a brand it does not own, a word of a sign-in page,
    or a concrete rule sign (plain http, "@", punycode: the rule score an
    attachment's links need, URL_OVERRIDE_RULE_MIN).

    Read in the address alone, so it holds for a link hidden behind a
    button as well as for one written out. The trained link model only
    scores the written ones.
    """
    links = abuse_tld_links(urls)
    for u in links:
        if brand_in_domain(link_host(u)) or _CREDENTIAL_WORDS_RE.search(u.split("://", 1)[-1]):
            return True
    return bool(links) and url_heuristic(links, shorteners=False) >= URL_OVERRIDE_RULE_MIN


def sender_org(from_header: str) -> str:
    """The organisational domain of the From: address, or ""."""
    return org_domain(sender_domain(from_header or "") or "")


def not_to(urls: list[str], own: str) -> list[str]:
    """The links that do not go to the organisational domain `own`."""
    return [u for u in urls if org_domain(link_host(u)) != own] if own else list(urls)


# BRAND_IN_LINK_RULE
def brand_in_links(urls: list[str]) -> str | None:
    """Return the brand a link's domain shows without belonging to it.

    sender_trust.brand_in_domain already leaves the brands' own domains,
    WELL_KNOWN and the allowlist alone. Click-tracking domains and links
    to a known site are skipped here as well.
    """
    for u in urls:
        host = link_host(u)
        if not host or ip_host(host) or well_known_link(u) or org_domain(host) in TRACKING:
            continue
        brand = brand_in_domain(host)
        if brand:
            return brand
    return None


# DECEPTIVE_LINK_TEXT_RULE
# The text of a link that is itself an address: "https://paypal.com/signin",
# "www.paypal.com", "paypal.com".
_ADDRESS_TEXT_RE = re.compile(
    r"^(?:https?://)?(?:[a-z0-9-]{1,63}\.){1,8}[a-z]{2,24}(?:[/?#]\S{0,500})?$", re.IGNORECASE
)
# A domain name inside a longer link text ("Sign in at paypal.com").
_DOMAIN_IN_TEXT_RE = re.compile(r"(?<![\w@.-])(?:[a-z0-9-]{1,63}\.){1,8}[a-z]{2,24}(?![\w-])")
MAX_LINK_TEXTS = 20
MAX_LINK_TEXT_CHARS = 200


def _owned_by_a_brand(org: str) -> bool:
    return org in WELL_KNOWN or any(_brand_owns(d, org, b) for b, d in _brands().items())


def shown_domain(text: str) -> str:
    """Return the organisational domain a link's visible text shows, or "".

    A text that is an address counts whatever the domain. Inside a longer
    text only the domain of a known brand or site counts: "version 2.0"
    or "file.name" in a sentence are not addresses.
    """
    text = " ".join(without_invisible(str(text or ""))[:MAX_LINK_TEXT_CHARS].split()).lower()
    if not text:
        return ""
    if _ADDRESS_TEXT_RE.match(text):
        return org_domain(link_host(text))
    for name in _DOMAIN_IN_TEXT_RE.findall(text)[:5]:
        org = org_domain(name)
        if _owned_by_a_brand(org):
            return org
    return ""


def _same_owner(a: str, b: str) -> bool:
    """True for two domains of one brand (microsoft.com and office.com)."""
    return any(_brand_owns(d, a, n) and _brand_owns(d, b, n) for n, d in _brands().items())


def deceptive_link_texts(pairs: list[tuple[str, str]], own: str = "") -> list[str]:
    """Return the targets of the links whose text shows another site.

    `pairs` are (visible text, target). A link counts when its text shows
    a domain and the target is on another organisational domain. Targets
    that say nothing about where the reader ends up are left alone: click
    tracking (TRACKING), the redirect hosts of large sites and links to a
    known site, which is where real mail written by hand usually differs
    ("apple.com" over a link to support.apple.com is the same domain
    anyway).

    With `own`, the organisational domain of a sender that is proven,
    the links that show that domain or open it are left alone too: a
    signed shop that writes its own address over a click tracker nobody
    listed is not passing for someone else.
    """
    found: list[str] = []
    for text, url in pairs[: MAX_LINK_TEXTS * 10]:
        shown = shown_domain(text)
        if not shown or not url.lower().startswith(("http://", "https://")):
            continue
        host = link_host(url)
        target = org_domain(host)
        if not target or target == shown or _same_owner(shown, target):
            continue
        if target in TRACKING or _on_host(host, REDIRECT_HOSTS) or well_known_link(url):
            continue
        if own and own in (shown, target):
            continue
        if url not in found:
            found.append(url)
    return found


def client_link_texts(sent: Any) -> list[tuple[str, str]]:
    """The (text, target) pairs of client_context.link_texts, cut to size.

    The client is untrusted: anything that is not a pair of strings with
    an http(s) target is dropped.
    """
    pairs: list[tuple[str, str]] = []
    for item in sent if isinstance(sent, list) else []:
        if len(pairs) >= MAX_LINK_TEXTS:
            break
        if not isinstance(item, dict):
            continue
        text, url = item.get("text"), item.get("url")
        if isinstance(text, str) and isinstance(url, str):
            url = absolute_http(url)
            if url:
                pairs.append((text[:MAX_LINK_TEXT_CHARS], url))
    return pairs


# USER_CONTENT_LINK_RULE
def user_page_link(urls: list[str]) -> bool:
    """Return True for a link to a page anyone can publish (USER_PAGE_HOSTS)."""
    return any(_on_host(link_host(u), USER_PAGE_HOSTS) for u in urls)


# FREE_REPLY_TO_RULE
def free_reply_to(headers: dict[str, str]) -> bool:
    """Return True when replies go to a free mailbox and the sender is not on one.

    A person who writes from Gmail and takes replies on Outlook is not
    concerned, and neither is a company that answers from its own domain.
    """
    reply_to = sender_domain(headers.get("reply-to", "")) or ""
    sender = sender_domain(headers.get("from", "")) or ""
    return bool(sender and reply_to in FREE_MAIL_DOMAINS and sender not in FREE_MAIL_DOMAINS)


# RISKY_ATTACHMENT_NAME_RULE
# Names that run something when opened, as archive_analysis.classify_names
# reports them for the members of an archive.
_RUNS = {
    "double_extension": "double_extension",
    "executable_in_archive": "program",
    "script_in_archive": "script",
    "shortcut_in_archive": "shortcut",
    "disk_image_in_archive": "disk_image",
}
# A page that opens in the browser from the reader's own disk: the usual
# carrier of a login form sent as a file.
PAGE_EXTS = frozenset({"html", "htm", "shtml", "xhtml", "xht", "svg", "mht", "mhtml"})
MAX_ATTACHMENT_NAMES = 20


def risky_attachment_names(names: list[str]) -> list[str]:
    """Return what the attachment names say: "program", "script",
    "shortcut", "disk_image", "double_extension", "web_page"."""
    # Imported here: only this rule needs the archive module.
    from archive_analysis import _ext, classify_names

    names = [str(n)[:260] for n in names[:MAX_ATTACHMENT_NAMES] if n]
    flags = [_RUNS[f] for f in classify_names(names) if f in _RUNS]
    if any(_ext(n) in PAGE_EXTS for n in names):
        flags.append("web_page")
    return flags


def attachment_risk(flags: list[str]) -> str:
    """ "runs" for a name that runs something, "page" for a page only, "" for neither."""
    if any(f != "web_page" for f in flags):
        return "runs"
    return "page" if flags else ""


_EXT_RE = re.compile(r"^[a-z0-9_-]{1,24}(?:\.[a-z0-9_-]{1,24})?$")
# What the extension puts before the end of a name that holds a character
# which changes the reading order ("invoice" + U+202E + "exe.pdf" shows as
# "invoicefdp.exe"). It strips those characters to read the extension, so
# without the mark the server would only see "pdf".
BIDI_MARK = "bidi:"


def names_from_extensions(sent: Any) -> list[str]:
    """File names rebuilt from client_context.attachment_exts.

    The extension sends the end of each attachment's name, never the name:
    "pdf", or "pdf.exe" when the name has two extensions, with BIDI_MARK
    in front when the name reorders its letters. "file." is put in front
    so that the same reading as for a .eml applies, with a right-to-left
    override for a marked one.
    """
    names: list[str] = []
    for ext in sent if isinstance(sent, list) else []:
        if len(names) >= MAX_ATTACHMENT_NAMES:
            break
        if not isinstance(ext, str):
            continue
        ext = ext.strip().lower()
        marked = ext.startswith(BIDI_MARK)
        ext = ext.removeprefix(BIDI_MARK)
        if _EXT_RE.match(ext):
            names.append(("file\u202e." if marked else "file.") + ext)
    return names


# Readers of a raw .eml
def _message(raw_bytes: bytes):
    try:
        return message_from_bytes(raw_bytes, policy=policy.default)
    except Exception:
        return message_from_bytes(raw_bytes, policy=policy.compat32)


def _html_sources(msg) -> list[str]:
    sources: list[str] = []
    for part in msg.walk():
        if part.get_content_type() != "text/html" or part.get_filename():
            continue
        try:
            data = part.get_payload(decode=True)
            if isinstance(data, bytes):
                charset = part.get_content_charset() or "utf-8"
                try:
                    sources.append(data.decode(charset, errors="replace"))
                except LookupError:
                    sources.append(data.decode("utf-8", errors="replace"))
        except Exception as e:
            logger.debug("HTML part not read: %s", type(e).__name__)
        if len(sources) >= 3:
            break
    return sources


def eml_link_texts(raw_bytes: bytes) -> list[tuple[str, str]]:
    """The (text, target) pairs of the links of a .eml whose text shows a domain."""
    pairs: list[tuple[str, str]] = []
    for src in _html_sources(_message(raw_bytes)):
        soup = BeautifulSoup(without_inline_data(src)[:_MAX_PARSED], "html.parser")
        for tag in soup.find_all("a", limit=5000):
            url = absolute_http(tag.get("href") or "")
            if not url:
                continue
            text = tag.get_text(" ", strip=True)[:MAX_LINK_TEXT_CHARS]
            if "." in text and shown_domain(text):
                pairs.append((text, url))
                if len(pairs) >= MAX_LINK_TEXTS * 10:
                    return pairs
    return pairs


def _decoded_name(name: str) -> str:
    """A file name with its RFC 2047 words decoded ("=?UTF-8?B?...?=").

    The standard parser decodes them itself. The lenient one (compat32)
    returns them as written, and "=?UTF-8?B?ZmFjdHVyZS5wZGYuZXhl?=" then
    has no extension at all for the name rules.
    """
    if "=?" not in name:
        return name
    try:
        return str(make_header(decode_header(name)))
    except Exception:
        return name


def _part_names(msg, strict: bool) -> list[str]:
    names: list[str] = []
    for part in msg.walk():
        try:
            name = part.get_filename()
        except Exception:
            if strict:
                raise
            name = None
        if isinstance(name, str) and name.strip():
            names.append(_decoded_name(name).strip()[:260])
            if len(names) >= MAX_ATTACHMENT_NAMES:
                break
    return names


def eml_attachment_names(raw_bytes: bytes) -> list[str]:
    """The file names of the parts of a .eml (MAX_ATTACHMENT_NAMES at most).

    A message the standard parser cannot read, or a name it fails on, is
    read again with the lenient one: a crafted header must not hide a name.
    """
    try:
        return _part_names(message_from_bytes(raw_bytes, policy=policy.default), strict=True)
    except Exception:
        return _part_names(message_from_bytes(raw_bytes, policy=policy.compat32), strict=False)


# INLINE_QR_RULE
# The QR decoder opens at most QR_MAX_DECODES images, chosen among the
# first QR_MAX_INSPECTED inline images by what their header says (size
# and colour mode, read without decoding the picture): a newsletter puts
# its logo and a few icons before the code.
QR_MAX_DECODES = 3
QR_MAX_INSPECTED = 12
# A black and white QR code saved as PNG is often 400 to 1,500 bytes.
QR_MIN_BYTES, QR_MAX_BYTES = 300, 500_000
# A QR code that a phone can read is larger than this on each side; a
# tracking pixel or a spacer is not. Above QR_MAX_PIXELS (2,000 by 2,000)
# it is a photo or a poster, and decoding it would take too long.
QR_MIN_SIDE = 40
QR_MAX_PIXELS = 4_000_000
# Seconds the decoding of one email may take in all. Checked before each
# image, so the last one can overrun by its own time, which the pixel
# limit keeps short.
QR_SECONDS = 2.0
QR_MAX_URLS = 5
_DATA_IMAGE_RE = re.compile(
    r"data:image/[\w.+-]{1,40}(?:;[\w.+-]{1,40}(?:=[\w.+\"-]{1,60})?){0,4};base64,"
    r"([A-Za-z0-9+/=\s]{400,700000})",
    re.IGNORECASE,
)
# Colour modes of a picture with a handful of colours (1 bit, grey,
# palette), as most QR generators write them.
_FEW_COLOURS = frozenset({"1", "L", "P", "LA"})


def eml_inline_images(raw_bytes: bytes) -> list[bytes]:
    """The images shown in the body of a .eml: image parts that are not
    sent as files to download, then data: images of the HTML. At most
    QR_MAX_INSPECTED, each between QR_MIN_BYTES and QR_MAX_BYTES."""
    msg = _message(raw_bytes)
    images: list[bytes] = []

    def keep(data: Any) -> bool:
        if isinstance(data, bytes) and QR_MIN_BYTES <= len(data) <= QR_MAX_BYTES:
            images.append(data)
        return len(images) >= QR_MAX_INSPECTED

    for part in msg.walk():
        if part.get_content_maintype() != "image":
            continue
        try:
            if part.get_content_disposition() == "attachment":
                continue
            if keep(part.get_payload(decode=True)):
                return images
        except Exception as e:
            logger.debug("image part not read: %s", type(e).__name__)
    for src in _html_sources(msg):
        for m in _DATA_IMAGE_RE.finditer(src[:10_000_000]):
            try:
                data = base64.b64decode("".join(m.group(1).split()), validate=False)
            except (binascii.Error, ValueError):
                continue
            if keep(data):
                return images
    return images


def qr_candidates(images: list[bytes], header) -> list[bytes]:
    """The QR_MAX_DECODES images most likely to be a QR code.

    `header` gives (width, height, mode) from the first bytes of an
    image, or None (ocr.image_header). Images too small or too large on
    screen are dropped. Roughly square ones come first, those with a
    handful of colours before the others, then the order of the email.
    """
    ranked: list[tuple[bool, bool, int, bytes]] = []
    for i, data in enumerate(images[:QR_MAX_INSPECTED]):
        head = header(data)
        if not head:
            continue
        width, height, mode = head
        if min(width, height) < QR_MIN_SIDE or width * height > QR_MAX_PIXELS:
            continue
        square = 0.8 <= width / height <= 1.25
        ranked.append((not square, mode not in _FEW_COLOURS, i, data))
    ranked.sort(key=lambda r: r[:3])
    return [r[3] for r in ranked[:QR_MAX_DECODES]]


def inline_qr_urls(raw_bytes: bytes) -> list[str]:
    """The links of the QR codes found in the inline images of a .eml.

    Only the QR decoder runs, never the OCR. Without Pillow or OpenCV, or
    on an image that does not decode, the answer is an empty list.
    """
    try:
        import ocr
    except Exception as e:
        logger.warning("QR decoding not available: %s", type(e).__name__)
        return []
    payloads: list[str] = []
    deadline = time.monotonic() + QR_SECONDS
    for data in qr_candidates(eml_inline_images(raw_bytes), ocr.image_header):
        if time.monotonic() >= deadline:
            logger.info("QR decoding stopped after %.1f s", QR_SECONDS)
            break
        try:
            img = ocr.load_image(data)
        except Exception:
            continue
        payloads += ocr.decode_qr(img)
    return ocr.qr_urls(payloads)[:QR_MAX_URLS]
