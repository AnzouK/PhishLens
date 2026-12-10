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
import unicodedata
from dataclasses import dataclass
from email import message_from_bytes, policy
from email.header import decode_header, make_header
from typing import Any

from bs4 import BeautifulSoup
from bs4.element import CData, NavigableString, Tag

from auth_headers import org_domain, sender_domain
from email_parsing import _MAX_PARSED, absolute_http, without_inline_data
from known_domains import (
    FREE_MAIL_DOMAINS,
    HIGH_ABUSE_TLDS,
    REDIRECT_HOSTS,
    SUSPICIOUS_TLDS,
    USER_PAGE_HOSTS,
    WELL_KNOWN,
)
from link_alignment import (
    TRACKING,
    authority_of,
    browser_url,
    ip_host,
    link_host,
    well_known_link,
)
from sender_trust import (
    _CONFUSABLES,
    _brand_owns,
    _brands,
    brand_in_domain,
    is_trusted_domain,
)
from structured_agents import _has_userinfo, _lookalike_host
from unicode_text import without_invisible

logger = logging.getLogger("phishlens.candidates")


def _on_host(host: str, hosts: frozenset[str]) -> bool:
    return any(host == h or host.endswith("." + h) for h in hosts)


def _tld(host: str) -> str:
    return host.rsplit(".", 1)[-1] if "." in host else ""


# Signs the three link rules below read in a link's own address.
# What a page that asks for a password is usually called.
_CREDENTIAL_WORDS_RE = re.compile(
    r"log-?in|sign-?in|verif|account|compte|password|secur|confirm|update|billing|wallet",
    re.IGNORECASE,
)


def _after_host(url: str) -> str:
    """The path, query and fragment of an address, as the browser reads it."""
    rest = browser_url(url).split("://", 1)[-1]
    return rest[len(authority_of(rest)) :]


def credential_words(url: str, host: bool = True) -> bool:
    """Return True when the address holds a word of a sign-in page: in the
    whole address, or after the host only (`host=False`)."""
    return bool(
        _CREDENTIAL_WORDS_RE.search(
            browser_url(url).split("://", 1)[-1] if host else _after_host(url)
        )
    )


def cheap_domain(url: str) -> bool:
    """Return True for a link on a top-level domain of HIGH_ABUSE_TLDS or
    SUSPICIOUS_TLDS, known sites aside."""
    tld = _tld(link_host(url))
    return (tld in HIGH_ABUSE_TLDS or tld in SUSPICIOUS_TLDS) and not well_known_link(url)


# HIGH_ABUSE_TLD_RULE
def abuse_tld_links(urls: list[str]) -> list[str]:
    """The links on a top-level domain of HIGH_ABUSE_TLDS, known sites aside."""
    return [u for u in urls if _tld(link_host(u)) in HIGH_ABUSE_TLDS and not well_known_link(u)]


def high_abuse_tld(urls: list[str]) -> bool:
    """Return True when a link is on a top-level domain of HIGH_ABUSE_TLDS.

    The rule only runs for a sender nothing proves, and a link to that
    sender's domain does not switch it off: the From: of such a mail is
    whatever its author wrote, so "From: info@lure.top" over a link to
    lure.top, or one more link to the domain the From: borrows, would
    do it. The domain never decides alone; the caller asks for a second
    sign (fusion.decide_email), so a newsletter on .online that links to
    itself and shows none is left alone.
    """
    return bool(abuse_tld_links(urls))


def high_abuse_backed(urls: list[str]) -> bool:
    """Return True when a link on such a domain carries, in its own
    address, a sign that real links do not: the name of a brand that
    does not own the domain, a "name@" part before the host, or a host
    in punycode or with letters of another script.

    Plain http and one word of a sign-in page are not such signs: a
    person who shares https://ma-boutique.shop/compte or
    http://site.pro/a shows both (high_abuse_credential).
    """
    for u in abuse_tld_links(urls):
        host = link_host(u)
        if brand_in_domain(host) or _has_userinfo(u) or _lookalike_host(host):
            return True
    return False


def high_abuse_credential(urls: list[str]) -> bool:
    """Return True when a link on such a domain holds a word of a sign-in
    page. It counts with wording of settings.ABUSE_TLD_TEXT_MIN (fusion.py)."""
    return any(credential_words(u) for u in abuse_tld_links(urls))


def sender_org(from_header: str) -> str:
    """The organisational domain of the From: address, or ""."""
    return org_domain(sender_domain(from_header or "") or "")


def not_to(urls: list[str], own: str) -> list[str]:
    """The links that do not go to the organisational domain `own`."""
    return [u for u in urls if org_domain(link_host(u)) != own] if own else list(urls)


# BRAND_IN_LINK_RULE
def brand_links(urls: list[str]) -> list[tuple[str, str]]:
    """The (brand, link) of each link whose domain shows a brand without
    belonging to it.

    sender_trust.brand_in_domain already leaves the brands' own domains,
    WELL_KNOWN and the allowlist alone, and asks a name that is also an
    ordinary word ("apple", "outlook") for a bait word next to it.
    Click-tracking domains and links to a known site are skipped here as
    well.
    """
    found: list[tuple[str, str]] = []
    for u in urls:
        host = link_host(u)
        if not host or ip_host(host) or well_known_link(u) or org_domain(host) in TRACKING:
            continue
        brand = brand_in_domain(host)
        if brand:
            found.append((brand, u))
    return found


def brand_in_links(urls: list[str]) -> str | None:
    """Return the first brand a link's domain shows without belonging to it."""
    found = brand_links(urls)
    return found[0][0] if found else None


def brand_link_backed(urls: list[str]) -> bool:
    """Return True when such a link has a second sign in its address: a
    word of a sign-in page after the host, or a cheap top-level domain.

    Asked for on the two signed paths (fusion.decide_email), where a
    newsletter that cites a third party called apple-service.example or
    paypay.example is otherwise taken for a lure. The host is not read
    for the word: the brand in it is the first sign already.
    """
    return any(credential_words(u, host=False) or cheap_domain(u) for _b, u in brand_links(urls))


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
# Characters of one link text that are cleaned before the cut above, so
# that invisible characters or spaces put in front of a name cannot push
# it out of the part that is read.
MAX_RAW_LINK_TEXT_CHARS = 20_000

# "report.pdf", "app.py", "README.md", "Node.js": a link's text is very
# often the name of a file, which reads like a domain name. Without
# "http(s)://" or "www." in front, a name that ends with one of these is
# a file. The list is the shared ones of the attachment rules plus the
# usual extensions of code and media.
_CODE_AND_MEDIA_EXTS = frozenset(
    [
        "c",
        "cpp",
        "cs",
        "css",
        "go",
        "h",
        "hpp",
        "java",
        "json",
        "jsx",
        "kt",
        "lua",
        "php",
        "rb",
        "scss",
        "sql",
        "swift",
        "toml",
        "ts",
        "tsx",
        "xml",
        "yaml",
        "yml",
        "ipynb",
        "conf",
        "cfg",
        "ini",
        "log",
        "bak",
        "tmp",
        "dat",
        "bin",
        "py",
        "sh",
        "md",
        "rs",
        "cc",
        "aac",
        "avi",
        "bmp",
        "flac",
        "heic",
        "ico",
        "m4a",
        "mkv",
        "mov",
        "mpg",
        "mpeg",
        "ogg",
        "psd",
        "tif",
        "tiff",
        "wav",
        "webm",
        "webp",
        "wmv",
        "odt",
        "ods",
        "odp",
        "epub",
        "tex",
        "key",
    ]
)
# Extensions that are also top-level domains, decided one by one.
# Kept as DOMAINS, because real sites and lures are written that way far
# more often than files: .com (also an old DOS program), .app (also a
# macOS bundle), .io and .ai (github.io, claude.ai), .pl (Poland before
# Perl), .so (notion.so before a shared library), .ps, .ws, .pm, .cab,
# .website. Read as FILES when written bare: .zip and .mov (archives and
# videos by the million; a lure on those two is written with https://
# to be clicked), .py, .sh, .md, .rs, .cc (code in developers' mail; the
# sites of Paraguay, Saint Helena, Moldova, Serbia and the Cocos Islands
# are not what this server's readers are shown). With "https://" or
# "www." in front every one of them is an address again.
_EXTS_KEPT_AS_DOMAINS = frozenset(
    ["com", "app", "io", "ai", "pl", "so", "ps", "ws", "pm", "cab", "website"]
)


def _file_name_exts() -> frozenset[str]:
    # Imported here: only this rule needs the archive module.
    import archive_analysis as aa

    shared = (
        aa.DOCUMENT_EXTS
        | aa.ARCHIVE_EXTS
        | aa.EXECUTABLE_EXTS
        | aa.SCRIPT_EXTS
        | aa.SHORTCUT_EXTS
        | aa.DISK_IMAGE_EXTS
    )
    # Only what the two patterns above can take for a top-level domain:
    # letters, two or more.
    return frozenset(
        e
        for e in (shared | _CODE_AND_MEDIA_EXTS) - _EXTS_KEPT_AS_DOMAINS
        if e.isalpha() and len(e) >= 2
    )


FILE_NAME_EXTS = _file_name_exts()

# A short instruction to sign in or to go to the site, in English and
# French without accents: "Sign in at paypal.com", "Connectez-vous sur
# ameli.fr", "Confirm your account on paypal.com", "Go to paypal.com".
# Such a sentence says where the link leads; "Why paypal.com changed its
# fees" does not. The verbs of the second group are also nouns ("the
# latest update from microsoft.com"), so they need "your" after.
_LOGIN_PHRASE_RE = re.compile(
    r"\b(?:sign[ -]?in|log[ -]?in|log[ -]?on|connectez|connecter|connexion|identifiez|identifier"
    r"|go to|visit|continue to|proceed to|rendez[ -]vous sur|allez sur"
    r"|(?:verify|confirm|update|unlock|restore|reactivate|validate|secure"
    r"|verifiez|confirmez|mettez a jour|debloquez|reactivez|validez|securisez)"
    r" (?:your|my|votre|vos|mon|ma|mes)"
    r"|(?:access|accedez a) (?:your|my|votre|vos|mon|ma|mes))\b"
)
MAX_LOGIN_PHRASE_WORDS = 8
# What may stand around an address without making a sentence of it:
# "www.paypal.com.", "(paypal.com)", an arrow in front.
_AROUND_AN_ADDRESS = (
    " \t.,;:!?()[]{}<>\"'`*|=+~^_-\u00ab\u00bb\u2013\u2014\u2022\u00b7\u2192\u203a\u25b6"
)
# Domain names read in one link text. The text is 200 characters long
# at most, so this is every name it can hold: five other names written
# before the brand's must not hide it.
_MAX_NAMES_IN_TEXT = 40


def _owned_by_a_brand(org: str) -> bool:
    return org in WELL_KNOWN or any(_brand_owns(d, org, b) for b, d in _brands().items())


def link_text(text: Any) -> str:
    """A link's text as it is read: invisible characters removed, letters
    of other alphabets that look like Latin ones, full-width forms and
    dots of other scripts read as what they show (the folding of the
    display-name check), spaces collapsed, lower case, THEN cut to
    MAX_LINK_TEXT_CHARS."""
    text = without_invisible(str(text or "")[:MAX_RAW_LINK_TEXT_CHARS])
    text = unicodedata.normalize("NFKC", text).translate(_CONFUSABLES)
    # Browsers read the ideographic full stop as the dot of a host name
    # (the half-width one became it just above).
    text = text.replace("\u3002", ".")
    return " ".join(text.split())[:MAX_LINK_TEXT_CHARS].lower()


def _file_name(name: str) -> bool:
    """True for "report.pdf" or "node.js"; never for a name behind "www."."""
    return not name.startswith("www.") and name.rsplit(".", 1)[-1] in FILE_NAME_EXTS


def shown_site(text: str) -> tuple[str, bool]:
    """Return the organisational domain a link's visible text shows, and
    whether the text is nothing but that address; ("", False) for none.

    A text that is an address counts whatever the domain, a file name
    aside (FILE_NAME_EXTS); punctuation around it, or the site's own
    name next to it, does not make a sentence of it. Inside a longer
    text only the domain of a known brand or site counts: "version 2.0"
    or "file.name" in a sentence are not addresses.
    """
    text = link_text(text)
    bare = text.strip(_AROUND_AN_ADDRESS)
    if not bare:
        return "", False
    if _ADDRESS_TEXT_RE.match(bare):
        host = link_host(bare)
        if not bare.startswith(("http://", "https://")) and _file_name(host):
            return "", False
        return org_domain(host), True
    for found in list(_DOMAIN_IN_TEXT_RE.finditer(text))[:_MAX_NAMES_IN_TEXT]:
        name = found.group()
        if _file_name(name):
            continue
        org = org_domain(name)
        if _owned_by_a_brand(org):
            # "PayPal: www.paypal.com" is still nothing but the address:
            # the only other words are the site's own name.
            rest = text[: found.start()] + " " + re.sub(r"^[/?#]\S*", "", text[found.end() :])
            label = org.split(".")[0]
            own_words = {label, label.replace("-", ""), *label.split("-"), "www", "http", "https"}
            # So is a text in one piece, whatever is glued to the name:
            # "paypal.com:443/x", "https://www.paypal.com@host/".
            one_piece = " " not in bare
            return org, one_piece or set(re.findall(r"[a-z0-9]+", rest)) <= own_words
    return "", False


def shown_domain(text: str) -> str:
    """The organisational domain a link's visible text shows, or ""."""
    return shown_site(text)[0]


def login_phrase(text: str) -> bool:
    """Return True for a short instruction to sign in (_LOGIN_PHRASE_RE)."""
    text = link_text(text)
    folded = "".join(c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c))
    return len(folded.split()) <= MAX_LOGIN_PHRASE_WORDS and bool(_LOGIN_PHRASE_RE.search(folded))


def _same_owner(a: str, b: str) -> bool:
    """True for two domains of one brand (microsoft.com and office.com)."""
    return any(_brand_owns(d, a, n) and _brand_owns(d, b, n) for n, d in _brands().items())


def mismatch(text: str, url: str) -> tuple[str, bool] | None:
    """Return (shown domain, text is only an address) when a link's text
    shows one site and its target is on another, None otherwise.

    Targets that say nothing about where the reader ends up are left
    alone: click tracking (TRACKING), the redirect hosts of large sites
    and links to a known site, which is where real mail written by hand
    usually differs ("apple.com" over a link to support.apple.com is the
    same domain anyway).
    """
    if not url.lower().startswith(("http://", "https://")):
        return None
    shown, whole = shown_site(text)
    if not shown:
        return None
    host = link_host(url)
    target = org_domain(host)
    if not target or target == shown or _same_owner(shown, target):
        return None
    if target in TRACKING or _on_host(host, REDIRECT_HOSTS) or well_known_link(url):
        return None
    return shown, whole


@dataclass(frozen=True)
class Deceptive:
    """The targets of the links whose text shows another site.

    `decides`: those that are a sign by themselves. `with_wording`: those
    that need wording that looks like phishing as well (fusion.py)."""

    decides: tuple[str, ...] = ()
    with_wording: tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return bool(self.decides or self.with_wording)


def deceptive_links(pairs: list[tuple[str, str]], own: str = "", proven: bool = False) -> Deceptive:
    """Sort the links whose text shows another site (see mismatch).

    `pairs` are (visible text, target). A link DECIDES when
    - its whole text is an address ("www.paypal.com" over evil.example);
    - or the address stands inside a sentence, which only counts for a
      known brand or site (shown_site), and one more sign is there: a
      word of a sign-in page in the target, a target on a cheap
      top-level domain, or a sentence that is a short instruction to
      sign in (login_phrase).
    A brand's address inside any other sentence ("Why paypal.com changed
    its fees", "Save at amazon.com") is how articles and offers are
    written: it only counts WITH WORDING that looks like phishing.

    `own` is the organisational domain of the From: address, for the
    links that show that very domain: a shop that writes its own address
    over a click tracker nobody listed is not passing for someone else.
    - `proven` (a signed path): those links are left alone. A link that
      shows ANOTHER site and opens the sender's own domain is not: a
      signed sender that writes "https://www.paypal.com/signin" over a
      page of its own is the lure itself.
    - not proven: the From: is whatever the author wrote. If it borrows
      the domain of a brand, a known site or an allowlisted sender,
      showing that domain is the lure ("From: paypal.com", "paypal.com"
      over evil.example) and nothing is left alone. For any other
      domain the link no longer decides by its text; it still does with
      a word of a sign-in page in the target or a cheap top-level
      domain, and counts with wording otherwise.
    """
    decides: list[str] = []
    with_wording: list[str] = []
    for text, url in pairs[: MAX_LINK_TEXTS * 10]:
        found = mismatch(text, url)
        if not found:
            continue
        shown, whole = found
        in_address = credential_words(url) or cheap_domain(url)
        if own and own == shown:
            if proven:
                continue
            if _owned_by_a_brand(own) or is_trusted_domain(own):
                own_claim = False
            else:
                own_claim, whole = True, False
        else:
            own_claim = False
        if not whole and not own_claim and login_phrase(text):
            in_address = True
        if whole or in_address:
            # A second link to the same target may decide where a first
            # one only mentioned the brand in a sentence.
            if url in with_wording:
                with_wording.remove(url)
            if url not in decides:
                decides.append(url)
        elif url not in decides and url not in with_wording:
            with_wording.append(url)
    return Deceptive(tuple(decides), tuple(with_wording))


def deceptive_link_texts(pairs: list[tuple[str, str]], own: str = "") -> list[str]:
    """Every target whose link text shows another site, whatever it needs
    to count; with `own`, for a sender that is proven."""
    found = deceptive_links(pairs, own, proven=bool(own))
    return [*found.decides, *found.with_wording]


def client_link_texts(sent: Any) -> list[tuple[str, str]]:
    """The (text, target) pairs of client_context.link_texts, cut to size.

    The client is untrusted: anything that is not a pair of strings with
    an http(s) target is dropped. Only the pairs that show another site
    count towards MAX_LINK_TEXTS (mismatch).
    """
    pairs: list[tuple[str, str]] = []
    for item in (sent if isinstance(sent, list) else [])[: MAX_LINK_TEXTS * 10]:
        if len(pairs) >= MAX_LINK_TEXTS:
            break
        if not isinstance(item, dict):
            continue
        text, url = item.get("text"), item.get("url")
        if isinstance(text, str) and isinstance(url, str):
            url = absolute_http(url)
            text = link_text(text)
            if url and mismatch(text, url):
                pairs.append((text, url))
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


# Nodes read under one link, and under all the links of one .eml.
_MAX_LINK_NODES = 2_000
_MAX_LINK_NODES_PER_EMAIL = 300_000
# Tags that start a new line on screen; the others (<b>, <span>) do not
# separate two pieces of text: "pay<b>pal</b>.com" shows "paypal.com".
_LINE_TAGS = frozenset(["br", "div", "p", "td", "th", "tr", "li", "table", "h1", "h2", "h3", "h4"])


def _text_under(tag, most: int) -> tuple[str, int]:
    """(the text a reader sees for a link, nodes read).

    Pieces of text are joined as a browser shows them, without a space
    between inline tags. The reading stops at the next link: a browser
    ends a link where another begins, while the parser used here puts
    the second inside the first, and every outer link would hold the
    text of all the inner ones. At most `most` nodes are read.
    """
    parts: list[str] = []
    read = 0
    for node in tag.descendants:
        read += 1
        if read > most:
            break
        if isinstance(node, Tag):
            if node.name == "a":
                break
            if node.name in _LINE_TAGS:
                parts.append(" ")
        elif type(node) in (NavigableString, CData):
            parts.append(str(node))
    return "".join(parts), read


def eml_link_texts(raw_bytes: bytes) -> list[tuple[str, str]]:
    """The (text, target) pairs of the links of a .eml whose text shows
    another site than their target (mismatch).

    Links whose text is their own address, file names and plain words
    are not kept, so that two hundred honest links in front of the lure
    do not fill the list. The work is capped all the same: 5,000 links
    per HTML part, _MAX_LINK_NODES nodes under one link and
    _MAX_LINK_NODES_PER_EMAIL under all of them.
    """
    pairs: list[tuple[str, str]] = []
    budget = _MAX_LINK_NODES_PER_EMAIL
    for src in _html_sources(_message(raw_bytes)):
        soup = BeautifulSoup(without_inline_data(src)[:_MAX_PARSED], "html.parser")
        for tag in soup.find_all("a", limit=5000):
            url = absolute_http(tag.get("href") or "")
            if not url:
                continue
            raw, read = _text_under(tag, min(_MAX_LINK_NODES, budget))
            budget -= read
            if budget <= 0:
                return pairs
            # Cleaned first, cut after: zero-width characters in front of
            # "paypal.com" must not push it past the cut. The dot is looked
            # for in the cleaned text, where a full-width or one-dot-leader
            # dot has become an ordinary one.
            text = link_text(raw)
            if "." in text and mismatch(text, url):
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
