"""
PhishLens: the features of the second URL agent (URL_AGENT_V2).

One function, features(url), returns a dict of numbers for ONE address,
with exactly the keys of FEATURE_NAMES. No network, no state, no server
setting: the same input gives the same output anywhere.

This file is the contract between training and serving. The model the
private training kit writes (url_agent_v2.skops) was trained on these
numbers, and structured_agents.py computes them with this very file
when it serves that model: the kit imports this file, it has no copy.
The first model's features (feature_extraction.py) are another set and
belong to url_agent.skops. FEATURES_VERSION is stored in the model
file; change it with any change to a feature, and the server refuses a
model trained on another version.

The address is read as the rest of the server reads it
(link_alignment.browser_url: "HTTPS:evil.tk", backslashes, an encoded
host, an ideographic full stop), and the brands, the cheap top-level
domains and the hosting tables are those of known_domains.py: one list
of brands for the rules and for the model, not a short copy that ages.
A name added there widens what a feature sees without changing what it
means, so it does not change FEATURES_VERSION. TABLES_DIGEST says
whether the tables are those a model was trained with; the server only
logs a difference (structured_agents._check_v2).

Words are matched as whole tokens, never as substrings: "ameli" is not
in "amelioration", "auth" not in "author", "apple" not in "pineapple".
"""

from __future__ import annotations

import functools
import hashlib
import math
import re
from collections import Counter
from urllib.parse import parse_qsl, unquote, urlsplit

from archive_analysis import (
    ARCHIVE_EXTS,
    DISK_IMAGE_EXTS,
    EXECUTABLE_EXTS,
    SCRIPT_EXTS,
    SHORTCUT_EXTS,
)
from auth_headers import org_domain
from known_domains import (
    BRANDS,
    CLOUD_FILE_HOSTS,
    EXTRA_BRANDS,
    HIGH_ABUSE_TLDS,
    SUSPICIOUS_TLDS,
    URL_SHORTENERS,
    USER_PAGE_HOSTS,
    WELL_KNOWN,
)
from link_alignment import authority_of, browser_path, browser_url, ip_host, link_host
from sender_trust import (
    _BAIT_WORDS,
    _DISPLAY_ONLY,
    _ORDINARY_NAMES,
    _brand_owns,
    _label_resembles,
    _label_shows,
)

FEATURES_VERSION = 3

COMMON_TLDS = frozenset(
    ["com", "org", "net", "edu", "gov", "int", "mil", "io", "co", "app", "dev", "info"]
)
CHEAP_TLDS = HIGH_ABUSE_TLDS | SUSPICIOUS_TLDS
SHORTENERS = URL_SHORTENERS | frozenset(["t.co", "lnkd.in"])
# Every brand the rules know, with the setting EXTRA_BRANDS or without:
# a feature must not depend on how a server is set.
ALL_BRANDS: dict[str, frozenset[str]] = {**BRANDS, **EXTRA_BRANDS}
# The names looked for as whole tokens: a brand's name when it is one
# word of three letters or more ("paypal", "dhl"; "la poste" is two
# words and is found through "laposte"), and the long labels it sends
# from ("laposte", "ubagroup"). A label that is an ordinary word
# ("sterling") is left out, as the rules leave it out.
BRAND_NAMES: dict[str, frozenset[str]] = {
    brand: frozenset(
        n
        for n in {brand, *(d for d in domains if "." not in d and len(d) >= 6)}
        if len(n) >= 3 and n.replace("-", "").isalnum() and n not in _DISPLAY_ONLY
    )
    for brand, domains in ALL_BRANDS.items()
}
# Words of a sign-in, payment or parcel page, English then French
# without accents. They are what the feature bait_words counts. The
# rules' own list (sender_trust._BAIT_WORDS) is wider, with words every
# site has in its addresses ("id", "info", "help", "mail", "team"): it
# is only used to back a brand name ("apple-id"), never counted.
SIGN_IN_WORDS = frozenset(
    [
        "account",
        "accounts",
        "auth",
        "billing",
        "confirm",
        "invoice",
        "login",
        "logon",
        "password",
        "recover",
        "secure",
        "security",
        "signin",
        "suspend",
        "unlock",
        "update",
        "validate",
        "verification",
        "verify",
        "wallet",
        "webscr",
        "authentification",
        "colis",
        "compte",
        "connexion",
        "facture",
        "identifiant",
        "identification",
        "livraison",
        "motdepasse",
        "paiement",
        "reactivation",
        "remboursement",
        "securite",
        "suivi",
    ]
)
BAIT_WORDS = _BAIT_WORDS | SIGN_IN_WORDS
# Small words that may stand between two of them ("verify-your-account").
_FILLERS = frozenset(
    [
        "your",
        "my",
        "the",
        "now",
        "here",
        "to",
        "and",
        "of",
        "a",
        "votre",
        "vos",
        "mon",
        "ma",
        "mes",
        "de",
        "du",
        "le",
        "la",
        "les",
    ]
)
# Parameters that say where a visitor came from. Their values name
# sites and brands ("utm_source=google") that the address does not
# pretend to be, so nothing is read in them.
MARKETING_PARAMS = frozenset(
    [
        "gclid",
        "fbclid",
        "mc_eid",
        "mc_cid",
        "msclkid",
        "_hsenc",
        "_hsmi",
        "igshid",
        "ref",
        "ref_src",
        "source",
        "src",
        "referrer",
        "campaign",
        "medium",
        "partner",
        "affiliate",
    ]
)
# A file that runs, installs or unpacks, and a page built by a script.
EXEC_DOWNLOAD_EXTS = frozenset(
    EXECUTABLE_EXTS
    | SCRIPT_EXTS
    | SHORTCUT_EXTS
    | DISK_IMAGE_EXTS
    | ARCHIVE_EXTS
    # What malware lists are full of and the attachment rules do not
    # name, because nobody mails them: Linux scripts and packages.
    | {"sh", "elf", "bin", "deb", "rpm"}
)
WEB_PAGE_EXTS = frozenset(["php", "html", "htm", "shtml", "xhtml", "asp", "aspx", "jsp", "cgi"])
# What a top-level domain looks like inside a subdomain
# ("paypal.com.evil.example", "impots.gouv.fr.evil.example").
TLD_TOKENS = frozenset(["com", "net", "org", "gouv", "gov", "fr", "co", "uk", "de", "es", "it"])


def _digest() -> str:
    tables = (
        sorted((b, sorted(d)) for b, d in ALL_BRANDS.items()),
        sorted(CHEAP_TLDS),
        sorted(CLOUD_FILE_HOSTS),
        sorted(USER_PAGE_HOSTS),
        sorted(SHORTENERS),
        sorted(WELL_KNOWN),
        sorted(BAIT_WORDS),
        sorted(SIGN_IN_WORDS),
        sorted(_ORDINARY_NAMES),
        sorted(EXEC_DOWNLOAD_EXTS),
    )
    return hashlib.sha256(repr(tables).encode()).hexdigest()[:16]


# Stored in a model file next to features_version (training_history).
TABLES_DIGEST = _digest()
_ALL_NAMES = frozenset(n for names in BRAND_NAMES.values() for n in names)

FEATURE_NAMES = [
    "url_length",
    "host_length",
    "path_length",
    "query_length",
    "subdomain_depth",
    "path_depth",
    "num_params",
    "host_digits",
    "host_digit_ratio",
    "host_hyphens",
    "host_entropy",
    "label_entropy",
    "path_entropy",
    "longest_host_token",
    "label_vowel_ratio",
    "label_letter_digit_switches",
    "is_https",
    "has_port",
    "has_userinfo",
    "has_ip_host",
    "is_punycode",
    "tld_common",
    "tld_country",
    "tld_high_abuse",
    "on_cloud_host",
    "on_user_page_host",
    "is_shortener",
    "brand_outside_own_domain",
    "brand_in_registered_label",
    "brand_lookalike_label",
    "brand_in_subdomain",
    "tld_token_in_subdomain",
    "brand_in_path",
    "bait_words",
    "embedded_url",
    "percent_encoded",
    "exec_download_ext",
    "web_page_ext",
]


def entropy(text: str) -> float:
    """Shannon entropy of the characters, in bits: about 2 to 3 for a
    word, 3.5 and more for a random name."""
    if not text:
        return 0.0
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


def _on(host: str, hosts: frozenset[str]) -> bool:
    return any(host == h or host.endswith("." + h) for h in hosts)


def _tokens(text: str) -> list[str]:
    return [t for t in re.split(r"[^a-z0-9]+", text.lower()) if t]


def _segments(path: str, params: list[tuple[str, str]]) -> list[list[str]]:
    """The token lists of what follows the host: each part of the path
    (its extension aside), then the name and the value of each parameter
    that is not a marketing one."""
    out = []
    for part in path.split("/"):
        stem = part.rsplit(".", 1)[0] if "." in part else part
        if stem:
            out.append(_tokens(stem))
    for key, value in params:
        k = key.lower()
        if k.startswith("utm_") or k in MARKETING_PARAMS:
            continue
        out.append(_tokens(key))
        out.append(_tokens(unquote(value)[:200]))
    return [s for s in out if s]


def _bait_in(tokens: list[str]) -> int:
    """How many words of a sign-in page a group of tokens holds, when the
    group is made of such words, brand names, small words and numbers
    only: 2 for "account-update" and "verify-your-account", 0 for
    "weekly-update", "author" or "security-news-digest"."""
    found = sum(t in SIGN_IN_WORDS for t in tokens)
    if not found:
        return 0
    for t in tokens:
        if not (t in BAIT_WORDS or t in _FILLERS or t in _ALL_NAMES or t.isdigit()):
            return 0
    return found


def _token_shows(tokens: list[str], name: str) -> bool:
    """A brand name as a whole token. A short name ("dhl", "ups") or one
    that is an ordinary word ("apple", "outlook") only counts next to a
    word of a sign-in page: "apple-id", "dhl-suivi", never
    "market-outlook" or "ups-and-downs"."""
    if name not in tokens:
        return False
    if len(name) > 3 and name not in _ORDINARY_NAMES:
        return True
    return any(t in BAIT_WORDS for t in tokens if t != name)


# The links of one email share a few hosts, and this reading is the
# costly one (every name, one edit away): kept for the last labels seen.
@functools.lru_cache(maxsize=4096)
def _label_names(label: str, tld: str) -> tuple[bool, bool]:
    """(the registered label shows a brand, it resembles one) for a
    domain no brand owns: the reading of sender_trust.brand_in_domain,
    without the settings a server may add to it."""
    shows = resembles = False
    tokens = _tokens(label)
    for names in BRAND_NAMES.values():
        for name in names:
            if len(name) <= 3:
                shows = shows or _token_shows(tokens, name)
                continue
            shows = shows or _label_shows(label, name, tld)
            resembles = resembles or _label_resembles(label, name)
    return shows, resembles and not shows


@functools.lru_cache(maxsize=4096)
def _owned(org: str) -> bool:
    """A domain that belongs to a brand, or a large known site."""
    return org in WELL_KNOWN or any(_brand_owns(d, org) for d in ALL_BRANDS.values())


def features(url: str) -> dict[str, float]:
    """The features of one address (see FEATURE_NAMES). Never raises: an
    address that cannot be parsed gets its length and zeros."""
    raw = str(url or "").strip()[:2048]
    out = dict.fromkeys(FEATURE_NAMES, 0.0)
    out["url_length"] = float(len(raw))
    out["percent_encoded"] = float(raw.count("%"))
    if not raw:
        return out
    # As a browser reads it; an address written without a scheme is http.
    url = browser_url(raw if re.match(r"^\s*https?:", raw, re.IGNORECASE) else "http://" + raw)
    try:
        parts = urlsplit(url)
        host = link_host(url)
        port = parts.port
    except ValueError:
        return out
    if not host:
        return out
    path, query = browser_path(parts.path) if parts.path else "", parts.query or ""
    is_ip = ip_host(host)
    org = "" if is_ip else org_domain(host)
    label = org.split(".")[0] if org else ""
    tld = host.rsplit(".", 1)[-1] if "." in host and not is_ip else ""
    sub_labels = host[: -len(org)].strip(".").split(".") if org and host != org else []
    sub_labels = [s for s in sub_labels if s and s != "www"]
    params = parse_qsl(query, keep_blank_values=True)
    rest = (path + "?" + unquote(query)).lower()
    host_tokens = _tokens(host)
    segments = _segments(path, params)
    letters = [c for c in label if c.isalpha()]

    # The brands that do not own this domain. A domain that belongs to
    # one brand, or a large known site, shows none: youtube.com/google.
    owned = bool(org) and _owned(org)
    in_label = lookalike = in_sub = in_path = False
    if org and not owned:
        in_label, lookalike = _label_names(label, tld)
        sub_tokens = [t for s in sub_labels for t in _tokens(s)]
        # A bait word anywhere in the host backs an ordinary name in a
        # subdomain ("apple.id-confirm.example"), not "outlook.corp.example".
        backing = [t for t in host_tokens if t in BAIT_WORDS]
        in_sub = any(
            _token_shows([*sub_tokens, *backing], name)
            for name in _ALL_NAMES.intersection(sub_tokens)
        )
        in_path = any(
            _token_shows(tokens, name)
            for tokens in segments
            for name in _ALL_NAMES.intersection(tokens)
        )
    ext = (
        path.rsplit("/", 1)[-1].rsplit(".", 1)[-1].lower() if "." in path.rsplit("/", 1)[-1] else ""
    )
    out.update(
        {
            "host_length": float(len(host)),
            "path_length": float(len(path)),
            "query_length": float(len(query)),
            "subdomain_depth": 0.0 if is_ip else float(max(0, host.count(".") - org.count("."))),
            "path_depth": float(len([s for s in path.split("/") if s])),
            "num_params": float(len(params)),
            "host_digits": float(sum(c.isdigit() for c in host)),
            "host_digit_ratio": sum(c.isdigit() for c in host) / len(host),
            "host_hyphens": float(host.count("-")),
            "host_entropy": entropy(host),
            "label_entropy": entropy(label),
            "path_entropy": entropy(path),
            "longest_host_token": float(max((len(t) for t in host_tokens), default=0)),
            "label_vowel_ratio": (
                sum(c in "aeiouy" for c in letters) / len(letters) if letters else 0.0
            ),
            "label_letter_digit_switches": float(
                sum(
                    1
                    for a, b in zip(label, label[1:], strict=False)
                    if a.isalpha() != b.isalpha() and (a + b).isalnum()
                )
            ),
            "is_https": float(parts.scheme == "https"),
            "has_port": float(port not in (None, 80, 443)),
            "has_userinfo": float("@" in authority_of(url)),
            "has_ip_host": float(is_ip),
            "is_punycode": float(
                any(p.startswith("xn--") for p in host.split(".")) or not host.isascii()
            ),
            "tld_common": float(tld in COMMON_TLDS),
            "tld_country": float(len(tld) == 2 and tld.isalpha() and tld not in CHEAP_TLDS),
            "tld_high_abuse": float(tld in CHEAP_TLDS),
            "on_cloud_host": float(_on(host, CLOUD_FILE_HOSTS)),
            "on_user_page_host": float(_on(host, USER_PAGE_HOSTS)),
            "is_shortener": float(host in SHORTENERS or host.removeprefix("www.") in SHORTENERS),
            "brand_outside_own_domain": float(in_label or lookalike or in_sub),
            "brand_in_registered_label": float(in_label),
            "brand_lookalike_label": float(lookalike),
            "brand_in_subdomain": float(in_sub),
            # After another label only: "fr.shop.example" is a country
            # site, "paypal.com.evil.example" is not.
            "tld_token_in_subdomain": float(any(s in TLD_TOKENS for s in sub_labels[1:])),
            "brand_in_path": float(in_path),
            "bait_words": float(
                # The labels of the host but its last (".security" is a
                # top-level domain), then what follows the host.
                sum(_bait_in(_tokens(lab)) for lab in host.split(".")[:-1])
                + sum(map(_bait_in, segments))
            ),
            "embedded_url": float(bool(re.search(r"https?:|//|www\.", rest))),
            "exec_download_ext": float(ext in EXEC_DOWNLOAD_EXTS),
            "web_page_ext": float(ext in WEB_PAGE_EXTS),
        }
    )
    return out


def vector(url: str) -> list[float]:
    f = features(url)
    return [f[name] for name in FEATURE_NAMES]
