"""
PhishLens: the features of the second URL agent (URL_AGENT_V2).

One function, features(url), returns a dict of numbers for ONE address,
with exactly the keys of FEATURE_NAMES. Standard library only, no network,
no state: the same input gives the same output anywhere.

This file is the contract between training and serving. The model the
private training kit writes (url_agent_v2.skops) was trained on these
numbers, and structured_agents.py computes them with this very file
when it serves that model: the kit imports this file, it has no copy.
The first model's features (feature_extraction.py) are another set and
belong to url_agent.skops. FEATURES_VERSION is stored in the model
file; change it with any change to a feature, and the server refuses a
model trained on another version.

The small tables below are a snapshot taken when the model was trained,
on purpose apart from known_domains.py: a brand or a host added there
for the rules must not move the numbers a trained model was fitted on.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from urllib.parse import parse_qsl, unquote, urlsplit

FEATURES_VERSION = 2

COMMON_TLDS = frozenset(
    ["com", "org", "net", "edu", "gov", "int", "mil", "io", "co", "app", "dev", "info"]
)
HIGH_ABUSE_TLDS = frozenset(
    [
        "site",
        "top",
        "xyz",
        "icu",
        "cfd",
        "sbs",
        "cyou",
        "buzz",
        "rest",
        "shop",
        "online",
        "store",
        "vip",
        "live",
        "pro",
        "loan",
        "zip",
        "review",
        "click",
        "country",
        "kim",
        "cricket",
        "science",
        "work",
        "party",
        "gq",
        "tk",
        "ml",
        "ga",
        "cf",
    ]
)
CLOUD_HOSTS = frozenset(
    [
        "storage.googleapis.com",
        "firebasestorage.googleapis.com",
        "appspot.com",
        "web.app",
        "firebaseapp.com",
        "blob.core.windows.net",
        "web.core.windows.net",
        "r2.dev",
        "pages.dev",
        "workers.dev",
        "ipfs.io",
        "dweb.link",
        "s3.amazonaws.com",
        "netlify.app",
        "vercel.app",
        "glitch.me",
        "github.io",
    ]
)
USER_PAGE_HOSTS = frozenset(
    [
        "forms.office.com",
        "forms.gle",
        "docs.google.com",
        "drive.google.com",
        "sites.google.com",
        "sway.office.com",
        "sway.cloud.microsoft",
        "sharepoint.com",
        "1drv.ms",
        "canva.site",
        "notion.site",
        "jotform.com",
        "typeform.com",
        "weebly.com",
        "wixsite.com",
        "webflow.io",
        "blogspot.com",
        "telegra.ph",
    ]
)
SHORTENERS = frozenset(
    [
        "bit.ly",
        "tinyurl.com",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "v.gd",
        "buff.ly",
        "rebrand.ly",
        "cutt.ly",
        "shorturl.at",
        "t.ly",
        "rb.gy",
        "tiny.cc",
        "s.id",
        "bl.ink",
        "urlz.fr",
        "qrco.de",
        "t.co",
        "lnkd.in",
    ]
)
# Brand name -> first labels of the domains it really uses.
BRANDS = {
    "paypal": {"paypal"},
    "apple": {"apple", "icloud"},
    "icloud": {"apple", "icloud"},
    "google": {"google", "youtube", "gmail"},
    "microsoft": {"microsoft", "live", "office", "outlook"},
    "office365": {"microsoft", "office", "office365"},
    "outlook": {"microsoft", "outlook", "live"},
    "amazon": {"amazon", "amazonaws"},
    "netflix": {"netflix"},
    "facebook": {"facebook", "meta"},
    "instagram": {"instagram"},
    "whatsapp": {"whatsapp"},
    "linkedin": {"linkedin"},
    "dropbox": {"dropbox"},
    "docusign": {"docusign"},
    "adobe": {"adobe"},
    "dhl": {"dhl"},
    "fedex": {"fedex"},
    "usps": {"usps"},
    "coinbase": {"coinbase"},
    "binance": {"binance"},
    "metamask": {"metamask"},
    "chronopost": {"chronopost"},
    "laposte": {"laposte"},
    "colissimo": {"laposte", "colissimo"},
    "ameli": {"ameli"},
    "impots": {"impots"},
    "boursorama": {"boursorama", "boursobank"},
}
BAIT_WORDS = [
    "login",
    "signin",
    "verify",
    "account",
    "update",
    "secure",
    "confirm",
    "password",
    "billing",
    "invoice",
    "wallet",
    "unlock",
    "suspend",
    "recover",
    "validate",
    "webscr",
    "auth",
]
TRACKING_PARAMS = frozenset(
    ["gclid", "fbclid", "mc_eid", "mc_cid", "msclkid", "_hsenc", "_hsmi", "igshid"]
)
RISKY_PATH_EXTS = frozenset(
    [
        "exe",
        "scr",
        "js",
        "vbs",
        "hta",
        "iso",
        "img",
        "lnk",
        "zip",
        "rar",
        "7z",
        "html",
        "htm",
        "php",
        "apk",
        "msi",
    ]
)
_GENERIC_SLDS = frozenset(["co", "com", "net", "org", "gov", "edu", "ac", "gouv"])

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
    "has_tracking_params",
    "brand_outside_own_domain",
    "brand_in_path",
    "bait_words",
    "embedded_url",
    "percent_encoded",
    "risky_path_ext",
]


def entropy(text: str) -> float:
    """Shannon entropy of the characters, in bits: about 2 to 3 for a
    word, 3.5 and more for a random name."""
    if not text:
        return 0.0
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


def org_domain(host: str) -> str:
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if len(parts[-1]) == 2 and parts[-2] in _GENERIC_SLDS:
        return ".".join(parts[-3:])
    for suffix in CLOUD_HOSTS | USER_PAGE_HOSTS:
        if host.endswith("." + suffix):
            return ".".join(parts[-(suffix.count(".") + 2) :])
    return ".".join(parts[-2:])


def _on(host: str, hosts: frozenset[str]) -> bool:
    return any(host == h or host.endswith("." + h) for h in hosts)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return bool(re.fullmatch(r"(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}", host))


def features(url: str) -> dict[str, float]:
    """The features of one address (see FEATURE_NAMES). Never raises: an
    address that cannot be parsed gets its length and zeros."""
    url = str(url or "").strip()[:2048]
    out = dict.fromkeys(FEATURE_NAMES, 0.0)
    out["url_length"] = float(len(url))
    try:
        parts = urlsplit(url if "://" in url else "http://" + url)
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError:
        return out
    path, query = unquote(parts.path or ""), parts.query or ""
    org = org_domain(host)
    label = org.split(".")[0] if org else ""
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    is_ip = _is_ip(host)
    params = parse_qsl(query, keep_blank_values=True)
    rest = (path + "?" + unquote(query)).lower()
    tokens = [t for t in re.split(r"[^a-z0-9]+", host) if t]
    brand_host = [b for b, own in BRANDS.items() if b in host and label not in own]
    out.update(
        {
            "host_length": float(len(host)),
            "path_length": float(len(path)),
            "query_length": float(len(query)),
            "subdomain_depth": 0.0 if is_ip else float(max(0, host.count(".") - org.count("."))),
            "path_depth": float(len([s for s in path.split("/") if s])),
            "num_params": float(len(params)),
            "host_digits": float(sum(c.isdigit() for c in host)),
            "host_digit_ratio": sum(c.isdigit() for c in host) / len(host) if host else 0.0,
            "host_hyphens": float(host.count("-")),
            "host_entropy": entropy(host),
            "label_entropy": entropy(label),
            "path_entropy": entropy(path),
            "longest_host_token": float(max((len(t) for t in tokens), default=0)),
            "is_https": float(parts.scheme.lower() == "https"),
            "has_port": float(port not in (None, 80, 443)),
            "has_userinfo": float("@" in (parts.netloc or "")),
            "has_ip_host": float(is_ip),
            "is_punycode": float(
                any(p.startswith("xn--") for p in host.split(".")) or not host.isascii()
            ),
            "tld_common": float(tld in COMMON_TLDS),
            "tld_country": float(len(tld) == 2 and tld.isalpha() and tld not in HIGH_ABUSE_TLDS),
            "tld_high_abuse": float(tld in HIGH_ABUSE_TLDS),
            "on_cloud_host": float(_on(host, CLOUD_HOSTS)),
            "on_user_page_host": float(_on(host, USER_PAGE_HOSTS)),
            "is_shortener": float(host in SHORTENERS or host.removeprefix("www.") in SHORTENERS),
            "has_tracking_params": float(
                any(
                    k.lower().startswith("utm_") or k.lower() in TRACKING_PARAMS for k, _v in params
                )
            ),
            "brand_outside_own_domain": float(bool(brand_host) and not is_ip),
            "brand_in_path": float(any(b in rest for b, own in BRANDS.items() if label not in own)),
            "bait_words": float(sum(w in url.lower() for w in BAIT_WORDS)),
            "embedded_url": float(bool(re.search(r"https?:|//|www\.", rest))),
            "percent_encoded": float(url.count("%")),
            "risky_path_ext": float(
                path.rsplit(".", 1)[-1].lower() in RISKY_PATH_EXTS if "." in path else False
            ),
        }
    )
    return out


def vector(url: str) -> list[float]:
    f = features(url)
    return [f[name] for name in FEATURE_NAMES]
