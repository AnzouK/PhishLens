"""
PhishLens: who sent the email, and whether we can believe it.

The allowlist in trusted_domains.py only means something for an
authenticated sender, and the caller makes that check. impersonated_brand
catches a From: whose display name is a known brand while the address
belongs to someone else. When we only have Gmail's "signed-by" and
"mailed-by" values, synthesize_auth_results turns them into an
Authentication-Results header so auth_headers can check alignment as usual.
"""

from __future__ import annotations

import re
import unicodedata
from email.utils import getaddresses
from typing import Any

import settings
from auth_headers import SHARED_SUFFIXES, org_domain, sender_domain, sender_domains
from known_domains import (
    BRAND_HOME_CCTLDS,
    BRANDS,
    EXTRA_BRANDS,
    HIGH_ABUSE_TLDS,
    SUSPICIOUS_TLDS,
    WELL_KNOWN,
)
from trusted_domains import TRUSTED_DOMAINS
from unicode_text import without_invisible

_ANGLE_ADDR_RE = re.compile(r"<\s*([^<>\s]{1,200}@[^<>\s@]{1,253})\s*>")
_HOST_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789-")


def is_trusted_domain(domain: str | None) -> bool:
    """Return True if the domain or one of its parents is allowlisted."""
    if not domain:
        return False
    d = domain.lower()
    return d in TRUSTED_DOMAINS or any(d.endswith("." + td) for td in TRUSTED_DOMAINS)


# Look-alikes of Latin letters that NFKC leaves alone. This covers
# Cyrillic and Greek ("PаyPal" with a Cyrillic "а"), stroked or dotless
# Latin letters ("PayPał", "Amelı"), small capitals ("ᴘᴀʏᴘᴀʟ"), Armenian
# ("օ", "ս", "հ"), Cherokee capitals and IPA. Small capitals map to
# capitals so that "ᴜᴘs" reads as "UPS".
_MORE_CONFUSABLES = {
    "\u0585": "o",
    "\u057d": "u",
    "\u0570": "h",
    "\u0578": "n",
    "\u0581": "g",
    "\u0566": "q",
    "\u0561": "w",
    "\u13aa": "A",
    "\u13f4": "B",
    "\u13df": "C",
    "\u13ac": "E",
    "\u13c0": "G",
    "\u13bb": "H",
    "\u13ab": "J",
    "\u13e6": "K",
    "\u13de": "L",
    "\u13b7": "M",
    "\u13e2": "P",
    "\u13da": "S",
    "\u13a2": "T",
    "\u13d9": "V",
    "\u13b3": "W",
    "\u13c3": "Z",
    "\u0251": "a",
    "\u0261": "g",
    "\u0269": "i",
    "\u026a": "I",
    "\u0280": "R",
    "\u01c0": "l",
    "\u0131": "i",
    "\u03f2": "c",
    "\u03f3": "j",
    "\u051b": "q",
    "\u051d": "w",
    "\u0475": "v",
    "\u04bb": "h",
    "\u0501": "d",
    "\u04cf": "l",
    "\u0455": "s",
    "\u0456": "i",
    "\u0458": "j",
    "\u03bf": "o",
    "\u03c1": "p",
}
_CONFUSABLES = {
    **str.maketrans(
        "аеорсухіјѕԁһӏАВЕКМНОРСТХІЈЅαεικνορτυχΑΒΕΗΙΚΜΝΟΡΤΥΧΖıłŁøØđĐħŧƚȷᴀʙᴄᴅᴇꜰɢʜɪᴊᴋʟᴍɴᴏᴘʀꜱᴛᴜᴠᴡʏᴢ",
        "aeopcyxijsdhlABEKMHOPCTXIJSaeikvoptuxABEHIKMNOPTYXZilLoOdDhtljABCDEFGHIJKLMNOPRSTUVWYZ",
    ),
    **str.maketrans(_MORE_CONFUSABLES),
}


def _plain_words(text: str, lower: bool = True) -> str:
    """Fold a display name so brand names can be matched as whole words.

    NFKC turns mathematical bold letters into plain ones, accents are
    dropped and _CONFUSABLES handles look-alikes. Invisible characters are removed, since "Chrono" +
    zero-width space + "post" shows as "Chronopost". Everything else that
    isn't a letter, digit or dot becomes a space. We also append a copy
    with dots as spaces, so "impots.gouv" matches "impots gouv".
    """
    text = without_invisible(text)
    folded = unicodedata.normalize("NFKD", unicodedata.normalize("NFKC", text))
    folded = "".join(c for c in folded if not unicodedata.combining(c)).translate(_CONFUSABLES)
    # Some scripts need joiners between letters. Those don't split a word.
    folded = folded.replace("\u200c", "").replace("\u200d", "")
    if lower:
        folded = folded.lower()
    kept = " ".join("".join(c if c.isalnum() or c == "." else " " for c in folded).split())
    return f" {kept} {kept.replace('.', ' ')} "


# TLDs where a domain named after a brand is assumed to be the brand's.
# Brands nearly always register .com, .net and .org themselves, plus the
# country codes of the markets PhishLens serves (paypal.fr, dhl.de). On
# other TLDs ("paypal.vc", "chronopost.us") the full domain has to be in
# known_domains.BRANDS, WELL_KNOWN or the allowlist. A fork for another
# region should add its own country codes.
_BRAND_TLDS = frozenset({"com", "net", "org"})
_HOME_CCTLDS = frozenset(
    {"fr", "be", "ch", "lu", "de", "at", "nl", "es", "pt", "it", "uk", "ie", "ng", "ca", "jp"}
)


def _brand_owns(brand_domains: frozenset[str], domain: str, brand: str | None = None) -> bool:
    """Return True if `domain` belongs to the brand (see _BRAND_TLDS).

    A customer subdomain on a shared host, like paypal.duckdns.org, never does.
    With BRAND_CCTLD_STRICT, a brand listed in BRAND_HOME_CCTLDS owns its
    name only under the country codes declared there.
    """
    org = org_domain(domain)
    if not org:
        return False
    if org in brand_domains:
        return True
    label, _, rest = org.partition(".")
    if rest in SHARED_SUFFIXES or label not in brand_domains:
        return False
    tld = org.rsplit(".", 1)[-1]
    home = _HOME_CCTLDS
    if settings.BRAND_CCTLD_STRICT and brand in BRAND_HOME_CCTLDS:
        home = BRAND_HOME_CCTLDS[brand]
    if tld in _BRAND_TLDS or tld in home:
        return True
    return org in WELL_KNOWN or org in TRUSTED_DOMAINS


# What a brand is called inside a domain name: its name when it is one
# word ("paypal") and the long labels it sends from ("ubagroup",
# "labanquepostale", "facebookmail"). Names of three letters or fewer are
# left out ("ups" and "caf" are parts of too many words), and so are the
# short labels that are ordinary words ("live", "office", "meta") and the
# names in several words glued together ("firstbank" is also other banks).
# A long label that is an ordinary word is left out too (_DISPLAY_ONLY).
_DISPLAY_ONLY = frozenset(
    [
        # "sterling bank" sends from sterling.ng, but sterling-capital,
        # sterling-silver and a town called Stirling are not the bank:
        # that brand is matched by its display name only.
        "sterling",
    ]
)


def _names_in_domains(brands: dict[str, frozenset[str]]) -> dict[str, frozenset[str]]:
    return {
        brand: frozenset(
            n
            for n in {brand, *(d for d in domains if "." not in d and len(d) >= 8)}
            if len(n) >= 4 and n.replace("-", "").isalnum() and n not in _DISPLAY_ONLY
        )
        for brand, domains in brands.items()
    }


_DOMAIN_NAMES: dict[str, frozenset[str]] = _names_in_domains(BRANDS)
# BRANDS with the names of the EXTRA_BRANDS setting after it. Built once;
# _brands() picks the table for each check, so the setting can be
# switched in a test and the table of the release is never touched.
_MORE_BRANDS: dict[str, frozenset[str]] = {**BRANDS, **EXTRA_BRANDS}
_MORE_DOMAIN_NAMES = _names_in_domains(_MORE_BRANDS)


def _brands() -> dict[str, frozenset[str]]:
    return _MORE_BRANDS if settings.EXTRA_BRANDS else BRANDS


def _domain_names() -> dict[str, frozenset[str]]:
    return _MORE_DOMAIN_NAMES if settings.EXTRA_BRANDS else _DOMAIN_NAMES


# Words impostors put next to the brand in one label ("paypalsecure",
# "loginmicrosoft"). Only these are accepted as the rest of the label, so
# "applebees" or "pineapple" are not read as Apple.
_BAIT_WORDS = frozenset(
    [
        "account",
        "accounts",
        "alert",
        "alerts",
        "billing",
        "client",
        "clients",
        "confirm",
        "help",
        "id",
        "info",
        "login",
        "mail",
        "online",
        "pay",
        "secure",
        "security",
        "service",
        "services",
        "signin",
        "support",
        "team",
        "update",
        "verification",
        "verify",
        # French, without accents as in a domain name.
        "colis",
        "commande",
        "compte",
        "facture",
        "gouv",
        "livraison",
        "paiement",
        "remboursement",
        "securite",
        "suivi",
    ]
)
# Digits read as the letters they are typed for ("paypa1", "micr0soft").
_DIGIT_LETTERS = (str.maketrans("013457", "oleast"), str.maketrans("013457", "oieast"))
# A misspelling is only looked for in names of six letters or more. At
# five, ordinary words sit one letter away from a brand: "email" (gmail),
# "stream" (steam), "engine" (engie), "apply" (apple), "adore" (adobe),
# "epost" (bpost), "amelie" (ameli).
_MISSPELT_MIN = 6
# Longer names that still have an ordinary word, a surname, a place or a
# likely company name one letter away. These are matched exactly, glued to
# bait words or written with digits, never one edit away.
_NEVER_MISSPELT = frozenset(
    [
        "airtel",  # artel, airtek
        "amazon",  # amazone, amazons
        "binance",  # finance
        "ca-paris",  # camparis
        "consensys",  # consensus
        "correos",  # correo, correios
        "doctolib",  # doctolab
        "google",  # goggle
        "icloud",  # cloud
        "impots",  # impot, impost
        "itunes",  # tunes
        "leclerc",  # leclercq
        "outlook",  # outlooks
        "palmpay",  # palmbay (Palm Bay, Florida)
        "paystack",  # haystack
        "postnl",  # postal
        "revolut",  # revolt, revolute
        "royalmail",  # royalmall
        "steamcommunity",  # teamcommunity
        "steampowered",  # teampowered
        "valvesoftware",  # valuesoftware
        "vinted",  # minted, tinted, vented
        "wetransfer",  # etransfer
        "youtube",  # youtuber
        # A few letters and "bank", "group" or "holdings": other
        # companies are called nearly the same (tbank, usagroup,
        # zenitbank, stirlingbank).
        "boursobank",
        "dpdgroup",
        "fbnholdings",
        "gtbank",
        "kudabank",
        "standardbank",
        "sterlingbank",
        "ubagroup",
        "wemabank",
        "zenithbank",
    ]
)
# Names that are also an ordinary word, a place or a common surname. In a
# domain they only count next to bait words ("apple-id", "outlook-login",
# "amazonsecure") or written with digits ("amaz0n"): apple-orchard,
# steam-cleaning, market-outlook, correos.cl and a lawyer called Leclerc
# are not impostors. The display name still matches them as before.
_ORDINARY_NAMES = frozenset(
    [
        "adobe",  # the building material
        "amazon",  # the river and the region
        "apple",
        "correos",  # "mail" in Spanish: the posts of Chile, Mexico, Costa Rica
        "firs",  # the trees
        "impots",  # "taxes" in French
        "leclerc",  # a common surname
        "outlook",
        "steam",
        "zoom",
    ]
)
# How many bait words may stand around a name ("secure-login", not a
# whole sentence).
_MAX_BAIT_WORDS = 3
# What impostors add to a name and its bait word to make one more domain:
# a number ("apple-id-2026", "amazon-verify-01") or a country
# ("amazon-support-fr"). Neither is a bait word: "apple-fr" or
# "steam-2026" alone show nothing. Codes that are also English words
# (it, be, at, us, in) are left out, for "apple-it-support".
_COUNTRY_TOKENS = frozenset(
    ["fr", "uk", "de", "es", "pt", "nl", "ch", "lu", "ie", "ng", "ca", "jp", "eu"]
)
_MAX_FILLER_TOKENS = 2


def _one_edit_apart(a: str, b: str) -> bool:
    """Return True when one insertion, deletion, substitution or swap of
    two neighbouring letters turns `a` into `b` (and they differ)."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) > len(b):
        a, b = b, a
    i = 0
    while i < len(a) and a[i] == b[i]:
        i += 1
    if len(a) == len(b):
        if a[i + 1 :] == b[i + 1 :]:
            return True  # one letter replaced
        return a[i + 2 :] == b[i + 2 :] and a[i : i + 2] == b[i : i + 2][::-1]  # two swapped
    return a[i:] == b[i + 1 :]  # one letter added


def _bait_words(text: str, most: int = _MAX_BAIT_WORDS) -> int:
    """How many bait words `text` is made of, glued in a row: 2 for
    "securelogin", 0 for "" and -1 when it is anything else or more than
    `most` words."""
    if not text:
        return 0
    if most <= 0:
        return -1
    best = -1
    for word in _BAIT_WORDS:
        if text.startswith(word):
            rest = _bait_words(text[len(word) :], most - 1)
            if rest >= 0 and (best < 0 or rest + 1 < best):
                best = rest + 1
    return best


def _between_bait_words(joined: str, glued: str) -> bool:
    """Return True when `joined` is the name with one to _MAX_BAIT_WORDS
    bait words before it, after it or both ("securepaypallogin")."""
    start = joined.find(glued)
    while start >= 0:
        before = _bait_words(joined[:start])
        after = _bait_words(joined[start + len(glued) :]) if before >= 0 else -1
        if after >= 0 and 1 <= before + after <= _MAX_BAIT_WORDS:
            return True
        start = joined.find(glued, start + 1)
    return False


def _label_shows(label: str, name: str, tld: str = "") -> bool:
    """Return True when the label is the brand name or has it as a whole
    part ("paypal", "paypal-secure", "pay-pal" for "paypal").

    A name that is an ordinary word (_ORDINARY_NAMES) needs more: at
    least one bait word among its other parts, which may also hold a
    number or a country ("apple-id-2026", "amazon-support-fr"), and
    nothing else ("apple-valley-services" is a place). Alone, it only
    counts on a cheap top-level domain: "apple.top" and "impots.site"
    are not an orchard or a tax adviser, "apple.example" may be.
    """
    parts = re.split(r"[^a-z0-9]+", label)
    if name in _ORDINARY_NAMES:
        if name not in parts:
            return False
        others = [p for p in parts if p and p != name]
        if not others:
            return tld in HIGH_ABUSE_TLDS or tld in SUSPICIOUS_TLDS
        bait = [p for p in others if p in _BAIT_WORDS]
        filler = [p for p in others if p not in _BAIT_WORDS]
        return (
            1 <= len(bait) <= _MAX_BAIT_WORDS
            and len(filler) <= _MAX_FILLER_TOKENS
            and all(p.isdigit() or p in _COUNTRY_TOKENS for p in filler)
        )
    return name in parts or label.replace("-", "") == name.replace("-", "")


def _label_resembles(label: str, name: str) -> bool:
    """Return True when the label reads like the brand name without being
    it: the name glued to bait words, written with digits, or one edit
    away (see _MISSPELT_MIN). Names under five letters are too short for
    any of that."""
    if len(name) < 5:
        return False
    # Hyphens are dropped on both sides, or "credit-agricole-secure"
    # would never start with "credit-agricole". Several bait words in a
    # row count ("credit-agricole-secure-login").
    if _between_bait_words(label.replace("-", ""), name.replace("-", "")):
        return True
    misspelt = len(name) >= _MISSPELT_MIN and name not in _NEVER_MISSPELT
    for token in re.split(r"[^a-z0-9]+", label):
        if any(c.isdigit() for c in token) and name in {token.translate(t) for t in _DIGIT_LETTERS}:
            return True
        if misspelt and len(token) >= 5 and token.isalpha() and _one_edit_apart(token, name):
            return True
    return False


def brand_in_domain(domain: str) -> str | None:
    """Return the brand a sender's DOMAIN shows when the brand doesn't own it.

    "paypal-secure.example", "paypalsecure.example" and "paypa1.example"
    give "paypal"; a name of six letters or more also matches one edit
    away ("paypall", "micorsoft") unless an ordinary word is that close
    (_NEVER_MISSPELT), and a name that is itself an ordinary word only
    counts next to bait words or alone on a cheap top-level domain
    (_ORDINARY_NAMES, _label_shows). Only the organisational label is
    read, never a subdomain. A domain that belongs to any brand, a WELL_KNOWN or
    allowlisted one, and those of IMPERSONATION_DOMAIN_ALLOW are left
    alone. Used when IMPERSONATION_DOMAIN_RULE is on.
    """
    org = org_domain(domain)
    if not org or "." not in org:
        return None
    if org in WELL_KNOWN or is_trusted_domain(org) or org in settings.IMPERSONATION_DOMAIN_ALLOW:
        return None
    if any(_brand_owns(domains, org, brand) for brand, domains in _brands().items()):
        return None
    label = org.partition(".")[0]
    tld = org.rsplit(".", 1)[-1]
    # The exact name first, so "paypal-secure" is PayPal before it is a
    # misspelling of anything else.
    for brand, names in _domain_names().items():
        if any(_label_shows(label, name, tld) for name in names):
            return brand
    for brand, names in _domain_names().items():
        if any(_label_resembles(label, name) for name in names):
            return brand
    return None


# Services that send on a person's behalf and put that person's address
# in the display name, as in "Jane (jane@outlook.com) via Google Docs"
# <drive-shares-dm-noreply@google.com>. This list is only for display
# names. Their links are not trusted, because anyone can share a file.
_RELAY_SENDERS = frozenset(
    [
        "google.com",
        "docusign.net",
        "docusign.com",
        "dropbox.com",
        "dropboxmail.com",
        "atlassian.net",
        "github.com",
        "gitlab.com",
        "linkedin.com",
        "slack.com",
        "zoom.us",
        "calendly.com",
        "notion.so",
        "figma.com",
        "canva.com",
        "box.com",
        "wetransfer.com",
        "microsoft.com",
        "sharepointonline.com",
    ]
)


def _comments(header: str) -> str:
    """Return the text of every "(...)" comment, nested ones included."""
    out: list[str] = []
    depth = 0
    for ch in header:
        if ch == "(":
            depth += 1
            out.append(" ")
        elif ch == ")" and depth:
            depth -= 1
            out.append(" ")
        elif depth:
            out.append(ch)
    return "".join(out)


def _display_names(header: str) -> str:
    """Return every display name a mail program might show for a From: value.

    That includes each parsed name, the text before the last "<" with
    addresses removed (for malformed headers such as
    '"PayPal\\" <x@evil.example'), and comments such as
    '<x@evil.example> (PayPal (Support))'.
    """
    return " ".join(_display_name_list(header))


def _display_name_list(header: str) -> list[str]:
    names = [name for name, _addr in getaddresses([header]) if name]
    if "<" in header:
        names.append(_ANGLE_ADDR_RE.sub(" ", header.rpartition("<")[0]))
    if "(" in header:
        names.append(_comments(header))
    return names


def _first_words(names: list[str]) -> set[str]:
    """Return the first word of each display name, folded like _plain_words
    ("Dhl" in "Dhl Express", "caf" in "caf.fr")."""
    first = set()
    for name in names:
        words = _plain_words(name).replace(".", " ").split()
        if words:
            first.add(words[0])
    return first


# A person's address inside a display name, on any domain, since a
# colleague at microsoft.com shares Google Docs too. We only drop it for
# known, relaying or allowlisted senders, and only when other words remain.
_WEBMAIL_IN_NAME_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b", re.IGNORECASE)


def impersonated_brand(from_header: str) -> str | None:
    """Return the brand a From: claims when the address isn't the brand's.

    "Chronopost <info@qdsoddsmn.us>" gives "chronopost". Names are matched
    as whole words against known_domains.BRANDS. Brands of three letters or
    fewer only match in capitals, so "UPS" counts and "ups" doesn't.

    Three settings, all off by default, widen this (settings.py):
    IMPERSONATION_SHORT_BRANDS (a short brand as the first word, in any
    case), BRAND_CCTLD_STRICT (_brand_owns) and IMPERSONATION_DOMAIN_RULE
    (a brand in the sender's domain, brand_in_domain).
    """
    # Read the whole value as header_dict stored it (spaces collapsed,
    # 8,000 characters).
    header = " ".join((from_header or "")[:32_000].split())[:8000]
    names = _display_name_list(header)
    name = " ".join(names)
    # Check every address. A brand address next to an impostor's
    # ('"PayPal" <service@paypal.com>, <scam@evil.example>') doesn't vouch
    # for the impostor. The other checks read the first one.
    addresses = set(sender_domains(header)) or {""}
    # In "Jane (jane@gmail.com) via GitHub" <notifications@github.com> the
    # gmail address doesn't claim to be Gmail. We drop it when the sender is
    # a known, relaying or allowlisted site and other words remain. From
    # anyone else ('"Security <security@gmail.com>" <x@evil>') it counts
    # like any other address in a name.
    if all(
        org_domain(d) in WELL_KNOWN or org_domain(d) in _RELAY_SENDERS or is_trusted_domain(d)
        for d in addresses
    ):
        cleaned = [_WEBMAIL_IN_NAME_RE.sub(" ", n) for n in names]
        rest = " ".join(cleaned)
        if rest != name and re.search(r"[^\W\d_]{2}", rest):
            # The first words are read from the cleaned names too, or
            # "ups.team@gmail.com via Google Docs" would start with "ups".
            name, names = rest, cleaned
    first = _first_words(names) if settings.IMPERSONATION_SHORT_BRANDS else set()
    brand = _brand_in_name(name, addresses, first)
    if brand is None and settings.IMPERSONATION_DOMAIN_RULE:
        for d in sorted(addresses):
            brand = brand_in_domain(d)
            if brand:
                break
    return brand


def _brand_in_name(name: str, addresses: set[str], first_words: set[str]) -> str | None:
    """Return the brand a display name shows over an address that isn't its own.

    `first_words` is empty unless IMPERSONATION_SHORT_BRANDS is on.
    """
    if not name.strip(' <>"\\'):
        return None
    words = _plain_words(name)
    upper = _plain_words(name, lower=False)
    for brand, domains in _brands().items():
        if len(brand) <= 3:
            # In capitals anywhere, or as the first word of the name in
            # any case ("Dhl Express").
            found = f" {brand.upper()} " in upper or brand in first_words
        else:
            found = f" {brand} " in words
        if found and not all(_brand_owns(domains, d, brand) for d in addresses):
            return brand
    return None


def is_hostname(name: str) -> bool:
    """Return True for a hostname with at least two labels. No regex, so it stays linear."""
    labels = name.split(".")
    return (
        0 < len(name) <= 253
        and len(labels) >= 2
        and all(0 < len(lab) <= 63 and set(lab) <= _HOST_CHARS for lab in labels)
    )


def synthesize_auth_results(ctx: Any, sender_email: str | None) -> str:
    """Build an Authentication-Results header from what Gmail shows.

    "mailed-by" is the SPF domain and "signed-by" the DKIM domain. We only
    write dmarc=pass when the signing domain aligns with From:, so
    attacker.co.uk signing for paypal.co.uk doesn't align. Returns "" when
    there is nothing to build from.
    """
    if not isinstance(ctx, dict) or ctx.get("origin") != "gmail":
        return ""

    def host(key: str) -> str:
        # This goes into a header, so drop anything that isn't a hostname.
        value = ctx.get(key)
        value = value.strip().lower().rstrip(".") if isinstance(value, str) else ""
        return value if is_hostname(value) else ""

    signed_by, mailed_by, via = host("gmail_signed_by"), host("gmail_mailed_by"), host("gmail_via")
    if not (signed_by or mailed_by or via):
        return ""

    from_domain = sender_domain(sender_email or "") or ""

    parts = ["gmail-client-context"]
    if signed_by:
        parts.append(f"dkim=pass header.i=@{signed_by}")
    if mailed_by or via:
        parts.append(f"spf=pass smtp.mailfrom={mailed_by or via}")
    if signed_by and from_domain and org_domain(signed_by) == org_domain(from_domain):
        parts.append(f"dmarc=pass header.from={from_domain}")
    return "; ".join(parts)
