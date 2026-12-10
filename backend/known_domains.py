"""
Brands and domains the link and sender checks know about.

BRANDS            a name a sender may display ("Chronopost", "La Poste"),
                  and the domain names the brand really sends from. A
                  From: that shows the name but comes from another domain
                  is impersonation (sender_trust.impersonated_brand).
WELL_KNOWN        organisational domains of large sites; links that only
                  go there are not scored by the trained URL model, which
                  mistakes their long tracking links for phishing.
SUSPICIOUS_TLDS   top-level domains mostly seen in abuse (free or
                  near-free registration).
CLOUD_FILE_HOSTS  hosts where anyone can publish a file or a page: a link
                  to them is a sign (phishing pages are often hosted
                  there), not a proof.
USER_CONTENT_HOSTS  the parts of large known sites where anyone can
                  publish a form or a document (forms.office.com...), or
                  that only send the reader elsewhere (l.facebook.com).
URL_SHORTENERS    hosts that only redirect (bit.ly...), read when
                  URL_SHORTENER_SIGNAL is on.
BRAND_HOME_CCTLDS the country codes a local brand has its name under,
                  read when BRAND_CCTLD_STRICT is on.

The tables under "Candidate rules" at the end are only read when the
setting named next to each one is on (settings.py).

Names are matched as whole words, lower case, accents removed. A brand's
domains are matched on the first label of the organisational domain
("chronopost" for chronopost.fr or chronopost.com) under .com, .net,
.org or a home-market country code (sender_trust._brand_owns); a name
with a dot is a whole organisational domain ("e.leclerc"). Ambiguous words
(Orange, Free, Post...) are left out on purpose.
"""

from __future__ import annotations

BRANDS: dict[str, frozenset[str]] = {
    name: frozenset(labels.split())
    for name, labels in {
        # Global
        "paypal": "paypal",
        "apple": "apple icloud",
        "icloud": "apple icloud",
        "itunes": "apple",
        "google": "google youtube googlemail gmail",
        "gmail": "google googlemail gmail",
        "youtube": "google youtube",
        "microsoft": "microsoft microsoftonline office outlook live office365 sharepoint sharepointonline onedrive",
        "office 365": "microsoft microsoftonline office office365 sharepoint sharepointonline",
        "outlook": "microsoft outlook live office",
        "onedrive": "microsoft live onedrive sharepoint sharepointonline",
        "sharepoint": "microsoft sharepoint sharepointonline onedrive",
        "amazon": "amazon amazonaws aws primevideo amazonpay",
        "aws": "amazon amazonaws aws",
        "netflix": "netflix",
        "spotify": "spotify",
        "facebook": "facebook facebookmail meta",
        "instagram": "instagram facebookmail meta",
        "whatsapp": "whatsapp facebookmail meta",
        "linkedin": "linkedin",
        "dropbox": "dropbox dropboxmail",
        "docusign": "docusign",
        "adobe": "adobe adobesign",
        "wetransfer": "wetransfer",
        "dhl": "dhl dpdhl deutschepost",
        "fedex": "fedex",
        "ups": "ups",
        # The Postal Service's staff and its security mailboxes write from
        # usps.gov, a domain only a US government body can register.
        "usps": "usps usps.gov",
        "dpd": "dpd dpdgroup",
        "coinbase": "coinbase",
        "binance": "binance",
        "metamask": "metamask consensys",
        "booking.com": "booking",
        "airbnb": "airbnb",
        "disney": "disney disneyplus",
        "steam": "steampowered steamcommunity valvesoftware",
        "tiktok": "tiktok",
        "zoom": "zoom zoomgov",
        # France
        "chronopost": "chronopost",
        "la poste": "laposte colissimo",
        "colissimo": "laposte colissimo",
        "mondial relay": "mondialrelay",
        "ameli": "ameli assurance-maladie",
        "assurance maladie": "ameli assurance-maladie",
        "impots": "impots.gouv.fr finances.gouv.fr",
        "antai": "antai.gouv.fr interieur.gouv.fr",
        "caf": "caf",
        "france travail": "francetravail",
        "edf": "edf",
        "engie": "engie",
        "sfr": "sfr",
        "bouygues": "bouyguestelecom bouygues",
        "credit agricole": "credit-agricole ca-paris ca-cib",
        "bnp paribas": "bnpparibas mabanque.bnpparibas",
        "societe generale": "societegenerale sg.fr",
        "la banque postale": "labanquepostale",
        "boursorama": "boursorama boursobank",
        "vinted": "vinted",
        "leboncoin": "leboncoin",
        # E.Leclerc also sends from its own top-level domain.
        "leclerc": "e-leclerc leclerc mouvement-leclerc e.leclerc",
        # Elsewhere in Europe
        "correos": "correos",
        "ctt": "ctt",
        "deutsche post": "deutschepost dhl",
        "poste italiane": "posteitaliane poste.it",
        "postnl": "postnl",
        "bpost": "bpost",
        "royal mail": "royalmail",
        # Nigeria
        # The United Kingdom subsidiaries of the two banks below have a
        # domain of their own, written out like usps.gov: only that
        # domain is theirs, not the label on any other ending.
        "gtbank": "gtbank gtco gtbankuk.com",
        "stanbic": "stanbicibtc stanbicibtcbank stanbic standardbank",
        "zenith bank": "zenithbank zenith-bank.co.uk",
        "access bank": "accessbankplc",
        "first bank": "firstbanknigeria fbnholdings",
        "uba": "ubagroup",
        "mtn": "mtn mtnonline",
        # Airtel's home market is India, and "in" is not a country code
        # every brand owns its name under: only that one domain is listed.
        "airtel": "airtel airtel.in",
        "jumia": "jumia",
        "opay": "opay opayweb",
        "palmpay": "palmpay",
        "moniepoint": "moniepoint",
        "kuda": "kuda kudabank",
        "flutterwave": "flutterwave",
        "paystack": "paystack",
        "firs": "firs.gov.ng",
        "nimc": "nimc.gov.ng",
    }.items()
}

_WELL_KNOWN_TEXT = """
    amazon.com amazon.co.uk amazon.de amazon.fr amazon.es amazon.it amazon.nl amazon.ca
    apple.com icloud.com microsoft.com live.com office.com outlook.com linkedin.com
    facebook.com instagram.com whatsapp.com youtube.com netflix.com spotify.com
    paypal.com stripe.com coinbase.com binance.com github.com gitlab.com
    wikipedia.org mozilla.org x.com twitter.com reddit.com medium.com
    booking.com airbnb.com uber.com zoom.us slack.com notion.so atlassian.com
    dhl.com fedex.com ups.com usps.com dpd.com dpd.fr
    laposte.fr laposte.net chronopost.fr mondialrelay.fr ameli.fr service-public.fr
    edf.fr engie.fr sfr.fr orange.fr free.fr bouyguestelecom.fr leboncoin.fr vinted.fr
    credit-agricole.fr bnpparibas.com mabanque.bnpparibas societegenerale.fr labanquepostale.fr boursorama.com
    correos.es ctt.pt deutschepost.de postnl.nl bpost.be royalmail.com
    gtbank.com zenithbank.com accessbankplc.com firstbanknigeria.com ubagroup.com
    mtn.ng mtnonline.com airtel.com.ng jumia.com.ng flutterwave.com paystack.com
    brain.fm
"""
WELL_KNOWN = frozenset(_WELL_KNOWN_TEXT.split())

_CLOUD_FILE_HOSTS_TEXT = """
    storage.googleapis.com firebasestorage.googleapis.com storage.cloud.google.com
    appspot.com web.app firebaseapp.com blob.core.windows.net web.core.windows.net
    r2.dev pages.dev workers.dev ipfs.io dweb.link cloudflare-ipfs.com
    s3.amazonaws.com netlify.app vercel.app glitch.me github.io
"""
CLOUD_FILE_HOSTS = frozenset(_CLOUD_FILE_HOSTS_TEXT.split())

# Parts of large known sites where anyone can publish a form, a document
# or a page: a link there is never "to a known site" (well_known_link),
# though the rest of the site is.
USER_CONTENT_HOSTS = frozenset(
    [
        "forms.office.com",
        "l.facebook.com",
        "lm.facebook.com",
        "l.instagram.com",
        "l.messenger.com",
        "safelinks.protection.outlook.com",
        "t.co",
        "lnkd.in",
        "forms.microsoft.com",
        "forms.cloud.microsoft",
        "sway.office.com",
        "sway.cloud.microsoft",
        "onedrive.live.com",
        "1drv.ms",
        "sharepoint.com",
        "docs.google.com",
        "drive.google.com",
        "sites.google.com",
        "forms.gle",
        "script.google.com",
    ]
)

SUSPICIOUS_TLDS = frozenset(
    {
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
    }
)

# URL shorteners: the address shown says nothing about where the link
# goes. Only read when URL_SHORTENER_SIGNAL is on (settings.py).
URL_SHORTENERS = frozenset(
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
    ]
)

# Country codes under which a local brand really has its own name, for
# BRAND_CCTLD_STRICT (settings.py). A brand that is not listed keeps every
# home-market country code (sender_trust._HOME_CCTLDS): the worldwide ones
# (PayPal, DHL, Amazon...) and those with branches in many countries
# (BNP Paribas, Societe Generale: .de, .ch and .lu sites exist).
# A code too many only costs the strict rule a little; a missing one
# turns a real branch into an impostor. So a bank with a subsidiary in
# the United Kingdom keeps "uk" even when that subsidiary is known under
# another name (gtbankuk.com, zenith-bank.co.uk, listed in BRANDS).
# Checked in December 2026: credit-agricole.it and .de, mondialrelay.be,
# chronopost.pt, e-leclerc.es, E.Leclerc shops in Spain and Portugal.
BRAND_HOME_CCTLDS: dict[str, frozenset[str]] = {
    name: frozenset(codes.split())
    for name, codes in {
        "usps": "",
        "chronopost": "fr pt",
        "colissimo": "fr",
        "la poste": "fr",
        "mondial relay": "fr be lu nl es pt",
        "ameli": "fr",
        "assurance maladie": "fr",
        "caf": "fr",
        "france travail": "fr",
        "edf": "fr",
        "sfr": "fr",
        "bouygues": "fr",
        "credit agricole": "fr it de ch",
        "la banque postale": "fr",
        "boursorama": "fr",
        "leboncoin": "fr",
        "leclerc": "fr es pt",
        "correos": "es",
        "ctt": "pt",
        "deutsche post": "de",
        "poste italiane": "it",
        "postnl": "nl be",
        "bpost": "be",
        "royal mail": "uk",
        "gtbank": "ng uk",
        "zenith bank": "ng uk",
        "access bank": "ng uk",
        "first bank": "ng uk",
        "uba": "ng uk",
        "jumia": "ng",
        "opay": "ng",
        "palmpay": "ng",
        "moniepoint": "ng uk",
        "kuda": "ng",
        "paystack": "ng",
    }.items()
}


# Candidate rules. Nothing below is read while its setting is off.

# HIGH_ABUSE_TLD_RULE. Cheap top-level domains where much of the phishing
# seen in 2026 is registered. Real shops and sites use them too, which is
# why this is a separate table and not part of SUSPICIOUS_TLDS: on its own
# such a domain is never a strong link sign.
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
    ]
)

# USER_CONTENT_LINK_RULE. Pages anyone can publish on a large site: the
# forms, documents and sites of USER_CONTENT_HOSTS without the hosts that
# only redirect (those are in every newsletter), and a few page builders.
REDIRECT_HOSTS = frozenset(
    [
        "l.facebook.com",
        "lm.facebook.com",
        "l.instagram.com",
        "l.messenger.com",
        "safelinks.protection.outlook.com",
        "t.co",
        "lnkd.in",
    ]
)
USER_PAGE_HOSTS = (USER_CONTENT_HOSTS - REDIRECT_HOSTS) | frozenset(
    [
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

# FREE_REPLY_TO_RULE. Mailboxes anyone can open in a minute.
FREE_MAIL_DOMAINS = frozenset(
    [
        "gmail.com",
        "googlemail.com",
        "outlook.com",
        "outlook.fr",
        "hotmail.com",
        "hotmail.fr",
        "hotmail.co.uk",
        "live.com",
        "live.fr",
        "msn.com",
        "yahoo.com",
        "yahoo.fr",
        "yahoo.co.uk",
        "ymail.com",
        "aol.com",
        "proton.me",
        "protonmail.com",
        "pm.me",
        "icloud.com",
        "me.com",
        "gmx.com",
        "gmx.net",
        "gmx.fr",
        "mail.com",
        "yandex.com",
        "yandex.ru",
        "mail.ru",
        "zoho.com",
        "zohomail.com",
        "tutanota.com",
        "tuta.io",
        "laposte.net",
        "orange.fr",
        "free.fr",
        "sfr.fr",
        "wanadoo.fr",
    ]
)

# EXTRA_BRANDS. More names for the impersonation check, kept apart from
# BRANDS because BRANDS feeds a rule that is always on: a name added
# there changes verdicts the day it is released. Same format as BRANDS.
# Sending domains checked in December 2026 against the organisation's own
# pages where one exists (SNCF Connect's fraud page, the legal pages of
# sncf-voyageurs.com and ouigo.com, IANA for the .sncf ending, Revolut's
# security blog, cic.fr, lcl.fr, sterling.ng) and against press and
# directories otherwise. Left out: Wise and Fidelity (ordinary words, and
# Fidelity Bank's sending domain could not be confirmed), and for CIC the
# domains of its group (creditmutuel, cmcic): cic.fr only names cic.fr
# addresses, and nothing public says CIC writes to customers from the
# others.
EXTRA_BRANDS: dict[str, frozenset[str]] = {
    name: frozenset(labels.split())
    for name, labels in {
        "urssaf": "urssaf acoss",
        "doctolib": "doctolib",
        "sncf": "sncf sncfconnect sncf-connect connect.sncf sncf-voyageurs ouigo oui.sncf",
        "cic": "cic",
        "lcl": "lcl",
        "revolut": "revolut",
        "fcmb": "fcmb",
        "wema bank": "wemabank",
        "sterling bank": "sterling sterlingbank",
    }.items()
}
