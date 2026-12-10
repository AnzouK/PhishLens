"""
The detection candidates of settings.py: rules that would change
verdicts, each behind its own setting and off by default until a
benchmark on real mail says otherwise.

Every rule is tested in both states: off, the behaviour of the release
is unchanged; on, it does what its setting says and no more.
"""

from __future__ import annotations

import numpy as np
import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")  # TestClient transport

from fastapi.testclient import TestClient  # noqa: E402

from tests.conftest import import_extension_backend  # noqa: E402

eb = import_extension_backend()
import fusion  # noqa: E402
import known_domains  # noqa: E402
import sender_trust as st  # noqa: E402
import settings  # noqa: E402
import structured_agents as sa  # noqa: E402
import text_model as tm  # noqa: E402

FLAGS = eb.DETECTION_CANDIDATES


@pytest.fixture
def on(monkeypatch):
    """Switch one candidate on for the test."""

    def switch(name: str, value=True):
        assert name in FLAGS or name == "IMPERSONATION_DOMAIN_ALLOW"
        monkeypatch.setattr(settings, name, value)

    return switch


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("REPUTATION_ENABLE_DBL", "0")
    monkeypatch.setattr(eb, "_REPUTATION_AVAILABLE", False)
    monkeypatch.setattr(sa, "_URL_AGENT", None)
    monkeypatch.setattr(sa, "_METADATA_AGENT", None)
    monkeypatch.setattr(tm, "text_agent", lambda _body: 0.02)
    eb._RESULT_CACHE.clear()
    yield TestClient(eb.app)
    eb._RESULT_CACHE.clear()


# All off by default
def test_every_candidate_is_off_by_default_and_health_does_not_list_any(client):
    assert FLAGS == (
        "IMPERSONATION_DOMAIN_RULE",
        "IMPERSONATION_SHORT_BRANDS",
        "BRAND_CCTLD_STRICT",
        "URL_SHORTENER_SIGNAL",
        "INBOX_CLOUD_LINK_RULE",
        "TEXT_HEAD_TAIL",
        # The second set (test_detection_candidates_more.py).
        "HIGH_ABUSE_TLD_RULE",
        "BRAND_IN_LINK_RULE",
        "DECEPTIVE_LINK_TEXT_RULE",
        "INLINE_QR_RULE",
        "USER_CONTENT_LINK_RULE",
        "RISKY_ATTACHMENT_NAME_RULE",
        "ALIGNED_IGNORES_FOOTER_LINKS",
        "FREE_REPLY_TO_RULE",
        "EXTRA_BRANDS",
        "TEXT_MAX_LENGTH",
        "TEXT_LANG_CALIBRATION",
    )
    assert [getattr(settings, name) for name in FLAGS] == [False] * len(FLAGS)
    assert not settings.IMPERSONATION_DOMAIN_ALLOW
    assert eb.detection_candidates() == []
    assert "detection_candidates" not in client.get("/health").json()


def test_health_lists_the_candidates_that_are_on(client, on):
    on("URL_SHORTENER_SIGNAL")
    on("TEXT_HEAD_TAIL")
    assert client.get("/health").json()["detection_candidates"] == [
        "URL_SHORTENER_SIGNAL",
        "TEXT_HEAD_TAIL",
    ]


def test_only_the_value_1_switches_a_candidate_on(monkeypatch):
    for value, expected in (
        ("1", True),
        ("0", False),
        ("", False),
        ("true", False),
        ("yes", False),
    ):
        monkeypatch.setenv("SOME_CANDIDATE", value)
        assert settings._on("SOME_CANDIDATE") is expected
    monkeypatch.delenv("SOME_CANDIDATE")
    assert settings._on("SOME_CANDIDATE") is False


# IMPERSONATION_DOMAIN_RULE
IMPOSTOR_DOMAINS = {
    "paypal-secure.example": "paypal",  # the name as a whole part
    "secure-paypal.example": "paypal",
    "paypalsecure.example": "paypal",  # glued to a bait word
    "loginmicrosoft.example": "microsoft",
    "paypal.vc": "paypal",  # the name itself where the brand has no domain
    "paypa1.example": "paypal",  # a digit for a letter
    "micr0soft-login.example": "microsoft",
    "netf1ix.example": "netflix",
    "paypall.example": "paypal",  # one letter added
    "paypl.example": "paypal",  # one letter missing
    "paypol.example": "paypal",  # one letter replaced
    "micorsoft.example": "microsoft",  # two letters swapped
    "pay-pal.example": "paypal",
    "credit-agricole.example": "credit agricole",
    # A name with hyphens, glued to a bait word or next to one.
    "credit-agricole-secure.example": "credit agricole",
    "secure-credit-agricole.example": "credit agricole",
    "creditagricole-compte.example": "credit agricole",
    "assurance-maladie-verify.example": "ameli",
    "e-leclerc-account.example": "leclerc",
    "chronopostsuivi.example": "chronopost",  # French bait words
    "colis-chronopost.example": "chronopost",
    "facturenetflix.example": "netflix",
    "app1e.example": "apple",  # five letters: digits and bait words still count
    "gmailsecurite.example": "gmail",
    "amaz0n.example": "amazon",  # never matched one edit away, still with digits
    "ubagroup-alerts.example": "uba",
    "mail.paypal-secure.example": "paypal",  # the organisational label is read
    "paypal.duckdns.org": "paypal",  # a customer name on a shared host
}
HONEST_DOMAINS = [
    "paypal.com",
    "paypal.fr",
    "mail.paypal.com",
    "amazonaws.com",
    "googlemail.com",
    "facebookmail.com",
    "amazon.co.uk",
    "ubagroup.com",
    "example.org",
    "applebees.example",  # a brand glued to something that is not a bait word
    "pineapple.example",
    "snapple.example",
    "office-supplies.example",  # "office" is a label Microsoft sends from, and a word
    "live-nation.example",
    "pick-ups.example",  # brands of three letters are not read in a domain
    "caf-conseil.example",
    "firstbank.example",  # a name in two words, glued: other banks are called that
    "kudos.example",  # a short name is not matched one edit away ("kuda")
    "corp-email.example",  # one letter from a brand of five letters
    "email-messaging.example",
    "live-stream.example",
    "search-engine.example",
    "apply.example",
    "epost.example",
    "amelie.example",
    "adore.example",
    "credit-agricole-hotel.example",  # glued to a word that is no bait
    "paypal.secure-login.example",  # a subdomain is not the sender's label
    "",
    "localhost",
]


@pytest.mark.parametrize("domain,brand", IMPOSTOR_DOMAINS.items())
def test_a_brand_in_someone_elses_domain_is_found(domain, brand):
    assert st.brand_in_domain(domain) == brand


@pytest.mark.parametrize("domain", HONEST_DOMAINS)
def test_brand_owned_and_unrelated_domains_are_left_alone(domain):
    assert st.brand_in_domain(domain) is None


def test_known_risk_a_real_company_one_letter_from_a_long_name():
    """Why the rule is off until measured: PayPay, next to PayPal."""
    assert st.brand_in_domain("paypay.example") == "paypal"


# Names that are also a word, a place or a surname (_ORDINARY_NAMES).
ORDINARY_HONEST = [
    "steam-cleaning.example",
    "apple-orchard.example",
    "apple.example",
    "apple-valley-services.example",  # one bait word next to a place name
    "amazon-rainforest-tours.example",
    "market-outlook.example",
    "outlook.example",
    "zoom-photo.example",
    "adobe-homes.example",
    "douglas-firs.example",
    "impots-conseil.example",
    "correos.cl",  # the post of Chile
    "leclerc-avocats.example",
    "garage-leclerc.example",
    # A number or a country is not a bait word, and does not excuse
    # another word next to the name.
    "apple-fr.example",
    "steam-2026.example",
    "apple-valley-2026.example",
    "apple-it-support.example",  # "it" is a word before it is a country
    "amazon-support-fr-01-02-03.example",
    # The bare name anywhere else than on a cheap top-level domain.
    "zoom.example",
    "leclerc.cl",
]
ORDINARY_IMPOSTORS = {
    "apple-id.example": "apple",
    "appleid.example": "apple",
    "apple-id-verify.example": "apple",
    "secure-apple-login.example": "apple",
    "amazon-billing.example": "amazon",
    "amazonsecure.example": "amazon",
    "amaz0n.example": "amazon",
    "outlook-login.example": "outlook",
    "0utlook.example": "outlook",
    "steam-support.example": "steam",
    "zoom-login.example": "zoom",
    "adobe-account.example": "adobe",
    "impots-paiement.example": "impots",
    "correos-suivi.example": "correos",
    "leclerc-client.example": "leclerc",
    # A number or a country next to the bait word.
    "apple-id-2026.example": "apple",
    "amazon-verify-01.example": "amazon",
    "amazon-support-fr.example": "amazon",
    "fr-amazon-support-2026.example": "amazon",
    # French bait words.
    "impots-gouv.example": "impots",
    "impots-remboursement.example": "impots",
    "leclerc-commande.example": "leclerc",
    # The bare name on a cheap top-level domain.
    "apple.top": "apple",
    "amazon.xyz": "amazon",
    "impots.site": "impots",
    "outlook.top": "outlook",
    "steam.tk": "steam",
}


@pytest.mark.parametrize("domain", ORDINARY_HONEST)
def test_a_name_that_is_an_ordinary_word_is_not_read_in_an_ordinary_domain(domain):
    assert st.brand_in_domain(domain) is None


@pytest.mark.parametrize("domain,brand", ORDINARY_IMPOSTORS.items())
def test_a_name_that_is_an_ordinary_word_counts_next_to_bait_words(domain, brand):
    assert st.brand_in_domain(domain) == brand


def test_ordinary_names_are_names_read_in_domains_and_still_match_as_display_names():
    names = {n for group in st._DOMAIN_NAMES.values() for n in group}
    assert names >= st._ORDINARY_NAMES
    assert st.impersonated_brand("Apple <x@apple-orchard.example>") == "apple"
    assert st.impersonated_brand("Outlook Team <x@market-outlook.example>") == "outlook"


def test_several_bait_words_around_a_name():
    for domain, brand in (
        ("credit-agricole-secure-login.example", "credit agricole"),
        ("secure-login-paypal.example", "paypal"),
        ("securepaypallogin.example", "paypal"),
        ("paypal-secure-login-verify.example", "paypal"),
        ("compte-client-labanquepostale.example", "la banque postale"),
    ):
        assert st.brand_in_domain(domain) == brand, domain
    # Four words are a sentence, not bait around a name, when the name is
    # glued or hyphenated itself; a word that is no bait stops it too.
    assert st.brand_in_domain("credit-agricole-secure-login-update-verify.example") is None
    assert st.brand_in_domain("credit-agricole-secure-hotel.example") is None
    assert st._bait_words("securelogin") == 2 and st._bait_words("") == 0
    assert st._bait_words("securehotel") == -1 and st._bait_words("idididid") == -1


# Ordinary words, surnames and likely company names one edit from a brand
# name of six letters or more. Each of these names is in _NEVER_MISSPELT.
NEIGHBOURS = {
    "airtel": ["artel", "airtek"],
    "ca-paris": ["camparis"],
    "doctolib": ["doctolab"],
    "outlook": ["outlooks"],
    "palmpay": ["palmbay"],
    "revolut": ["revolt", "revolute"],
    "royalmail": ["royalmall"],
    "steamcommunity": ["teamcommunity"],
    "steampowered": ["teampowered"],
    "valvesoftware": ["valuesoftware"],
    "boursobank": ["boursebank"],
    "kudabank": ["kubabank"],
    "standardbank": ["standartbank"],
    "sterlingbank": ["stirlingbank"],
    "wemabank": ["wembank"],
    "zenithbank": ["zenitbank"],
    "amazon": ["amazone", "amazons"],
    "binance": ["finance"],
    "consensys": ["consensus"],
    "correos": ["correo", "correios"],
    "google": ["goggle"],
    "icloud": ["cloud"],
    "impots": ["impot", "impost"],
    "itunes": ["tunes"],
    "leclerc": ["leclercq"],
    "paystack": ["haystack"],
    "postnl": ["postal"],
    "vinted": ["minted", "tinted", "vented"],
    "wetransfer": ["etransfer"],
    "youtube": ["youtuber"],
    "dpdgroup": ["dpgroup"],
    "fbnholdings": ["fbholdings"],
    "gtbank": ["tbank"],
    "ubagroup": ["usagroup", "ubsgroup"],
}
# Common English and French words that hold or resemble a brand's name.
_ORDINARY_WORDS_TEXT = """
    email emails gmails stream streams steamer steams team teams engine engines
    apply apples ample maple amply applet adore adobes abode anode epost post
    posts poste postes boost amelie amelia amelio jumbo fedora index google
    cloud clouds tunes tuner finance finances balance minted tinted vented
    invited printed postal portal haystack consensus goggle goggles amazone
    amazons youtuber import imports impot paypay outlook office live meta zoom
    room boom doom disney dropbox drop box netflix flix net pay pal payroll
    colis suivi compte facture livraison paiement securite banque poste
    courrier agricole credit maladie assurance generale societe travail france
    relay mondial royal mail access first bank zenith kudos opal airtel
    cartel spotify notify linked facebook casebook notebook instagram telegram
    binary balance coin base mask valve power community steamy prime video
"""
ORDINARY_WORDS = _ORDINARY_WORDS_TEXT.split()


@pytest.mark.parametrize("name,words", NEIGHBOURS.items())
def test_a_long_name_next_to_an_ordinary_word_is_never_matched_one_edit_away(name, words, on):
    # Some of these names are only read with EXTRA_BRANDS (revolut...).
    on("EXTRA_BRANDS")
    assert name in st._NEVER_MISSPELT
    for word in words:
        assert st._one_edit_apart(word, name), (word, name)
        assert st.brand_in_domain(f"{word}.example") is None, word
        assert st.brand_in_domain(f"{word}-studio.example") is None, word
    # The name itself, with a bait word or with digits, is still found.
    brand = st.brand_in_domain(f"{name}-secure.example")
    assert brand is not None and name in st._MORE_DOMAIN_NAMES[brand]
    assert st.brand_in_domain(f"{name}secure.example") is not None


def test_the_names_never_matched_one_edit_away_are_names_long_enough_to_be():
    names = {n for group in st._MORE_DOMAIN_NAMES.values() for n in group}
    assert {n for n in names if len(n) >= st._MISSPELT_MIN} >= st._NEVER_MISSPELT
    assert set(NEIGHBOURS) == st._NEVER_MISSPELT


_REVIEWED_NEIGHBOURS_TEXT = """
    artel airtek revolt revolute stirling sterling palmbay royalmall
    valuesoftware teampowered teamcommunity camparis doctolab zenitbank
    stirlingbank outlooks amazone goggle finance postal haystack minted
    consensus leclercq youtuber correo impot tunes cloud capris moneypoint
"""


def test_every_name_read_in_a_domain_was_checked_against_ordinary_words(on):
    """The words, places and company names found one edit or less from a
    name when the table was reviewed. None may be flagged, with or
    without EXTRA_BRANDS; a new name in the tables needs the same look."""
    near = _REVIEWED_NEIGHBOURS_TEXT.split()
    for extra in (False, True):
        on("EXTRA_BRANDS", extra)
        for word in near:
            for domain in (f"{word}.example", f"{word}-capital.example", f"{word}.shop"):
                assert st.brand_in_domain(domain) is None, (domain, extra)


def test_a_domain_made_of_an_ordinary_word_is_only_flagged_for_the_exact_name():
    """One edit away never flags a common word. The words that ARE a
    brand's name (outlook, zoom...) are the known risk of the rule."""
    names = {n for group in st._DOMAIN_NAMES.values() for n in group}
    for word in ORDINARY_WORDS:
        if word not in names and word != "paypay":
            assert st.brand_in_domain(f"{word}.example") is None, word


def test_one_edit_is_read_from_six_letters():
    assert st._MISSPELT_MIN == 6
    for domain in ("gmial.example", "aple.example", "steem.example", "fedx.example"):
        assert st.brand_in_domain(domain) is None, domain
    for domain in ("paypall.example", "netfilx.example", "spotfy.example", "dropbx.example"):
        assert st.brand_in_domain(domain) is not None, domain


def test_one_edit_apart():
    near = [("paypal", "paypall"), ("paypl", "paypal"), ("paypol", "paypal"), ("apypal", "paypal")]
    for a, b in near:
        assert st._one_edit_apart(a, b) and st._one_edit_apart(b, a), (a, b)
    far = [("paypal", "paypal"), ("paypal", "pyapla"), ("paypal", "payp"), ("abcde", "edcba")]
    for a, b in far:
        assert not st._one_edit_apart(a, b), (a, b)


def test_the_allow_list_and_the_known_domains_are_never_flagged(on):
    assert st.brand_in_domain("paypay.example") == "paypal"
    on("IMPERSONATION_DOMAIN_ALLOW", frozenset({"paypay.example"}))
    assert st.brand_in_domain("paypay.example") is None
    assert st.brand_in_domain("jobs.paypay.example") is None
    assert st.brand_in_domain("paypay-shop.example") == "paypal"
    # A domain of the allowlist or of WELL_KNOWN, whatever it resembles.
    trusted = next(iter(st.TRUSTED_DOMAINS))
    assert st.brand_in_domain(trusted) is None
    assert st.brand_in_domain("github.com") is None


def test_the_allow_list_is_a_comma_separated_list_of_domains():
    assert settings._domains("") == frozenset()
    assert settings._domains(" Apply.example , range.example.,, ") == frozenset(
        {"apply.example", "range.example"}
    )


def test_domain_rule_off_a_brand_in_the_domain_is_not_impersonation():
    for header in ("Customer service <help@paypal-secure.example>", "info@paypa1.example"):
        assert st.impersonated_brand(header) is None


def test_domain_rule_on_it_counts_like_a_brand_in_the_name(on):
    on("IMPERSONATION_DOMAIN_RULE")
    assert st.impersonated_brand("Customer service <help@paypal-secure.example>") == "paypal"
    assert st.impersonated_brand("info@paypa1.example") == "paypal"
    assert st.impersonated_brand("<billing@netflix-billing.example>") == "netflix"
    # The brand's own mail and ordinary senders are not touched.
    assert st.impersonated_brand("PayPal <service@paypal.com>") is None
    assert st.impersonated_brand("Ana Silva <ana@corp.example>") is None
    # The display name is still read first.
    assert st.impersonated_brand("Netflix <help@paypal-secure.example>") == "netflix"


def test_domain_rule_decides_the_verdict_only_when_on(client, on):
    scan = {
        "raw_text": "Your statement for this month is ready. Sign in to read it online.",
        "sender_email": "help@paypal-secure.example",
        "sender_name": "Customer service",
        "client_context": {"origin": "gmail", "gmail_in_inbox": True},
    }
    off = client.post("/analyse", json=scan).json()
    assert off["verdict"] == "safe" and off["sender_auth"]["impersonation"] is None
    assert off["trust_path"] == "gmail_inbox_soft"
    eb._RESULT_CACHE.clear()
    on("IMPERSONATION_DOMAIN_RULE")
    res = client.post("/analyse", json=scan).json()
    assert res["verdict"] == "phishing" and res["forced_by"] == ["confident_sender"]
    assert res["trust_path"] == "default"
    assert res["sender_auth"]["impersonation"] == {
        "brand": "paypal",
        "domain": "paypal-secure.example",
    }


# IMPERSONATION_SHORT_BRANDS
SHORT = [
    "Dhl Express <track@parcel-notice.example>",
    "dhl <track@parcel-notice.example>",
    "Ups delivery <x@parcel-notice.example>",
    '"edf - votre facture" <x@parcel-notice.example>',
    "Sfr <x@parcel-notice.example>",
    "caf.fr <x@parcel-notice.example>",
    "Uba <alerts@parcel-notice.example>",
    "mtn Nigeria <x@parcel-notice.example>",
    "Dpd <x@parcel-notice.example>",
]


@pytest.mark.parametrize("header", SHORT)
def test_short_brands_off_need_capitals(header):
    assert st.impersonated_brand(header) is None


@pytest.mark.parametrize("header", SHORT)
def test_short_brands_on_match_in_any_case_as_the_first_word(header, on):
    on("IMPERSONATION_SHORT_BRANDS")
    assert st.impersonated_brand(header) == header.strip('"').split()[0].split(".")[0].lower()


def test_short_brands_on_only_the_first_whole_word_and_never_the_brand_itself(on):
    on("IMPERSONATION_SHORT_BRANDS")
    for header in (
        "Follow ups <x@crm.example>",  # not the first word
        "Upsell team <x@crm.example>",  # not a whole word
        "The caf of the corner <x@corner.example>",
        "Dhl Express <noreply@dhl.com>",  # the brand's own address
        "Dhl Paket <noreply@dhl.de>",
    ):
        assert st.impersonated_brand(header) is None, header
    # Capitals anywhere still count, as with the setting off.
    assert st.impersonated_brand("Your UPS parcel <x@crm.example>") == "ups"


def test_short_brands_on_an_address_a_relay_shows_is_not_the_first_word(on):
    relayed = '"ups.team@gmail.com via Google Docs" <drive-shares-dm-noreply@google.com>'
    assert st.impersonated_brand(relayed) is None
    on("IMPERSONATION_SHORT_BRANDS")
    assert st.impersonated_brand(relayed) is None
    assert (
        st.impersonated_brand('"dhl.claims@outlook.com (via Dropbox)" <no-reply@dropbox.com>')
        is None
    )
    # Only a known relay gets that reading, and only for the address.
    assert st.impersonated_brand('"ups.team@gmail.com via Google Docs" <x@evil.example>')
    assert st.impersonated_brand('"Ups team via Google Docs" <x@google.com>') == "ups"


def test_known_risk_a_name_that_starts_like_a_short_brand(on):
    on("IMPERSONATION_SHORT_BRANDS")
    assert st.impersonated_brand("Ups and downs, the newsletter <hi@letters.example>") == "ups"


# BRAND_CCTLD_STRICT
def test_cctld_table_only_names_brands_and_home_country_codes():
    for brand, codes in known_domains.BRAND_HOME_CCTLDS.items():
        assert brand in known_domains.BRANDS, brand
        assert codes <= st._HOME_CCTLDS, brand


def test_cctld_strict_off_a_brand_owns_its_name_on_every_home_country_code():
    assert st.impersonated_brand("Chronopost <suivi@chronopost.de>") is None
    assert st.impersonated_brand("USPS <x@usps.fr>") is None
    assert st.impersonated_brand("Correos <x@correos.nl>") is None


def test_cctld_strict_on_a_local_brand_owns_only_its_declared_country_codes(on):
    on("BRAND_CCTLD_STRICT")
    assert st.impersonated_brand("Chronopost <suivi@chronopost.de>") == "chronopost"
    assert st.impersonated_brand("USPS <x@usps.fr>") == "usps"
    assert st.impersonated_brand("Correos <x@correos.nl>") == "correos"
    # Declared country codes, and .com/.net/.org, are still the brand's.
    for header in (
        "Chronopost <suivi@chronopost.fr>",
        "Chronopost <suivi@chronopost.com>",
        "USPS <x@usps.com>",
        "Correos <x@correos.es>",
        "PostNL <x@postnl.be>",
        "Royal Mail <x@royalmail.co.uk>",
    ):
        assert st.impersonated_brand(header) is None, header
    # Branches abroad that exist.
    for header in (
        "Credit Agricole <info@credit-agricole.it>",
        "Credit Agricole <info@credit-agricole.de>",
        "E.Leclerc <info@e-leclerc.es>",
        "E.Leclerc <info@e-leclerc.pt>",
        "Chronopost <info@chronopost.pt>",
        "Mondial Relay <info@mondialrelay.be>",
        "Mondial Relay <info@mondialrelay.es>",
        "GTBank <info@gtbank.co.uk>",
        "Zenith Bank <info@zenithbank.co.uk>",
        "Jumia <info@jumia.com.ng>",
        "Societe Generale <info@societegenerale.de>",  # not in the table
    ):
        assert st.impersonated_brand(header) is None, header
    for header, brand in (
        ("Credit Agricole <info@credit-agricole.nl>", "credit agricole"),
        ("Mondial Relay <info@mondialrelay.de>", "mondial relay"),
        ("Jumia <info@jumia.fr>", "jumia"),
        ("GTBank <info@gtbank.de>", "gtbank"),
    ):
        assert st.impersonated_brand(header) == brand, header
    # A brand that is not in the table keeps every home country code.
    assert "societe generale" not in known_domains.BRAND_HOME_CCTLDS
    assert "paypal" not in known_domains.BRAND_HOME_CCTLDS
    assert st.impersonated_brand("PayPal <service@paypal.de>") is None
    assert st.impersonated_brand("DHL <noreply@dhl.ng>") is None


def test_usps_owns_its_government_domain_whatever_the_settings(on):
    """A false alarm of the rule that is always on: usps.gov is the Postal
    Service's, and nobody else can register a .gov name."""
    for header in ("USPS <privacy@usps.gov>", "USPS <x@email.usps.gov>", "USPS <x@usps.com>"):
        assert st.impersonated_brand(header) is None, header
    assert st.impersonated_brand("USPS <x@usps-gov.example>") == "usps"
    assert st.impersonated_brand("PayPal <x@paypal.gov>") == "paypal"  # only USPS's own
    on("BRAND_CCTLD_STRICT")
    assert st.impersonated_brand("USPS <privacy@usps.gov>") is None
    assert st.impersonated_brand("USPS <x@usps.fr>") == "usps"


# URL_SHORTENER_SIGNAL
SHORT_LINK = "https://bit.ly/3xYz"


def test_shortener_off_adds_nothing():
    assert sa.url_heuristic([SHORT_LINK]) == 0.0
    assert sa.url_heuristic(["https://tinyurl.com/login-update"]) == pytest.approx(0.10)


def test_shortener_on_adds_a_light_score(on):
    on("URL_SHORTENER_SIGNAL")
    assert sa.url_heuristic([SHORT_LINK]) == pytest.approx(0.20)
    assert sa.url_heuristic(["https://www.tinyurl.com/abc"]) == pytest.approx(0.20)
    assert sa.url_heuristic(["https://tinyurl.com/login-update"]) == pytest.approx(0.30)
    # Not a shortener: a host that only ends like one, or an ordinary site.
    assert sa.url_heuristic(["https://notbit.ly/3xYz"]) == 0.0
    assert sa.url_heuristic(["https://bit.ly.example.org/3xYz"]) == 0.0
    assert sa.url_heuristic(["https://example.org/a"]) == 0.0


def test_shortener_is_never_a_strong_link_sign(on):
    assert sa.strong_link_sign([SHORT_LINK]) is False
    on("URL_SHORTENER_SIGNAL")
    assert sa.strong_link_sign([SHORT_LINK]) is False
    # So a high link score next to a shortener alone still cannot force
    # the verdict on the default path.
    v = fusion.decide_email(
        0.1,
        0.95,
        0.1,
        text_used=True,
        path=settings.PATH_DEFAULT,
        rep=fusion.summarize_reputation([]),
        strong_link=sa.strong_link_sign([SHORT_LINK]),
    )
    assert not v.high_conf and not v.is_phishing


def test_shortener_does_not_count_towards_an_attachments_rule_score(on):
    on("URL_SHORTENER_SIGNAL")
    link = "https://tinyurl.com/login-update"
    assert sa.url_heuristic([link]) >= settings.URL_OVERRIDE_RULE_MIN
    assert sa.url_heuristic([link], shorteners=False) == pytest.approx(0.10)
    assert not fusion.url_confirmed(
        fusion.summarize_reputation([]), sa.url_heuristic([link], shorteners=False)
    )


def test_shortener_hosts_are_plain_hostnames():
    for host in known_domains.URL_SHORTENERS:
        assert st.is_hostname(host) and host == host.lower(), host
        assert host not in known_domains.WELL_KNOWN, host


# INBOX_CLOUD_LINK_RULE
CLOUD_SCAN = {
    "raw_text": "Your mailbox is almost full. Open the secure document to keep your messages: "
    "https://storage.googleapis.com/bucket-812/reactivate.html",
    "sender_email": "it-desk@unknownco.example",
    "client_context": {"origin": "gmail", "gmail_in_inbox": True},
}


def test_inbox_cloud_rule_off_the_inbox_path_is_forced_by_safe_browsing_only(client, monkeypatch):
    monkeypatch.setattr(tm, "text_agent", lambda _body: 0.80)
    res = client.post("/analyse", json=CLOUD_SCAN).json()
    assert res["trust_path"] == "gmail_inbox_soft"
    assert res["verdict"] == "safe" and res["forced_by"] == []
    assert settings.PATH_INBOX_SOFT.forcing == ("safe_browsing",)


def test_inbox_cloud_rule_on_a_public_file_host_with_phishing_wording_is_flagged(
    client, monkeypatch, on
):
    on("INBOX_CLOUD_LINK_RULE")
    monkeypatch.setattr(tm, "text_agent", lambda _body: 0.80)
    res = client.post("/analyse", json=CLOUD_SCAN).json()
    assert res["trust_path"] == "gmail_inbox_soft"
    assert res["verdict"] == "phishing" and res["forced_by"] == ["cloud_file_link"]
    # The banner's "its links lead elsewhere" line belongs to the signed paths.
    assert res["links_elsewhere"] is False


def test_inbox_cloud_rule_on_needs_the_wording_and_the_file_host(client, monkeypatch, on):
    on("INBOX_CLOUD_LINK_RULE")
    # Calm wording: a shared file is ordinary mail.
    monkeypatch.setattr(tm, "text_agent", lambda _body: 0.40)
    assert client.post("/analyse", json=CLOUD_SCAN).json()["verdict"] == "safe"
    # Phishing-like wording, but the link goes to an ordinary site.
    eb._RESULT_CACHE.clear()
    monkeypatch.setattr(tm, "text_agent", lambda _body: 0.80)
    other = {
        **CLOUD_SCAN,
        "raw_text": CLOUD_SCAN["raw_text"].split("https://")[0] + "https://unknownco.example/doc",
    }
    res = client.post("/analyse", json=other).json()
    assert res["verdict"] == "safe" and res["forced_by"] == []


def test_inbox_cloud_rule_on_leaves_the_other_paths_alone(client, monkeypatch, on):
    on("INBOX_CLOUD_LINK_RULE")
    monkeypatch.setattr(tm, "text_agent", lambda _body: 0.60)
    # Outlook's internal senders use the other soft path: unchanged.
    scan = {
        "raw_text": CLOUD_SCAN["raw_text"],
        "sender_name": "Ana Silva",
        "client_context": {
            "origin": "outlook",
            "outlook_internal": True,
            "org_domain": "corp.example",
        },
    }
    res = client.post("/analyse", json=scan).json()
    assert res["trust_path"] == "outlook_internal" and "cloud_file_link" not in res["forced_by"]
    assert "cloud_file_link" not in settings.PATH_OUTLOOK_INTERNAL.forcing
    for path in (
        settings.PATH_DEFAULT,
        settings.PATH_CRYPTO,
        settings.PATH_DMARC,
        settings.PATH_TRUSTED,
    ):
        assert "cloud_file_link" not in path.forcing


def test_cloud_file_link_sign_needs_a_text_that_was_read():
    def decide(**kw):
        args = {"text_used": True, "path": settings.PATH_INBOX_SOFT_CLOUD, "cloud_file_link": True}
        return fusion.decide_email(
            kw.pop("p_text", 0.8), 0.1, 0.1, rep=fusion.summarize_reputation([]), **{**args, **kw}
        )

    assert decide().forced_by == ("cloud_file_link",)
    assert decide(p_text=settings.CRYPTO_LINK_TEXT_MIN).is_phishing
    assert not decide(p_text=0.49).is_phishing
    assert not decide(text_used=False).is_phishing
    assert not decide(cloud_file_link=False).is_phishing
    # The same inputs on the path of the release: the sign is not listed.
    assert not decide(path=settings.PATH_INBOX_SOFT).is_phishing
    assert "cloud_file_link" in fusion.FORCING_SIGNS
    soft, cloud = settings.PATH_INBOX_SOFT, settings.PATH_INBOX_SOFT_CLOUD
    assert (soft.name, soft.text_factor, soft.threshold) == (
        cloud.name,
        cloud.text_factor,
        cloud.threshold,
    )


# TEXT_HEAD_TAIL
class WordTokenizer:
    """One token per word, with the offsets a fast tokenizer returns."""

    def __init__(self):
        self.seen: list = []

    def __call__(self, texts, **kw):
        self.seen.append((texts, kw))
        if kw.get("return_offsets_mapping"):
            assert isinstance(texts, str) and kw["truncation"] is False
            spans, pos = [], 0
            for word in texts.split():
                start = texts.index(word, pos)
                pos = start + len(word)
                spans.append((start, pos))
            return {"offset_mapping": spans}
        raise AssertionError("only the offsets are asked for here")


@pytest.fixture
def window(monkeypatch):
    """A loaded model with a window of 15 tokens: head 6, tail 3."""
    tok = WordTokenizer()
    meta = {"normalize": False, "max_length": 15, "temperature": 1.0, "override_threshold": 0.85}
    monkeypatch.setattr(
        tm, "STATE", {"tokenizer": tok, "model": None, "device": "cpu", "meta": meta}
    )
    monkeypatch.setattr(settings, "TEXT_HEAD_TOKENS", 6)
    monkeypatch.setattr(settings, "TEXT_TAIL_TOKENS", 3)
    scored: list[list[str]] = []

    def score(readings):
        scored.append(list(readings))
        # A text that still holds its last words scores high.
        return np.array([[0.1, 0.9] if "password" in r else [0.9, 0.1] for r in readings])

    monkeypatch.setattr(tm, "_score_readings", score)
    return tok, scored


LONG = " ".join(f"w{i}" for i in range(40)) + " now confirm your password"


def test_head_tail_off_long_text_is_read_once(window):
    tok, scored = window
    assert tm.text_agent(LONG) == pytest.approx(0.9)  # the fake scorer sees the whole string
    assert scored == [[LONG]] and tok.seen == []


def test_head_tail_on_adds_one_reading_made_of_the_start_and_the_end(window, on):
    on("TEXT_HEAD_TAIL")
    tok, scored = window
    assert tm.text_agent(LONG) == pytest.approx(0.9)
    assert len(scored) == 1, "still one model call"
    # 15 tokens less 2 marks leaves 13: 6 for the head, 3 for the tail and
    # a margin of 4 for the line break and the words split at the cuts.
    assert tm.HEAD_TAIL_MARGIN == 4
    assert scored[0] == [LONG, "w0 w1 w2 w3 w4 w5\nconfirm your password"]


def test_head_tail_on_the_head_shrinks_so_the_tail_is_never_cut(window, on, monkeypatch):
    on("TEXT_HEAD_TAIL")
    monkeypatch.setattr(settings, "TEXT_HEAD_TOKENS", 9)  # 9 + 4 + 3 would not fit in 13
    _tok, scored = window
    tm.text_agent(LONG)
    assert scored[0][1] == "w0 w1 w2 w3 w4 w5\nconfirm your password"


def test_head_tail_on_a_text_that_fits_is_read_once(window, on):
    on("TEXT_HEAD_TAIL")
    tok, scored = window
    short = "hi there"
    tm.text_agent(short)
    fits = " ".join(f"w{i}" for i in range(13))  # exactly the window
    tm.text_agent(fits)
    assert scored == [[short], [fits]]
    # The short one is not even tokenized: fewer characters than tokens allowed.
    assert [texts for texts, _kw in tok.seen] == [fits]


def test_head_tail_on_both_readings_get_their_own(window, on):
    on("TEXT_HEAD_TAIL")
    _tok, scored = window
    padded = LONG.replace("w3", "w3​​​")
    tm.text_agent(padded)
    shown, written, shown_ht, written_ht = scored[0]
    assert shown == LONG and written != shown
    assert shown_ht == "w0 w1 w2 w3 w4 w5\nconfirm your password"
    assert written_ht.endswith("\nconfirm your password") and "​" in written_ht


def test_head_tail_on_a_tokenizer_without_offsets_gives_no_extra_reading(window, on, monkeypatch):
    on("TEXT_HEAD_TAIL")
    _tok, scored = window

    def no_offsets(*_a, **_k):
        raise NotImplementedError("return_offsets_mapping needs a fast tokenizer")

    monkeypatch.setitem(tm.STATE, "tokenizer", no_offsets)
    assert tm.text_agent(LONG) == pytest.approx(0.9)
    assert scored == [[LONG]]


def test_head_tail_reads_the_normalized_text_when_the_model_wants_it(window, on, monkeypatch):
    on("TEXT_HEAD_TAIL")
    tok, scored = window
    monkeypatch.setitem(tm.STATE["meta"], "normalize", True)
    monkeypatch.setattr(tm, "normalize_text", lambda t: t.replace("w0", "W-ZERO"))
    tm.text_agent(LONG)
    assert scored[0][1].startswith("W-ZERO w1 ")
    assert tok.seen[0][0].startswith("W-ZERO ")
