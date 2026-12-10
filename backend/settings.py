"""
PhishLens backend settings.

The version, the environment variables and every scoring constant live
here. Environment variables are read once at import. Each constant is
documented where it is defined, and docs/architecture.md explains the
trust paths that use them.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

# The extension uses the same version (extension/manifest.json) and CI
# checks that they match.
VERSION = "2.4.0"

# Text model
# MODEL_DIR holds the text model checkpoint. When it is empty, the model
# is downloaded from HF_MODEL_REPO on startup.
MODEL_DIR = Path(os.environ.get("MODEL_DIR", Path(__file__).parent / "model"))
HF_MODEL_REPO = os.environ.get("HF_MODEL_REPO", "AnzouKiona/phishlens-distilbert")
# Full commit sha of the model repository to download. If unset we take
# the latest commit, which means anyone who can push to that repository
# can change the model the server runs.
HF_MODEL_REVISION = os.environ.get("HF_MODEL_REVISION") or None
# Optional folder that already holds the text model, in the subfolder
# MODEL_DIR would use (<owner>--<name>@<first 12 characters of the
# revision>), for example a read-only network mount. When MODEL_DIR has
# no copy, the model is copied from there to MODEL_DIR instead of being
# downloaded; if that fails, it is downloaded as usual (model_cache.py).
# MODEL_DIR itself must stay on a local disk. Empty or blank means unset.
_cache_dir = os.environ.get("MODEL_CACHE_DIR", "").strip()
MODEL_CACHE_DIR = Path(_cache_dir) if _cache_dir else None
# float32 by default because it is faster than float16 on most CPUs.
MODEL_DTYPE = os.environ.get("MODEL_DTYPE", "float32")
# Threads PyTorch uses for one model run. 0 leaves PyTorch's own choice,
# which is the number of cores of the machine, even in a container that
# is only given a share of them.
TORCH_NUM_THREADS = int(os.environ.get("TORCH_NUM_THREADS", "0"))
MAX_LEN = 256  # tokens, same as in training
CLASS_NAMES = ["Safe", "Phishing"]
# LIME forward passes per explanation. 100 gives the same top words as
# 200 at half the latency on a CPU host.
LIME_NUM_SAMPLES = int(os.environ.get("LIME_NUM_SAMPLES", "100"))
LIME_MAX_CHARS = 800  # LIME explains the start of the body

# URL and metadata agents (trained Random Forests, optional)
HF_AGENTS_REPO = os.environ.get("HF_AGENTS_REPO", "AnzouKiona/phishlens-agents")
HF_AGENTS_REVISION = os.environ.get("HF_AGENTS_REVISION") or None  # see HF_MODEL_REVISION
# Same as MODEL_CACHE_DIR for url_agent.skops and metadata_agent.skops:
# AGENTS_CACHE_DIR/<owner>--<name>@<revision>/ is copied to the local
# agents folder.
_cache_dir = os.environ.get("AGENTS_CACHE_DIR", "").strip()
AGENTS_CACHE_DIR = Path(_cache_dir) if _cache_dir else None
# The second URL agent: a model retrained on recent addresses with the
# features of url_features_v2.py, published as url_agent_v2.skops in the
# agents repository (or read from URL_AGENT_V2_PATH). On, and with the
# file there, it scores every link of an email, those hidden behind a
# button included, in place of the first forest, which only reads links
# written in the text. Without the file, or with one trained on other
# features, the server says so and keeps the first model. Off until a
# benchmark on real mail (docs/operations.md, "The second URL agent").
URL_AGENT_V2 = os.environ.get("URL_AGENT_V2", "0") == "1"
# skops files are loaded with a type allowlist. Pickle (joblib) runs code
# when loaded, so it is refused unless AGENTS_ALLOW_PICKLE=1 (only for an
# old local copy of the agents that was never converted). Deprecated: the
# setting and the pickle path go away in the next major version, and the
# server says so at startup while it is on.
AGENTS_ALLOW_PICKLE = os.environ.get("AGENTS_ALLOW_PICKLE", "0") == "1"

# Server
PORT = int(os.environ.get("PORT", "8000"))
# The public backend serves any extension install. Self-hosted servers
# can restrict this.
CORS_ALLOW_ORIGINS = os.environ.get("CORS_ALLOW_ORIGINS", "*").split(",")
METRICS_ENABLED = os.environ.get("METRICS_ENABLED", "1") != "0"
# One JSON line per analysis in the log: endpoint, verdict, trust path,
# where the sender checks came from, what forced the verdict, cached or
# not, duration. Nothing of the email itself. Off by default: the privacy
# policy lists what the logs hold and verdicts are not in it, so a server
# that turns this on must say so to its users.
ANALYSIS_LOG = os.environ.get("ANALYSIS_LOG", "0") == "1"
# Secret shared with the reverse proxy (the phishlens.dev Pages Function).
# When set, requests without it in X-PhishLens-Proxy get a 403. That stops
# people from calling the host directly and forging X-Forwarded-For to
# dodge the rate limits. Several secrets separated by commas are all
# accepted, to change it without downtime. Leave it empty for self-hosted
# Docker.
PROXY_SECRET = os.environ.get("PROXY_SECRET", "")
ENABLE_DBL = os.environ.get("REPUTATION_ENABLE_DBL", "1") != "0"
# The metadata Random Forest was trained on old corpora whose headers
# differ from today's (ARC, long Received chains, mailing-list headers),
# and it scores most modern legitimate mail near 1.0. It is off by
# default and we use rules and the real SPF/DKIM/DMARC results instead.
METADATA_MODEL_ENABLED = os.environ.get("METADATA_MODEL_ENABLED", "0") == "1"

RATE_LIMIT_DEFAULT = os.environ.get("RATE_LIMIT_DEFAULT", "60/minute")
RATE_LIMIT_STORAGE = os.environ.get("SLOWAPI_STORAGE_URI", "memory://")
RATE_LIMIT_ANALYSE = os.environ.get("RATE_LIMIT_ANALYSE", "30/minute")
RATE_LIMIT_ATTACHMENT = os.environ.get("RATE_LIMIT_ATTACHMENT", "20/minute")
RATE_LIMIT_EXPLAIN = os.environ.get("RATE_LIMIT_EXPLAIN", "15/minute")
RATE_LIMIT_FEEDBACK = os.environ.get("RATE_LIMIT_FEEDBACK", "20/hour")
# How many explanations (LIME: a hundred model runs each) and attachment
# analyses (parsing, OCR, decompression) one process runs at a time. The
# rate limits are per IP: these protect a single small instance from
# several heavy requests at once, whoever sends them. A request over the
# limit gets 503 with Retry-After at once. 0 removes the limit.
MAX_CONCURRENT_EXPLAIN = int(os.environ.get("MAX_CONCURRENT_EXPLAIN", "2"))
MAX_CONCURRENT_ATTACHMENT = int(os.environ.get("MAX_CONCURRENT_ATTACHMENT", "2"))

# Where reports from the extension go (feedback.py). Empty disables them.
FEEDBACK_DIR = os.environ.get("FEEDBACK_DIR", "")
FEEDBACK_MAX_MB = float(os.environ.get("FEEDBACK_MAX_MB", "200"))
# Optional push notification for each new report, such as an ntfy topic
# URL. It never includes the report's text.
FEEDBACK_NOTIFY_URL = os.environ.get("FEEDBACK_NOTIFY_URL", "")
# Optional https:// URL the notification opens when tapped. The report
# reference is appended after a #.
FEEDBACK_NOTIFY_CLICK = os.environ.get("FEEDBACK_NOTIFY_CLICK", "")

# Request size limits. Gmail accepts 25 MB emails and base64 adds a third.
# attachment_analysis caps a single attachment at 10 MB. Bigger bodies are
# refused before parsing.
MAX_EMAIL_B64_CHARS = 40_000_000
MAX_TEXT_CHARS = 2_000_000
# Most page text (raw_text) we read after removing markup noise. The
# extension never sends more and the text model reads far less.
MAX_PAGE_TEXT_CHARS = 20_000
# In a longer page text we still look for URLs up to this point.
MAX_URL_SCAN_CHARS = 200_000
MAX_ATTACHMENT_B64_CHARS = 15_000_000
MAX_BODY_BYTES = 45_000_000

# Caps on link targets from the extension (client_context.link_urls) and
# on links kept per email from all sources.
MAX_LINK_URLS = 50
MAX_EMAIL_URLS = 100
# Below this many words the text agent is left out of the fusion. This
# covers image-only emails and bare links.
MIN_TEXT_WORDS = 3


# Scoring
@dataclass(frozen=True)
class TrustPath:
    """How one trust path weighs the agents.

    text_factor   multiplies the text agent's weight (1 = full weight)
    threshold     fused score from which the verdict is phishing
    forcing       the signs that make the verdict phishing on their own,
                  whatever the fused score (fusion.FORCING_SIGNS)
    """

    name: str
    text_factor: float
    threshold: float
    forcing: tuple[str, ...] = ("safe_browsing",)


# Base weights of the three agents on an email.
W_TEXT, W_URL, W_META = 0.34, 0.33, 0.33

# On the default path, one agent above this forces phishing. For an email
# the URL agent also needs a threat-intel hit or
# structured_agents.strong_link_sign. Attachments are covered below.
HIGH_CONF_OVERRIDE = 0.85
# Rule score a link in an attachment needs before the URL agent alone can
# force the verdict. Any one concrete sign is enough (plain http 0.25, raw
# IP 0.40, "@" 0.35, suspicious TLD 0.30). Length or keywords alone (0.15,
# 0.10) are not.
URL_OVERRIDE_RULE_MIN = 0.25

# The text model mistakes legitimate transactional mail ("verify your
# account") for phishing, so its weight is lowered when the sender is
# proven. Only a Safe Browsing hit can then force the verdict.
PATH_TRUSTED = TrustPath("trusted_sender", text_factor=0.5, threshold=0.65)
# A signature proves the domain, not that the sender is honest. If every
# link leads elsewhere and the wording looks like phishing, it protects
# nothing.
PATH_CRYPTO = TrustPath(
    "crypto_verified", text_factor=0.5, threshold=0.65, forcing=("safe_browsing", "links_elsewhere")
)
# DMARC passed for the From: domain without an aligned DKIM signature: the
# receiving server aligned it through SPF, as for a bank whose mailer signs
# with its own domain but sends from the bank's bounce domain. The domain
# is proven as much as on crypto_verified, so the same rules apply, link
# rule included. An attacker gets nothing new: signing with DKIM for their
# own domain already gives crypto_verified. It never counts for the
# allowlist (trusted_sender needs DKIM).
PATH_DMARC = TrustPath(
    "dmarc_verified", text_factor=0.5, threshold=0.65, forcing=("safe_browsing", "links_elsewhere")
)
PATH_INBOX_SOFT = TrustPath("gmail_inbox_soft", text_factor=0.6, threshold=0.62)
# The same path when INBOX_CLOUD_LINK_RULE is on (see below).
PATH_INBOX_SOFT_CLOUD = TrustPath(
    "gmail_inbox_soft",
    text_factor=0.6,
    threshold=0.62,
    forcing=("safe_browsing", "cloud_file_link"),
)
PATH_OUTLOOK_INTERNAL = TrustPath("outlook_internal", text_factor=0.6, threshold=0.62)
PATH_DEFAULT = TrustPath(
    "default",
    text_factor=1.0,
    threshold=0.5,
    forcing=("confident_text", "confident_sender", "confirmed_link"),
)
# Sender score floor when the From: shows a brand name over someone else's
# address (sender_trust.impersonated_brand). It is at or above
# HIGH_CONF_OVERRIDE, so it decides the verdict on the default path.
IMPERSONATION_META = 0.9
# Metadata score ceiling for an authenticated allowlisted sender.
TRUSTED_META_CEILING = 0.05
# On the crypto_verified path (DKIM aligned, sender not on the allowlist)
# and on dmarc_verified, links that all lead away from the sender's domain plus a text score of
# at least CRYPTO_LINK_TEXT_MIN force phishing (link_alignment.py). We
# measured it on fresh phishing and on the running server
# (docs/evaluation.md). CRYPTO_LINK_RULE=0 turns it off.
CRYPTO_LINK_RULE = os.environ.get("CRYPTO_LINK_RULE", "1") != "0"
CRYPTO_LINK_TEXT_MIN = 0.5


# Detection candidates. Each one changes verdicts, so each is OFF until a
# benchmark on real mail shows more phishing caught and no new false
# alarm (docs/evaluation.md). They are settings so that a measured rule
# can be switched on without a new release. /health lists the ones that
# are on ("detection_candidates").
def _on(name: str) -> bool:
    return os.environ.get(name, "0") == "1"


# A brand name in the From: DOMAIN ("paypal-secure.example",
# "paypa1.example", "micr0soft-login.example") when the brand does not own
# that domain, close misspellings included (sender_trust.brand_in_domain).
# Counts like a brand in the display name. Risk: a real company whose
# name holds a brand next to a bait word ("apple-service.example") or is
# one letter from a long one ("paypay.example" next to "paypal").
IMPERSONATION_DOMAIN_RULE = _on("IMPERSONATION_DOMAIN_RULE")


def _domains(value: str) -> frozenset[str]:
    return frozenset(d.strip().lower().strip(".") for d in value.split(",") if d.strip())


# Organisational domains the rule above never flags, separated by commas
# ("paypal-partner.example,range.example"). WELL_KNOWN, the allowlist and
# the brands' own domains are always left alone.
IMPERSONATION_DOMAIN_ALLOW = _domains(os.environ.get("IMPERSONATION_DOMAIN_ALLOW", ""))
# Brands of three letters or fewer (DHL, UPS, EDF...) also match in any
# case when they are the first word of the display name ("Dhl Express").
# Elsewhere in the name they still need capitals. Risk: a sender whose
# name starts with the same letters as a word ("Ups and downs").
IMPERSONATION_SHORT_BRANDS = _on("IMPERSONATION_SHORT_BRANDS")
# A local brand owns its name only under the country codes declared for
# it (known_domains.BRAND_HOME_CCTLDS) instead of every home-market one:
# "Chronopost <x@chronopost.de>" is then an impostor. Risk: a real
# foreign branch missing from the table.
BRAND_CCTLD_STRICT = _on("BRAND_CCTLD_STRICT")
# A link through a URL shortener (known_domains.URL_SHORTENERS) adds 0.20
# to the rule score of the links. It is never a strong link sign and does
# not count towards the rule score an attachment needs. Risk: newsletters
# and social posts use shorteners too.
URL_SHORTENER_SIGNAL = _on("URL_SHORTENER_SIGNAL")
# On the gmail_inbox_soft path, a link to a public file host
# (known_domains.CLOUD_FILE_HOSTS) with phishing-like wording (text score
# of CRYPTO_LINK_TEXT_MIN or more) forces the verdict, as the link rule
# does on the signed paths. Risk: a real shared file with urgent wording.
INBOX_CLOUD_LINK_RULE = _on("INBOX_CLOUD_LINK_RULE")
# A text longer than the model's window is also read as its first
# TEXT_HEAD_TOKENS tokens followed by its last TEXT_TAIL_TOKENS, and the
# higher score is kept: the call to action of a long email is often at
# the end. Risk: a long legitimate email with a footer that reads like
# phishing; one more model input per long email.
TEXT_HEAD_TAIL = _on("TEXT_HEAD_TAIL")
TEXT_HEAD_TOKENS, TEXT_TAIL_TOKENS = 192, 64

# Second set of candidates, from the external audit. What each one does,
# its risk and what to measure are in the table of docs/operations.md
# ("Detection candidates"); the lines here only say where the rule lives.
# Default path: a confident link score with a link, or the sender, on a
# top-level domain of known_domains.HIGH_ABUSE_TLDS (fusion.decide_email).
HIGH_ABUSE_TLD_RULE = _on("HIGH_ABUSE_TLD_RULE")
# A brand in a LINK's domain is a strong link sign (candidate_rules.brand_in_links).
BRAND_IN_LINK_RULE = _on("BRAND_IN_LINK_RULE")
# A link shown as one address that opens another (candidate_rules.deceptive_link_texts).
DECEPTIVE_LINK_TEXT_RULE = _on("DECEPTIVE_LINK_TEXT_RULE")
# QR codes in the inline images of a .eml (candidate_rules.inline_qr_urls).
INLINE_QR_RULE = _on("INLINE_QR_RULE")
# Default and Gmail inbox paths: a link to a page anyone can publish
# (known_domains.USER_PAGE_HOSTS) under wording that scores
# USER_CONTENT_TEXT_MIN or more.
USER_CONTENT_LINK_RULE = _on("USER_CONTENT_LINK_RULE")
USER_CONTENT_TEXT_MIN = 0.70
# Attachment names that run or open a page (candidate_rules.risky_attachment_names).
RISKY_ATTACHMENT_NAME_RULE = _on("RISKY_ATTACHMENT_NAME_RULE")
# Unsubscribe and legal links no longer count as links to the sender
# (link_alignment.link_profile).
ALIGNED_IGNORES_FOOTER_LINKS = _on("ALIGNED_IGNORES_FOOTER_LINKS")
# Replies sent to a free mailbox by a sender that is not on one, under
# wording of CRYPTO_LINK_TEXT_MIN or more: FREE_REPLY_TO_WEIGHT is added
# to the sender score (candidate_rules.free_reply_to).
FREE_REPLY_TO_RULE = _on("FREE_REPLY_TO_RULE")
FREE_REPLY_TO_WEIGHT = 0.45
# The names of known_domains.EXTRA_BRANDS join BRANDS.
EXTRA_BRANDS = _on("EXTRA_BRANDS")


def _tokens(name: str, most: int) -> int:
    """A whole number of tokens from 0 to `most`; anything else is 0."""
    value = os.environ.get(name, "0").strip()
    return min(int(value), most) if value.isdigit() else 0


# Tokens the text model reads instead of the number in its own metadata
# file (256 for the published model), at most 512. 0 keeps the model's
# own number. An alternative to TEXT_HEAD_TAIL, to measure against it.
TEXT_MAX_LENGTH = _tokens("TEXT_MAX_LENGTH", 512)
# The temperature and the override threshold of the text model are read
# per language from the "per_language" block of its metadata file, when
# the model has one (text_model.language_values). No published model has
# one yet: on, the setting then changes nothing.
TEXT_LANG_CALIBRATION = _on("TEXT_LANG_CALIBRATION")

# A Safe Browsing match lifts the URL score to at least GSB_URL_FLOOR.
# Other threat feeds blend in with REP_BLEND.
GSB_URL_FLOOR = 0.95
REP_BLEND = 0.7

# Attachments. The text and URL agents share the weight and risky features
# add a bonus (FEATURE_RISK and attachment_feature_bonus in fusion.py).
ATTACHMENT_THRESHOLD = 0.55
# When the parent email is authenticated, the text weight is halved and
# the threshold goes up.
ATTACHMENT_TRUSTED_TEXT_FACTOR = 0.5
ATTACHMENT_TRUSTED_THRESHOLD = 0.72
ATTACHMENT_FEATURE_BONUS_MAX = 0.7
# Text score from which a file inside an archive is reported for its wording.
INNER_FILE_WORDING_THRESHOLD = 0.7
