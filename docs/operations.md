# Operations

PhishLens Cloud is set up as described in the first section. The rest
covers running your own server: deployment, configuration, logs and
metrics. The self-hosting examples use Docker behind a reverse proxy;
adapt the names and paths to your machine.

## PhishLens Cloud

- Cloudflare Pages serves the website (`site/`) at `phishlens.dev`.
- The Pages Function `functions/[[path]].js` is the API front. It
  forwards `/analyse`, `/analyse_attachment`, `/explain`, `/feedback`,
  `/health` and `/reputation/stats` to the backend. Every other path is
  a static file, and `/metrics` is never forwarded.
- `.github/workflows/backend-image.yml` builds `backend/Dockerfile.cloud`
  (linux/amd64) and publishes the public image
  `ghcr.io/anzouk/phishlens-backend`. It runs on a version tag (`v*`) or
  by hand ("Run workflow" in the Actions tab).
- The backend is the Cloud Run service `phishlens-backend` in
  `europe-west1` (Belgium). It runs
  `ghcr.io/anzouk/phishlens-backend:latest` pulled straight from ghcr.io,
  since the image is public and needs no registry in between.
- It gets 2 vCPU, 4 GiB of memory, startup CPU boost and the second
  generation execution environment. It scales from 0 to 1 instance,
  with 8 requests at a time per instance and a 120 s request timeout.
- Settings are environment variables of the service (below). Secrets
  live in Secret Manager: `gsb-api-key` (`GSB_API_KEY`), `hf-token`
  (`HF_TOKEN`), `feedback-notify-url` (`FEEDBACK_NOTIFY_URL`) and
  `proxy-secret` (`PROXY_SECRET`).
- The same `proxy-secret` value is the Pages secret `PROXY_SECRET`. The
  function sends it in `X-PhishLens-Proxy` and the backend answers 403
  to any request without it, so the Cloud Run address itself
  (`*.run.app`) answers nothing useful.
- The service runs under a dedicated service account. It can read only
  those four secrets, and it has `roles/storage.objectUser` on the
  reports bucket alone to list, read, create and delete its objects.
  The backend lists the reports to keep their total under
  `FEEDBACK_MAX_MB`.
- Reports go to `FEEDBACK_DIR=/feedback`, a private Cloud Storage bucket
  (`us-central1`, Standard class) mounted as a volume with Cloud Storage
  FUSE.
- A Cloud Scheduler job calls `https://phishlens.dev/health` every 10
  minutes to keep it warm. It goes through the function because the
  run.app address answers 403.
- Cloud Run has a monthly spending cap and a budget alert at 1 USD.

The service sets these environment variables besides the secrets:

```bash
METRICS_ENABLED=0                    # /metrics is never served, not even on the Cloud Run address
AGENTS_ALLOW_PICKLE=0
REPUTATION_CACHE_DB=/tmp/reputation.db
FEEDBACK_DIR=/feedback
FORWARDED_ALLOW_IPS=*                # Cloud Run's front end is the proxy
```

The function replaces any `X-Forwarded-For` sent by the client with the
address Cloudflare saw, so the per-address rate limits see the real
client. It never forwards `Cookie`, `Authorization` or a client-sent
`X-PhishLens-Proxy`, answers 405 to methods other than GET, HEAD, POST
and OPTIONS, and adds the security headers of `site/_headers` (which
Pages does not apply to a function's responses) to every answer. The
backend address is written in the function, and the Pages variable
`BACKEND_ORIGIN` overrides it. The extension and the website only ever call
`https://phishlens.dev`.

To change the proxy secret without a moment of 403, use the
comma-separated list `PROXY_SECRET` accepts (see Configuration):

1. add a version of `proxy-secret` that holds both values, `old,new`,
   and deploy a Cloud Run revision: the backend accepts either;
2. put the new value alone in Pages
   (`npx wrangler pages secret put PROXY_SECRET`) and deploy the site:
   the function now sends the new one;
3. add a version of `proxy-secret` with the new value alone and deploy
   a revision again: the old secret stops working.

Replacing the value in one step on each side also works, but until both
sides match phishlens.dev answers 403.

At most one instance runs, so the rate limits, the Safe Browsing quota
counter and the result cache, all kept in memory, stay exact. They start
again empty when the instance restarts. The reputation cache lives in
`/tmp`, the instance's memory, and goes with it. Cloud Run can scale the
service to zero, but the Cloud Scheduler call to `/health` every 10 minutes
keeps the instance warm, so users rarely wait for it to start and load
the text model. Cloud Run bills only the time spent on requests, so these
calls cost almost nothing.

### Update the backend

```bash
# 1. publish the image: push a version tag, or run "Backend image" by hand
git tag v2.4.0 && git push origin v2.4.0
# 2. deploy it as a new revision
gcloud run deploy phishlens-backend --region europe-west1 \
  --image ghcr.io/anzouk/phishlens-backend:latest
# 3. check
curl -s https://phishlens.dev/health
```

A new revision pulls the image again, so deploying after each publish is
enough. To go back, send the traffic to the previous revision:

```bash
gcloud run revisions list --service phishlens-backend --region europe-west1
gcloud run services update-traffic phishlens-backend --region europe-west1 \
  --to-revisions <previous revision>=100
```

To change a key, add a new version of its secret
(`gcloud secrets versions add gsb-api-key --data-file=-`), then deploy a
new revision so the instance reads it. Logs go to Cloud Logging, and
`gcloud run services logs read phishlens-backend --region europe-west1`
shows them.

### Update the website

`python3 scripts/build_site.py` (needs pandoc) writes `site/` from
`site-src/`. Cloudflare Pages serves `site/` as it is, with the security
headers of `site/_headers`.

## Self-hosted server

### Deploy or update

```bash
cd ~/PhishLens/backend
docker build -f Dockerfile.cloud -t phishlens .
docker rm -f phishlens            # "docker restart" would keep the old image
docker run -d --restart=always --env-file ~/.phishlens.env \
  -v ~/phishlens_data:/data \
  -v ~/phishlens_model:/home/user/app/model \
  -v ~/phishlens_agents:/home/user/app/agents \
  --name phishlens phishlens
docker logs -f phishlens          # wait for "Text model loaded from ..."
```

The model and agents volumes survive re-creating the container, so only
the first start downloads from Hugging Face (the container runs as uid
1000). `~/.phishlens.env` holds the keys and settings, so never commit it.
Enable Docker at boot (`systemctl enable docker`) or the server stays
down after a reboot.

To serve the website yourself, build `site/` as above and copy it to
your web server.

## Switch the text model

```bash
# in ~/.phishlens.env (PhishLens Cloud: the service's environment variables)
HF_MODEL_REPO=<owner>/<model>
HF_MODEL_REVISION=<commit sha>
HF_AGENTS_REVISION=<commit sha>
HF_TOKEN=hf_...                     # private repositories only
```

Pin both revisions. When they are unset, the server takes whatever the
repository holds when it starts (and logs a warning), so anyone who can
push to it changes your model. To get the sha of the latest commit:

```bash
python3 -c "from huggingface_hub import HfApi; print(HfApi().model_info('<owner>/<model>').sha)"
```

Each repository and revision gets its own folder, so going back is
restoring the previous values. `curl -s <server>/health` shows the
repository, revision and settings in use. See
[architecture.md](architecture.md#text-model) for how the server reads a
model.

A self-hosted server uses the English model by default
(`AnzouKiona/phishlens-distilbert`). It flags far more legitimate mail
than the multilingual one, which is private because part of its
training mail is. The extension warns about it.

## Start without Hugging Face

By default a server with an empty model folder downloads the text model
and the agents from Hugging Face when it starts. If Hugging Face is slow
or down at that moment, the start takes long or fails. Two optional
settings let the server take the files from a folder you fill yourself,
for example a read-only network mount or a second volume:

```bash
MODEL_CACHE_DIR=/model-cache/text
AGENTS_CACHE_DIR=/model-cache/agents
```

The folders use the names the server uses locally, one per repository
and revision (the first 12 characters of the commit sha):

```text
/model-cache/text/<owner>--<name>@<revision>/config.json, tokenizer_config.json, model.safetensors, ...
/model-cache/agents/<owner>--<name>@<revision>/url_agent.skops, metadata_agent.skops
```

`metadata_agent.skops` is only read when `METADATA_MODEL_ENABLED=1`.
While it is off (the default), the header model is neither copied,
downloaded nor loaded.

To fill them, download the pinned revisions once on a machine that
reaches Hugging Face (`snapshot_download(repo_id=..., revision=...,
local_dir=...)`), and copy the files there. The `.cache` subfolder is not
needed.

The order matters, because a server that starts while you fill the
folder reads what is there at that moment. Copy the weights, the
tokenizer files and `phishlens_text_agent.json` first, and
`config.json` and `tokenizer_config.json` last: without these two the
folder counts as incomplete and is left alone. Or copy everything under
another name and rename the folder once it is complete. Either way, do
not fill a folder while instances that use it may start.

At startup, when `MODEL_DIR` has no copy of the configured revision, the
server copies the folder from `MODEL_CACHE_DIR` to `MODEL_DIR`, file by
file, and loads the model from `MODEL_DIR`. The log says
`Text model copied from the cache ...`. The agents are copied the same
way into `agents/<owner>--<name>@<revision>/`. On the next start with
the same local disk, the local copy is used and the cache is not read.

What is checked before and during the copy: the folder is a real folder
and not a symbolic link; `config.json`, `tokenizer_config.json` and the
weights (a `*.safetensors` or `*.bin` file, or every file listed in
`model.safetensors.index.json`) are there and not empty; every entry is
a regular file; each copied file has the size it had when it was listed
and did not change while it was read. Sizes are compared, not
checksums: a file damaged without a change of size is copied. If the
model or an agent then fails to load, the server removes that local
copy, logs a warning and downloads it from Hugging Face, once. The copy
is renamed before it is deleted, so another process that starts at that
moment finds the whole folder or none, never half of it. With several
processes that share one model folder, the removal can still take the
folder away from a process that is in the middle of loading it: start
them one at a time, or give each process its own folder.

These checks are for the cache folders only. A model folder you place in
`MODEL_DIR` yourself may hold symbolic links to real files, as a
`huggingface_hub` snapshot folder does.

The cache never stops a start. If the folder is missing, holds another
revision, lacks the configuration, the tokenizer or the weights, holds
an empty file, a symbolic link or a special file, or the copy fails, the
server logs a warning (`Model cache ... not used ...`) and downloads
from Hugging Face as before. After changing `HF_MODEL_REVISION` or `HF_AGENTS_REVISION`, put
the new revision in the cache first, or that start downloads it.

Do not point `MODEL_DIR` itself at a network mount: this is not
supported. The weights are read from the files during inference, not
only at startup, so every analysis would wait for the network;
`/health` would answer while `/analyse` hangs. `MODEL_DIR` must be a local disk, with room for
the model (about 600 MB for the multilingual one). On a host whose disk
is kept in memory, such as Cloud Run, the copy counts against the
instance's memory, exactly like the download it replaces.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `GSB_API_KEY` | empty | Google Safe Browsing; that source is off without it |
| `REPUTATION_ENABLE_GSB` / `_PHISHTANK` / `_URLHAUS` / `_DBL` | `1` | Each threat-intel source |
| `GSB_MAX_PER_SCAN` | `30` | Links of one scan sent to Safe Browsing, one per host first; the daily quota is shared by every user |
| `GSB_CLIENT_HOURLY` | `150` | Links one client (the IP address the rate limits use) may send to Safe Browsing per hour; past it that client's links go to the other sources only and are not cached as clean. `0` removes the budget, which a server fed by a single client needs: a `scripts/benchmark.py` run or a load test with a Safe Browsing key would otherwise be scored without Safe Browsing after its first 150 links. Counted in `/reputation/stats` (`gsb.client_budget`) |
| `URLHAUS_MAX_PER_SCAN` | `20` | Links of one scan looked up in URLhaus (one HTTP request each, 8 at a time), in the same order; the Spamhaus DBL is asked once per host |
| `PHISHTANK_API_KEY` / `PHISHTANK_REFRESH_S` | empty / 6 h | Without a key PhishTank allows few downloads a day; the last good feed is kept on disk and reused at start |
| `REPUTATION_CACHE_DB` | `~/.cache/phishlens/reputation.db` | URL verdicts, kept 24 h; put it in the data volume |
| `REPUTATION_CACHE_MAX` | `50000` | Most URL verdicts kept; over it the oldest go at the hourly purge. `0` removes the limit. It matters where the file sits in memory, as on Cloud Run |
| `CRYPTO_LINK_RULE` | `1` | Flag a DKIM-signed or DMARC-verified sender (`crypto_verified` and `dmarc_verified` paths) whose links all lead elsewhere and whose wording looks like phishing |
| `METADATA_MODEL_ENABLED` | `0` | The trained header model; off because it flags most modern legitimate headers. While off, its file is not downloaded or loaded |
| `MODEL_CACHE_DIR` / `AGENTS_CACHE_DIR` | empty | Folders to copy the text model and the agents from at startup instead of downloading them; see [Start without Hugging Face](#start-without-hugging-face) |
| `URL_AGENT_V2` / `URL_AGENT_V2_PATH` | `0` / empty | The second URL agent, which scores every link of an email; see [The second URL agent](#the-second-url-agent) |
| `AGENTS_ALLOW_PICKLE` | `0` | `1` also loads pickle (joblib) agents, which run code when loaded; only for an old local copy never converted to skops (`scripts/convert_agents_to_skops.py`). Deprecated: it will be removed in the next major version, and the server logs a warning at startup while it is on |
| `RATE_LIMIT_ANALYSE` | `30/minute` | Per IP; also `RATE_LIMIT_ATTACHMENT`, `RATE_LIMIT_EXPLAIN`, `RATE_LIMIT_FEEDBACK` |
| `MAX_CONCURRENT_EXPLAIN` / `MAX_CONCURRENT_ATTACHMENT` | `2` / `2` | Explanations and attachment analyses one process runs at a time, whoever asks; one more gets `503` with `Retry-After: 5` at once instead of queueing. `0` removes the limit. The defaults suit the 2 vCPU of PhishLens Cloud; on a machine with more cores raise both (about half the cores each is a safe start), or users get `503` while cores sit idle |
| `TORCH_NUM_THREADS` | `0` | Threads PyTorch uses for one run of the text model. `0` leaves PyTorch's own choice: the number of cores of the machine, which in a container given a share of a larger machine (2 vCPU on PhishLens Cloud) is more threads than there are CPUs to run them. The environment variable `OMP_NUM_THREADS`, read by PyTorch and by NumPy when the process starts, does the same from outside the code. Neither is set in `Dockerfile.cloud`: with `MAX_CONCURRENT_EXPLAIN=2` two explanations and the scans of other users run model calls at the same time, so the value that is fastest on 2 vCPU (1 or 2) has to be measured there, under load, before it becomes a default. To try one: set `TORCH_NUM_THREADS`, restart, and compare the duration of `/analyse` and `/explain` in the logs |
| `RATE_LIMIT_DEFAULT` | `60/minute` | Per IP, for the routes without a limit of their own (`/`, `/reputation/stats`); `/health` is never limited |
| `FORWARDED_ALLOW_IPS` | `127.0.0.1` | Read by uvicorn: the reverse proxy's address, whose `X-Forwarded-For` gives the client's. If the access log (`docker logs phishlens`) shows one private address for every request (the proxy's), set it to that address's Docker network (`172.18.0.0/16`: the container's address can change at restart), or the rate limits apply to all users together |
| `PROXY_SECRET` | empty | Shared with the reverse proxy (the phishlens.dev Pages Function); when set, a request without the header `X-PhishLens-Proxy` carrying it gets 403, `/health` included, so the host's own address cannot be called directly with a forged `X-Forwarded-For`. Several secrets separated by commas are all accepted, to change the secret without downtime: add the new one here, change it in the proxy, then remove the old one (a secret cannot contain a comma). Leave it empty on a self-hosted server |
| `RESULT_CACHE_TTL` / `RESULT_CACHE_MAX` | `86400` / `2000` | Results kept in memory by request hash; `0` turns it off |
| `LIME_NUM_SAMPLES` | `100` | Model runs per explanation |
| `OCR_LANG` / `OCR_MAX_PAGES` / `OCR_TIMEOUT_S` | `auto` / `3` / `10` | [OCR](languages.md#ocr) |
| `FEEDBACK_DIR` | empty | Where user reports are kept; empty refuses them |
| `FEEDBACK_NOTIFY_URL` | empty | `https://` address told about each new report (an [ntfy](https://ntfy.sh) topic works); never the report's text |
| `METRICS_ENABLED` / `LOG_LEVEL` | `1` / `INFO` | Prometheus metrics on `/metrics`; log level |
| `ANALYSIS_LOG` | `0` | `1` writes one JSON line per analysis to the log, with no email content; see [Observe](#observe) |

The rest is in `backend/settings.py`.

### Detection candidates

Seventeen settings that would catch more phishing are in the code but switched
off. Each one changes verdicts, so each stays off until a benchmark on
real mail shows more phishing caught and no new false alarm
([evaluation](evaluation.md)). They are settings so that a measured rule
can be switched on without a new release: set the variable to `1`.
`/health` then lists the ones that are on (`detection_candidates`), and
the server logs them at startup.

| Variable | What it changes when on | What to measure first |
| --- | --- | --- |
| `IMPERSONATION_DOMAIN_RULE` | A brand name in the sender's domain (`paypal-secure.example`, `paypa1.example`, `credit-agricole-secure-login.example`, one letter off for names of six letters or more, except those an ordinary word, a place or a likely company name is that close to) when the brand does not own that domain counts like a brand in the display name: the verdict is phishing. A name that is itself an ordinary word (Apple, Amazon, Outlook, Steam, Zoom, Adobe, Impots, Correos, Leclerc, FIRS) only counts next to bait words (`apple-id`, `outlook-login`, `impots-gouv`), with or without a number or a country code beside them (`apple-id-2026`, `amazon-support-fr`), written with digits, or alone on a cheap top-level domain (`apple.top`, `impots.site`); never in `apple-orchard`, `steam-cleaning` or `apple-valley-services` | Real senders whose domain holds a brand next to a bait word (`apple-service...`), is one letter from a long name (`paypay` next to `paypal`), or is one of those ordinary words alone on `.shop`, `.store`, `.online`, `.live` or `.pro` (`zoom.shop`). `IMPERSONATION_DOMAIN_ALLOW` lists the domains to leave alone, separated by commas |
| `IMPERSONATION_SHORT_BRANDS` | Brands of three letters or fewer (DHL, UPS, EDF, SFR, CAF, UBA, MTN, DPD...) also match in lower or mixed case when they are the first word of the display name (`Dhl Express`) | Senders whose name starts with the same letters as an ordinary word (`Ups and downs`) |
| `BRAND_CCTLD_STRICT` | A local brand owns its name only under the country codes of `BRAND_HOME_CCTLDS` in `backend/known_domains.py` (`Chronopost` at `chronopost.de` becomes an impostor) | A real foreign branch missing from that table |
| `URL_SHORTENER_SIGNAL` | A link through a URL shortener (`bit.ly`, `tinyurl.com`...) adds 0.20 to the rule score of the links. It is never a strong link sign and does not count for an attachment's links | Newsletters and social posts that use shorteners: the link score moves, so does the fused score |
| `INBOX_CLOUD_LINK_RULE` | In Gmail's inbox (`gmail_inbox_soft` path), a link to a public file host (`storage.googleapis.com`, `*.web.app`, `*.pages.dev`...) with a wording score of 0.5 or more forces the verdict (`forced_by: cloud_file_link`) | Real shared files and hosted pages sent with urgent wording |
| `TEXT_HEAD_TAIL` | A text longer than the model's 256 tokens is also read as its first tokens followed by its last 64 (186 at the head with the published model: four are left free so that both pieces fit the window), and the higher score is kept | Long legitimate mail whose footer reads like phishing; the time per scan (one more model input for each long email). The "Why?" panel still explains the usual reading |
| `HIGH_ABUSE_TLD_RULE` | On the `default` path (a sender nothing proves), a link on a cheap top-level domain (`HIGH_ABUSE_TLDS` in `backend/known_domains.py`: `.site`, `.top`, `.xyz`, `.shop`, `.online`...) forces the verdict (`forced_by: high_abuse_tld`) when one more sign is there: (1) in that link's address, something real links do not show: a brand that does not own the domain, a `name@` part before the host, punycode or letters of another script; (2) a word of a sign-in page in that address (`login`, `verify`, `compte`...) together with a wording score of 0.3 or more (`ABUSE_TLD_TEXT_MIN`); (3) a wording score of 0.5 or more; (4) a score of 0.85 or more given by the link agent to those links themselves, not to the other links of the email. Plain http or one such word with calm wording is not a sign: a person who shares `https://ma-boutique.shop/compte` shows both. A link to the sender's own domain does not switch the rule off, because nothing proves the From: on this path (`From: info@lure.top`, or one more link to the domain the From: borrows). Such a domain is still never a strong link sign by itself | Unauthenticated mail that links to a real shop on `.shop`, `.store`, `.online`, `.live` or `.pro`: with `account` or `login` in the address and wording a little pressing (0.3), or with the link WRITTEN in the text, which the first link model scores 0.85 or more for most addresses with a path (the shape of the miss this rule was written for). That includes an unsigned newsletter on such a domain, and every such mail read in Outlook on the web, where no signature is shown; the benchmark on `.eml` files does not measure that last case. Known limit: a link behind a button with calm wording and nothing in its address is not caught |
| `BRAND_IN_LINK_RULE` | A brand name in the domain of a LINK that the brand does not own (the reading of `IMPERSONATION_DOMAIN_RULE`, outside known sites and click tracking: a name that is an ordinary word needs a bait word next to it) forces the verdict by itself (`forced_by: brand_in_link`), whatever the link score, on the `default` and `gmail_inbox_soft` paths. On `crypto_verified` and `dmarc_verified` it only counts for a link that does not go to the sender's own domain, and needs one more sign: a word of a sign-in page after the host of that link, a cheap top-level domain, a wording score of 0.5 or more, or a link shown as another site (`DECEPTIVE_LINK_TEXT_RULE` on). Never on `trusted_sender` or `outlook_internal`. The answer gains `brand_in_link` on every path | Real links whose domain holds a brand next to a bait word (a repair shop `apple-service...`, a reseller) or sits one letter from a long name (`paypay`) among the links of unauthenticated mail and of Gmail's inbox: each one is a phishing verdict there. On the signed paths, the same links when their address holds `account`, `login`... or the wording reaches 0.5. `IMPERSONATION_DOMAIN_ALLOW` applies |
| `DECEPTIVE_LINK_TEXT_RULE` | A link whose visible text shows one site and whose target is another organisation's (click tracking, redirect hosts of large sites and links to known sites aside), on the `default`, `gmail_inbox_soft`, `crypto_verified` and `dmarc_verified` paths (`forced_by: deceptive_link_text`). A text that is nothing but an address (`www.paypal.com`, `https://paypal.com/signin`; punctuation around it or the site's own name next to it change nothing) forces the verdict by itself. A file name is not an address: `report.pdf`, `app.py`, `README.md`, `archive.zip` written without `https://` or `www.` are skipped (the endings kept as domains, `.com`, `.app`, `.io`, `.ai`, `.pl`, `.so`, are listed in `backend/candidate_rules.py`). An address inside a sentence only counts for a known brand or site, and forces the verdict with one more sign: a word of a sign-in page in the target, a target on a cheap top-level domain, or a sentence of 8 words at most that tells the reader to sign in or to go there, in English or French (`Sign in at paypal.com`, `Connectez-vous sur ameli.fr`, `Go to paypal.com`); any other sentence (`Why paypal.com changed its fees`, `Save at amazon.com`) needs a wording score of 0.5 or more. A link that shows the sender's own domain is left alone on the two signed paths; a link that shows another site and opens the sender's own domain is not. Without a signature the From: proves nothing: if it is a brand's, a known site's or an allowlisted domain, a link that shows it is treated like any other; for any other domain such a link needs the word, the cheap domain or the wording. Never on `trusted_sender` or `outlook_internal`. The answer gains `deceptive_link_text` on every path. Read from the `.eml`, and from `client_context.link_texts` for a page scan; only links that show another site count towards the limits (200 in a `.eml`, 20 from a page) | Mail sent through a click tracker that `TRACKING` does not list, when the text shows another site than the sender's (a partner's address written out over the tracker), and signed newsletters that write another site's address over a redirect on their own domain: the verdict is phishing. Add the tracker to `TRACKING` rather than give up the rule. Bare names on `.io`, `.ai`, `.pl` or `.so` that are files (`logo.ai`) are read as addresses |
| `INLINE_QR_RULE` | For a scan that carries the `.eml`, QR codes are decoded in up to 3 inline images of 300 bytes to 500 KB (image parts not sent as files, then `data:` images), chosen among the first 12 by their header: roughly square ones first, those with a handful of colours before the others, none under 40 pixels a side or over 2,000 by 2,000. Decoding stops after 2 seconds for one email. Their links join the links of the email, first: reputation, link counts and link rules read them. No OCR. The answer gains `inline_qr_urls`. A page scan without the `.eml` is not covered | Time per scan on mail with large inline images; real mail with a QR code (tickets, two-factor set-up, parcel lockers) whose link then counts as "elsewhere" on the signed paths |
| `USER_CONTENT_LINK_RULE` | On the `default` and `gmail_inbox_soft` paths, a link to a page anyone can publish (`USER_PAGE_HOSTS`: Microsoft and Google forms, Sway, Google Sites, SharePoint, Canva sites, Notion sites...) with a wording score of 0.70 or more forces the verdict (`forced_by: user_content_link`) | Real surveys and shared documents sent with pressing wording by senders that are not authenticated; whether 0.70 is the right floor |
| `RISKY_ATTACHMENT_NAME_RULE` | The names of the attachments are read (from the `.eml`, encoded names included, or their extensions from `client_context.attachment_exts`, where a name that reorders its letters carries a mark). The answer gains `risky_attachments` (`program`, `script`, `shortcut`, `disk_image`, `double_extension`, `web_page`). On the `default` and `gmail_inbox_soft` paths a name that runs something forces the verdict (`forced_by: risky_attachment`); an attached web page (`.html`, `.svg`, `.mht`...) does only with a wording score of 0.5 or more. The verdicts are `phishing` and `safe` only, so this is the mildest effect a user can see | Real mail with an `.html` or `.svg` attachment (secure-message services, logos sent as files, saved pages), developers who mail each other scripts, and file names in Arabic or Hebrew that carry a direction mark |
| `ALIGNED_IGNORES_FOOTER_LINKS` | An unsubscribe, preferences, privacy or legal link to the sender's own domain no longer counts as a link to the sender (`link_alignment` gains a `footer` count), so it no longer switches off the link rule of the `crypto_verified` and `dmarc_verified` paths | Signed newsletters whose only links to their own domain are in the footer and whose other links go to shops or partners |
| `FREE_REPLY_TO_RULE` | Replies sent to a free mailbox (`FREE_MAIL_DOMAINS`: Gmail, Outlook, Yahoo, Proton...) by a sender that is not on one, with a wording score of 0.5 or more, add 0.45 to the sender score, except on the `trusted_sender` path, whose sender score stays capped. The answer gains `free_reply_to` on every path | Small businesses and associations that write from their own domain and take replies on a free mailbox |
| `EXTRA_BRANDS` | The impersonation check also knows the names of `EXTRA_BRANDS` (URSSAF, Doctolib, SNCF with SNCF Voyageurs and OUIGO, CIC, LCL, Revolut, FCMB, Wema Bank, Sterling Bank). The rules that read a brand in a domain (`IMPERSONATION_DOMAIN_RULE`, `BRAND_IN_LINK_RULE`, `DECEPTIVE_LINK_TEXT_RULE`) get the same names, except Sterling, an ordinary word, which only counts as a display name | Senders that show one of these names without being the brand (a works council "CIC", a reseller); a sending domain of the brand missing from the table (for CIC only `cic.fr` could be confirmed, not the domains of its group) |
| `TEXT_MAX_LENGTH` | A number of tokens (512 at most) the text model reads instead of the 256 of its metadata file; `0` keeps the model's own number. An alternative to `TEXT_HEAD_TAIL`, not a complement: measure one against the other, not both together. `/health` shows the number in use under `text_model.max_length` | The same long legitimate mail as `TEXT_HEAD_TAIL`, and the time per scan on long emails: one input twice as long costs more than twice the time on a CPU. The model was trained on 256 tokens, so scores past that point are outside what it was measured on |
| `TEXT_LANG_CALIBRATION` | The temperature and the override threshold of the text model are read per language (`en`, `fr`, `other`) from the `per_language` block of the model's metadata file (`phishlens_text_agent.json`), when the model has one, for emails and for attachments. The language is that of the text as shown, invisible characters removed, for both values. Without the block, or for a value that cannot be used, the model's usual values apply. No published model has the block yet | Only with a model fine-tuned and calibrated per language: false alarms and phishing caught per language against the same model with the setting off. The "Why?" panel still uses the model's usual temperature |

### The second URL agent

The first URL model only scores links written out in the text of an
email, because that is what it was trained on; a link behind a button
gets the rule score. `URL_AGENT_V2=1` puts a second model in its place,
trained on recent addresses with the features of
`backend/url_features_v2.py`, which reads one address at a time and so
scores every link, hidden ones included (30 links per email at most, the
first of each host before a second of any). Links to large known sites
and click-tracking links (`TRACKING` in `backend/link_alignment.py`)
keep the rule score: a tracker's long random address says nothing about
where the reader ends up. It is off, like the detection candidates and
for the same reason: it moves the link score of most emails, so it waits
for a benchmark on real mail.

The same agent scores the links of an attachment (`/analyse_attachment`):
with the setting on, a link inside a PDF or an Office document gets the
second model's score, where the first only scored links written in the
document's text. Half of an attachment's fused score is its link score,
so attachment verdicts move too; measure them with the emails.

The model file is `url_agent_v2.skops`. It is looked for like the other
agents: the path in `URL_AGENT_V2_PATH`, then `AGENTS_CACHE_DIR`, then
the agents repository on Hugging Face (`HF_AGENTS_REPO`), with the same
type allowlist and never as a pickle: a `URL_AGENT_V2_PATH` that does
not end with `.skops` is refused, even with `AGENTS_ALLOW_PICKLE=1`. No
such file is published yet. When the setting is on and the file is
missing, does not load, or was trained on other features (another list
of names, another count, another `features_version`), the server logs a
warning that says which, and works as without the setting. `/health`
then shows `"url_agent_v2": "not_loaded"`; with the model in service it
shows `"in_service"`, `agents.url` is `model_v2`, and each answer of
`/analyse` has `agents.url.source: model_v2`.

The features read the brands and the host tables of
`backend/known_domains.py`, the ones the rules use. A brand added there
after a model was trained widens what the brand features see without
changing what they mean: the model stays in service, and the server
logs once at start that its tables are not those of the training
(`tables_digest` in the model file), which is the reminder to retrain.

What does not change: the link score alone still never decides. On the
`default` path it needs a threat-intelligence hit or a strong link sign,
as before; the second agent only gives hidden links a score worth that
name, which the fused score and `HIGH_ABUSE_TLD_RULE` then read. With
both settings on, a link on a cheap top-level domain behind a button,
under calm wording and with nothing in its address, is forced when the
second model gives that link 0.85 or more and left alone under it: the
rule is then as good as the model is on such domains, so measure the
two together.

## Observe

`GET /health` reports the version, which agents run a model or rules,
and the text model with its revision. The `status` field is `"ok"` once
the text model is loaded and has scored a test sentence, and `"starting"`
before that. The HTTP code is 200 in both cases, so that a keep-warm job
or a monitor that only reads the code does not record failures during a
start: point an uptime monitor at the keyword `"status":"ok"` to catch a
server that is up but not ready. In practice the server opens its port
only after the model is loaded, so `"starting"` is rarely seen. The
Docker health check of `Dockerfile.local` and `docker-compose.yml` calls
`/health` too.

`GET /reputation/stats` gives the cache hit rate, the Safe Browsing
quota left and the PhishTank feed size, refreshed every 30 s.

`GET /metrics` serves Prometheus metrics on a self-hosted server
(`METRICS_ENABLED=1`, the default): requests, latency and
`phishlens_verdicts_total{endpoint, verdict, trust_path}`. The number to
watch is the share of phishing verdicts over time. A jump means an
attack wave or a regression, and a drop to zero means something upstream
broke (a Gmail change, an extension bug). Keep `/metrics` private:
forward only the API paths from the proxy (`/analyse*`, `/explain*`,
`/health`, `/reputation*`, `/feedback`).

PhishLens Cloud does not serve `/metrics` at all: the Pages Function
never forwards it, and `METRICS_ENABLED=0` keeps the Cloud Run address
from answering it. There, look at the logs instead:

- the request log of the Cloud Run service (Cloud Logging) for the
  status codes and the latency of each call: a run of `5xx`, of `503`
  (too many heavy requests at once, see `MAX_CONCURRENT_EXPLAIN`) or of
  `429` (rate limits) shows there;
- the backend's own lines in the same log: a failed start, a source of
  threat intel that does not answer, an agent that fell back to its
  rules are warnings, and an analysis that failed is an error with the
  reference shown to the user;
- `/health` and `/reputation/stats` through `https://phishlens.dev`.

The share of phishing verdicts cannot be read there: verdicts are
counted in `/metrics` only and are not written to the logs.

A server can write them itself with `ANALYSIS_LOG=1` (off by default,
and off on PhishLens Cloud). Each call to `/analyse`,
`/analyse_attachment` and `/explain` that returns a result then adds one
line to the log (logger `phishlens.analysis`):

```json
{"endpoint":"/analyse","verdict":"safe","trust_path":"crypto_verified","auth_source":"headers","forced_by":[],"cached":false,"duration_ms":212,"model_cache":false}
```

Those eight keys are the only ones, and a key that does not apply is
left out (`/explain` has no verdict; `model_cache`, which says whether
the text model was copied from `MODEL_CACHE_DIR` at this start, appears
once the model is loaded). The values are flags, a duration and words
from fixed lists in the code: never a text, a subject, a sender, a
domain, a link, an address or a file name. The privacy policy lists what
the logs hold and verdicts are not in it, so tell your users before you
turn this on for a server other people use.

Logs go to stdout (`docker logs phishlens`, Cloud Logging on PhishLens
Cloud). Email content is never logged.

## Reports from users

With `FEEDBACK_DIR=/data/feedback`, each report is its own file,
`YYYY-MM/<reference>.json`, created once and never rewritten. They are
private, so back them up encrypted and never commit them. To delete one
on request, run
`python3 scripts/delete_report.py --dir <folder> <reference>`.

On PhishLens Cloud the folder is the Cloud Storage bucket mounted at
`/feedback`. Delete a report by removing its object, which no report
received meanwhile can touch:

```bash
gcloud storage rm "gs://<bucket>/*/<reference>.json"
```

Reports received by older servers are lines of the monthly files
`feedback-YYYY-MM.jsonl`, which are still read and never written. To
delete one of those (legacy procedure): copy the month's file with
`gcloud storage cp`, delete the report in the local copy with the same
script, and copy the file back.

## Load test

`scripts/locustfile.py` replays the extension's traffic (text scans
mostly, `.eml` and attachment scans). Run it against a throwaway
container with the rate limits lifted, threat intel off and the result
cache off (`RESULT_CACHE_TTL=0`). Otherwise it measures the limiter, the
intel APIs or the cache. With more than a few users also raise
`MAX_CONCURRENT_EXPLAIN` and `MAX_CONCURRENT_ATTACHMENT` (or set them to
`0`), or part of the answers are the `503` of that limit. Never aim it at someone else's server.

```bash
docker run --rm --network host -v "$PWD":/mnt/locust locustio/locust \
  -f /mnt/locust/scripts/locustfile.py --host http://127.0.0.1:8001 \
  --headless -u 10 -r 2 -t 2m --csv /mnt/locust/loadtest --only-summary
```

These figures were measured on the earlier PhishLens Cloud host, not on
the current Cloud Run service, where the test has not been run again:
with 4 ARM cores, CPU only, 10 users and the multilingual model
(2026-10-15), short text scans took a median of 65 ms and a p95 of
120 ms, with 0 failures out of 472 requests. The test
emails are short. A typical email of about 250 tokens takes about 190 ms
([evaluation](evaluation.md#results)).

## Backups

On a self-hosted server, back up what the repository cannot rebuild.
That is the env file and the data folder, encrypted because the env
file holds the keys.

PhishLens Cloud has no such files. The code and the image are on GitHub,
the settings on the Cloud Run service, the keys in Secret Manager, and
the reports in their Cloud Storage bucket.
