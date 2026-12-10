# Changelog

All notable changes to PhishLens are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
uses [Semantic Versioning](https://semver.org/). The extension and the
backend share one version number.

## [Unreleased]

### Added
- History: each entry of the popup's history has a visible "Remove"
  button, reachable with the keyboard. Before, an entry could only be
  removed with Shift+click, which nothing on screen said.
- Screen readers announce the banner: at once for a phishing verdict or
  an error, at the next pause for the others. The File and Paste tabs of
  the popup answer the arrow keys, Home and End.
- The server refuses heavy work it cannot take: at most 2 explanations
  and 2 attachment analyses run at a time (`MAX_CONCURRENT_EXPLAIN`,
  `MAX_CONCURRENT_ATTACHMENT`), and one more gets `503` with
  `Retry-After` at once instead of waiting behind the others. The
  extension and the website show the message and the user can retry.
- `REPUTATION_CACHE_MAX` (50,000 by default) caps the number of URL
  verdicts kept; over it the oldest go at the hourly purge.
- `PROXY_SECRET` accepts several secrets separated by commas, so the
  secret shared with the reverse proxy can be changed without downtime.
- `URLHAUS_MAX_PER_SCAN` (20 by default): the links of one scan looked
  up in URLhaus.
- `GSB_CLIENT_HOURLY` (150 by default, `0` for none): the links one
  client address may send to Google Safe Browsing per hour, so that one
  client cannot spend the daily quota every user shares. Past it, that
  client's links are still checked by the other sources, are not kept
  in the cache as clean, and are counted in `/reputation/stats`
  (`gsb.client_budget`).
- `ANALYSIS_LOG=1` writes one JSON line per analysis to the server log:
  endpoint, verdict, trust path, source of the sender checks, what
  forced the verdict, cached or not, duration, and whether the text
  model came from the model cache. Never any text, subject, sender,
  domain, link, address or file name. It is off by default, and off on
  PhishLens Cloud, whose privacy policy does not list verdicts among
  what the logs hold.
- Releases: the server image is started once before it is published,
  with no network, to import PyTorch, Transformers, skops, scikit-learn,
  FastAPI and every backend module. An image that builds but cannot
  import them is no longer pushed.

- Six detection rules are in the code behind settings, all off: a brand
  name in the sender's domain (`IMPERSONATION_DOMAIN_RULE`, with
  `IMPERSONATION_DOMAIN_ALLOW`), short brands in any case at the start
  of the display name (`IMPERSONATION_SHORT_BRANDS`), country codes per
  brand (`BRAND_CCTLD_STRICT`), URL shorteners (`URL_SHORTENER_SIGNAL`),
  public file hosts in Gmail's inbox (`INBOX_CLOUD_LINK_RULE`) and a
  second reading of long texts (`TEXT_HEAD_TAIL`). None changes a
  verdict until it is switched on, which waits for a benchmark on real
  mail. `/health` lists the ones that are on.
- Ten more detection rules proposed by the external audit, behind
  settings and all off like the six above: `HIGH_ABUSE_TLD_RULE`,
  `BRAND_IN_LINK_RULE`, `DECEPTIVE_LINK_TEXT_RULE`, `INLINE_QR_RULE`,
  `USER_CONTENT_LINK_RULE`, `RISKY_ATTACHMENT_NAME_RULE`,
  `ALIGNED_IGNORES_FOOTER_LINKS`, `FREE_REPLY_TO_RULE`, `EXTRA_BRANDS`
  and `TEXT_MAX_LENGTH`. The table of `docs/operations.md` ("Detection
  candidates") says what each one changes and what to measure before
  switching it on. With all of them off, the answers of the server are
  those of before, field for field. `TEXT_HEAD_TAIL` leaves four tokens
  free between its two pieces instead of one. `TEXT_LANG_CALIBRATION`,
  off too, reads a temperature and a threshold per language from the
  text model's metadata, for a future model that provides them. A
  second audit round corrected several of these rules before any was
  switched on (the three link rules no longer wait for a link score
  that a link behind a button never gets; small QR codes; encoded and
  reordered attachment names; brand names that are ordinary words):
  that table is the reference for what each one does now.
  A third round did the same, still before any was switched on: a file
  name as a link's text is not an address, a brand's address inside an
  ordinary sentence no longer decides alone, a signed sender that shows
  a brand's address over its own page is caught, a brand in a link
  needs a second sign from a signed sender, and a link on a cheap
  top-level domain needs more than plain http or one word such as
  `login`, while a link to an unproven sender's own domain no longer
  switches that rule off.
- `URL_AGENT_V2` (off): a second URL agent that scores every link of an
  email, those behind a button included, where the first only scores
  links written in the text. It needs a model file that is not
  published yet; without it the server says so and works as before.
  With the setting on, the links of an attachment are scored by it
  too. See "The second URL agent" in `docs/operations.md`.
- The extension sends two optional hints those rules can read:
  the links whose text shows an address that is not their target
  (`link_texts`), and in Gmail the extension of each attachment's name
  (`attachment_exts`: `pdf`, never the name, with a mark when the name
  holds characters that reverse the reading order). The privacy policy
  lists the second; it is dated December 10, 2026 and its seven
  translations say the same.
- `scripts/benchmark.py` warns when the server left links out of Safe
  Browsing during the run because of the budget per client; such a
  server should run with `GSB_CLIENT_HOURLY=0`. It also warns when Safe
  Browsing gave no answer (daily quota spent, request failed). Both
  counts come from the answers of the run itself.
- `TORCH_NUM_THREADS` (0 by default: PyTorch's own choice) sets the
  threads of one run of the text model. `docs/operations.md` explains
  when a container needs it, with `OMP_NUM_THREADS`.

### Changed
- Mail from the United Kingdom subsidiaries of GTBank and Zenith Bank
  (`gtbankuk.com`, `zenith-bank.co.uk`) is no longer taken for an
  impostor of the bank: the two domains are listed as theirs. The same
  names on any other domain are still flagged.
- Mail from Airtel in India (`airtel.in`) is no longer taken for an
  impostor of Airtel: that domain is listed as its own. The country
  code is not opened to the other brands.
- An HTML email sent whole (`.eml`, Gmail's original) is parsed once
  for its text and its links instead of twice. The result is the same;
  a newsletter with 300 links is read in about 32 ms instead of 51.
- The reputation cache file gives its freed space back to the disk
  after the hourly purge. An existing file under 64 MB is rebuilt once
  at start for that; a larger one is left as it is.
- `/health` answers `"status": "starting"` until the text model is
  loaded, then `"ok"`. The HTTP code stays 200. At startup the model now
  scores one test sentence before it is put in service: weights that
  load but do not work are found then, and a copy taken from the model
  cache that fails this test is replaced by a download, like one that
  does not load. The Docker health checks call `/health`.
- The header model (`METADATA_MODEL_ENABLED`, off by default) is no
  longer downloaded, copied or kept in memory while it is off. `/health`
  then reports `rules` for the metadata agent.
- An email whose text holds invisible characters is scored in one model
  call instead of two. The scores are the same.
- Threat intel on emails and attachments with many links: URLhaus is
  asked about the first 20 links of a scan, 8 at a time, and the
  Spamhaus DBL once per site instead of once per link. A link URLhaus
  was not asked about is not kept in the cache as clean.
- The hints sent with a scan (`client_context`, `parent_email`) are
  typed. Unknown hints are ignored, a flag that is not a boolean or a
  field of the wrong type gets `422`, and what an email's author
  controls (subject, link lists) is cut to a fixed size instead of
  refused, so that it cannot make a scan fail.
- The website's form accepts the same file types as the extension: it
  now reads the extension's own list instead of a shorter copy (SVG,
  MHT, TIFF, BMP, Office templates and others were refused there).
- The one-time tool that converts old agent files to skops moved from
  `backend/` to `scripts/convert_agents_to_skops.py`, and is no longer
  in the server image.
- A copy from the model cache that does not load is first renamed,
  then deleted, before the download: another server process starting at
  that moment finds the whole folder or none, never half of it.
- The website's form builds its results (counters, verdict, meters,
  tags, explanation words, errors) as page elements instead of HTML
  text, as the extension does. Nothing changes on screen.
- The URL verdict cache keeps one database connection instead of
  opening one per call, and reads and writes the links of a scan
  together: a scan of 100 new links spends about 7 ms in the cache
  instead of 270 ms on the test machine. The verdicts of one scan are
  stored together or not at all.
- Faster reading of an email: the host of a link is worked out once per
  link, ASCII letters are counted without a Unicode lookup, the text of
  a second HTML part is only read when needed, and the text model runs
  in PyTorch's inference mode. No score changes.
- PDF: the links of a file are listed one per site first, like those of
  an email, so many links to one site cannot keep a link to another out
  of the Safe Browsing check.
- Releases: in the import check of the server image, a missing OpenCV
  (QR codes) is a warning; OCR and PDF rendering still stop the release.

### Deprecated
- `AGENTS_ALLOW_PICKLE`: loading the old pickle (joblib) agent files
  will be removed in the next major version. The setting still works;
  while it is on, the server logs a warning at every start. Convert the
  files with `scripts/convert_agents_to_skops.py`.

### Fixed
- Outlook: a received email whose sender's name starts with "[Draft]"
  was taken for a draft and never scanned.
- Outlook: a received email that starts with "[Draft]" (or the same
  word in six other languages) was taken for a draft and skipped, and
  the message before it in the conversation was scanned in its place.
  The label is now looked for around a message, never in it.
- PDF: the links of the pages after the first 20,000 characters of text
  were not read, and many addresses written in the text could push a
  button's real target out of the list of links checked. Links are now
  read on every page up to the page limit, and what can be clicked
  comes first.
- When a client has spent its hourly Safe Browsing budget, the banner
  and the popup no longer show "links checked, none flagged" for links
  that Safe Browsing did not see. The answer says how many were left
  out (`url_reputation.gsb_budget_skipped`). The same goes when the
  daily Safe Browsing quota is spent or Safe Browsing does not answer
  (`url_reputation.gsb_unanswered`).
- `USPS <...@usps.gov>` was reported as an impersonation of USPS. The
  Postal Service's own government domain is now known as its own.
- Outlook: a draft is recognised even when blank or hidden text comes
  before its "[Draft]" label, and a received message is no longer taken
  for a draft because the subject starts with "[Draft]" or because
  another message of the conversation is one.
- PDF: the links of a page whose text cannot be read are still read.
- The detection rules that are off by default: a brand name in the
  sender's domain is matched one letter away from six letters only,
  and never for names an ordinary word is that close to (`email`,
  `stream`, `finance`, `postal`...); names with hyphens
  (`credit-agricole-secure`) and French bait words are read; a relay's
  "name@gmail.com via Google Docs" no longer starts with a short
  brand; the country codes per brand were checked against real sites.
- A subject padded with thousands of spaces before "Fwd:" (Outlook
  sends it untrimmed) no longer hides that the email is a forward.
- The extension's background worker answered a message whose type was
  the name of a built-in such as `constructor`. Only its own message
  types are answered now. Such a message could only come from the
  extension itself.
- PDF: a link attached to a button or an image was missed when the PDF
  stores its objects compressed, as most recent PDFs do. Such links are
  now read, checked against threat intel and counted like the others.
- A Reply-To address in the sender's own organisation
  (`support@help.example.com` for mail from `example.com`) no longer
  raises the sender score as if replies went elsewhere. A Reply-To in
  another organisation still does.
- When the server behind phishlens.dev cannot be reached, the site's
  API answers a JSON `502` with the usual security headers instead of
  an HTML error page.
- A 7z or RAR archive whose listing declares small files and delivers
  larger ones: the total size of the inner files analysed is now counted
  on what was really read.

## [2.4.0] - 2026-12-09

### Added
- Start without Hugging Face: two optional settings, `MODEL_CACHE_DIR`
  and `AGENTS_CACHE_DIR`, name folders (a read-only network mount, a
  second volume) that already hold the text model and the agent files.
  When the local model folder has no copy of the configured revision,
  the server copies it from there at startup, file by file with every
  size checked, then loads it from the local disk as usual. If the cache
  is missing, incomplete, holds a symbolic link or an empty file, or the
  copy fails, a warning is logged and the model is downloaded from
  Hugging Face as before: the cache never stops a start. The same
  happens, once, when a copy taken from the cache does not load. Both
  settings are empty by default. `MODEL_DIR` itself must stay on a local
  disk, because the weights are read during inference (see
  docs/operations.md, "Start without Hugging Face").

### Fixed
- A local model folder that holds `config.json` and
  `tokenizer_config.json` but no weights (a download stopped half way)
  is no longer taken for a complete model: the download is resumed at
  the next start instead of failing at load.

## [2.3.0] - 2026-11-26

### Added
- New trust path `dmarc_verified`, reported in the `/analyse` answer
  (`trust_path` and `sender_auth.dmarc_verified`). It is for mail whose
  DMARC passes for the From: domain without an aligned DKIM signature,
  such as a bank's mailer that signs with its own DKIM domain while the
  bounce domain (SPF) is the bank's. Before, such mail fell to the
  default path, where a high text score alone forced phishing. The
  receiving server's DMARC pass is read from the topmost
  Authentication-Results only, with the proof rules of
  `crypto_verified` (no ARC copy alone, no second From:, no attached
  .eml); `dmarc=bestguesspass` or a DKIM failure with no passing
  signature does not count. The path has the rules of `crypto_verified`,
  link rule included. It never counts for the allowlist, a forward or a
  brand name over another domain cancels it, and a Safe Browsing hit
  still forces phishing. It comes before the Gmail inbox path, which has
  no link rule: a DMARC-passing sender that does not sign now gets
  `dmarc_verified`, with the link rule, instead of `gmail_inbox_soft`. A
  domain with no DMARC record and no DKIM signature still gets the Gmail
  inbox path when Gmail delivers it to the inbox (see the threat model,
  R14).
- The banner and the popup show a "DMARC verified" pill and their own
  reason line for this path, in the 8 interface languages, and the
  website demo shows a "DMARC verified" tag. The popup also gained the
  missing reason line for the Gmail inbox path.

### Changed
- Install instructions point to the Chrome Web Store (README, website in
  8 languages, release notes); the zip from the release stays as the
  manual option, and Firefox still loads it under `about:debugging`. The
  website's schema.org `downloadUrl` is the store listing, and its
  GitHub download button uses the secondary style.
- The line shown when the link rule flags a proven sender no longer says
  "(DKIM)", since it also applies to `dmarc_verified`.

### Fixed
- False alarms on signed notifications found by the monthly benchmark on
  personal mail (28 of 675 inbox emails, 4.1%). The click-tracking links
  of Brevo (`tsp1-brevo.net`, `sp1-brevo.net`), Intercom
  (`intercom-clicks.com`, `intercom-mail.com`) and Tencent Cloud SES
  (`suredeliverses.com`, `cloudses.com`) are counted as mailer tracking,
  like SendGrid's, so a DKIM-signed notice whose links all go through
  them no longer trips the link rule. A tracking link never hides
  another link that leads elsewhere, and lookalikes of these hosts still
  count as elsewhere. With `dmarc_verified` (above), replayed on the
  cached scores of the November run: inbox false alarms 28 to 14 of 675,
  personal phishing caught unchanged (16 of 17).

### Security
- These tracking platforms are self-service: anyone can send through
  them, so a signed attacker whose links all go through one of them
  escapes the link rule, as with SendGrid (threat model, R3). Safe
  Browsing still forces phishing on every path.
- A whole-host PhishTank entry on a shared click tracker would have
  flagged every sender using it. The six new tracking domains,
  `awstrack.me`, `sendibt2.com` and every other click-tracking domain
  now match PhishTank by exact URL only.

## [2.2.0] - 2026-11-25

### Added
- Caution state: a safe verdict next to a red meter (70% or more) or an
  orange or red sign (forward, shared file, failed authentication,
  flagged link, impersonation, warning flag on a file) is shown in
  orange, "Probably safe, but check", in the Gmail and Outlook banner,
  the attachment cards, the popup and the website demo. One shared rule
  (`displayVerdict` in `extension/lib/shared.js`); the verdict and the
  scores from the server do not change. The line under the title always
  gives the reason (forward, shared file, trusted or DKIM-proven sender
  next to a high score), with its chip or badge; files say "before you
  open it". SPF failing next to a DMARC pass (mailing lists) is not a
  sign.

### Changed
- Words that point to phishing are red everywhere: the popup showed
  them in orange while the banner, the website and the drawings used
  red. Every sentence about the colours now says red (8 languages), and
  the Gmail drawing's phishing words are red too.
- Popup: the language and report box comes after the explanation; tab
  switches have no entry animation; the 30-day chart writes one date in
  seven; history rows space their details and keep Right and Wrong on
  one line under the subject, without a scroll area of their own.
- Banner: chips are sorted worst first (bad, warn, good); the language
  and report line is one compact row with the report link on the right;
  the privacy notice before the first scan is a neutral notice with an
  info icon instead of an error.
- Website: the header stays on one line on phones (its button is hidden
  under 420 px, the hero has one); the mobile layout is left-aligned; the
  methodology note is folded under "How it was measured" in every
  language; figures and notes are at most 68 characters wide; phones get
  a drawing with the phishing banner alone.
- Website: the button at the end of the install steps says "Download
  from GitHub", since it opens the releases page; the header and hero
  buttons keep "Install PhishLens" and lead to the install steps.
- Website: the "Read this page in ..." bar has a close button (labelled
  in 8 languages); closing it or picking a language is remembered in
  localStorage, so the bar does not come back. The privacy policy says
  so (8 languages).
- Popup CSS is one layer: the `!important` overrides at the end of
  `popup.css` are merged into the rules they replaced (no `!important`,
  no gradient or shadow left). Same look, except the last rounded
  leftovers (trusted-sender tag, ratio and word bars, tabs frame,
  language menu, server URL field, words, small buttons) now use the
  4 px radius, the language menu has no glow when clicked, and
  the light theme's raised surfaces are off-white (#fbf9f4) instead of
  pure white.

### Fixed
- Popup: signal badges were dark red on the dark background when no
  theme had been saved; ghost buttons (Got it, Paste, Share stats) lost
  their border, padding and small size; the agent score was orange next
  to a red bar. Agent cards now use the meter levels (orange from 40%,
  red from 70%), as the banner does.
- Contrast: explanation words, the banner's filled button and warn
  chips reach 4.5:1 in both themes; keyboard focus rings on the banner's
  close, attachment and report controls; the popup tabs set
  `aria-selected`.
- Extension: the `embedded_ole_object` attachment flag had no label.
- Website: "e-mail" and tag line items no longer break across lines; the
  install command scrolls instead of breaking mid-word; the back-to-top
  button no longer covers footer links; the 404 footer sits at the
  bottom; the empty "Try it" result panel no longer reserves the height
  of the form.
- Popup: light-theme green and orange badges reach 4.5:1 on the card;
  the neutral SPF badge (SPF fail next to a DMARC pass) explains mailing
  lists instead of "possible spoofing" (8 languages).
- Attachment cards, for files and attached emails, sort their chips
  worst first, like the banner.
- Website: the "Read this page in ..." bar no longer appears on the 404
  page (it linked to a page that does not exist); the demo shows a
  "Sender on Spamhaus list" tag and, for a file PhishLens could not look
  inside, the same title and line as the popup (8 languages).
- Translations: Spanish uses usted and Dutch u everywhere (the privacy
  notice mixed in tú and je); Italian "safe" no longer clashes with the
  gender of email and file; French and Portuguese write "e-mail"
  throughout.
- The README and website drawings use the current orange and the
  popup's real light card colour.
- Links to README sections that no longer existed: the popup's "All
  credits and licenses" (now a Credits section), the website's
  quickstart link (8 languages) and the release notes' pointer to the
  tests. A test now checks every link to a README or doc heading.
- The README install steps now mention the Firefox zip (Firefox 140 or
  later) published with each release.
- Italian: two verbs used the wrong person ("installi", "aspettati"),
  and "Looks safe" and "Probably safe, but check" read "Sembra a posto"
  and "Probabilmente a posto, ma controlla" in the extension and on the
  website.

### Removed
- Unused code, styles, a string and the old self-hosted VM redeploy and
  backup scripts; no behaviour change.

## [2.1.0] - 2026-11-22

### Added
- Backend image: `.github/workflows/backend-image.yml` publishes
  `backend/Dockerfile.cloud` (code only) as
  `ghcr.io/anzouk/phishlens-backend` on each version tag or by hand.

### Changed
- Hosting: the API runs on Google Cloud Run behind a Pages Function
  (`functions/[[path]].js`) that forwards the API paths of
  phishlens.dev, so the extension and the website keep the same address.
  The website is served by Cloudflare Pages at addresses without `.html`
  (the old ones redirect), with its security headers in `site/_headers`.
  The documentation, the privacy policy and the terms describe the new
  hosting in every language (Cloudflare Pages, Google Cloud Run in
  Belgium, reports in Google Cloud Storage in the United States).
- Local and custom servers: localhost is an optional permission
  (`http://127.0.0.1/*` and `http://localhost/*`, without a port, which
  Firefox refuses), asked for only when a local or custom server is
  chosen, for that host alone, with one prompt when the address is saved
  or tested. A custom address is saved when it is complete, trimmed,
  without trailing slashes and with its scheme in lower case; http:// to
  a server outside the user's network needs a confirmation (Tailscale
  and private IPv6 addresses count as the user's network).
- User reports: each one is stored as its own file,
  `YYYY-MM/<reference>.json`, created once and never rewritten, so
  deleting one cannot affect another (the old monthly `.jsonl` files are
  still read). The folder is measured at most every 5 minutes, and a
  report deleted meanwhile no longer turns POST /feedback into a 503.
- Privacy: desktop notifications show the sender only, not the subject;
  the privacy notice says that results are kept for 24 hours; the
  automatic scan says when it waits for that notice; "Share my
  statistics" shows every row it sends. The privacy policy, in every
  language, gives the real lifetime of each local cache and describes
  the notice sent for each new report, the one-file-per-report storage
  and the scope of the custom server permission.
- Page text: Gmail and Outlook send up to 20,000 characters instead of
  4,000, and the server reads that much too. Links written further on
  are still checked (up to 200,000 characters), and a tag cut at the end
  is judged against the new limit.
- Self-hosting: `RATE_LIMIT_DEFAULT` is now enforced on every route
  without its own limit (60/minute when unset; `/health` is exempt), so
  a shared server may need a higher value.
- Documentation and website: SPF, DKIM and DMARC are named as Gmail
  checks, the false-alarm figure leads with the real inboxes (0 of 117,
  at most 3.2%) in the README, the website and docs/project-overview.md,
  docs/evaluation.md lists what is not measured yet, and
  docs/operations.md gives the role the service account really has on
  the reports bucket.

### Fixed
- Gmail attachments: each file gets its own result card (two names that
  differ only in spaces or punctuation, or written in a non-Latin
  script, shared one). Tiles that load in two waves, during a scan or
  just after it are all scanned, with the right count. A double click on
  "Scan attachments" opens one privacy notice and runs one scan, and a
  notice closed or replaced by another banner leaves the button usable.
- Automatic scan: a thread is scanned again when a new reply arrives,
  its old pill is taken down, and an email Gmail would not serve is
  retried later (three times at most). The row print reads only the
  senders, the subject and the snippet, so a sender named like the pill
  or the date Gmail rewrites each day no longer makes a thread look
  changed.
- Gmail's sender hints ("via", "signed-by", "mailed-by") are never read
  from the sender's name or the subject.
- Forwards: "Re: Fwd:", "AW: WG:" and other reply prefixes before a
  forward prefix count as a forward subject, and a forward marker the
  page text leaves out but the .eml holds still counts, with its
  original sender.
- HTML email comments are found as a browser finds them: the content of
  raw text elements (`<style>`, `<script>`, `<title>`, `<textarea>`,
  `<xmp>`, `<iframe>`, `<noembed>`, `<noframes>`, `<plaintext>`) and of
  attribute values is skipped, `--!>` ends a comment, the empty comments
  `<!-->` and `<!--->` hide nothing, and a dotted capital I before a
  sheet no longer shifts the scan. Long bogus comments (`<!x`, `<?x`,
  `</` not followed by a letter) are removed like long comments, their
  links kept as hidden ones, so they can no longer push the text out of
  the parsed part or hide the link or hidden block after them.
- The fallback content of `<iframe>`, `<noembed>` and `<noframes>`,
  which browsers and Gmail never show, is not read as email text, and a
  link that shows only such content counts as hidden.
- Links longer than 2,048 characters, in markup or written in the text,
  are cut, not dropped from the checks.
- Caches and history: "Clear history" also clears the cached
  explanations and the automatic scan's verdicts; popup changes to the
  history go through the service worker, so two windows no longer write
  over each other; expired link verdicts and results are deleted while
  the server runs (on writes, on stats calls and at most hourly from
  `/health`), not only at startup; the reputation cache takes one thread
  lock for every database call.
- Extension: a click on a notification brings back its Gmail tab even
  after the service worker was stopped; with almost no text, the wording
  score shows "not checked" and the popup no longer asks for an
  explanation; pasted text is saved in the history under its first line.
- API: the 411, 413 and 429 answers carry CORS headers, and
  `RATE_LIMIT_DEFAULT` (60/minute unless set) now applies to the routes
  without their own limit; `/health` is exempt for the keep-warm job.
- CI installs slowapi so the rate limit tests run, and every backend
  test starts with empty rate limit counters.

### Security
- With `PROXY_SECRET` set, the backend refuses with 403 any request
  without that secret in the `X-PhishLens-Proxy` header (added by the
  Pages Function), so calling the Cloud Run address directly with a
  forged `X-Forwarded-For` no longer dodges the rate limits. Off when
  unset.
- The Pages Function adds HSTS, `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY` and `Referrer-Policy` to the API answers, never
  forwards `Cookie` or `Authorization`, and answers 405 to methods other
  than GET, HEAD, POST and OPTIONS. `BACKEND_ORIGIN` can override the
  backend address.

## [2.0.12] - 2026-11-01

### Security
Fixes from several rounds of outside review; each bypass has a test in
`backend/tests/test_bypasses.py`.
- Sender checks: Authentication-Results is read clause by clause (no
  more `dkim=pass` hidden in a comment or a quoted address), and a
  second From:, a From: with several addresses or domains, or ARC
  results alone no longer prove anything. The From: is read as written,
  not as Python's parser rebuilds it, encoded names are decoded wherever
  they stand, and an address inside a quoted display name no longer
  counts as a second sender (an encoded name stays a name, whatever it
  says, and keeps the quotes it stands in). Notifications from sharing
  services (Google Docs, DocuSign, Dropbox...) that show their user's
  own address are no longer taken for impersonation, nor are SharePoint
  Online, Amazon Pay and Colissimo. Gmail's "signed-by" is only read
  outside the email body.
- Brand impersonation catches look-alike domains (`paypal.tk`,
  `chronopost.us`), look-alike letters and padded or malformed names.
- Hidden text and links (inline styles, `<style>` rules, near-invisible
  colours, tiny links) go after the visible ones, on the server and in
  the extension, which share their test cases; words a style sheet
  writes with `::before` are read too.
- Links are read like a browser reads them (`HTTPS:evil.tk`,
  backslashes, encoded hosts, `www.` in plain text), and hidden or
  written-out links can no longer push the real ones out of the check.
  Forms and shared files on large sites (Microsoft Forms, OneDrive,
  SharePoint, Google Docs) and redirects to `www.` addresses no longer
  count as links to a known site, nor do redirect pages. A huge inline
  image, comment or flood of decoy links before the real link no longer
  hides it, and links inside SVG drawings are read in the browser too.
  Long comments are left out of the text (their links are still
  checked), style sheets written inside "<!-- -->" apply, and "/./" in a
  path no longer hides a redirect.
- A huge `<style>` sheet can no longer stall the server.
- Zero-width spaces, soft hyphens and control characters inside a word
  no longer cut it in pieces for the text model, and can no longer hide
  a file's real extension. The text model reads the text both as shown
  and as written (padding runs kept, cut to one) and keeps the higher
  score: removing the padding alone made it miss padded phishing.
- Safe Browsing: a link it did not check is never cached as clean, a
  scan sends it at most 30 links, and its key stays out of the logs.
- Attachments: forms, frames and pages inside `data:` addresses are
  read in HTML files, with addresses built by scripts; names that
  Windows runs as programs ("invoice.exe ." or with a direction mark)
  are caught; a ZIP is read by what it holds, whatever its name, and an
  Office file stays an Office file whatever else its ZIP holds; Office
  parts are read whatever their name or case, Word fields as Word
  builds them, and templates, frames, "Run program" actions, Excel DDE
  and programs packed in embedded objects are flagged (OLE files read
  from their directory, in any case); .xlsb workbooks, drawings and
  document properties are read for links; an Office file holding other
  files lists them like an archive, though not the chart workbooks and
  SVG pictures Office adds itself; SVG, web archives and HTML smuggling
  are read; 7z files are unpacked in memory.
- Outlook: the sender's real address is used, and "internal" mail only
  gets the soft path.
- Personal mailboxes and platforms that relay their users' messages
  (Google, PayPal, DocuSign...) left the allowlist.
- Pickle model files are refused unless `AGENTS_ALLOW_PICKLE=1`.

### Added
- A Firefox build (Firefox 140+), attached to each release.
- A privacy notice in Gmail and Outlook before the first PhishLens Cloud
  scan.

### Changed
- Public benchmark measured again on the same 2,000 phishing emails:
  1,804 caught (90.2%, against 90.6%), still 1 of 414 legitimate emails
  flagged. The difference is mostly ads that phishing_pot files as
  phishing, now read whole instead of by their subject
  (docs/evaluation.md).
- Long display names no longer break a scan, and the automatic scan
  skips an email the server refuses instead of stopping.
- Server cleanup: one Spamhaus lookup, one sender-domain function,
  `feature_extraction.py` cut to what the models read (same outputs).
- Website: one headline figure, and who runs PhishLens and why.
- Shorter docs.

### Fixed
- Scans saved at the same moment no longer overwrite each other.
- The website's live counters no longer show an error code when the
  server is slow.

## [2.0.11] - 2026-10-28

### Added
- `HF_MODEL_REVISION` and `HF_AGENTS_REVISION` pin the exact commit of
  the models the server downloads; a warning is logged when they are
  not set, and `/health` reports the revision.
- The popup warns that a local server reads the text with the English
  model, and the connection test says so when it does.
- `scripts/export_benchmark.py` and `docs/benchmark/`: the public runs
  behind the website's figures, one line per email (id, label, verdict,
  scores), comparable with anyone's own run.
- Every `/analyse` answer says which sign forced the verdict
  (`forced_by`).
- The home page in each language describes PhishLens to search engines
  with a schema.org `SoftwareApplication` block (JSON-LD): a free,
  open-source security application for Chrome, its languages, licence,
  download page and source code.

### Changed
- The signs that force a verdict on each trust path are declared with
  the path (`TrustPath.forcing`) instead of in branches; verdicts are
  unchanged.
- The website and the README show the scan time of a typical email (190
  ms, 65 ms for a short one), the 6 languages checked on real phishing
  (of the 22 the text model reads), and the false alarms as 1 of 414.
- The changelog keeps one short entry per change; the measurements are
  in `docs/evaluation.md`.
- The website's results show the whole system as it runs, in the 8
  languages: 90.6% of 2,000 recent phishing emails nobody had looked at
  caught, and 1 of 414 legitimate emails flagged (0.2%), instead of the
  text model's offline score alone.
- Extension code reorganised, same behaviour: the popup is split into ES
  modules, one per view; every request to the server, from the popup as
  from the mail pages, goes through the service worker (`lib/api.js`),
  which also keeps the explanation cache; no HTML is built from strings
  any more: elements come from `h()` (`lib/dom.js`) and the translated
  texts with markup are rebuilt from an allowlist of tags; a test fails
  on `innerHTML`.
- A failed word-level explanation in Gmail and Outlook now says so,
  instead of "Computing the explanation…" forever.

### Fixed
- A large inline image (a `data:` URI) before an email's links pushed
  them past the part of the HTML the scan reads: a bank's welcome email
  with a 600 KB banner showed no link at all.
- In Gmail, an email too large to display shows its HTML source as text;
  that text was scored as the email's wording (99%, a false alarm on a
  DKIM-signed bank email).
- Transaction alerts sent through `email-messaging.com` click tracking
  were taken for links "elsewhere" and flagged by the link rule.
- A sender showing "E.Leclerc" or "Stanbic IBTC" from another domain is
  now flagged as impersonation (a fake Leclerc prize email was rated
  safe).

### Documentation
- The privacy policy and the terms, in the 8 languages, say who runs
  PhishLens (a personal, non-commercial project maintained by an
  individual), where PhishLens Cloud is hosted (Oracle Cloud
  Infrastructure, Frankfurt) and through whom the domain's DNS goes
  (Cloudflare), give a contact address, privacy@phishlens.dev, and
  explain how to ask what is kept and have it deleted.
- `docs/evaluation.md` and `docs/multilingual-model.md`: r7b, the bigger
  text model (mmBERT-base): 91.2% of the control phishing caught against
  r4's 90.4%, one more inbox false alarm and twice the scan time.
- `docs/evaluation.md` and `docs/multilingual-model.md`: r7h, a text
  model leaning more on the true labels, measured against the system
  with the link rule: 93.0% of the control phishing caught against r4's
  90.4%, the same false alarms, below the +3 points set before training.

## [2.0.10] - 2026-10-24

### Added
- `scripts/benchmark.py --domain-age` adds to each cached result the age
  of the sender's domain when the email was sent, looked up with RDAP
  from the machine running the benchmark (`scripts/domain_age.py`).
- `scripts/benchmark.py --link-profile` adds to each cached result where
  the email's links go compared with its sender's domain: to the
  sender's own domain, to large known sites, to public file hosts,
  through a mass-mailing platform's click tracking, or elsewhere.

### Changed
- Every `/analyse` answer reports where the links go compared with the
  sender's domain (`link_alignment`: counts only). **On the
  `crypto_verified` path, links that all lead away from the sender's
  domain** (click tracking and large known sites aside) **with a text
  score of 0.5 or more force the phishing verdict**: a DKIM signature
  proves the domain, not the sender's honesty.

### Fixed
- An email the parser rejects is scanned instead of refused.

### Documentation
- The link rule, measured on the running server: 90.6% of 2,000 fresh
  phishing emails caught (95% CI 89.2% to 91.8%).
- `docs/evaluation.md` and `docs/multilingual-model.md`: two changes
  measured and not shipped.

## [2.0.9] - 2026-10-23

### Added
- The popup says where emails go before the first scan.
- `scripts/benchmark.py --exclude`: leaves out the emails of earlier
  runs, so a change tuned on one sample is measured on a control sample
  nobody looked at (`docs/evaluation.md`).
- `scripts/benchmark.py --show-errors` prints, on the machine running it
  only, the sender domain and subject of each false alarm and missed
  phishing.

### Documentation
- The README and the project overview show the 2.0.9 figures: 85.5% of
  1,997 control phishing emails caught, 1 of 297 mailing-list emails and
  0 of 117 real inbox emails flagged.
- `docs/evaluation.md`: a control sample of 2,000 phishing emails nobody
  looked at (85.5% caught, 83.9% to 87.0%), 117 legitimate emails from
  real inboxes received after the model's training mail (1.7% flagged),
  and a change measured and rejected: letting a confident text score
  decide on the `crypto_verified` path would catch 7 points more
  phishing but doubles the false alarms on real inbox mail.

### Changed
- The `/analyse` handler is split into named steps (scores, sender
  trust, response blocks), and the email parser, the reputation cascade
  and the PDF, Office and archive parsers into smaller functions.

### Fixed
- Mail relayed through Microsoft 365 keeps its authenticated sender.
- Confidence intervals no longer print "-0.0%" as their lower bound.
- `/health` and `/` answer `HEAD` requests (200 instead of 405), so
  uptime monitors that probe with `HEAD`, such as UptimeRobot's free
  plan, no longer report the server as down.

## [2.0.8] - 2026-10-17

### Added
- `scripts/benchmark.py`: a public, reproducible benchmark of a
  PhishLens server on labelled `.eml` and `.mbox` files, with the
  confusion matrix per detected language and 95% confidence intervals.

### Fixed
- A link score alone no longer flags legitimate mailing-list mail.
- The text model reads the subject again.
- Legitimate emails scanned from a `.eml` file (popup, website, API) are
  no longer flagged because of their headers.

### Documentation
- The public benchmark runs, from 2.0.7 to 2.0.8, with their full
  figures and what each one showed (`docs/evaluation.md`).
- The figures of the multilingual model come with their counts and 95%
  confidence intervals (README, website, project overview, model notes):
  English 1/255 legitimate emails flagged and 1,805/1,952 phishing
  caught, French 1/63 and 202/231.
- `docs/evaluation.md`: what each figure measures, why every rate comes
  with its count and a confidence interval, the benchmark protocol and
  its public sources.

## [2.0.7] - 2026-10-16

### Added
- Brand impersonation: an email whose sender name is a known brand
  (Chronopost, La Poste, PayPal, DHL, Spotify, banks, administrations in
  France, Nigeria and elsewhere) while the address belongs to another
  domain loses every softer trust path, and its sender score is at least
  0.9, which makes it phishing.
- The release workflow can also be started by hand from the Actions tab:
  it tags `main` with the code's version and publishes the release.
- Links to public cloud hosts (Google Cloud Storage, Firebase, Azure
  Blob, R2, Pages, IPFS gateways...) raise the link score.

### Changed
- Links that only go to large known sites (Amazon, Coinbase, La
  Poste...) are no longer scored by the trained link model, which read
  their long tracking links as phishing (a real Amazon order link was at
  97%).
- Without any sender information (pasted text), the sender score shows
  "not checked" instead of a default value.
- The explanation no longer shows words such as "the", "votre" or "est".
- The website shows "Phishing risk: X%" instead of "Overall score".
- The allowlist of authenticated senders covers large European and
  international senders as well as Nigerian ones.

### Fixed
- Readable buttons on any Gmail or Outlook theme: in automatic mode the
  banner and button colours followed the system, so a light Gmail on a
  dark system showed a white label on a light orange hover.
- The social preview image (shown when the website link is shared) still
  gave the former address.

## [2.0.6] - 2026-10-16

### Added
- After a report is sent, its reference comes with a **Copy** button
  (extension and website), to keep it for a deletion request.

## [2.0.5] - 2026-10-16

### Changed
- New address: phishlens.dev.
- Privacy policy and terms: the new address (dated October 16, 2026).

### Documentation
- README rewritten shorter: what PhishLens checks, a **Privacy** section
  (what is sent where, what is kept), and the figures with how far they
  can be trusted, before installation.
- Website: the results show the share of phishing caught on real mail
  instead of an offline F1 score, with how it was measured.
- The project overview explains which numbers to trust and why; the
  credits say who trained the original models.

## [2.0.4] - 2026-10-15

### Added
- Release workflow: pushing a version tag publishes the GitHub release
  with `PhishLens-extension-<version>.zip` and the version's changelog
  section, after checking that the tag matches the code.

### Changed
- Installation (website, README, user guide) uses the extension zip of
  each release; the Chrome Web Store description mentions Outlook.
- The README lists every backend module and script, and the roadmap puts
  the Chrome Web Store after Outlook, Yahoo Mail and the research work.
- CI lints the website scripts as well as the extension.

### Documentation
- Latency measured again with the multilingual text model, result cache
  off: `/analyse` median 65 ms for text, 57 ms for a full `.eml`, p95
  120 ms, no failure over 472 requests (README, website, operations
  guide).

## [2.0.3] - 2026-10-15

### Added
- `FEEDBACK_NOTIFY_CLICK`: the address a report notification opens when
  tapped, with the report's reference after `#`.
- `scripts/translation_review.py`: exports a translation to a workbook a
  native speaker can correct, and copies the corrections back.

### Fixed
- PhishTank: without an application key the feed allows only a few
  downloads a day, and the backend downloaded it at every start and
  every hour, so it was refused.
- The README badge and the website's "Model" link point to the
  multilingual model's documentation.
- A report needs at least three words; the report panel now says so
  instead of leaving **Send** greyed out without a reason.
- Writing a report and deleting one (`scripts/delete_report.py`) share a
  lock on the report folder, so a report sent during a deletion is not
  lost.

## [2.0.2] - 2026-10-15

### Added
- `FEEDBACK_NOTIFY_URL`: a one-line message for each new report (kind,
  verdict, languages, origin and reference, never the text), for example
  to an ntfy topic followed on a phone.

### Fixed
- The website's scripts and stylesheet carry a hash of their content, so
  a browser loads the new version right after a deployment instead of a
  cached one (the language line and the report link did not show up).
- A test replaced only the first `*` of a URL pattern (CodeQL).
- Redaction: a word was treated alone only when separated by spaces, so
  a line break could join two lines into one "username" and mask a real
  word.

## [2.0.1] - 2026-10-15

### Added
- The website's "try it" result shows the detected language, with
  Correct / Not this language, and **Wrong verdict? Report it**, with
  the same redaction as the extension (`site/redact.js` is a copy of
  `extension/lib/redact.js`, written by `scripts/build_site.py`).
- Every popup result can be reported, files and attachments included:
  the person pastes the part of the email to send, and the text is
  redacted as it is pasted.

### Fixed
- Insights: the report panel of a scan marked Wrong closed as soon as it
  opened, and the report button only appeared for Gmail and Outlook
  scans whose text was kept.
- The documentation, the website and the user guide no longer say the
  text model reads only English.

## [2.0.0] - 2026-10-15

### Added
- Multilingual text model support: the backend reads how a text model
  expects its input and how to read its scores from
  `phishlens_text_agent.json` next to the model (text normalisation,
  temperature calibration, its own override threshold), so the
  multilingual model can replace the English DistilBERT by changing
  `HF_MODEL_REPO`.
- Multilingual OCR: Tesseract's script detection picks the language
  packs per image (Latin languages, Cyrillic, Arabic, Chinese, Japanese,
  Korean, Hindi); the Docker images install them.
- Gmail's "mailed-by" / "signed-by" rows are recognised in Spanish,
  Portuguese, German, Italian and Dutch too (fallback when the full
  headers are not available).
- Interface in 8 languages: English, French, Portuguese, Spanish,
  German, Italian, Dutch and Hausa, for the popup, the Gmail and Outlook
  banners, attachment results and notifications.
- About and credits in Settings: link to the source code and the
  threat-intelligence sources, models, libraries and datasets PhishLens
  builds on; the same list is in the README.
- `/health` names the running text model, and "Test connection" shows
  the server version and that name.
- Detected language
- Report a wrong verdict
- Website: the header comes back as soon as you scroll up, and a "Back
  to top" button appears on long pages.
- Website in 8 languages: the same languages as the extension, each at
  its own address (`/fr/`, `/pt/`, ...), with a language menu,
  `hreflang` links for search engines and, on an English page, a link to
  the visitor's own language.

### Security
- Allowlist only for authenticated senders: a domain in
  `TRUSTED_DOMAINS` gave the softest trust path on the From: text alone,
  so a forged `alerts@gtbank.com` was treated as the bank.
- No internal details in error responses: server errors return a short
  reference; the details stay in the logs.
- Request size limits: oversized fields are refused (422) and bodies
  above 45 MB are refused before parsing (413).
- Office XML from attachments is parsed with defusedxml; the URL
  reputation cache moves from `/tmp` to `~/.cache/phishlens`.

### Fixed
- Model inference no longer blocks the server: the text model, the
  agents and attachment extraction (PDF, OCR, archives) run in a worker
  thread, so one slow scan no longer stalls every other request.
- Chrome Web Store: the manifest description is under the 132 character
  limit.


### Changed
- PhishLens Cloud reads emails in 22 languages: its text model is now a
  multilingual mmBERT-small, distilled from a larger multilingual
  detector and calibrated.
- README and website illustrations redrawn in light and dark with the
  detected language and the report link.
- License: GNU AGPL-3.0
- The popup footer and the website no longer present PhishLens as a
  student project; the README explains where it started.
- Backend split by responsibility: the 1,688-line `extension_backend.py`
  now only holds the HTTP layer.
- Extension: one shared library (`lib/shared.js`) for the server URL,
  HTML escaping and error messages, which were copied in three files
  (the popup fell back to the local server where the rest used PhishLens
  Cloud).
- `/health` and `/` report the version; `/health` says when the text
  model is not loaded.
- PhishTank works again, without flagging shared hosts: the feed was
  requested over plain HTTP and never loaded; over HTTPS it does.
- Version history moved out of code comments into this changelog.

### Development
- Ruff lint (pycodestyle, pyflakes, bugbear, pyupgrade, simplify, isort,
  complexity) and format on `backend/` and `scripts/`, pinned in CI.

### Documentation
- `docs/languages.md`: how the interface, the website, the OCR and the
  text model handle languages, how translations are checked and how to
  add one.
- `docs/architecture.md`: every extension and backend module after the
  split, and the text-model settings file.
- README, project overview and contributing guide point to the user
  guide (wiki) and describe the translation workflow.

## [1.15.5] - 2026-10-13

Security fix from an external code review, and clearer reporting of which
checks ran.

### Security
- Sender alignment under shared public suffixes: the alignment built
  from Gmail's "signed-by" compared only the last two labels of each
  domain, so a message from `billing@paypal.co.uk` signed by
  `attacker.co.uk` was treated as DMARC-aligned and could get the softer
  trust path.

### Added
- Which checks ran: `/analyse` returns `agents.<name>.source` (`model`,
  `rules` or `none`), so a missing or bypassed trained model is visible
  in every result, and `auth_source` (`headers` when the real
  Authentication-Results header was read, `gmail_ui` when the result
  comes from the "signed-by" / "mailed-by" that Gmail shows, `none`).

### Fixed
- Website upload box: a long file name no longer spills out of the box;
  it wraps on two lines at most (full name on hover) and the size shows
  on its own line.

## [1.15.4] - 2026-10-05

Archives now say which file inside is the problem.

### Added
- Files named inside archives: `/analyse_attachment` returns
  `attachment.suspicious_files` for ZIP, RAR and 7z attachments, one row
  per member with the reasons in plain words: fake extension, program,
  script, shortcut, disk image, archive inside the archive, macros,
  remote template, login form, flagged link, or phishing wording (the
  text model scores each inner file on its own).

### Changed
- Popup drop zone lists every supported attachment type (ZIP, RAR, 7z
  and .ics included), also after a file is removed.

## [1.15.3] - 2026-10-05

RAR and 7z attachments are opened, like ZIP.

### Added
- RAR and 7z archives

### Changed
- ZIP, RAR and 7z share one listing and inner-file routine.
- Website and README list RAR and 7z among the supported attachments;
  the RAR / 7z item is removed from the roadmap.

## [1.15.2] - 2026-10-05

Small operations release: a result cache, an uptime alert, weekly
encrypted backups, and a warning before emails would leave in clear text.

### Added
- Result cache
- Weekly backups
- Uptime alert

### Changed
- Custom backend URL: the settings warn when an `http://` address points
  outside this computer or the home network, since emails would then
  cross the internet unencrypted.
- Privacy policy: lists the 24-hour result cache and the 30-day
  web-server logs.
- README: notes that the paper describes PhishLens as it was when
  written, with later changes in the CHANGELOG.

## [1.15.1] - 2026-10-02

Look and feel release: the website, the popup and the README pictures
now share one style, in light and dark.

### Changed
- Popup controls in the accent colour: checkboxes, radios and the
  keyboard focus ring use the PhishLens orange instead of the browser
  blue.
- Illustrations in light and dark
- Website rebuilt

### Added
- Popup restyled like the website
- Terms of use
- Privacy policy: a "This website" section (no cookies, visit counts
  from server logs kept 30 days).

### Security
- CodeQL alerts #12 and #13: the Outlook sender name no longer goes
  through a one-pass tag strip (incomplete sanitization), and the
  organisation domain is validated label by label instead of with a
  nested-quantifier regex.

## [1.15.0] - 2026-10-02

Real-mail release: Gmail full headers, automatic scanning, Outlook on
the web, live evaluation, and scoring fixes found by testing on a real
inbox (header and URL models on 2026 mail).

### Added
- Full headers in Gmail: with "Read full headers" on (default), a scan
  fetches the message behind Gmail's "Show original" (all headers and
  text parts, no attachment files) and sends it as a full email, so the
  metadata agent and the SPF/DKIM/DMARC checks see the real Received
  chain, Authentication-Results, Reply-To and so on.
- Automatic scanning (opt-in): with "Scan new emails automatically" on,
  unread emails in the inbox list are fetched through "Show original"
  and scanned one at a time (10 per pass, cached by thread), without
  opening them.
- Live evaluation: each scan in Insights can be marked "Right" or
  "Wrong".
- Outlook on the web
- Privacy policy
- Backend: `.eml` scans also collect the real link targets of the HTML
  part, and accept `client_context.link_urls`.

### Changed
- Outlook internal senders: Outlook hides the address of senders from
  the user's own organisation.
- PhishLens Cloud
- Removed the unused `http://130.61.146.213/*` host permission.

### Fixed
- Insights chart: daily buckets used the UTC date, so east of Greenwich
  today's scans fell outside the 30-day chart.
- HTML-only emails: `.eml` bodies (and the full-headers Gmail scans)
  were turned into text with a tag strip that kept `<style>` contents,
  so the text model read CSS ("25px", "roboto").
- URL agent and the single-agent override: on the default path the URL
  agent alone forces "phishing" only with a concrete sign (a
  threat-intelligence hit, or a rule: raw IP, plain http, `@`,
  suspicious TLD).
- Disconnected content scripts
- Open tabs after an update: Chrome does not inject content scripts into
  tabs that are already open, so the background worker now does it on
  install and update (new `scripting` permission, Outlook hosts added to
  `host_permissions`).
- Trained URL model and hidden links: on real 2026 links the URL Random
  Forest scores almost any URL with a path at ~0.95
  (`github.com/user/repo` 0.95, `wikipedia.org/wiki/...` 0.97).
- Text the text model reads: a scan with the full original sends the
  page text too, and the backend uses it for the text agent (a GitHub CI
  email scored 0.51 on the page text and 0.998 on its plain-text part,
  which spells every URL out).
- Extension updates without refreshing Gmail: after an update, the old
  copy of the content script stays in open tabs, cut off from the
  extension ("please refresh this tab").
- Insights chart: bars were sized in percent inside an auto-height
  column and collapsed to 2px; they are sized in pixels now.
- Full headers and the trained header model: on real 2026 Gmail headers
  (ARC, X-Gm-*, long Received chains) the trained metadata Random Forest
  scored legitimate mail at ~1.0 (it was trained on older corpora).
- Sent messages: a message without delivery headers (one you sent) is
  scanned from the page instead of "Show original".
- Attachment-only emails
- Outlook: the banner sits under the subject bar instead of inside the
  message; drafts in a conversation are ignored; the button frees up
  before the word-level explanation arrives.
- Banner meters
- Automatic scan: safe emails get a green "Safe" pill too.
- Automatic scan feedback: a status toast in Gmail shows the scan in
  progress and its result.

## [1.14.1] - 2026-10-01

Security fix for the v1.14 parsers, and a one-command redeploy.

### Added
- `scripts/redeploy.sh`: one-command redeploy on the VM (pull, build,
  restart, health check and smoke `/analyse`, landing page copy), with
  automatic rollback to the previous image when the new one is not
  healthy, and `--rollback` to undo by hand.

### Security
- CodeQL alerts #9 to #11 (polynomial regular expressions): the
  forwarded-sender lookup and the HTML stripping of calendar invites
  used regexes that could backtrack badly on crafted input.

## [1.14.0] - 2026-09-30

Real-inbox release: conversations, forwarded and image-only emails,
hidden and shared links, and attachments PhishLens could not read before.

### Added
- Conversations: in a Gmail thread, the scan reads the last expanded
  message only (body, sender, links, mailed-by / signed-by), so text and
  sender can no longer come from two different emails.
- Forwarded emails: a forward marker ("Forwarded message", "Begin
  forwarded message:", "Message transféré", ...) or a Fwd:/TR: subject
  switches off the sender-trust discounts, since the forwarder is not
  the author.
- Image-only emails: with fewer than 3 words the text agent is left out
  of the fusion (`text_agent_used: false`) and the verdict rests on the
  links and the sender.
- Shared-file links: links to Google Drive / Docs / Forms, OneDrive,
  SharePoint, Dropbox, WeTransfer and similar services are listed in
  `shared_links` and shown as a warning (no score change).
- Attachments: ZIP archives (entries listed, password protection,
  executables, scripts, shortcuts, disk images and double extensions
  flagged, supported files inside analysed one level deep, zip-bomb
  guard), RAR / 7z (recognised, reported as not inspectable), calendar
  invites (`.ics`: text, links, organizer), attached emails (`.eml`,
  full email pipeline), password-protected PDFs, and executables / disk
  images attached directly.

### Fixed
- Trained URL agent and hidden links: the Random Forest extracts its
  features from text, so link targets and QR-code URLs that were not in
  the visible text are now appended to it before scoring.
- Hidden links in Gmail: the Gmail scan sent only the visible text, so a
  link written as "Click here" was never checked.
- Attachment-only emails: scanning an email with no body text no longer
  ends in "could not read the email body".
- History: attachment scans run from Gmail are now saved in the scan
  history (source "Gmail attachment"), and attachments dropped in the
  popup are labelled "attachment" instead of ".eml file".

## [1.13.0] - 2026-09-30

Interface release: new landing page, Gmail UI and popup polish.

### Changed
- Landing page rewritten
- Gmail UI redesigned
- Popup
- README illustrations
- A safe verdict with a high agent score now explains why (trusted
  sender, DKIM or Gmail delivery lowered the weight), instead of showing
  red meters under "looks safe" without context.
- Single characters and bare numbers are no longer shown among the LIME
  words.
- Roadmap: Chrome Web Store release, Outlook Web, automatic scanning,
  live evaluation.

### Fixed
- LIME words showed a weight of "0.00" (the real weights are below
  0.01).
- Attachment chips were unreadable in Gmail's light theme (dark-theme
  colours were always applied).
- The scan history stored the text-agent score as the overall score; it
  now stores the fused score.

### Security
- Threat model: R4 (pickled models) and T1 marked closed, the production
  backend runs with `AGENTS_ALLOW_PICKLE=0`.

## [1.12.0] - 2026-09-30

Attachment analysis, phase 2, and the end of pickle.

### Added
- Scanned PDFs and images.
- QR codes ("quishing").
- Word, Excel and PowerPoint
- Random Forest agents in the skops format
- Extension, popup and landing page accept all the new attachment types.
- Tests: OCR / QR / scanned PDFs, Office parsing (macros, template
  injection, DDE, zip bombs, XXE, legacy and encrypted files), skops
  round trip and allowlist, extension libraries with `node:test`, popup
  UI with Playwright (new CI job, not required yet).

### Changed
- Docker images and CI on **Python 3.12** (unblocks numpy 2.5); the
  images install `tesseract-ocr` and copy every backend module.
- The CI job "Requirements resolve (Python 3.11)" is now "Requirements
  resolve (Docker Python)".
- ESLint: every rule now fails the build (`--max-warnings 0`); the
  remaining warnings were fixed (dead Gmail helpers from v1.6.2 removed,
  unused popup variables removed).
- GitHub Actions bumped to `checkout@v7` and `setup-python@v7` (the v4 /
  v5 ones ran on the deprecated Node 20).

### Fixed
- CSV formula injection in the history export.
- The popup file picker went back to accepting only `.eml` after the
  first file was chosen.
- `.dockerignore` had an inline comment that disabled its pattern.

## [1.11.0] - 2026-09-29

### Security
- A Google Safe Browsing hit now forces the phishing verdict on the
  `trusted_sender` path too.

### Added
- CI job for the Chrome extension: `node --check` on every script, then
  ESLint (`eslint.config.mjs`).
- Branch protection on `main`: the three CI jobs must pass before a pull
  request can merge.
- "Scoring reference" section in `docs/architecture.md` (weights, trust
  paths, allowlist precedence, why the discounts exist).

### Changed
- README rewritten: 435 to about 190 lines, results (accuracy, F1,
  latency) up front, a small diagram instead of the ASCII art, scoring
  details moved to the architecture doc, release history left to this
  changelog.
- Dependabot also ignores major versions of pandas and numpy (their
  objects live inside the pickled Random Forest agents).

### Fixed
- `.gitignore` had two patterns followed by inline comments, which git
  does not support: `.phishlens.env` and `extension/dist/` were not
  actually ignored.
- Manual install instructions (README, CONTRIBUTING) now install the CPU
  build of torch, which `requirements.txt` deliberately leaves out.

## [1.10.2] - 2026-09-29

### Added
- CI job that resolves `backend/requirements.txt` on Python 3.11 (the
  Docker base) with `pip install --dry-run`, so dependency bumps that
  cannot install in the image fail in CI instead of at deploy time.
- DistilBERT checkpoint and Random Forest joblibs persisted on host
  volumes (see `docs/operations.md`), so re-creating the container no
  longer re-downloads them.

### Changed
- Dependabot ignores major versions of transformers, huggingface-hub and
  scikit-learn; those are upgraded by hand after a real model test.
- Dependabot keeps patch updates of the `python` Docker base image but
  ignores minor and major ones (3.11 to 3.14 changes which wheels exist
  for torch, lime and scikit-image).

- Dependency minimums raised (Dependabot, all within the current major
  except prometheus-fastapi-instrumentator 7 to 8, which the `/metrics`
  test already runs against): transformers 4.57.6, scikit-learn 1.9.1,
  beautifulsoup4 4.15.0, pdfplumber 0.11.10, slowapi 0.1.10.
- README latency figure updated from the old "3 to 5 s" (Render era) to
  the measured value.

### Fixed
- Mermaid sequence diagram in `docs/architecture.md` did not render on
  GitHub.

### Measured
- First load test on the Oracle A1 VM: 454 requests, 0 failures,
  `/analyse` text median 77 ms and p95 280 ms, all endpoints p99 under
  0.5 s at about 4 requests per second.

## [1.10.1] - 2026-09-29

### Fixed
- Link-free emails could be flagged as phishing on the default path.

## [1.10.0] - 2026-09-29

Engineering-process release: tests, observability and documentation.
No change to detection behaviour or to the extension's features.

### Added
- Prometheus metrics on `GET /metrics`: request count, latency and
  in-flight requests per endpoint, plus `phishlens_verdicts_total` by
  endpoint, verdict and trust path.
- `trust_path` field in the `/analyse` response (`trusted_sender`,
  `crypto_verified`, `gmail_inbox_soft` or `default`).
- Tests for `feature_extraction`, `reputation` and the FastAPI endpoints
  (`/health`, `/analyse`, `/analyse_attachment`, `/metrics`), covering
  all four trust paths and the attachment trust inheritance.
- Coverage report in CI (`pytest-cov`).
- Locust load test (`scripts/locustfile.py`).
- Documentation: `docs/project-overview.md` (hub for both repositories,
  models and report), `docs/architecture.md` (diagrams and design
  decisions), `docs/threat-model.md` (STRIDE), `docs/operations.md`
  (deploy, logging, metrics, load testing), `CONTRIBUTING.md`, this
  changelog, and a pull request template.

### Fixed
- About 20 log calls printed the literal text `{e}` instead of the error
  (missing `f` prefix).
- The remaining `print()` calls in the runtime were moved to the logger,
  and the `phishlens.*` loggers now get a handler, so INFO lines (model
  loaded, agents loaded, PhishTank feed size) actually reach `docker
  logs`.

## [1.9.0] - 2026-09-21

### Added
- Per-IP rate limiting with `slowapi` on `/analyse`, `/explain` and
  `/analyse_attachment`, tunable per endpoint.
- First pytest suite (`auth_headers`, `attachment_analysis`) and a
  GitHub Actions CI job (compile, ruff, pytest).
- CodeQL code scanning, Dependabot version updates, `SECURITY.md`
  (reports through GitHub Security Advisories).

### Changed
- `space/` merged into `backend/`, with `Dockerfile.local` and
  `Dockerfile.cloud`.
- Runtime `print()` warnings moved to `logging`.

### Fixed
- Three CodeQL `py/polynomial-redos` findings (domain IP check, PDF URI
  scan, From: display-name parsing).
- CI workflow now declares least-privilege `permissions`.

## 1.8.1 - 2026-09-21 (untagged, released as part of 1.9.0)

### Fixed
- Popup "Test connection" now calls `/health` (the root path serves the
  landing page since 1.7.0).
- Global-scope name collision between `history.js` and `lime_cache.js`.
- Gmail attachment UI: one "Scan N attachments" button and a compact
  card grid; attachments inherit the parent email's trust.

## [1.8.0] - 2026-09-20

### Added
- `POST /analyse_attachment` for PDF (pdfplumber) and HTML
  (BeautifulSoup) attachments, 10 MB cap, magic-byte sniffing, risky
  feature flags with a bounded score bonus.
- Attachment scanning from Gmail, the popup and the landing page.

## [1.7.0] - 2026-09-20

### Added
- HTTPS on `anzouk.duckdns.org` through Caddy and Let's Encrypt.
- Landing page with live status, backend stats and a try-it widget.

## [1.6.2] - 2026-09-11

### Added
- Gmail Inbox delivery used as a soft trust signal when the
  authentication details cannot be scraped.

### Fixed
- Removed the intrusive auto-toggle of Gmail's details panel.

## [1.6.1] - 2026-09-11

### Added
- Client-side LIME cache keyed by SHA-256.

### Fixed
- Gmail-injected scans and `.eml` scans of the same message now agree
  (Gmail's `mailed-by` / `signed-by` forwarded as a synthesized
  `Authentication-Results`).
- Fewer false positives on DKIM-verified senders.

## [1.6.0] - 2026-09-11

### Added
- RFC 7489 sender authentication (SPF, DKIM, DMARC, organisational
  alignment) and Spamhaus DBL.
- URL reputation cascade: SQLite cache, Google Safe Browsing, PhishTank,
  URLhaus, Spamhaus DBL.
- `sender_auth` and `url_reputation` in the `/analyse` response, `GET
  /reputation/stats`, and matching UI chips.

## [1.5.0] - 2026-09-11

### Added
- Trained URL and metadata Random Forest agents loaded from Hugging
  Face.
- Scan history and analytics dashboard in the popup, CSV and JSON
  export.

## [1.4.0] - 2026-09-11

### Changed
- Cloud backend moved to an Oracle Cloud Always Free VM.
- FP32 inference by default, LIME budget reduced to 100 samples.

### Added
- `/health` endpoint used for warm-up pings.

## Earlier versions (untagged)

2026-06-14 to 2026-09-11: initial release of the extension and backend,
backend URL selector, Hugging Face Hub model fallback, and hosting on
Hugging Face Spaces then Render before the Oracle Cloud move.

[Unreleased]: https://github.com/AnzouK/PhishLens/compare/v2.4.0...HEAD
[2.4.0]: https://github.com/AnzouK/PhishLens/compare/v2.3.0...v2.4.0
[2.3.0]: https://github.com/AnzouK/PhishLens/compare/v2.2.0...v2.3.0
[2.2.0]: https://github.com/AnzouK/PhishLens/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/AnzouK/PhishLens/compare/v2.0.12...v2.1.0
[2.0.12]: https://github.com/AnzouK/PhishLens/compare/v2.0.11...v2.0.12
[2.0.11]: https://github.com/AnzouK/PhishLens/compare/v2.0.10...v2.0.11
[2.0.10]: https://github.com/AnzouK/PhishLens/compare/v2.0.9...v2.0.10
[2.0.9]: https://github.com/AnzouK/PhishLens/compare/v2.0.8...v2.0.9
[2.0.8]: https://github.com/AnzouK/PhishLens/compare/v2.0.7...v2.0.8
[2.0.7]: https://github.com/AnzouK/PhishLens/compare/v2.0.6...v2.0.7
[2.0.6]: https://github.com/AnzouK/PhishLens/compare/v2.0.5...v2.0.6
[2.0.5]: https://github.com/AnzouK/PhishLens/compare/v2.0.4...v2.0.5
[2.0.4]: https://github.com/AnzouK/PhishLens/compare/v2.0.3...v2.0.4
[2.0.3]: https://github.com/AnzouK/PhishLens/compare/v2.0.2...v2.0.3
[2.0.2]: https://github.com/AnzouK/PhishLens/compare/v2.0.1...v2.0.2
[2.0.1]: https://github.com/AnzouK/PhishLens/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/AnzouK/PhishLens/compare/v1.15.5...v2.0.0
[1.15.5]: https://github.com/AnzouK/PhishLens/compare/v1.15.4...v1.15.5
[1.15.4]: https://github.com/AnzouK/PhishLens/compare/v1.15.3...v1.15.4
[1.15.3]: https://github.com/AnzouK/PhishLens/compare/v1.15.2...v1.15.3
[1.15.2]: https://github.com/AnzouK/PhishLens/compare/v1.15.1...v1.15.2
[1.15.1]: https://github.com/AnzouK/PhishLens/compare/v1.15.0...v1.15.1
[1.15.0]: https://github.com/AnzouK/PhishLens/compare/v1.14.1...v1.15.0
[1.14.1]: https://github.com/AnzouK/PhishLens/compare/v1.14.0...v1.14.1
[1.14.0]: https://github.com/AnzouK/PhishLens/compare/v1.13.0...v1.14.0
[1.13.0]: https://github.com/AnzouK/PhishLens/compare/v1.12.0...v1.13.0
[1.12.0]: https://github.com/AnzouK/PhishLens/compare/v1.11.0...v1.12.0
[1.11.0]: https://github.com/AnzouK/PhishLens/compare/v1.10.2...v1.11.0
[1.10.2]: https://github.com/AnzouK/PhishLens/compare/v1.10.1...v1.10.2
[1.10.1]: https://github.com/AnzouK/PhishLens/compare/v1.10.0...v1.10.1
[1.10.0]: https://github.com/AnzouK/PhishLens/compare/v1.9.0...v1.10.0
[1.9.0]: https://github.com/AnzouK/PhishLens/compare/v1.8.0...v1.9.0
[1.8.0]: https://github.com/AnzouK/PhishLens/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/AnzouK/PhishLens/compare/v1.6.2...v1.7.0
[1.6.2]: https://github.com/AnzouK/PhishLens/compare/v1.6.1...v1.6.2
[1.6.1]: https://github.com/AnzouK/PhishLens/compare/v1.6.0...v1.6.1
[1.6.0]: https://github.com/AnzouK/PhishLens/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/AnzouK/PhishLens/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/AnzouK/PhishLens/releases/tag/v1.4.0
