// Values the popup, the content scripts and the service worker must agree on.
(function () {
"use strict";

// Files sent to /analyse_attachment. An .eml goes to /analyse instead.
const ATTACHMENT_EXTS = Object.freeze([
    "pdf", "html", "htm", "xhtml", "shtml", "svg", "svgz", "mht", "mhtml",
    "png", "jpg", "jpeg", "gif", "webp", "bmp", "tif", "tiff",
    "docx", "docm", "doc", "dotx", "dotm", "xlsx", "xlsm", "xlsb", "xls", "xltx", "xltm",
    "pptx", "pptm", "ppt", "potx", "potm", "ppsx", "ppsm",
    "zip", "rar", "7z", "ics", "txt",
]);

// What counts as a document before a second extension ("invoice.pdf.exe").
// Same list as DOCUMENT_EXTS in backend/archive_analysis.py; a test on
// the server side compares the two.
const DOCUMENT_EXTS = Object.freeze((
    "csv doc docm docx dotm dotx eml gif htm html ics jpeg jpg mht mhtml pdf png potm potx ppsm ppsx " +
    "ppt pptm pptx rtf shtml svg txt xhtml xls xlsb xlsm xlsx xltm xltx"
).split(" "));

// Files that run or mount when opened (programs, scripts, shortcuts, disk
// images). There is nothing to read, so the server flags them by type.
// Same list as backend/archive_analysis.py (EXECUTABLE, SCRIPT, SHORTCUT,
// DISK_IMAGE).
const DANGEROUS_EXTS = Object.freeze((
    "apk app appinstaller application appx appxbundle bat chm cmd com command cpl desktop diagcab " +
    "dll dmg drv exe gadget hta img inetloc inf iso jar jnlp js jse library-ms lnk msc msh mshxml " +
    "msi msix msixbundle msp msu ocx pif pkg ppam ps1 psc1 psm1 reg scf scr sct search-ms " +
    "settingcontent-ms sys udf udl url vb vbe vbs vhd vhdx webloc website ws wsb wsc wsf wsh xbap " +
    "xlam xll"
).split(" "));

// What the text of a link ends with when it is the name of a file and
// not an address: "report.pdf", "app.py", "README.md". Read only for a
// text without "http(s)://" or "www." in front. Same set as
// FILE_NAME_EXTS in backend/candidate_rules.py, which says why .com,
// .app, .io, .ai, .pl and .so are not in it; a test on the server side
// compares the two.
const FILE_NAME_EXTS = Object.freeze((
    "aac ace apk appinstaller application appx appxbundle arj avi bak bat bin bmp cc cfg chm cmd command " +
    "conf cpl cpp cs css csv dat desktop diagcab dll dmg doc docm docx dotm dotx drv eml epub exe flac " +
    "gadget gif go gz heic hpp hta htm html ico ics img inetloc inf ini ipynb iso jar java jnlp jpeg jpg " +
    "js jse json jsx key kt lha lnk log lua lzh md mht mhtml mkv mov mpeg mpg msc msh mshxml msi msix " +
    "msixbundle msp msu ocx odp ods odt ogg pdf php pif pkg png potm potx ppam ppsm ppsx ppt pptm pptx " +
    "psd py rar rb reg rs rtf scf scr scss sct sh shtml sql svg swift sys tar tex tgz tif tiff tmp toml " +
    "ts tsx txt udf udl url uue vb vbe vbs vhd vhdx wav webloc webm webp wmv wsb wsc wsf wsh xbap xhtml " +
    "xlam xll xls xlsb xlsm xlsx xltm xltx xml xz yaml yml zip zst"
).split(" "));

// Link targets the server never counts as "another site" for the text
// of a link: click tracking, the redirect hosts of large sites and
// large known sites (TRACKING in backend/link_alignment.py,
// REDIRECT_HOSTS and WELL_KNOWN in backend/known_domains.py; the same
// test compares). The page still sends such a link, after the others:
// the server decides, and they must not take the places of the list.
const QUIET_LINK_HOSTS = Object.freeze((
    "accessbankplc.com airbnb.com airtel.com.ng amazon.ca amazon.co.uk amazon.com amazon.de amazon.es " +
    "amazon.fr amazon.it amazon.nl ameli.fr apple.com atlassian.com awstrack.me binance.com " +
    "bnpparibas.com booking.com boursorama.com bouyguestelecom.fr bpost.be brain.fm chronopost.fr " +
    "cloudses.com cmail19.com cmail20.com coinbase.com correos.es credit-agricole.fr ctt.pt " +
    "deutschepost.de dhl.com dpd.com dpd.fr edf.fr email-messaging.com engie.fr facebook.com fedex.com " +
    "firstbanknigeria.com flutterwave.com free.fr github.com gitlab.com gtbank.com hubspotemail.net " +
    "hubspotlinks.com icloud.com instagram.com intercom-clicks.com intercom-mail.com jumia.com.ng " +
    "klclick.com klclick1.com l.facebook.com l.instagram.com l.messenger.com labanquepostale.fr " +
    "laposte.fr laposte.net leboncoin.fr linkedin.com list-manage.com live.com lm.facebook.com lnkd.in " +
    "mabanque.bnpparibas mailchi.mp mailgun.org mandrillapp.com medium.com microsoft.com mjt.lu " +
    "mondialrelay.fr mozilla.org mtn.ng mtnonline.com netflix.com notion.so office.com orange.fr " +
    "outlook.com paypal.com paystack.com postnl.nl reddit.com royalmail.com rs6.net " +
    "safelinks.protection.outlook.com sendgrid.net sendibm1.com sendibt2.com service-public.fr sfr.fr " +
    "slack.com societegenerale.fr sp1-brevo.net sparkpostmail.com spotify.com stripe.com " +
    "suredeliverses.com t.co tsp1-brevo.net twitter.com ubagroup.com uber.com ups.com usps.com vinted.fr " +
    "whatsapp.com wikipedia.org x.com youtube.com zenithbank.com zoom.us"
).split(" "));

const MAX_FILE_MB = 10;

// Threat-intel sources as the server names them, and their display names.
const SOURCE_LABELS = Object.freeze({
    google_safe_browsing: "Google Safe Browsing",
    phishtank: "PhishTank",
    urlhaus: "URLhaus",
    spamhaus_dbl: "Spamhaus DBL",
});

// eslint-disable-next-line no-undef
const { withoutInvisible, isCaution } = globalThis.PhishLensShared || require("./shared.js");

// The extension a system would use to open the file. The name is put in
// compatibility form, invisible characters are removed, ideographic full
// stops count as dots, only the last part of the path is kept, and
// trailing dots and white space of any kind are dropped. So "invoice.exe .",
// "invoice.exe\r" and "invoice.pdf.exe" followed by a zero-width space are
// all .exe files. Same as backend/archive_analysis._ext
// (tests/fixtures/file_name_cases.json).
function fileExt(name) {
    const norm = withoutInvisible(String(name || "").normalize("NFKC")).replace(/[\u3002\uff61\ufe52]/g, ".");
    const base = norm.split(/[/\\]/).pop().replace(/[.\s]+$/u, "");
    const parts = base.split(".");
    return parts.length > 1 ? parts.pop().trim().toLowerCase() : "";
}

// Characters that change the order in which a name is displayed:
// "invoice" + U+202E + "fdp.exe" shows as "invoiceexe.pdf". Same set as
// _BIDI in backend/archive_analysis.py.
const BIDI_RE = /[\u200e\u200f\u202a-\u202e\u2066-\u2069]/;
function reordersLetters(name) {
    return BIDI_RE.test(String(name || ""));
}

// isCaution (attachment flags meaning PhishLens could not look inside)
// lives in shared.js, with the rule for the caution display.
const PhishLensConstants = Object.freeze({
    ATTACHMENT_EXTS, DANGEROUS_EXTS, DOCUMENT_EXTS, FILE_NAME_EXTS, QUIET_LINK_HOSTS, MAX_FILE_MB, SOURCE_LABELS, fileExt, reordersLetters, isCaution,
});
globalThis.PhishLensConstants = PhishLensConstants;

// eslint-disable-next-line no-undef
if (typeof module !== "undefined" && module.exports) module.exports = PhishLensConstants;
})();
