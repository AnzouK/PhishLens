"""
PhishLens: URL reputation.

We ask several threat feeds in turn so that no single one decides alone.

    1. Local SQLite cache (24 h TTL)
    2. Google Safe Browsing v4 (10,000 lookups a day)
    3. PhishTank verified phishing feed (in memory)
    4. URLhaus (abuse.ch), malware URLs
    5. Spamhaus DBL (DNS), domain level

Sources 3 to 5 check whatever Safe Browsing did not flag, and all URLs
when Safe Browsing is off or out of quota. A hit from any of them flags
the URL. The cache answers most repeat lookups, so a normal day stays
well under the 10,000 limit.

Results are cached for 24 hours across scans, restarts and users of a
shared backend. A clean result is only cached when Safe Browsing (if
configured) actually checked the URL.
"""

from __future__ import annotations

import asyncio
import contextlib
import gzip
import json
import logging
import os
import re
import sqlite3
import threading
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from auth_headers import spamhaus_dbl
from link_alignment import link_host
from settings import VERSION

logger = logging.getLogger("phishlens." + __name__.split(".")[-1])

try:
    import httpx

    _HTTPX_AVAILABLE = True
except ImportError:
    _HTTPX_AVAILABLE = False
    logger.warning("httpx not installed: reputation lookups disabled. pip install 'httpx>=0.29.0'")


# Configuration, overridable through environment variables
GSB_API_KEY = os.environ.get("GSB_API_KEY", "").strip()
GSB_DAILY_LIMIT = int(os.environ.get("GSB_DAILY_LIMIT", "10000"))
GSB_SAFETY_BUFFER = int(os.environ.get("GSB_SAFETY_BUFFER", "500"))
GSB_MAX_PER_SCAN = int(os.environ.get("GSB_MAX_PER_SCAN", "30"))
# Links one client (the IP address the rate limits use) may have sent to
# Safe Browsing per hour. The daily quota is shared by every user, and
# the rate limits alone would let one client spend most of it. 0 = no
# budget per client.
GSB_CLIENT_HOURLY = int(os.environ.get("GSB_CLIENT_HOURLY", "150"))
# Most clients followed at once. Past it the ones whose hour is over are
# forgotten, then the oldest.
GSB_CLIENT_MAX_TRACKED = 10_000
# URLhaus answers one URL per HTTP request. One scan (an attachment can
# carry 200 links) asks about its first links only, a few at a time.
URLHAUS_MAX_PER_SCAN = int(os.environ.get("URLHAUS_MAX_PER_SCAN", "20"))
URLHAUS_CONCURRENCY = 8
# Default to a per-user cache folder rather than the shared /tmp.
CACHE_DB_PATH = os.environ.get(
    "REPUTATION_CACHE_DB",
    os.path.join(os.path.expanduser("~"), ".cache", "phishlens", "reputation.db"),
)
CACHE_TTL_SEC = int(os.environ.get("REPUTATION_CACHE_TTL", str(24 * 3600)))
# Most rows kept. Where the file sits on a disk held in memory (Cloud
# Run's /tmp), the cache would otherwise grow with the traffic of the
# day. 0 means no limit.
CACHE_MAX_ROWS = int(os.environ.get("REPUTATION_CACHE_MAX", "50000"))
PHISHTANK_API_KEY = os.environ.get("PHISHTANK_API_KEY", "").strip()  # optional
# Without a key PhishTank only allows a few downloads a day, so we refresh
# every 6 hours. With a key we follow the hourly feed.
PHISHTANK_REFRESH_S = int(
    os.environ.get("PHISHTANK_REFRESH_S") or (3600 if PHISHTANK_API_KEY else 6 * 3600)
)
# Last good feed, saved next to the cache so a restart skips the download.
PHISHTANK_FEED_PATH = os.environ.get(
    "PHISHTANK_FEED_PATH", os.path.join(os.path.dirname(CACHE_DB_PATH), "phishtank.json.gz")
)
ENABLE_URLHAUS = os.environ.get("REPUTATION_ENABLE_URLHAUS", "1") != "0"
ENABLE_PHISHTANK = os.environ.get("REPUTATION_ENABLE_PHISHTANK", "1") != "0"
ENABLE_GSB = os.environ.get("REPUTATION_ENABLE_GSB", "1") != "0"
HTTP_TIMEOUT = float(os.environ.get("REPUTATION_HTTP_TIMEOUT", "3.0"))

USER_AGENT = f"PhishLens/{VERSION} (+https://github.com/AnzouK/PhishLens)"


# SQLite cache, kept across restarts.
class Cache:
    """SQLite cache with a TTL and one row per URL.

    Expired rows are deleted at startup and then at most once an hour, on a
    write, a stats() call or /health. That keeps old rows from lingering
    whether the instance is busy or idle. The same pass keeps at most
    CACHE_MAX_ROWS rows, the newest ones, so the cache can pass the limit
    for an hour at most.

    A single lock guards every database call. The async methods run in
    worker threads via asyncio.to_thread, and the sync routes call stats()
    and purge_if_due() from their own threads. The lock is reentrant
    because a write can trigger a purge and a read can re-create the table
    while holding it.

    One connection is kept open and used under that lock, from whichever
    thread holds it. Opening one per call cost more than the query
    itself. It is closed and opened again when a call fails or when the
    file is no longer the one it was opened on (deleted, replaced), so a
    call still starts from a working connection, as when each opened
    its own.
    """

    PURGE_EVERY_SEC = 3600
    # URLs per SELECT ... IN (...). SQLite refuses a statement with more
    # than 999 variables in its older builds.
    MANY_AT_ONCE = 500

    def __init__(self, path: str):
        self.path = path
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._last_purge = 0.0
        self._db: sqlite3.Connection | None = None
        self._db_file: tuple[int, int] | None = None
        self._init_db()

    # An existing file is rebuilt once to switch on auto_vacuum only below
    # this size: VACUUM copies the whole file and startup waits for it.
    VACUUM_AT_OPEN_MAX_BYTES = 64 * 1024 * 1024

    def _enable_auto_vacuum(self) -> None:
        """Make SQLite give freed pages back to the disk after a purge.

        Without auto_vacuum a file that once held a million rows keeps
        that size forever, whatever the purge deletes. The mode is stored
        in the file header and only takes effect on an empty file, or on
        an existing one after a VACUUM. Any failure here is ignored: the
        cache works the same without it, the file just does not shrink.
        """
        try:
            db = sqlite3.connect(self.path, isolation_level=None)
            try:
                if db.execute("PRAGMA auto_vacuum").fetchone()[0] == 2:
                    return
                fresh = db.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()[0] == 0
                if not fresh and os.path.getsize(self.path) > self.VACUUM_AT_OPEN_MAX_BYTES:
                    return
                db.execute("PRAGMA auto_vacuum = INCREMENTAL")
                if not fresh:
                    db.execute("VACUUM")
            finally:
                db.close()
        except (sqlite3.Error, OSError):
            pass

    def _file_id(self) -> tuple[int, int] | None:
        try:
            st = os.stat(self.path)
        except OSError:
            return None
        return st.st_dev, st.st_ino

    def _connection(self) -> sqlite3.Connection:
        """The kept connection, opened if needed. The caller holds the lock."""
        if self._db is not None and self._file_id() != self._db_file:
            # The file was deleted or replaced: the open connection would
            # go on writing to the old one.
            self._close_locked()
        if self._db is None:
            # Used from several threads, one at a time (self._lock).
            self._db = sqlite3.connect(self.path, check_same_thread=False)
            self._db_file = self._file_id()
        return self._db

    def _close_locked(self) -> None:
        db, self._db = self._db, None
        try:
            if db is not None:
                db.close()
        except Exception:
            pass

    def close(self) -> None:
        """Close the kept connection. A later call opens a new one."""
        with self._lock:
            self._close_locked()

    def _run(self, work):
        """Run work(db) as one transaction on the kept connection.

        The caller holds the lock. After an error the connection is
        closed, and the work is tried once more on a new one unless the
        table is missing, which the callers repair themselves.
        """
        for last in (False, True):
            try:
                with self._connection() as db:
                    return work(db)
            except sqlite3.Error as e:
                self._close_locked()
                if last or "no such table" in str(e).lower():
                    raise

    def _init_db(self):
        with self._lock:
            self._close_locked()
            self._enable_auto_vacuum()
            with self._connection() as db:
                db.execute("""
                    CREATE TABLE IF NOT EXISTS reputation_cache (
                        url        TEXT PRIMARY KEY,
                        verdict    TEXT NOT NULL,
                        stored_at  INTEGER NOT NULL
                    )
                """)
                db.execute("""
                    CREATE INDEX IF NOT EXISTS idx_stored_at
                        ON reputation_cache(stored_at)
                """)

    async def get(self, url: str) -> dict[str, Any] | None:
        return await asyncio.to_thread(self._get_sync, url)

    def _get_sync(self, url: str) -> dict[str, Any] | None:
        with self._lock:
            return self._get_many_locked([url]).get(url)

    async def get_many(self, urls: Iterable[str]) -> dict[str, dict[str, Any]]:
        """Return {url: verdict} for the URLs the cache holds, in one
        thread hop instead of one per URL."""
        return await asyncio.to_thread(self._get_many_sync, list(urls))

    def _get_many_sync(self, urls: list[str]) -> dict[str, dict[str, Any]]:
        with self._lock:
            return self._get_many_locked(urls)

    def _get_many_locked(self, urls: list[str]) -> dict[str, dict[str, Any]]:
        cutoff = int(time.time()) - CACHE_TTL_SEC
        wanted = list(dict.fromkeys(urls))

        def read(db) -> list[tuple[str, str, int]]:
            rows = []
            for i in range(0, len(wanted), self.MANY_AT_ONCE):
                chunk = wanted[i : i + self.MANY_AT_ONCE]
                rows += db.execute(
                    "SELECT url, verdict, stored_at FROM reputation_cache "
                    f"WHERE stored_at > ? AND url IN ({','.join('?' * len(chunk))})",
                    (cutoff, *chunk),
                ).fetchall()
            return rows

        try:
            rows = self._run(read)
        except sqlite3.OperationalError as e:
            # The file was deleted, corrupted or remounted after startup.
            # Re-create the schema and count a miss.
            if "no such table" in str(e).lower():
                self._init_db()
                return {}
            raise
        now = int(time.time())
        found: dict[str, dict[str, Any]] = {}
        for url, verdict, stored_at in rows:
            try:
                v = json.loads(verdict)
                v["cached"] = True
                v["cached_age_sec"] = now - stored_at
                found[url] = v
            except json.JSONDecodeError:
                continue
        return found

    async def put(self, url: str, verdict: dict[str, Any]):
        await asyncio.to_thread(self._put_sync, url, verdict)

    def _put_sync(self, url: str, verdict: dict[str, Any]):
        with self._lock:
            self._put_many_locked([(url, verdict)])

    async def put_many(self, items: Iterable[tuple[str, dict[str, Any]]]):
        """Store several (url, verdict) pairs in one transaction and one
        thread hop."""
        items = list(items)
        if items:
            await asyncio.to_thread(self._put_many_sync, items)

    def _put_many_sync(self, items: list[tuple[str, dict[str, Any]]]):
        with self._lock:
            self._put_many_locked(items)

    def _put_many_locked(self, items: list[tuple[str, dict[str, Any]]]):
        now = int(time.time())
        # Drop the cached markers so a re-stored verdict does not keep them.
        rows = [
            (
                url,
                json.dumps(
                    {
                        k: val
                        for k, val in verdict.items()
                        if k not in ("cached", "cached_age_sec", "gsb_skipped")
                    }
                ),
                now,
            )
            for url, verdict in items
        ]

        def write(db) -> None:
            db.executemany(
                "INSERT OR REPLACE INTO reputation_cache(url, verdict, stored_at) VALUES (?, ?, ?)",
                rows,
            )

        try:
            self._run(write)
        except sqlite3.OperationalError as e:
            if "no such table" in str(e).lower():
                # Re-create the schema and retry once. If that fails too, the
                # filesystem is broken and we let it raise.
                self._init_db()
                self._run(write)
            else:
                raise
        self.purge_if_due()

    def purge_if_due(self) -> None:
        with self._lock:
            if time.time() - self._last_purge >= self.PURGE_EVERY_SEC:
                self._purge_sync()

    async def purge_expired(self):
        await asyncio.to_thread(self._purge_sync)

    def _purge_sync(self):
        with self._lock:
            self._purge_locked()

    def _purge_locked(self):
        self._last_purge = time.time()
        cutoff = int(time.time()) - CACHE_TTL_SEC

        def purge(db) -> None:
            deleted = db.execute(
                "DELETE FROM reputation_cache WHERE stored_at <= ?", (cutoff,)
            ).rowcount
            if CACHE_MAX_ROWS > 0:
                # Over the limit, the oldest rows go first.
                deleted += db.execute(
                    "DELETE FROM reputation_cache WHERE url IN ("
                    "SELECT url FROM reputation_cache "
                    "ORDER BY stored_at DESC, url LIMIT -1 OFFSET ?)",
                    (CACHE_MAX_ROWS,),
                ).rowcount
            if deleted > 0:
                # Hand the freed pages back to the disk (a no-op when
                # the file was not opened with auto_vacuum). The pages
                # are only free once the deletes are committed.
                db.commit()
                db.execute("PRAGMA incremental_vacuum").fetchall()

        try:
            self._run(purge)
        except sqlite3.OperationalError as e:
            if "no such table" in str(e).lower():
                self._init_db()  # nothing to purge; later writes need the table
            else:
                raise

    def stats(self) -> dict[str, int]:
        with self._lock:
            self.purge_if_due()
            try:
                total = self._run(
                    lambda db: db.execute("SELECT COUNT(*) FROM reputation_cache").fetchall()
                )[0][0]
            except sqlite3.OperationalError as e:
                if "no such table" in str(e).lower():
                    self._init_db()
                    return {"cache_entries": 0}
                raise
        return {"cache_entries": total}


# Google Safe Browsing v4, with a daily quota counter.
class GsbQuota:
    """Daily lookup counter that resets at 00:00 UTC.

    It lives in process memory because PhishLens Cloud runs at most one
    Cloud Run instance. A restart resets the count. With several replicas
    this would need a Redis INCR with EX=86400 behind the same interface.
    """

    def __init__(self, limit: int, buffer: int):
        self.limit = limit
        self.buffer = buffer
        self._counter = 0
        self._day = self._today()
        self._lock = asyncio.Lock()

    @staticmethod
    def _today() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d")

    async def try_consume(self, n: int = 1) -> bool:
        async with self._lock:
            today = self._today()
            if today != self._day:
                self._day = today
                self._counter = 0
            if self._counter + n > self.limit - self.buffer:
                return False
            self._counter += n
            return True

    def stats(self) -> dict[str, Any]:
        return {
            "day": self._day,
            "consumed": self._counter,
            "limit": self.limit,
            "safety_buffer": self.buffer,
            "remaining": max(0, self.limit - self.buffer - self._counter),
        }


class ClientBudget:
    """Links each client may send to Safe Browsing per hour.

    A fixed window per client, in process memory like GsbQuota: the hour
    starts with the client's first link and the count is forgotten when
    it ends. At most max_clients are followed, so the table cannot grow
    with the number of addresses seen.
    """

    WINDOW_S = 3600.0

    def __init__(self, limit: int, max_clients: int = GSB_CLIENT_MAX_TRACKED):
        self.limit = limit
        self.max_clients = max(1, max_clients)
        self._clients: dict[str, tuple[float, int]] = {}  # client -> (window start, links)
        self._refused = 0

    def take(self, client: str, wanted: int, now: float | None = None) -> int:
        """How many of `wanted` links this client may still send; they
        are counted as sent. Everything when there is no limit or the
        client is not known."""
        if self.limit <= 0 or not client or wanted <= 0:
            return wanted
        now = time.monotonic() if now is None else now
        start, used = self._clients.get(client, (now, 0))
        if now - start >= self.WINDOW_S:
            start, used = now, 0
        granted = max(0, min(wanted, self.limit - used))
        self._refused += wanted - granted
        if client not in self._clients:
            self._make_room(now)
        self._clients[client] = (start, used + granted)
        return granted

    def _make_room(self, now: float) -> None:
        if len(self._clients) < self.max_clients:
            return
        self._clients = {
            c: (start, used)
            for c, (start, used) in self._clients.items()
            if now - start < self.WINDOW_S
        }
        # Still full: every client is inside its hour. The oldest windows
        # go first, they were the closest to their end.
        excess = len(self._clients) - self.max_clients + 1
        if excess > 0:
            for c in sorted(self._clients, key=lambda c: self._clients[c][0])[:excess]:
                del self._clients[c]

    def stats(self) -> dict[str, Any]:
        return {
            "per_hour": self.limit,
            "clients": len(self._clients),
            "links_not_sent": self._refused,
        }


class GoogleSafeBrowsing:
    """Client for the Safe Browsing Lookup API v4.

    https://developers.google.com/safe-browsing/v4/lookup-api
    """

    ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
    THREAT_TYPES = [
        "MALWARE",
        "SOCIAL_ENGINEERING",  # this is the phishing bucket
        "UNWANTED_SOFTWARE",
        "POTENTIALLY_HARMFUL_APPLICATION",
    ]

    def __init__(self, api_key: str, quota: GsbQuota):
        self.api_key = api_key
        self.quota = quota
        self._client: httpx.AsyncClient | None = None

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                timeout=HTTP_TIMEOUT, headers={"User-Agent": USER_AGENT}
            )
        return self._client

    async def close(self):
        if self._client and not self._client.is_closed:
            await self._client.aclose()

    async def check_batch(self, urls: list[str]) -> dict[str, dict[str, Any]] | None:
        """Look up a batch of URLs and return {url: verdict} for the matches.

        URLs missing from the dict were checked and are clean. Returns None
        when GSB gave no answer (no key, no quota, network error). Those
        URLs were never checked and must not be cached as clean.
        """
        if not self.api_key:
            return None
        if not urls:
            return {}
        if not await self.quota.try_consume(len(urls)):
            return None

        payload = {
            "client": {"clientId": "phishlens", "clientVersion": VERSION},
            "threatInfo": {
                "threatTypes": self.THREAT_TYPES,
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": u} for u in urls],
            },
        }
        try:
            client = await self._get_client()
            # Send the key in a header. Transport errors quote the URL and
            # end up in the logs.
            r = await client.post(
                self.ENDPOINT, json=payload, headers={"X-Goog-Api-Key": self.api_key}
            )
            r.raise_for_status()
            body = r.json()
        except Exception as e:
            logger.warning(f"GSB request failed: {_safe_error(e)}")
            return None

        # GSB_DEBUG=1 logs every call and its match count. Useful when a
        # phishing URL isn't flagged.
        if os.environ.get("GSB_DEBUG", "0") != "0":
            n_matches = len(body.get("matches", []))
            logger.debug(f"[GSB] sent {len(urls)} URL(s), got {n_matches} match(es). URLs={urls}")
            if n_matches == 0:
                logger.debug(f"[GSB] full response body: {body}")

        results: dict[str, dict[str, Any]] = {}
        for match in body.get("matches", []):
            url = match.get("threat", {}).get("url", "")
            if not url:
                continue
            results.setdefault(
                url,
                {
                    "source": "google_safe_browsing",
                    "threat_types": [],
                    "platforms": [],
                },
            )
            results[url]["threat_types"].append(match.get("threatType", "UNKNOWN"))
            results[url]["platforms"].append(match.get("platformType", "UNKNOWN"))
        return results


# PhishTank, held as an in-memory set.
# On these hosts one domain serves many unrelated owners, told apart by
# the path. A PhishTank entry on such a host says nothing about its other
# links, so we only match the exact URL there. Subdomain hosting like
# name.web.app or name.github.io is not listed because the full host name
# already belongs to one owner.
SHARED_PATH_HOSTS = frozenset(
    {
        # cloud storage and static hosting by path
        "storage.googleapis.com",
        "firebasestorage.googleapis.com",
        "storage.cloud.google.com",
        "amazonaws.com",
        "blob.core.windows.net",
        "r2.dev",
        "ipfs.io",
        "dweb.link",
        "cloudflare-ipfs.com",
        "raw.githubusercontent.com",
        "gist.github.com",
        # link shorteners and redirectors
        "bit.ly",
        "bitly.com",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rebrand.ly",
        "cutt.ly",
        "shorturl.at",
        "rb.gy",
        "t.ly",
        "lnkd.in",
        "c.gle",
        "linktr.ee",
        "s.id",
        "tiny.cc",
        "qrco.de",
        # documents, forms and file sharing
        "google.com",
        "sites.google.com",
        "docs.google.com",
        "drive.google.com",
        "forms.gle",
        "microsoft.com",
        "office.com",
        "sharepoint.com",
        "onedrive.live.com",
        "1drv.ms",
        "live.com",
        "dropbox.com",
        "dropboxusercontent.com",
        "wetransfer.com",
        "we.tl",
        "box.com",
        "mega.nz",
        "mediafire.com",
        "docsend.com",
        "canva.com",
        "notion.so",
        "jotform.com",
        "typeform.com",
        "forms.office.com",
        "airtable.com",
        # big platforms
        "github.com",
        "gitlab.com",
        "bitbucket.org",
        "medium.com",
        "youtube.com",
        "facebook.com",
        "instagram.com",
        "linkedin.com",
        "twitter.com",
        "x.com",
        "apple.com",
        "icloud.com",
        "adobe.com",
        "wordpress.com",
        # email click trackers and sending platforms
        "mandrillapp.com",
        "sendgrid.net",
        "mailchi.mp",
        "list-manage.com",
        "sendibm1.com",
        "hubspotlinks.com",
        "mailgun.org",
        "sparkpostmail.com",
        "exacttarget.com",
        "awstrack.me",
        "sendibt2.com",
        "hubspotemail.net",
        "klclick.com",
        "klclick1.com",
        "mjt.lu",
        "cmail19.com",
        "cmail20.com",
        "rs6.net",
        "email-messaging.com",
        # Brevo, Tencent Cloud SES and Intercom click tracking. Every
        # domain of link_alignment.TRACKING is listed here (a test checks).
        "sp1-brevo.net",
        "tsp1-brevo.net",
        "suredeliverses.com",
        "cloudses.com",
        "intercom-clicks.com",
        "intercom-mail.com",
    }
)


def is_shared_path_host(netloc: str) -> bool:
    host = netloc.lower().split("@")[-1].split(":")[0].removeprefix("www.")
    return any(host == h or host.endswith("." + h) for h in SHARED_PATH_HOSTS)


class PhishTank:
    """PhishTank's feed of verified phishing URLs.

    We download the JSON dump at startup, refresh it in the background and
    answer lookups from memory.
    """

    # Over plain HTTP anyone on the path could rewrite the list.
    FEED_URL = "https://data.phishtank.com/data/online-valid.json.gz"
    FEED_URL_AUTH = "https://data.phishtank.com/data/{key}/online-valid.json.gz"

    def __init__(self, api_key: str = "", feed_path: str = ""):
        self.api_key = api_key
        self.feed_path = feed_path
        self._urls: set[str] = set()
        self._domains: set[str] = set()
        self._last_refresh_ts: float = 0.0
        self._last_error: str = ""
        self._refresh_task: asyncio.Task | None = None

    def _feed_url(self) -> str:
        if self.api_key:
            return self.FEED_URL_AUTH.format(key=self.api_key)
        return self.FEED_URL

    @staticmethod
    def _parse(raw: bytes) -> list[dict[str, Any]]:
        if raw[:2] == b"\x1f\x8b":
            raw = gzip.decompress(raw)
        data = json.loads(raw)
        if not isinstance(data, list):
            raise ValueError("unexpected feed format")
        return data

    def load_saved(self) -> int:
        """Load the last good feed from disk and return the entry count."""
        if not self.feed_path or not os.path.exists(self.feed_path):
            return 0
        try:
            with open(self.feed_path, "rb") as fh:
                n = self._load(self._parse(fh.read()))
        except (OSError, ValueError) as e:
            logger.warning(f"PhishTank saved feed unreadable: {e}")
            return 0
        self._last_refresh_ts = os.path.getmtime(self.feed_path)
        return n

    def saved_age(self) -> float | None:
        if not self.feed_path or not os.path.exists(self.feed_path):
            return None
        return time.time() - os.path.getmtime(self.feed_path)

    def _save(self, raw: bytes) -> None:
        if not self.feed_path:
            return
        try:
            Path(self.feed_path).parent.mkdir(parents=True, exist_ok=True)
            tmp = self.feed_path + ".tmp"
            with open(tmp, "wb") as fh:
                fh.write(raw if raw[:2] == b"\x1f\x8b" else gzip.compress(raw))
            os.replace(tmp, self.feed_path)
        except OSError as e:
            logger.warning(f"PhishTank feed not saved: {e}")

    async def refresh(self) -> int:
        """Download and load the feed, returning the entry count.

        On failure the previous list stays and the error is kept for /stats.
        """
        try:
            async with httpx.AsyncClient(
                timeout=60, headers={"User-Agent": USER_AGENT}, follow_redirects=True
            ) as c:
                r = await c.get(self._feed_url())
                if r.status_code != 200:
                    self._last_error = f"HTTP {r.status_code}"
                    logger.warning(
                        f"PhishTank refresh failed: HTTP {r.status_code}"
                        + ("" if self.api_key else " (no PHISHTANK_API_KEY: a few downloads a day)")
                    )
                    return 0
                data = self._parse(r.content)
        except Exception as e:
            self._last_error = type(e).__name__
            logger.warning(f"PhishTank refresh failed: {_safe_error(e)}")
            return 0
        n = self._load(data)
        self._last_refresh_ts = time.time()
        self._last_error = ""
        self._save(r.content)
        return n

    def _load(self, data: list[dict[str, Any]]) -> int:
        urls, domains = set(), set()
        for e in data:
            u = e.get("url", "")
            if not u:
                continue
            urls.add(u)
            host = link_host(u)
            if host and not is_shared_path_host(host):
                domains.add(host)

        self._urls = urls
        self._domains = domains
        return len(urls)

    async def start_refresh_loop(self, first_wait: float = 0.0):
        """Refresh the feed every PHISHTANK_REFRESH_S seconds."""
        await asyncio.sleep(first_wait)
        while True:
            try:
                n = await self.refresh()
                if n:
                    logger.info(f"PhishTank feed refreshed: {n} entries")
            except Exception as e:
                logger.warning(f"PhishTank loop error: {e}")
            await asyncio.sleep(PHISHTANK_REFRESH_S)

    def check(self, url: str) -> dict[str, Any] | None:
        """Return a verdict dict if the URL is listed, otherwise None."""
        if url in self._urls:
            return {"source": "phishtank", "match": "url", "threat_types": ["PHISHING"]}
        # Use the host a browser would use. With the raw netloc, "user@",
        # a port or a trailing dot hid a listed domain.
        host = link_host(url)
        if host and host in self._domains and not is_shared_path_host(host):
            return {"source": "phishtank", "match": "domain", "threat_types": ["PHISHING"]}
        return None

    def stats(self) -> dict[str, Any]:
        return {
            "phishtank_entries": len(self._urls),
            "phishtank_domains": len(self._domains),
            "phishtank_last_refresh_ts": self._last_refresh_ts,
            "phishtank_last_error": self._last_error or None,
        }


# URLhaus, the abuse.ch malware URL feed.
class URLhaus:
    """Client for the URLhaus lookup API. It is free and needs no key.

    https://urlhaus.abuse.ch/api/
    """

    LOOKUP_URL = "https://urlhaus-api.abuse.ch/v1/url/"

    def __init__(self):
        self._client: httpx.AsyncClient | None = None

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                timeout=HTTP_TIMEOUT, headers={"User-Agent": USER_AGENT}
            )
        return self._client

    async def close(self):
        if self._client and not self._client.is_closed:
            await self._client.aclose()

    async def check(self, url: str) -> dict[str, Any] | None:
        try:
            client = await self._get_client()
            r = await client.post(self.LOOKUP_URL, data={"url": url})
            r.raise_for_status()
            body = r.json()
        except Exception:
            return None

        if body.get("query_status") != "ok":
            return None
        return {
            "source": "urlhaus",
            "threat_types": ["MALWARE"],
            "threat": body.get("threat"),
            "tags": body.get("tags", []),
            "date_added": body.get("date_added"),
            "urlhaus_reference": body.get("urlhaus_reference"),
        }


async def _spamhaus_dbl(host: str) -> dict[str, Any] | None:
    """Check a link's domain against the Spamhaus DBL."""
    listing = await spamhaus_dbl(host)
    if not listing:
        return None
    return {
        "source": "spamhaus_dbl",
        "threat_types": [listing["threat_type"]],
        "dbl_code": listing["code"],
        "category": listing["category"],
    }


# Orchestrator
@dataclass
class UrlVerdict:
    url: str
    malicious: bool = False
    score: float = 0.0  # 0.0 clean → 1.0 malicious
    threat_types: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    tiers_run: list[str] = field(default_factory=list)
    cached: bool = False
    raw_matches: list[dict[str, Any]] = field(default_factory=list)
    # Why Safe Browsing, when configured, said nothing about a URL it was
    # meant to see: "client_budget" when the client had spent its hourly
    # budget, "no_answer" when the daily quota was spent or the request
    # failed. Empty for a URL past GSB_MAX_PER_SCAN (see check_urls).
    gsb_skipped: str = ""

    def to_dict(self) -> dict[str, Any]:
        skipped = {"gsb_skipped": self.gsb_skipped} if self.gsb_skipped else {}
        return {
            **skipped,
            "url": self.url,
            "malicious": self.malicious,
            "score": self.score,
            "threat_types": sorted(set(self.threat_types)),
            "sources": self.sources,
            "tiers_run": self.tiers_run,
            "cached": self.cached,
            "raw_matches": self.raw_matches,
        }


class ReputationEngine:
    """Run the lookup cascade.

    Create one at startup and call check_urls() for each scan. Cache and
    quota state last as long as the process.
    """

    def __init__(self):
        self.cache = Cache(CACHE_DB_PATH)
        self.quota = GsbQuota(GSB_DAILY_LIMIT, GSB_SAFETY_BUFFER)
        self.gsb = (
            GoogleSafeBrowsing(GSB_API_KEY, self.quota) if (GSB_API_KEY and ENABLE_GSB) else None
        )
        self.phishtank = (
            PhishTank(PHISHTANK_API_KEY, PHISHTANK_FEED_PATH) if ENABLE_PHISHTANK else None
        )
        self.urlhaus = URLhaus() if ENABLE_URLHAUS else None
        self.budget = ClientBudget(GSB_CLIENT_HOURLY)
        self._hits = 0
        self._misses = 0

    async def startup(self):
        """Load PhishTank and purge stale cache rows. Safe to call twice."""
        if self.phishtank and _HTTPX_AVAILABLE:
            # Load the saved feed first so a restart costs no download.
            n = self.phishtank.load_saved()
            age = self.phishtank.saved_age()
            wait = 0.0
            if n:
                logger.info(f"PhishTank saved feed: {n} entries")
                wait = max(0.0, PHISHTANK_REFRESH_S - (age or 0))
            self.phishtank._refresh_task = asyncio.create_task(
                self.phishtank.start_refresh_loop(first_wait=wait)
            )
        await self.cache.purge_expired()

    async def shutdown(self):
        if self.phishtank and self.phishtank._refresh_task:
            self.phishtank._refresh_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self.phishtank._refresh_task
        if self.gsb:
            await self.gsb.close()
        if self.urlhaus:
            await self.urlhaus.close()
        self.cache.close()

    def _normalize(self, url: str) -> str:
        url = url.strip()
        if not url:
            return ""
        # Add scheme if missing so GSB / URLhaus / urlparse behave consistently.
        if not re.match(r"^https?://", url, re.IGNORECASE):
            url = "http://" + url
        return url

    async def _from_cache(self, norm: list[str], verdicts: dict[str, UrlVerdict]) -> list[str]:
        """Fill `verdicts` from the cache and return the URLs it missed."""
        uncached: list[str] = []
        found = await self.cache.get_many(norm)
        for u in norm:
            cached = found.get(u)
            if cached is None:
                uncached.append(u)
                self._misses += 1
                continue
            self._hits += 1
            verdicts[u] = UrlVerdict(
                url=u,
                malicious=cached.get("malicious", False),
                score=cached.get("score", 0.0),
                threat_types=cached.get("threat_types", []),
                sources=cached.get("sources", []),
                tiers_run=cached.get("tiers_run", []),
                cached=True,
                raw_matches=cached.get("raw_matches", []),
            )
        return uncached

    async def _fallback(
        self,
        v: UrlVerdict,
        urlhaus_slots: asyncio.Semaphore | None,
        dbl: dict[str, asyncio.Future],
    ) -> None:
        """Check one URL against PhishTank, URLhaus and the Spamhaus DBL.

        `urlhaus_slots` is None for a URL past URLHAUS_MAX_PER_SCAN, which
        URLhaus is not asked about. `dbl` holds one lookup per host,
        shared by every URL of the scan on that host.
        """
        u = v.url
        pt_result = self.phishtank.check(u) if self.phishtank else None
        uh_result = None
        if self.urlhaus and urlhaus_slots:
            async with urlhaus_slots:
                uh_result = await self.urlhaus.check(u)
        sh_lookup = dbl.get(link_host(u))
        sh_result = await sh_lookup if sh_lookup else None

        for tier_name, r in (
            ("phishtank", pt_result),
            ("urlhaus", uh_result),
            ("spamhaus_dbl", sh_result),
        ):
            if tier_name == "urlhaus" and self.urlhaus and not urlhaus_slots:
                continue  # not asked: the tier did not run for this URL
            v.tiers_run.append(tier_name)
            if r:
                v.malicious = True
                v.threat_types.extend(r.get("threat_types", []))
                v.sources.append(r["source"])
                v.raw_matches.append(r)

        # Score: 1.0 from GSB, else 0.2 + 0.4 per fallback source (capped at 1.0)
        if v.malicious:
            if "google_safe_browsing" in v.sources:
                v.score = 1.0
            else:
                n_fallback = sum(
                    1 for s in v.sources if s in ("phishtank", "urlhaus", "spamhaus_dbl")
                )
                v.score = min(1.0, 0.4 * n_fallback + 0.2)

    async def check_urls(self, urls: Iterable[str], client: str = "") -> list[dict[str, Any]]:
        """Return one verdict dict per input URL.

        `client` is the address the request came from, for the Safe
        Browsing budget per client (ClientBudget). Empty: no budget.
        """
        if not _HTTPX_AVAILABLE:
            return [
                {
                    "url": u,
                    "malicious": False,
                    "score": 0.0,
                    "sources": [],
                    "threat_types": [],
                    "tiers_run": [],
                    "cached": False,
                    "raw_matches": [],
                    "note": "httpx not installed",
                }
                for u in urls
            ]

        norm = [self._normalize(u) for u in urls if u]
        norm = [u for u in norm if u]
        if not norm:
            return []

        verdicts: dict[str, UrlVerdict] = {u: UrlVerdict(url=u) for u in norm}

        uncached = await self._from_cache(norm, verdicts)
        if not uncached:
            return [verdicts[u].to_dict() for u in norm]

        # One Safe Browsing batch of at most GSB_MAX_PER_SCAN URLs, in the
        # caller's order. Every user shares the daily quota, so one email
        # with hundreds of links must not spend it.
        gsb_hits: dict[str, dict[str, Any]] = {}
        gsb_checked: set[str] = set()
        if self.gsb:
            batch = _gsb_batch(uncached, GSB_MAX_PER_SCAN)
            # A client over its hourly budget sends what is left of it,
            # then nothing. The links left out go to the other feeds and,
            # like any link Safe Browsing did not see, are not cached as
            # clean (below).
            granted = self.budget.take(client, len(batch))
            for u in batch[granted:]:
                # Said in the answer, so no client shows "links checked"
                # for a scan Safe Browsing did not see in full.
                verdicts[u].gsb_skipped = "client_budget"
            batch = batch[:granted]
            answer = await self.gsb.check_batch(batch) if batch else None
            if answer is not None:
                gsb_hits, gsb_checked = answer, set(batch)
            else:
                # The daily quota is spent, or Safe Browsing failed or
                # timed out: the same goes for these links. The links past
                # GSB_MAX_PER_SCAN are not marked. That cap is how every
                # long email is read, the links it leaves out are the
                # repeats rank_links put last, and marking them would
                # take "links checked" away from every newsletter. The
                # two marked cases are a scan whose FIRST links went
                # unseen.
                for u in batch:
                    verdicts[u].gsb_skipped = "no_answer"

        # The other feeds check what Safe Browsing didn't flag, or every
        # URL when it is disabled or out of quota.
        need_fallback = _apply_gsb(verdicts, uncached, gsb_hits, gsb_checked)
        urlhaus_asked: set[str] = set()
        if need_fallback:
            # The first URLs in the caller's order (ranked by rank_links),
            # like the Safe Browsing batch.
            urlhaus_asked = set(need_fallback[:URLHAUS_MAX_PER_SCAN]) if self.urlhaus else set()
            slots = asyncio.Semaphore(URLHAUS_CONCURRENCY)
            # One DBL lookup per host: fifty links to one site are one question.
            hosts = dict.fromkeys(h for h in map(link_host, need_fallback) if h)
            dbl = {h: asyncio.ensure_future(_spamhaus_dbl(h)) for h in hosts}
            await asyncio.gather(
                *(
                    self._fallback(verdicts[u], slots if u in urlhaus_asked else None, dbl)
                    for u in need_fallback
                ),
                return_exceptions=True,
            )

        # Only cache a clean verdict if Safe Browsing (when configured)
        # checked the URL. Otherwise an attacker could burn the quota with
        # junk links, then send a phishing link and have it cached as
        # clean for a day. The same goes for a URL past the URLhaus limit.
        keep: list[tuple[str, dict[str, Any]]] = []
        for u in uncached:
            gsb_done = not self.gsb or u in gsb_checked
            urlhaus_done = not self.urlhaus or u in urlhaus_asked
            if verdicts[u].malicious or (gsb_done and urlhaus_done):
                keep.append((u, verdicts[u].to_dict()))
        await self.cache.put_many(keep)

        return [verdicts[u].to_dict() for u in norm]

    def stats(self) -> dict[str, Any]:
        total = self._hits + self._misses
        return {
            "cache": {
                "hits": self._hits,
                "misses": self._misses,
                "hit_rate": (self._hits / total) if total else 0.0,
                **self.cache.stats(),
            },
            "gsb": (
                {**self.quota.stats(), "client_budget": self.budget.stats()}
                if self.gsb
                else {"enabled": False}
            ),
            "phishtank": self.phishtank.stats() if self.phishtank else {"enabled": False},
            "urlhaus": {"enabled": bool(self.urlhaus)},
        }


# Module-level singleton. The FastAPI app fetches it in its lifespan.
_ENGINE: ReputationEngine | None = None


def get_engine() -> ReputationEngine:
    global _ENGINE
    if _ENGINE is None:
        _ENGINE = ReputationEngine()
    return _ENGINE


async def startup():
    await get_engine().startup()


async def shutdown():
    global _ENGINE
    if _ENGINE:
        await _ENGINE.shutdown()
        _ENGINE = None


async def check_urls(urls: Iterable[str], client: str = "") -> list[dict[str, Any]]:
    return await get_engine().check_urls(urls, client)


def fully_checked(verdicts: list[dict[str, Any]]) -> bool:
    """Return True if every URL is flagged or was checked by Safe Browsing (when configured)."""
    if not (_ENGINE and _ENGINE.gsb):
        return True
    return all(v.get("malicious") or "gsb_clean" in (v.get("tiers_run") or []) for v in verdicts)


def stats() -> dict[str, Any]:
    return get_engine().stats() if _ENGINE else {"engine": "not_initialised"}


def purge_if_due() -> None:
    """Purge expired cache rows, at most once an hour."""
    if _ENGINE:
        _ENGINE.cache.purge_if_due()


def _apply_gsb(
    verdicts: dict[str, UrlVerdict],
    uncached: list[str],
    gsb_hits: dict[str, dict[str, Any]],
    gsb_checked: set[str],
) -> list[str]:
    """Mark Safe Browsing matches and return the URLs left for the other feeds."""
    need_fallback: list[str] = []
    for u in uncached:
        if u in gsb_hits:
            v = verdicts[u]
            v.malicious = True
            v.score = 1.0
            v.threat_types.extend(gsb_hits[u].get("threat_types", []))
            v.sources.append("google_safe_browsing")
            v.tiers_run.append("gsb")
            v.raw_matches.append(gsb_hits[u])
        else:
            if u in gsb_checked:
                verdicts[u].tiers_run.append("gsb_clean")
            need_fallback.append(u)
    return need_fallback


def _gsb_batch(urls: list[str], limit: int) -> list[str]:
    """Return the first `limit` URLs in the caller's order.

    extension_backend.rank_links already ranks them. Ranking again here
    would put hidden links on new hosts ahead of a second visible link.
    """
    return list(urls)[:limit]


def _safe_error(e: Exception) -> str:
    """Describe an error for the logs without the request URL.

    The URL can hold an API key. PhishTank puts it in the feed path.
    """
    status = getattr(getattr(e, "response", None), "status_code", None)
    return f"{type(e).__name__}" + (f" (HTTP {status})" if status else "")
