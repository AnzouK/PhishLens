"""
Tests for the URL reputation cascade (reputation.py). Every external
tier (Google Safe Browsing, PhishTank, URLhaus, Spamhaus DBL) is
replaced by an in-process fake, so these run offline in milliseconds.
What we pin here: the SQLite cache, the GSB daily quota, URL
normalisation, and the scoring rules of the cascade.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import reputation as rep


# Fakes
class FakePhishTank:
    def __init__(self, bad: set[str]):
        self.bad = bad
        self._refresh_task = None

    def check(self, url):
        if url in self.bad:
            return {"source": "phishtank", "threat_types": ["SOCIAL_ENGINEERING"]}
        return None

    def stats(self):
        return {"enabled": True, "entries": len(self.bad)}


class FakeUrlhaus:
    def __init__(self, bad: set[str]):
        self.bad = bad

    async def check(self, url):
        if url in self.bad:
            return {"source": "urlhaus", "threat_types": ["MALWARE"]}
        return None

    async def close(self):
        pass


class FakeGsb:
    def __init__(self, bad: set[str], down: bool = False):
        self.bad = bad
        self.down = down
        self.calls = 0
        self.sent: list[str] = []

    async def check_batch(self, urls):
        self.calls += 1
        self.sent.extend(urls)
        if self.down:
            return None
        return {u: {"threat_types": ["SOCIAL_ENGINEERING"]} for u in urls if u in self.bad}

    async def close(self):
        pass


def make_engine(tmp_path, gsb=None, phishtank=None, urlhaus=None):
    """Build a ReputationEngine without touching the network or env."""
    eng = rep.ReputationEngine.__new__(rep.ReputationEngine)
    eng.cache = rep.Cache(str(tmp_path / "cache.db"))
    eng.quota = rep.GsbQuota(limit=100, buffer=10)
    eng.gsb = gsb
    eng.phishtank = phishtank
    eng.urlhaus = urlhaus
    eng._hits = 0
    eng._misses = 0
    return eng


@pytest.fixture
def offline(monkeypatch):
    """Force the cascade on (even if httpx is missing locally) and stub
    the Spamhaus DNS lookup so nothing leaves the machine."""
    monkeypatch.setattr(rep, "_HTTPX_AVAILABLE", True)

    async def _no_dbl(_domain):
        return None

    monkeypatch.setattr(rep, "_spamhaus_dbl", _no_dbl)
    return monkeypatch


# Cache
class TestCache:
    def test_roundtrip_marks_cached(self, tmp_path):
        async def go():
            c = rep.Cache(str(tmp_path / "c.db"))
            assert await c.get("http://a.tld") is None
            await c.put("http://a.tld", {"malicious": True, "score": 1.0})
            return await c.get("http://a.tld")

        v = asyncio.run(go())
        assert v["malicious"] is True
        assert v["cached"] is True
        assert "cached_age_sec" in v

    def test_cached_flag_not_persisted(self, tmp_path):
        c = rep.Cache(str(tmp_path / "c.db"))
        c._put_sync("http://a.tld", {"score": 0.0, "cached": True, "cached_age_sec": 9})
        v = c._get_sync("http://a.tld")
        # the flags come from the read, not from what was stored
        assert v["cached_age_sec"] < 9

    def test_expired_entries_ignored(self, tmp_path, monkeypatch):
        c = rep.Cache(str(tmp_path / "c.db"))
        c._put_sync("http://old.tld", {"score": 0.0})
        monkeypatch.setattr(rep, "CACHE_TTL_SEC", -1)
        assert c._get_sync("http://old.tld") is None

    def test_writes_purge_expired_rows_at_most_hourly(self, tmp_path, monkeypatch):
        now = [1_000_000.0]
        monkeypatch.setattr(rep.time, "time", lambda: now[0])
        monkeypatch.setattr(rep, "CACHE_TTL_SEC", 24 * 3600)
        c = rep.Cache(str(tmp_path / "c.db"))
        c._put_sync("http://old.tld", {"score": 0.0})
        now[0] += 24 * 3600 + 10
        c._put_sync("http://new.tld", {"score": 0.0})
        assert c.stats()["cache_entries"] == 1  # the old row went with this write
        c._put_sync("http://b.tld", {"score": 0.0})
        now[0] += 24 * 3600 + 10
        c._put_sync("http://c.tld", {"score": 0.0})
        assert c.stats()["cache_entries"] == 1  # an hour passed: purged again
        now[0] += 24 * 3600 - 600
        c._put_sync("http://d.tld", {"score": 0.0})
        now[0] += 700
        c._put_sync("http://e.tld", {"score": 0.0})
        # c has just expired, but the last purge is 700 s old: it stays
        # until the next hourly one, and reads never return it.
        assert c.stats()["cache_entries"] == 3 and c._get_sync("http://c.tld") is None

    def test_stats_purge_expired_rows_when_due(self, tmp_path, monkeypatch):
        now = [1_000_000.0]
        monkeypatch.setattr(rep.time, "time", lambda: now[0])
        monkeypatch.setattr(rep, "CACHE_TTL_SEC", 24 * 3600)
        c = rep.Cache(str(tmp_path / "c.db"))
        c._put_sync("http://old.tld", {"score": 0.0})
        now[0] += 24 * 3600 + 10
        assert c.stats()["cache_entries"] == 0  # no write since, still purged

    def test_purge_keeps_the_newest_rows_up_to_the_limit(self, tmp_path, monkeypatch):
        now = [1_000_000.0]
        monkeypatch.setattr(rep.time, "time", lambda: now[0])
        monkeypatch.setattr(rep, "CACHE_MAX_ROWS", 3)
        c = rep.Cache(str(tmp_path / "c.db"))
        c._last_purge = now[0]  # no purge during the writes
        for i in range(6):
            now[0] += 1
            c._put_sync(f"http://h{i}.tld", {"score": 0.0})
        assert c.stats()["cache_entries"] == 6  # the limit is applied by the purge
        now[0] += c.PURGE_EVERY_SEC
        c.purge_if_due()
        assert c.stats()["cache_entries"] == 3
        assert c._get_sync("http://h2.tld") is None and c._get_sync("http://h3.tld")

    def test_no_row_limit_when_set_to_zero(self, tmp_path, monkeypatch):
        monkeypatch.setattr(rep, "CACHE_MAX_ROWS", 0)
        c = rep.Cache(str(tmp_path / "c.db"))
        for i in range(5):
            c._put_sync(f"http://h{i}.tld", {"score": 0.0})
        c._purge_sync()
        assert c.stats()["cache_entries"] == 5

    def test_row_limit_default(self):
        assert rep.CACHE_MAX_ROWS == 50000

    def test_self_heals_if_table_dropped(self, tmp_path):
        import sqlite3

        path = str(tmp_path / "c.db")
        c = rep.Cache(path)
        with sqlite3.connect(path) as db:
            db.execute("DROP TABLE reputation_cache")
        assert c._get_sync("http://x.tld") is None
        c._put_sync("http://x.tld", {"score": 0.0})
        assert c.stats()["cache_entries"] == 1

    def test_stats_self_heals_if_table_dropped(self, tmp_path):
        import sqlite3

        path = str(tmp_path / "c.db")
        c = rep.Cache(path)
        with sqlite3.connect(path) as db:
            db.execute("DROP TABLE reputation_cache")
        c._last_purge = rep.time.time()  # no purge to re-create it first
        assert c.stats() == {"cache_entries": 0}
        c._put_sync("http://x.tld", {"score": 0.0})
        assert c.stats()["cache_entries"] == 1

    def test_sync_and_async_calls_from_threads_do_not_collide(self, tmp_path, monkeypatch):
        # /health and /reputation/stats run in worker threads while the
        # event loop writes; every call must go through the same lock.
        from concurrent.futures import ThreadPoolExecutor

        c = rep.Cache(str(tmp_path / "c.db"))
        monkeypatch.setattr(c, "PURGE_EVERY_SEC", 0)  # purge on every call
        held = []
        real_connect = rep.sqlite3.connect

        def connect(*a, **kw):
            # Only one connection open at a time: no "database is locked".
            assert not held, "two connections at once"
            held.append(1)
            db = real_connect(*a, **kw)

            class Guard:
                def __enter__(self):
                    return db.__enter__()

                def __exit__(self, *exc):
                    try:
                        return db.__exit__(*exc)
                    finally:
                        db.close()
                        held.pop()

            return Guard()

        monkeypatch.setattr(rep.sqlite3, "connect", connect)

        def reads():
            for _ in range(20):
                c.stats()
                c.purge_if_due()

        async def writes(k):
            for j in range(20):
                await c.put(f"http://{k}-{j}.tld", {"score": 0.0})
                await c.get(f"http://{k}-{j}.tld")

        async def go():
            loop = asyncio.get_running_loop()
            with ThreadPoolExecutor(8) as pool:
                await asyncio.gather(
                    *(writes(k) for k in range(4)),
                    *(loop.run_in_executor(pool, reads) for _ in range(8)),
                )

        asyncio.run(go())
        assert c.stats()["cache_entries"] == 4 * 20


# GSB quota
class TestGsbQuota:
    def test_stops_at_limit_minus_buffer(self):
        async def go():
            q = rep.GsbQuota(limit=10, buffer=2)
            results = [await q.try_consume() for _ in range(10)]
            return q, results

        q, results = asyncio.run(go())
        assert results.count(True) == 8
        assert q.stats()["remaining"] == 0

    def test_resets_on_new_day(self):
        async def go():
            q = rep.GsbQuota(limit=3, buffer=0)
            for _ in range(3):
                await q.try_consume()
            assert await q.try_consume() is False
            q._day = "1999-01-01"  # simulate midnight UTC rollover
            return await q.try_consume()

        assert asyncio.run(go()) is True


# Cascade
class TestCascade:
    def test_normalize_adds_scheme(self, tmp_path):
        eng = make_engine(tmp_path)
        assert eng._normalize("  example.com/x ") == "http://example.com/x"
        assert eng._normalize("HTTPS://a.tld") == "HTTPS://a.tld"
        assert eng._normalize("   ") == ""

    def test_clean_url(self, tmp_path, offline):
        eng = make_engine(tmp_path, phishtank=FakePhishTank(set()), urlhaus=FakeUrlhaus(set()))
        [v] = asyncio.run(eng.check_urls(["https://ok.tld/"]))
        assert v["malicious"] is False
        assert v["score"] == 0.0
        assert set(v["tiers_run"]) == {"phishtank", "urlhaus", "spamhaus_dbl"}

    def test_gsb_hit_scores_one(self, tmp_path, offline):
        bad = "http://evil.tld/login"
        eng = make_engine(tmp_path, gsb=FakeGsb({bad}))
        [v] = asyncio.run(eng.check_urls([bad]))
        assert v["malicious"] is True
        assert v["score"] == 1.0
        assert v["sources"] == ["google_safe_browsing"]

    def test_single_fallback_hit(self, tmp_path, offline):
        bad = "http://phish.tld/"
        eng = make_engine(tmp_path, phishtank=FakePhishTank({bad}), urlhaus=FakeUrlhaus(set()))
        [v] = asyncio.run(eng.check_urls([bad]))
        assert v["malicious"] is True
        assert v["score"] == pytest.approx(0.6)  # 0.4 * 1 + 0.2
        assert "phishtank" in v["sources"]

    def test_two_fallback_hits_stack(self, tmp_path, offline):
        bad = "http://both.tld/"
        eng = make_engine(tmp_path, phishtank=FakePhishTank({bad}), urlhaus=FakeUrlhaus({bad}))
        [v] = asyncio.run(eng.check_urls([bad]))
        assert v["score"] == pytest.approx(1.0)  # 0.4 * 2 + 0.2

    def test_second_lookup_served_from_cache(self, tmp_path, offline):
        bad = "http://evil.tld/"
        gsb = FakeGsb({bad})
        eng = make_engine(tmp_path, gsb=gsb)

        async def go():
            await eng.check_urls([bad])
            return await eng.check_urls([bad])

        [v] = asyncio.run(go())
        assert v["cached"] is True
        assert v["malicious"] is True
        assert gsb.calls == 1  # quota not burned twice
        assert eng.stats()["cache"]["hits"] == 1

    def test_empty_input(self, tmp_path, offline):
        eng = make_engine(tmp_path)
        assert asyncio.run(eng.check_urls(["", "   "])) == []

    def test_no_httpx_returns_neutral(self, tmp_path, monkeypatch):
        monkeypatch.setattr(rep, "_HTTPX_AVAILABLE", False)
        eng = make_engine(tmp_path)
        [v] = asyncio.run(eng.check_urls(["http://x.tld"]))
        assert v["malicious"] is False
        assert v["note"] == "httpx not installed"


class TestGsbUnavailable:
    def test_clean_verdict_not_cached_when_gsb_did_not_answer(self, tmp_path, offline):
        gsb = FakeGsb(set(), down=True)
        eng = make_engine(tmp_path, gsb=gsb)
        asyncio.run(eng.check_urls(["http://evil.example/login"]))
        gsb.down = False
        gsb.bad = {"http://evil.example/login"}
        out = asyncio.run(eng.check_urls(["http://evil.example/login"]))
        assert out[0]["malicious"] is True
        assert gsb.calls == 2

    def test_one_scan_spends_at_most_the_per_scan_budget(self, tmp_path, offline, monkeypatch):
        monkeypatch.setattr(rep, "GSB_MAX_PER_SCAN", 3)
        gsb = FakeGsb(set())
        eng = make_engine(tmp_path, gsb=gsb)
        urls = [f"https://a.example/{i}" for i in range(5)] + [
            "https://b.example/",
            "https://c.example/",
        ]
        out = asyncio.run(eng.check_urls(urls))
        assert gsb.sent == urls[:3]  # the caller ranks them (rank_links)
        # the URLs Safe Browsing did not see are not stored as clean
        assert asyncio.run(eng.cache.get("https://a.example/4")) is None
        assert "gsb_clean" not in out[4]["tiers_run"]


class TestFallbackLimits:
    def test_one_dbl_lookup_per_host(self, tmp_path, offline):
        asked = []

        async def dbl(host):
            asked.append(host)
            if host == "bad.example":
                return {"source": "spamhaus_dbl", "threat_types": ["SOCIAL_ENGINEERING"]}
            return None

        offline.setattr(rep, "_spamhaus_dbl", dbl)
        eng = make_engine(tmp_path, phishtank=FakePhishTank(set()))
        urls = [f"https://bad.example/{i}" for i in range(6)] + [
            "https://ok.example/a",
            "https://ok.example/b",
        ]
        out = asyncio.run(eng.check_urls(urls))
        assert asked == ["bad.example", "ok.example"]
        # every URL of the listed host still gets the listing
        assert [v["malicious"] for v in out] == [True] * 6 + [False] * 2
        assert all("spamhaus_dbl" in v["tiers_run"] for v in out)

    def test_urlhaus_is_asked_about_the_first_urls_only(self, tmp_path, offline):
        offline.setattr(rep, "URLHAUS_MAX_PER_SCAN", 3)
        urls = [f"https://h{i}.example/" for i in range(5)]

        class Recording(FakeUrlhaus):
            asked: list[str] = []

            async def check(self, url):
                self.asked.append(url)
                return await super().check(url)

        urlhaus = Recording({urls[1], urls[4]})
        eng = make_engine(tmp_path, phishtank=FakePhishTank(set()), urlhaus=urlhaus)
        out = asyncio.run(eng.check_urls(urls))
        assert sorted(urlhaus.asked) == urls[:3]  # the caller's order decides
        assert [v["malicious"] for v in out] == [False, True, False, False, False]
        assert ["urlhaus" in v["tiers_run"] for v in out] == [True] * 3 + [False] * 2
        # a URL URLhaus was not asked about is not stored as clean
        assert asyncio.run(eng.cache.get(urls[0])) is not None
        assert asyncio.run(eng.cache.get(urls[3])) is None

    def test_urlhaus_requests_are_bounded(self, tmp_path, offline):
        offline.setattr(rep, "URLHAUS_CONCURRENCY", 2)
        running = peak = 0

        class Slow(FakeUrlhaus):
            async def check(self, url):
                nonlocal running, peak
                running += 1
                peak = max(peak, running)
                await asyncio.sleep(0)
                await asyncio.sleep(0)
                running -= 1
                return None

        eng = make_engine(tmp_path, urlhaus=Slow(set()))
        out = asyncio.run(eng.check_urls([f"https://h{i}.example/" for i in range(10)]))
        assert peak == 2 and len(out) == 10

    def test_defaults(self):
        assert rep.URLHAUS_MAX_PER_SCAN == 20 and rep.URLHAUS_CONCURRENCY == 8
