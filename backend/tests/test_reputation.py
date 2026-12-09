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
    eng.budget = rep.ClientBudget(0)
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

    def test_purge_gives_the_freed_pages_back_to_the_disk(self, tmp_path, monkeypatch):
        import os
        import sqlite3

        path = str(tmp_path / "c.db")
        c = rep.Cache(path)
        with sqlite3.connect(path) as db:
            assert db.execute("PRAGMA auto_vacuum").fetchone()[0] == 2  # incremental
        c._last_purge = rep.time.time()  # no purge during the writes
        for i in range(400):
            c._put_sync(f"http://h{i}.tld/" + "p" * 200, {"score": 0.0, "pad": "x" * 2000})
        full = os.path.getsize(path)
        monkeypatch.setattr(rep, "CACHE_MAX_ROWS", 5)
        c._purge_sync()
        assert c.stats()["cache_entries"] == 5
        with sqlite3.connect(path) as db:
            assert db.execute("PRAGMA freelist_count").fetchone()[0] == 0
        assert os.path.getsize(path) < full / 10

    def test_an_existing_cache_file_is_switched_to_auto_vacuum_once(self, tmp_path, monkeypatch):
        import os
        import sqlite3

        path = str(tmp_path / "c.db")
        # A file made by an earlier version: same table, no auto_vacuum.
        with sqlite3.connect(path) as db:
            db.execute(
                "CREATE TABLE reputation_cache (url TEXT PRIMARY KEY, "
                "verdict TEXT NOT NULL, stored_at INTEGER NOT NULL)"
            )
            db.executemany(
                "INSERT INTO reputation_cache VALUES (?, ?, ?)",
                [
                    (
                        f"http://h{i}.tld",
                        '{"score": 0.0, "pad": "' + "x" * 2000 + '"}',
                        int(rep.time.time()),
                    )
                    for i in range(300)
                ],
            )
            assert db.execute("PRAGMA auto_vacuum").fetchone()[0] == 0
        c = rep.Cache(path)
        assert c.stats()["cache_entries"] == 300  # the rows survive the rebuild
        assert c._get_sync("http://h7.tld")["score"] == 0.0
        full = os.path.getsize(path)
        monkeypatch.setattr(rep, "CACHE_MAX_ROWS", 5)
        c._purge_sync()
        assert os.path.getsize(path) < full / 10

    def test_a_large_existing_file_is_left_alone(self, tmp_path, monkeypatch):
        import sqlite3

        path = str(tmp_path / "c.db")
        with sqlite3.connect(path) as db:
            db.execute("CREATE TABLE other (x)")
        monkeypatch.setattr(rep.Cache, "VACUUM_AT_OPEN_MAX_BYTES", 1)
        c = rep.Cache(path)
        with sqlite3.connect(path) as db:
            assert db.execute("PRAGMA auto_vacuum").fetchone()[0] == 0
        c._put_sync("http://x.tld", {"score": 0.0})
        c._purge_sync()  # incremental_vacuum is a no-op there, not an error
        assert c.stats()["cache_entries"] == 1

    def test_a_file_that_cannot_be_rebuilt_still_works(self, tmp_path, monkeypatch):
        import sqlite3

        path = str(tmp_path / "c.db")
        with sqlite3.connect(path) as db:
            db.execute("CREATE TABLE other (x)")

        def no_size(_path):
            raise OSError("gone")

        monkeypatch.setattr(rep.os.path, "getsize", no_size)
        c = rep.Cache(path)
        c._put_sync("http://x.tld", {"score": 0.0})
        assert c.stats()["cache_entries"] == 1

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

    def test_many_urls_are_read_and_written_at_once(self, tmp_path, monkeypatch):
        c = rep.Cache(str(tmp_path / "c.db"))
        urls = [f"http://h{i}.tld/p?q='{i}" for i in range(1203)]
        asyncio.run(c.put_many((u, {"score": i, "cached": True}) for i, u in enumerate(urls)))
        assert c.stats()["cache_entries"] == 1203
        # More URLs than one statement takes: read in several, same answer.
        statements = []
        real = c._run

        def counting(work):
            def traced(db):
                db.set_trace_callback(statements.append)
                try:
                    return work(db)
                finally:
                    db.set_trace_callback(None)

            return real(traced)

        monkeypatch.setattr(c, "_run", counting)
        found = asyncio.run(c.get_many([*urls, "http://absent.tld/", urls[0]]))
        assert len([q for q in statements if q.startswith("SELECT url")]) == 3  # 500 + 500 + 204
        assert set(found) == set(urls)
        assert all(
            found[u]["score"] == i and found[u]["cached"] is True for i, u in enumerate(urls)
        )
        # The same rows as one get() per URL.
        assert found[urls[7]] == asyncio.run(c.get(urls[7]))
        assert asyncio.run(c.get_many([])) == {}
        asyncio.run(c.put_many([]))

    def test_put_many_is_one_transaction_and_replaces_like_put(self, tmp_path, monkeypatch):
        c = rep.Cache(str(tmp_path / "c.db"))
        asyncio.run(c.put("http://a.tld", {"score": 0.1}))
        asyncio.run(
            c.put_many(
                [
                    ("http://a.tld", {"score": 0.2, "gsb_skipped": "client_budget"}),
                    ("http://b.tld", {"score": 0.3, "cached_age_sec": 4}),
                    ("http://a.tld", {"score": 0.4}),
                ]
            )
        )
        found = asyncio.run(c.get_many(["http://a.tld", "http://b.tld"]))
        assert found["http://a.tld"]["score"] == 0.4 and "gsb_skipped" not in found["http://a.tld"]
        assert found["http://b.tld"]["cached_age_sec"] < 4 and c.stats()["cache_entries"] == 2
        # A row that cannot be stored leaves none of its batch behind.
        with pytest.raises(rep.sqlite3.Error):
            asyncio.run(c.put_many([("http://c.tld", {"score": 0.0}), (object(), {"score": 0.0})]))
        assert c.stats()["cache_entries"] == 2
        # Expired rows are not returned, whatever the way they are asked for.
        monkeypatch.setattr(rep, "CACHE_TTL_SEC", 0)
        assert asyncio.run(c.get_many(["http://a.tld", "http://b.tld"])) == {}

    def test_one_connection_is_kept_and_opened_again_after_an_error(self, tmp_path, monkeypatch):
        c = rep.Cache(str(tmp_path / "c.db"))
        opened = []
        real_connect = rep.sqlite3.connect
        monkeypatch.setattr(
            rep.sqlite3, "connect", lambda *a, **kw: opened.append(kw) or real_connect(*a, **kw)
        )
        for i in range(5):
            c._put_sync(f"http://h{i}.tld", {"score": 0.0})
            assert c._get_sync(f"http://h{i}.tld") is not None
        c.stats()
        c._purge_sync()
        assert opened == []  # the one opened with the cache served them all
        # A connection that stopped working: the call that finds out
        # opens another and still answers.
        first = c._db
        first.close()
        assert c._get_sync("http://h0.tld")["cached"] is True
        assert opened == [{"check_same_thread": False}] and c._db is not first
        c._db.close()
        c._put_sync("http://again.tld", {"score": 0.0})
        assert c.stats()["cache_entries"] == 6 and len(opened) == 2
        # Closed on purpose (shutdown), then used again.
        c.close()
        assert c._db is None
        c.close()
        assert c.stats()["cache_entries"] == 6 and len(opened) == 3

    def test_a_cache_file_deleted_under_the_open_connection_is_made_again(self, tmp_path):
        import os

        path = str(tmp_path / "c.db")
        c = rep.Cache(path)
        c._put_sync("http://a.tld", {"score": 0.0})
        os.remove(path)
        # Not served from the deleted file the connection still holds.
        assert c._get_sync("http://a.tld") is None
        c._put_sync("http://b.tld", {"score": 0.0})
        assert os.path.exists(path)
        assert rep.Cache(path)._get_sync("http://b.tld") is not None

    def test_an_error_that_stays_is_raised_after_one_new_connection(self, tmp_path, monkeypatch):
        c = rep.Cache(str(tmp_path / "c.db"))
        tries = []

        def failing(db):
            tries.append(db)
            raise rep.sqlite3.OperationalError("disk I/O error")

        with pytest.raises(rep.sqlite3.OperationalError):
            c._run(failing)
        assert len(tries) == 2 and tries[0] is not tries[1]
        assert c._get_sync("http://a.tld") is None  # the cache still works

    def test_many_threads_share_the_connection_one_at_a_time(self, tmp_path):
        from concurrent.futures import ThreadPoolExecutor

        c = rep.Cache(str(tmp_path / "c.db"))
        inside = []
        real = c._run

        def one_at_a_time(work):
            assert not inside, "two threads on the connection at once"
            inside.append(1)
            try:
                return real(work)
            finally:
                inside.pop()

        c._run = one_at_a_time

        def worker(k):
            urls = [f"http://{k}-{j}.tld" for j in range(50)]
            c._put_many_sync([(u, {"score": k}) for u in urls])
            for _ in range(5):
                assert len(c._get_many_sync(urls)) == 50
                c.stats()
            return k

        with ThreadPoolExecutor(8) as pool:
            assert sorted(pool.map(worker, range(8))) == list(range(8))
        assert c.stats()["cache_entries"] == 400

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

    def test_a_scan_of_a_hundred_links_goes_to_the_cache_twice(
        self, tmp_path, offline, monkeypatch
    ):
        eng = make_engine(tmp_path, gsb=FakeGsb(set()))
        monkeypatch.setattr(rep, "GSB_MAX_PER_SCAN", 200)
        hops = []
        real = asyncio.to_thread

        async def to_thread(fn, *a, **kw):
            hops.append(fn.__name__)
            return await real(fn, *a, **kw)

        monkeypatch.setattr(rep.asyncio, "to_thread", to_thread)
        urls = [f"https://h{i}.tld/" for i in range(100)]
        out = asyncio.run(eng.check_urls([*urls, urls[0]]))
        assert hops == ["_get_many_sync", "_put_many_sync"]
        assert [v["url"] for v in out] == [*urls, urls[0]] and not any(v["cached"] for v in out)
        assert (eng._hits, eng._misses) == (0, 101)  # counted per link, as before
        out = asyncio.run(eng.check_urls(urls))
        assert hops == ["_get_many_sync", "_put_many_sync", "_get_many_sync"]
        assert all(v["cached"] for v in out) and (eng._hits, eng._misses) == (100, 101)

    def test_shutdown_closes_the_cache_connection(self, tmp_path, offline):
        eng = make_engine(tmp_path)
        asyncio.run(eng.check_urls(["https://a.tld/"]))
        assert eng.cache._db is not None
        asyncio.run(eng.shutdown())
        assert eng.cache._db is None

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


# Safe Browsing budget per client
class TestClientBudget:
    def test_grants_up_to_the_limit_then_nothing(self):
        b = rep.ClientBudget(5)
        assert b.take("198.51.100.1", 3, now=0) == 3
        assert b.take("198.51.100.1", 3, now=1) == 2
        assert b.take("198.51.100.1", 3, now=2) == 0
        assert b.stats() == {"per_hour": 5, "clients": 1, "links_not_sent": 4}

    def test_each_client_has_its_own(self):
        b = rep.ClientBudget(2)
        assert b.take("198.51.100.1", 2, now=0) == 2
        assert b.take("198.51.100.2", 2, now=0) == 2

    def test_a_new_hour_starts_again(self):
        b = rep.ClientBudget(2)
        assert b.take("198.51.100.1", 2, now=0) == 2
        assert b.take("198.51.100.1", 1, now=3599) == 0
        assert b.take("198.51.100.1", 2, now=3600) == 2

    def test_zero_means_no_budget_and_nothing_tracked(self):
        b = rep.ClientBudget(0)
        assert b.take("198.51.100.1", 1000, now=0) == 1000
        assert b.stats()["clients"] == 0

    def test_unknown_client_is_not_limited(self):
        b = rep.ClientBudget(1)
        assert b.take("", 10, now=0) == 10
        assert b.stats()["clients"] == 0

    def test_tracked_clients_are_capped(self):
        b = rep.ClientBudget(5, max_clients=3)
        for i in range(10):
            b.take(f"198.51.100.{i}", 1, now=i)
        assert b.stats()["clients"] == 3
        # The most recent ones are kept, with their count.
        assert b.take("198.51.100.9", 5, now=10) == 4

    def test_finished_hours_are_forgotten_first(self):
        b = rep.ClientBudget(5, max_clients=3)
        b.take("old-1", 1, now=0)
        b.take("old-2", 1, now=1)
        b.take("recent", 5, now=3000)
        b.take("new", 1, now=3700)
        assert set(b._clients) == {"recent", "new"}
        assert b.take("recent", 1, now=3701) == 0

    def test_over_budget_skips_safe_browsing_only(self, tmp_path, offline):
        bad = "http://bad.tld/login"
        gsb = FakeGsb(set())
        eng = make_engine(
            tmp_path, gsb=gsb, phishtank=FakePhishTank({bad}), urlhaus=FakeUrlhaus(set())
        )
        eng.budget = rep.ClientBudget(2)
        first = ["https://a.tld/", "https://b.tld/"]
        asyncio.run(eng.check_urls(first, "198.51.100.7"))
        assert gsb.sent == first

        [v, clean] = asyncio.run(eng.check_urls([bad, "https://c.tld/"], "198.51.100.7"))
        assert gsb.sent == first and gsb.calls == 1
        # The other feeds still ran and found it.
        assert v["malicious"] is True and "phishtank" in v["sources"]
        assert "gsb_clean" not in clean["tiers_run"]
        assert {"phishtank", "urlhaus"} <= set(clean["tiers_run"])

    def test_a_link_left_out_is_not_cached_as_clean(self, tmp_path, offline):
        gsb = FakeGsb(set())
        eng = make_engine(tmp_path, gsb=gsb, urlhaus=FakeUrlhaus(set()))
        eng.budget = rep.ClientBudget(1)
        asyncio.run(eng.check_urls(["https://a.tld/"], "198.51.100.7"))
        asyncio.run(eng.check_urls(["https://later.tld/"], "198.51.100.7"))
        assert asyncio.run(eng.cache.get("https://later.tld/")) is None
        # Another client, with budget left, gets it checked and cached.
        [v] = asyncio.run(eng.check_urls(["https://later.tld/"], "198.51.100.8"))
        assert "gsb_clean" in v["tiers_run"] and v["cached"] is False
        assert asyncio.run(eng.cache.get("https://later.tld/")) is not None

    def test_what_is_left_of_the_budget_is_still_sent(self, tmp_path, offline):
        gsb = FakeGsb(set())
        eng = make_engine(tmp_path, gsb=gsb)
        eng.budget = rep.ClientBudget(3)
        urls = [f"https://h{i}.tld/" for i in range(5)]
        out = asyncio.run(eng.check_urls(urls, "198.51.100.7"))
        assert gsb.sent == urls[:3]
        assert ["gsb_clean" in v["tiers_run"] for v in out] == [True] * 3 + [False] * 2

    def test_a_link_left_out_says_so_in_its_verdict(self, tmp_path, offline):
        import fusion

        bad = "https://bad.tld/login"
        gsb = FakeGsb(set())
        eng = make_engine(tmp_path, gsb=gsb, phishtank=FakePhishTank({bad}))
        eng.budget = rep.ClientBudget(1)
        out = asyncio.run(eng.check_urls(["https://a.tld/", "https://b.tld/", bad], "198.51.100.7"))
        assert [v.get("gsb_skipped") for v in out] == [None, "client_budget", "client_budget"]
        assert fusion.summarize_reputation(out).as_dict()["gsb_budget_skipped"] == 2
        # The flagged one is cached (a hit is a hit), without the marker:
        # it described that client's hour, not the URL.
        cached = asyncio.run(eng.cache.get(bad))
        assert cached["malicious"] is True and "gsb_skipped" not in cached
        [again] = asyncio.run(eng.check_urls([bad], "198.51.100.9"))
        assert again["cached"] is True and "gsb_skipped" not in again

    def test_the_per_scan_cap_is_not_reported_as_a_budget_skip(
        self, tmp_path, offline, monkeypatch
    ):
        import fusion

        monkeypatch.setattr(rep, "GSB_MAX_PER_SCAN", 2)
        eng = make_engine(tmp_path, gsb=FakeGsb(set()))
        eng.budget = rep.ClientBudget(50)
        out = asyncio.run(eng.check_urls([f"https://h{i}.tld/" for i in range(4)], "198.51.100.7"))
        assert all("gsb_skipped" not in v for v in out)
        assert fusion.summarize_reputation(out).as_dict()["gsb_budget_skipped"] == 0

    def test_links_safe_browsing_did_not_answer_for_say_so(self, tmp_path, offline, monkeypatch):
        """The daily quota is spent, or the request failed: the links of
        the batch are marked, those past the cap per scan are not."""
        import fusion

        monkeypatch.setattr(rep, "GSB_MAX_PER_SCAN", 2)
        bad = "https://bad.tld/login"
        urls = ["https://a.tld/", bad, "https://c.tld/"]

        down = make_engine(tmp_path / "down", gsb=FakeGsb(set(), down=True))
        down.phishtank = FakePhishTank({bad})
        out = asyncio.run(down.check_urls(urls, "198.51.100.7"))
        assert [v.get("gsb_skipped") for v in out] == ["no_answer", "no_answer", None]
        summary = fusion.summarize_reputation(out).as_dict()
        assert summary["gsb_unanswered"] == 2 and summary["gsb_budget_skipped"] == 0
        # The other feeds still ran, and nothing is cached as clean.
        assert out[1]["malicious"] is True and "gsb_clean" not in out[0]["tiers_run"]
        assert asyncio.run(down.cache.get("https://a.tld/")) is None
        assert "gsb_skipped" not in asyncio.run(down.cache.get(bad))

        # The real client with its daily quota spent: no request leaves.
        spent = make_engine(tmp_path / "spent")
        spent.quota = rep.GsbQuota(limit=10, buffer=10)
        spent.gsb = rep.GoogleSafeBrowsing("test-key", spent.quota)
        out = asyncio.run(spent.check_urls(urls, "198.51.100.7"))
        assert [v.get("gsb_skipped") for v in out] == ["no_answer", "no_answer", None]

    def test_an_answer_or_no_safe_browsing_at_all_marks_nothing(self, tmp_path, offline):
        import fusion

        urls = ["https://a.tld/", "https://b.tld/"]
        for name, gsb in (("up", FakeGsb(set())), ("none", None)):
            eng = make_engine(tmp_path / name, gsb=gsb)
            out = asyncio.run(eng.check_urls(urls, "198.51.100.7"))
            assert all("gsb_skipped" not in v for v in out), name
            summary = fusion.summarize_reputation(out).as_dict()
            assert summary["gsb_unanswered"] == 0 and summary["gsb_budget_skipped"] == 0
        # Both counts together: one link past the budget, one unanswered.
        eng = make_engine(tmp_path / "both", gsb=FakeGsb(set(), down=True))
        eng.budget = rep.ClientBudget(1)
        out = asyncio.run(eng.check_urls(urls, "198.51.100.7"))
        assert [v.get("gsb_skipped") for v in out] == ["no_answer", "client_budget"]
        summary = fusion.summarize_reputation(out).as_dict()
        assert summary["gsb_unanswered"] == 1 and summary["gsb_budget_skipped"] == 1

    def test_cached_links_cost_nothing(self, tmp_path, offline):
        gsb = FakeGsb(set())
        eng = make_engine(tmp_path, gsb=gsb)
        eng.budget = rep.ClientBudget(1)
        for _ in range(3):
            [v] = asyncio.run(eng.check_urls(["https://a.tld/"], "198.51.100.7"))
        assert v["cached"] is True and gsb.calls == 1
        assert eng.budget.stats()["links_not_sent"] == 0

    def test_stats_show_the_budget(self, tmp_path, offline):
        eng = make_engine(tmp_path, gsb=FakeGsb(set()))
        eng.budget = rep.ClientBudget(1)
        asyncio.run(eng.check_urls(["https://a.tld/", "https://b.tld/"], "198.51.100.7"))
        assert eng.stats()["gsb"]["client_budget"] == {
            "per_hour": 1,
            "clients": 1,
            "links_not_sent": 1,
        }

    def test_default_setting(self):
        assert rep.GSB_CLIENT_HOURLY == 150
