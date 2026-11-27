from snaffler.analysis.content_cache import ContentHashCache
from snaffler.analysis.model.file_result import FileResult
from snaffler.classifiers.rules import Triage


def make_result(rule_name="FindPassword", triage=Triage.RED, match="password"):
    return FileResult(
        file_path="//srv/share/original.txt",
        size=10,
        modified=None,
        triage=triage,
        rule_name=rule_name,
        match=match,
        context="...password=secret...",
    )


def test_miss_then_hit():
    cache = ContentHashCache()
    digest = ContentHashCache.hash_data(b"hello world")

    hit, value = cache.get(digest)
    assert hit is False
    assert value is None
    assert cache.misses == 1
    assert cache.hits == 0

    cache.put(digest, make_result())

    hit, value = cache.get(digest)
    assert hit is True
    assert isinstance(value, FileResult)
    assert value.rule_name == "FindPassword"
    assert cache.hits == 1


def test_negative_cache_entry_is_a_valid_hit():
    """Caching 'no match found' (None) must be distinguishable from a miss."""
    cache = ContentHashCache()
    digest = ContentHashCache.hash_data(b"boring content")

    cache.put(digest, None)

    hit, value = cache.get(digest)
    assert hit is True
    assert value is None


def test_different_content_different_digest():
    d1 = ContentHashCache.hash_data(b"content A")
    d2 = ContentHashCache.hash_data(b"content B")
    assert d1 != d2


def test_identical_content_same_digest():
    d1 = ContentHashCache.hash_data(b"same bytes")
    d2 = ContentHashCache.hash_data(b"same bytes")
    assert d1 == d2


def test_overflow_clears_rather_than_errors():
    cache = ContentHashCache(max_entries=2)
    cache.put(b"\x01" * 16, make_result())
    cache.put(b"\x02" * 16, make_result())
    assert len(cache) == 2

    # Exceeding max_entries clears and starts fresh rather than growing
    # unbounded or raising.
    cache.put(b"\x03" * 16, make_result())
    assert len(cache) == 1


def test_len_reports_entry_count():
    cache = ContentHashCache()
    assert len(cache) == 0
    cache.put(ContentHashCache.hash_data(b"x"), None)
    assert len(cache) == 1
