"""Thread-safe cache mapping file-content hash -> previously-computed verdict.

Home drives, profile shares, and deployed-config shares routinely contain
byte-identical files repeated across many hosts/paths (the same
``desktop.ini``, the same deployed ``web.config``, the same vendored
binary). Once the content engine has decoded and regex-matched one copy of
a given file's bytes, there's no need to pay that cost again for every
other copy encountered later in the same scan — only the cheap hash needs
to be recomputed, and the previous verdict (match / no-match) can be
replayed against the new file's own path/size/timestamps.

This only ever short-circuits the *content* classification stage (decode +
regex against file bytes). It does not skip the SMB read itself — the
bytes still have to be fetched once to compute the hash — so it saves CPU,
not network round-trips. See FileScanner.scan_with_data for the exact
conditions under which it is safe to use (no per-file RELAY targeting, no
cert/archive checks in play).
"""

import hashlib
import threading

from snaffler.analysis.model.file_result import FileResult

# Hard cap so a very long-running scan against huge numbers of unique
# files can't grow this cache without bound. On hit this is cheap to pay
# for; on overflow we just reset rather than implementing LRU eviction,
# since a working set reset costs one cache-miss generation, not
# correctness.
_DEFAULT_MAX_ENTRIES = 200_000


class ContentHashCache:
    """Maps a content digest to the previously-computed content verdict.

    ``None`` is a valid cached value (meaning "this exact content was
    already checked and found no content-rule match").
    """

    def __init__(self, max_entries: int = _DEFAULT_MAX_ENTRIES) -> None:
        self._cache: dict[bytes, FileResult | None] = {}
        self._lock = threading.Lock()
        self._max_entries = max_entries
        self._hits = 0
        self._misses = 0

    @staticmethod
    def hash_data(data: bytes) -> bytes:
        """Cheap, non-cryptographic content digest (collision resistance,
        not security, is all that's needed here)."""
        return hashlib.blake2b(data, digest_size=16).digest()

    def get(self, digest: bytes) -> tuple[bool, "FileResult | None"]:
        """Returns ``(hit, cached_value)``. Check ``hit`` — ``cached_value``
        is legitimately ``None`` on a hit that previously found no match."""
        with self._lock:
            if digest in self._cache:
                self._hits += 1
                return True, self._cache[digest]
            self._misses += 1
            return False, None

    def put(self, digest: bytes, result: "FileResult | None") -> None:
        with self._lock:
            if len(self._cache) >= self._max_entries:
                self._cache.clear()
            self._cache[digest] = result

    def __len__(self) -> int:
        with self._lock:
            return len(self._cache)

    @property
    def hits(self) -> int:
        return self._hits

    @property
    def misses(self) -> int:
        return self._misses
