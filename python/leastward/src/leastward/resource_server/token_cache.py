"""Bounded cache of verified tokens, so a resource server verifies a token once.

`verify_token` and `verify_authorization` take a `TokenCache`: a token found
there skips decompression, signature verification and the reading of its
blocks; only its expiry is compared with the time. Listings and calls
authorize as without a cache.

Implementation details:
    - entries are keyed by the SHA-256 digest of the token's text (spaces
      around it trimmed), the server name, the resource URI and the block
      limit, which the issuer trust check, the audience check and the block
      count depend on: a key holds 32 bytes whatever the token's size. A hit returns the token
      whose text has the digest, so another text could only take its place
      through a second preimage of SHA-256. A plain and a compressed form
      of one token are two entries. Only verified tokens are stored.
    - the size is the sum of the cached tokens' decompressed sizes, in
      bytes; storing past `max_size` drops the least recently used entries,
      and a token larger than `max_size` is not stored. A verified token
      takes about 17 times its decompressed size in memory (measured in
      `benchmarks/overhead`), so the default 4 MiB is about 70 MiB.
    - expiry: an entry holds the earliest date of the token's expiry checks;
      a lookup past it drops the entry and misses, so the caller verifies
      again and gets the same `TokenError` as without a cache.
    - trusted issuers: the cache remembers the dictionary it was filled
      against and empties itself when a lookup or a store comes with
      another one (compared by identity). A dictionary changed in place is
      not noticed: replace it, or call `clear()`.
    - one lock guards the entries; verification runs outside it, so two
      verifications of a token missing from the cache both run.

Usage tips:
    cache = TokenCache()                        # DEFAULT_TOKEN_CACHE_SIZE
    cache = TokenCache(max_size=16 * 1024 * 1024)
    token, issuer = verify_token(token_b64, issuer_by_key_id_dict, "orders",
                                 cache=cache)
    cache.size, len(cache)                      # bytes held, entries
    cache.clear()
"""

import threading
from collections import OrderedDict
from dataclasses import dataclass

# default most decompressed token bytes a TokenCache holds: 4 MiB, about
# 70 MiB of memory (a verified token takes about 17 times its decompressed
# size: biscuit-auth keeps the serialized blocks and their parsed Datalog)
DEFAULT_TOKEN_CACHE_SIZE = 4 * 1024 * 1024


@dataclass(frozen=True)
class _Entry:
    token: object
    issuer: object
    expires_at: int | None
    size: int


class TokenCache:
    """Verified tokens by digest of their text, server name, resource URI and block limit.

    Args:
        max_size (int): Most bytes the cached tokens hold in all, counted
            decompressed; the least recently used are dropped past it.

    Raises:
        ValueError: `max_size` is not a positive integer.
    """

    def __init__(self, max_size=DEFAULT_TOKEN_CACHE_SIZE):
        if isinstance(max_size, bool) or not isinstance(max_size, int) or max_size <= 0:
            raise ValueError("max_size must be a positive integer")

        self.max_size = max_size
        self._entry_by_key_dict = OrderedDict()
        self._size = 0
        self._issuer_by_key_id_dict = None
        self._lock = threading.Lock()

    def __len__(self):
        return len(self._entry_by_key_dict)

    @property
    def size(self):
        """Bytes the cached tokens hold, counted decompressed."""
        return self._size

    def get(self, key, issuer_by_key_id_dict, now):
        """Return the cached `(token, issuer)` of `key`, or None.

        Args:
            key (tuple): The SHA-256 digest of the token's text, the server
                name, the resource URI and the block limit.
            issuer_by_key_id_dict (dict[int, TrustedIssuer]): The trusted
                issuers of this verification; other ones than the cache's
                empty it.
            now (int): Unix seconds; an entry past its expiry is dropped.
        """
        with self._lock:
            self._use_issuers(issuer_by_key_id_dict)
            entry = self._entry_by_key_dict.get(key)
            if entry is None:
                return None

            if entry.expires_at is not None and now > entry.expires_at:
                self._remove(key)
                return None

            self._entry_by_key_dict.move_to_end(key)
            return entry.token, entry.issuer

    def put(self, key, issuer_by_key_id_dict, token, issuer, expires_at, size):
        """Store a verified token, dropping the least recently used past `max_size`.

        Args:
            key (tuple): The SHA-256 digest of the token's text, the server
                name, the resource URI and the block limit.
            issuer_by_key_id_dict (dict[int, TrustedIssuer]): The trusted
                issuers it was verified against.
            token (Biscuit): The verified token.
            issuer (TrustedIssuer): Its issuer.
            expires_at (int | None): Unix seconds of its earliest expiry
                check, None without one.
            size (int): Its decompressed size in bytes; a token larger than
                `max_size` is not stored.
        """
        if size > self.max_size:
            return

        with self._lock:
            self._use_issuers(issuer_by_key_id_dict)
            if key in self._entry_by_key_dict:
                self._remove(key)
            self._entry_by_key_dict[key] = _Entry(token, issuer, expires_at, size)
            self._size += size
            while self._size > self.max_size:
                _, dropped = self._entry_by_key_dict.popitem(last=False)
                self._size -= dropped.size

    def clear(self):
        """Drop every entry."""
        with self._lock:
            self._entry_by_key_dict.clear()
            self._size = 0

    def _use_issuers(self, issuer_by_key_id_dict):
        if issuer_by_key_id_dict is not self._issuer_by_key_id_dict:
            self._entry_by_key_dict.clear()
            self._size = 0
            self._issuer_by_key_id_dict = issuer_by_key_id_dict

    def _remove(self, key):
        self._size -= self._entry_by_key_dict.pop(key).size
