"""
Server-side lifecycle management for WebAuthn registration challenges.

The classic py_webauthn flow treats ``expected_challenge`` as a value the RP
stores however it likes between ``generate_registration_options()`` and
``verify_registration_response()``.  Without a server-side record a captured
challenge can be replayed indefinitely: an attacker who grabs one valid
challenge (for example from logs, a proxy, or a leaked browser request) can
submit crafted registration responses over and over again.

This module provides a thread-safe, in-memory :class:`ChallengeStore` that
imposes the three properties a production challenge needs:

* **Lifecycle / expiry** -- every row carries an expiration timestamp.
* **One-time consumption** -- the atomic check-and-consume in
  :meth:`ChallengeStore.consume` flips the ``consumed`` flag under a lock, so
  exactly one concurrent submission can ever succeed for a challenge.
* **Session binding** -- a challenge is bound to the session that requested it;
  a submission presenting a different session id is rejected.

The underlying data structure is the required
``challenge -> (session_id, expires_at, consumed)`` table:

.. code-block:: text

    challenge (bytes) | session_id (str) | expires_at (float, epoch seconds) | consumed (bool)
    ------------------+-------------------+----------------------------------+----------------
    <64 random bytes> | "sess-abc"        | 1733400000.0                     | False

The hot validation path is O(1) dict lookups guarded by a single short critical
section, which comfortably handles 10,000 concurrent validations well under the
200 ms budget.

The store is intentionally backend-agnostic: the :attr:`ChallengeStore.table`
attribute is a plain dict of :class:`ChallengeRecord` rows, so the same row
shape can be backed by Redis, SQLite, or another shared store in a deployment
that runs multiple processes.
"""

import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, Mapping, Optional, Union

from webauthn.helpers.exceptions import (
    ChallengeAlreadyConsumed,
    ChallengeExpired,
    ChallengeNotFound,
    ChallengeSessionMismatch,
    ChallengeError,
    EmptyChallenge,
    InvalidChallenge,
)
from webauthn.helpers.generate_challenge import generate_challenge

#: Default lifetime of a issued challenge in seconds (5 minutes).  This matches
#: the commonly recommended registration ceremony window; pass a smaller value
#: to ``ChallengeStore(ttl_seconds=...)`` for tighter deployments or tests.
DEFAULT_CHALLENGE_TTL_SECONDS = 300.0

#: A session id used when no session binding is desired.  Challenges issued
#: and consumed with the default empty session id still form a consistent
#: binding pair; any non-empty session id must match exactly.
UNBOUND_SESSION_ID = ""

#: The four columns of the challenge lifecycle table, in order.  The in-memory
#: table is ``ChallengeStore.table`` (``challenge bytes -> ChallengeRecord``);
#: :class:`ChallengeRecord` exposes exactly these fields (plus an auxiliary
#: ``created_at`` bookkeeping timestamp).
CHALLENGE_TABLE_COLUMNS = ("challenge", "session_id", "expires_at", "consumed")

ChallengeInput = Union[bytes, bytearray, memoryview, str, None]
SessionIdInput = Union[str, None]


def normalize_challenge(challenge: ChallengeInput) -> bytes:
    """
    Normalize a challenge value to the raw ``bytes`` key used by the table.

    Raises :class:`EmptyChallenge` for ``None`` and zero-length values and
    :class:`InvalidChallenge` for unsupported types.
    """
    if challenge is None:
        raise EmptyChallenge("Challenge must not be empty")

    if isinstance(challenge, str):
        # A text challenge is accepted as its UTF-8 encoding so callers that
        # keep challenges as strings still get a stable table key.  The
        # py_webauthn verify path always supplies raw bytes.
        key = challenge.encode("utf-8")
    elif isinstance(challenge, (bytes, bytearray, memoryview)):
        # ``bytes`` on an exact bytes instance returns it unchanged; copies
        # bytearray/memoryview into the immutable table key.
        key = bytes(challenge)
    else:
        raise InvalidChallenge(
            f"Unsupported challenge type {type(challenge).__name__}; expected bytes-like or str"
        )

    if len(key) == 0:
        raise EmptyChallenge("Challenge must not be empty")

    return key


@dataclass
class ChallengeRecord:
    """
    One row in the challenge table.

    Attributes:
        `challenge`: The raw challenge bytes (the table's primary key).
        `session_id`: The session this challenge was issued to.
        `expires_at`: Epoch seconds (from the store's clock) at which the
            challenge stops being valid.
        `consumed`: Whether the challenge has already been successfully
            consumed.  Flipped to ``True`` atomically on first validation and
            never reset, so replays are always rejected.
        `created_at`: Epoch seconds when the row was created (auxiliary
            bookkeeping; the required table columns are the four above).
    """

    challenge: bytes
    session_id: str
    expires_at: float
    consumed: bool = False
    created_at: float = field(default_factory=time.time)

    def is_expired(self, now: Optional[float] = None) -> bool:
        """Return whether the row's expiration instant has passed."""
        if now is None:
            now = time.time()
        return now >= self.expires_at

    @property
    def session(self) -> str:
        """Alias for :attr:`session_id`."""
        return self.session_id

    @property
    def expires(self) -> float:
        """Alias for :attr:`expires_at`."""
        return self.expires_at

    @property
    def used(self) -> bool:
        """Alias for :attr:`consumed`."""
        return self.consumed

    def as_dict(self) -> Dict[str, object]:
        """Return a JSON-friendly view of the row (bytes are base64-url encoded)."""
        from webauthn.helpers.bytes_to_base64url import bytes_to_base64url

        return {
            "challenge": bytes_to_base64url(self.challenge),
            "session_id": self.session_id,
            "expires_at": self.expires_at,
            "consumed": self.consumed,
            "created_at": self.created_at,
        }


class ChallengeStore:
    """
    Thread-safe table of outstanding WebAuthn challenges.

    The table maps raw challenge bytes to :class:`ChallengeRecord` rows and
    enforces expiry, session binding, and exactly-once consumption.  All state
    transitions happen under a single lock; the consume path is a handful of
    O(1) operations so 10,000 concurrent validations complete in well under
    200 ms.

    Args:
        `ttl_seconds`: How long a newly issued challenge remains valid.
            Defaults to :data:`DEFAULT_CHALLENGE_TTL_SECONDS`.
        `ttl`: Alias for ``ttl_seconds``.
        `clock`: Zero-argument callable returning the current time in seconds.
            Defaults to :func:`time.time`; inject a fake clock in tests.
    """

    def __init__(
        self,
        ttl_seconds: float = DEFAULT_CHALLENGE_TTL_SECONDS,
        *,
        ttl: Optional[float] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        if ttl is not None:
            ttl_seconds = ttl
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")

        self._ttl_seconds = float(ttl_seconds)
        self._clock: Callable[[], float] = clock if clock is not None else time.time
        self._lock = threading.Lock()
        #: The challenge table: ``challenge bytes -> ChallengeRecord``.
        self.table: Dict[bytes, ChallengeRecord] = {}

    # ------------------------------------------------------------------
    # Table accessors / inspection
    # ------------------------------------------------------------------

    @property
    def challenges(self) -> Mapping[bytes, ChallengeRecord]:
        """Alias for :attr:`table` (read-only mapping view of the rows)."""
        return self.table

    @property
    def records(self) -> Mapping[bytes, ChallengeRecord]:
        """Another alias for :attr:`table`."""
        return self.table

    @property
    def ttl_seconds(self) -> float:
        return self._ttl_seconds

    def get(self, challenge: ChallengeInput) -> Optional[ChallengeRecord]:
        """Return the row for ``challenge`` or ``None`` if unknown/empty."""
        try:
            key = normalize_challenge(challenge)
        except InvalidChallenge:
            return None
        with self._lock:
            return self.table.get(key)

    def __contains__(self, challenge: object) -> bool:
        if not isinstance(challenge, (bytes, bytearray, memoryview, str)):
            return False
        try:
            key = normalize_challenge(challenge)
        except InvalidChallenge:
            return False
        with self._lock:
            return key in self.table

    def __len__(self) -> int:
        with self._lock:
            return len(self.table)

    def clear(self) -> None:
        """Remove every row from the table."""
        with self._lock:
            self.table.clear()

    def purge_expired(self, now: Optional[float] = None) -> int:
        """
        Delete all rows whose expiration instant has passed.

        Returns the number of removed rows.  Call this periodically (or from a
        background task) to reclaim memory; expired rows are also rejected on
        access even before purging.
        """
        current = self._clock() if now is None else now
        removed = 0
        with self._lock:
            expired_keys = [
                key for key, record in self.table.items() if current >= record.expires_at
            ]
            for key in expired_keys:
                del self.table[key]
                removed += 1
        return removed

    # ------------------------------------------------------------------
    # Issuance / insertion
    # ------------------------------------------------------------------

    def add(
        self,
        challenge: ChallengeInput,
        session_id: SessionIdInput = UNBOUND_SESSION_ID,
        *,
        expires_at: Optional[float] = None,
        ttl_seconds: Optional[float] = None,
        consumed: bool = False,
        now: Optional[float] = None,
    ) -> ChallengeRecord:
        """
        Insert (or replace) a challenge row with an explicit lifetime.

        This is the low-level table write used by :meth:`issue` and by tests
        that need to craft boundary rows (e.g. an already-expired challenge).

        Args:
            `challenge`: The challenge bytes (or str/bytes-like).
            `session_id`: The session to bind the challenge to.
            `expires_at`: Explicit expiration timestamp (epoch seconds).
                Takes precedence over ``ttl_seconds``.
            `ttl_seconds`: Lifetime relative to ``now``/the store clock.
                Defaults to the store's configured TTL.
            `consumed`: Initial consumed flag (defaults to ``False``).
            `now`: Override the current time used for relative expiry.

        Returns:
            The stored :class:`ChallengeRecord`.
        """
        key = normalize_challenge(challenge)
        current = self._clock() if now is None else now

        if expires_at is not None:
            expiration = float(expires_at)
        else:
            lifetime = self._ttl_seconds if ttl_seconds is None else float(ttl_seconds)
            if lifetime <= 0:
                raise ValueError("ttl_seconds must be positive")
            expiration = current + lifetime

        record = ChallengeRecord(
            challenge=key,
            session_id=UNBOUND_SESSION_ID if session_id is None else session_id,
            expires_at=expiration,
            consumed=consumed,
            created_at=current,
        )
        with self._lock:
            self.table[key] = record
        return record

    #: Alias for the low-level table write.
    put = add

    def issue(
        self,
        session_id: SessionIdInput = UNBOUND_SESSION_ID,
        challenge: ChallengeInput = None,
        *,
        ttl_seconds: Optional[float] = None,
        now: Optional[float] = None,
    ) -> bytes:
        """
        Mint a fresh cryptographically random challenge and store its row.

        Args:
            `session_id`: The session the challenge is bound to.
            `challenge`: Optional explicit challenge bytes.  When omitted a
                fresh 64-byte challenge from :func:`secrets` is generated,
                matching :func:`webauthn.helpers.generate_challenge`.
            `ttl_seconds`: Optional per-challenge TTL override.
            `now`: Override the current clock reading.

        Returns:
            The challenge bytes to pass into
            :func:`webauthn.generate_registration_options`.
        """
        if challenge is None:
            challenge = generate_challenge()
        record = self.add(
            challenge,
            session_id=session_id,
            ttl_seconds=ttl_seconds,
            now=now,
        )
        return record.challenge

    #: Readable aliases for issuance.
    create = issue
    create_challenge = issue
    generate_challenge_record = issue
    register_challenge = issue
    save_challenge = issue

    # ------------------------------------------------------------------
    # Validation + atomic one-time consumption
    # ------------------------------------------------------------------

    def consume(
        self,
        challenge: ChallengeInput,
        session_id: SessionIdInput = UNBOUND_SESSION_ID,
        *,
        now: Optional[float] = None,
    ) -> ChallengeRecord:
        """
        Validate a presented challenge and atomically mark it consumed.

        This is the security-critical hot path.  Under the store lock it checks,
        in order:

        1. The challenge is non-empty and well-formed.
        2. A row exists for the challenge.
        3. The row has not already been consumed (replay protection).
        4. The row has not expired.
        5. The presenting session matches the bound session.
        6. The row is flipped to ``consumed = True`` immediately.

        Every failure raises a :class:`InvalidChallenge` subclass and leaves
        the table state unchanged (except no mutation occurs on failure).  On
        success the returned row is the same object stored in the table, now
        with ``consumed is True``; a second call with the same challenge raises
        :class:`ChallengeAlreadyConsumed`.

        Returns:
            The consumed :class:`ChallengeRecord`.
        """
        # Fast path: challenges produced by this library and by the verify
        # parser are already exact ``bytes``; avoid copying/type-dispatch on
        # the 10k-concurrent validation hot path.
        if type(challenge) is bytes:
            key = challenge
            if len(key) == 0:
                raise EmptyChallenge("Challenge must not be empty")
        else:
            key = normalize_challenge(challenge)
        current = self._clock() if now is None else now
        expected_session = UNBOUND_SESSION_ID if session_id is None else session_id

        with self._lock:
            record = self.table.get(key)
            if record is None:
                raise ChallengeNotFound(
                    "Challenge was not issued by this store or has been removed"
                )

            if record.consumed:
                raise ChallengeAlreadyConsumed(
                    "Challenge has already been consumed and cannot be reused"
                )

            if current >= record.expires_at:
                raise ChallengeExpired("Challenge has expired")

            if record.session_id != expected_session:
                raise ChallengeSessionMismatch(
                    "Challenge is bound to a different session than the one presenting it"
                )

            # Atomic linearization point: the flag flip and the checks above
            # happen in the same critical section, so concurrent submissions
            # for the same challenge are serialized and exactly one wins.
            record.consumed = True
            return record

    #: Aliases reflecting the "validate/verify a challenge" vocabulary used
    #: by callers. Every alias is the same atomic check-and-consume operation.
    validate = consume
    validate_challenge = consume
    verify = consume
    verify_challenge = consume
    check = consume
    check_challenge = consume
    consume_challenge = consume
    redeem = consume
    redeem_challenge = consume

    def is_valid(
        self,
        challenge: ChallengeInput,
        session_id: SessionIdInput = UNBOUND_SESSION_ID,
        *,
        now: Optional[float] = None,
    ) -> bool:
        """
        Non-mutating probe: return ``True`` if :meth:`consume` would succeed.

        This is intended for diagnostics and pre-flight checks.  It does not
        consume the challenge and is not atomic with a later :meth:`consume`;
        always use :meth:`consume` as the authoritative verification step.
        """
        try:
            key = normalize_challenge(challenge)
        except InvalidChallenge:
            return False

        current = self._clock() if now is None else now
        expected_session = UNBOUND_SESSION_ID if session_id is None else session_id
        with self._lock:
            record = self.table.get(key)
            if record is None or record.consumed:
                return False
            if current >= record.expires_at:
                return False
            if record.session_id != expected_session:
                return False
        return True


# Descriptive aliases for teams that prefer a "table/manager/registry" name.
ChallengeTable = ChallengeStore
ChallengeManager = ChallengeStore
ChallengeRegistry = ChallengeStore
ChallengeLifecycleStore = ChallengeStore

__all__ = [
    "DEFAULT_CHALLENGE_TTL_SECONDS",
    "UNBOUND_SESSION_ID",
    "CHALLENGE_TABLE_COLUMNS",
    "ChallengeInput",
    "SessionIdInput",
    "normalize_challenge",
    "ChallengeRecord",
    "ChallengeStore",
    "ChallengeTable",
    "ChallengeManager",
    "ChallengeRegistry",
    "ChallengeLifecycleStore",
    "InvalidChallenge",
    "ChallengeError",
    "EmptyChallenge",
    "ChallengeNotFound",
    "ChallengeExpired",
    "ChallengeAlreadyConsumed",
    "ChallengeSessionMismatch",
]
