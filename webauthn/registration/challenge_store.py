"""
Registration-scoped re-export of the challenge lifecycle store.

Registration challenge management is the primary use case for the
one-time, session-bound challenge table, so the API is also reachable from
``webauthn.registration.challenge_store``. The canonical implementation is
:mod:`webauthn.helpers.challenge_store`.
"""

from webauthn.helpers.challenge_store import (
    DEFAULT_CHALLENGE_TTL_SECONDS,
    UNBOUND_SESSION_ID,
    CHALLENGE_TABLE_COLUMNS,
    normalize_challenge,
    ChallengeRecord,
    ChallengeStore,
    ChallengeTable,
    ChallengeManager,
    ChallengeRegistry,
    ChallengeLifecycleStore,
    InvalidChallenge,
    ChallengeError,
    EmptyChallenge,
    ChallengeNotFound,
    ChallengeExpired,
    ChallengeAlreadyConsumed,
    ChallengeSessionMismatch,
)
from webauthn.helpers.exceptions import (
    InvalidChallengeError,
    EmptyChallengeError,
    ChallengeNotFoundError,
    ChallengeExpiredError,
    ChallengeAlreadyConsumedError,
    ChallengeSessionMismatchError,
)

__all__ = [
    "DEFAULT_CHALLENGE_TTL_SECONDS",
    "UNBOUND_SESSION_ID",
    "CHALLENGE_TABLE_COLUMNS",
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
    "InvalidChallengeError",
    "EmptyChallengeError",
    "ChallengeNotFoundError",
    "ChallengeExpiredError",
    "ChallengeAlreadyConsumedError",
    "ChallengeSessionMismatchError",
]
