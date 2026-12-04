from dataclasses import dataclass, field
from enum import IntEnum
from typing import Optional


class FallbackStage(IntEnum):
    """
    Degradation stages for a credential after consecutive authentication
    failures. Stages only ever advance in one direction (towards LOCKED)
    within an episode; returning to ACTIVE happens only through an explicit
    recovery path (successful assertion, backup factor, or manual unlock),
    which starts a new episode.
    """

    ACTIVE = 0
    COOLDOWN = 1
    BACKUP_FACTOR = 2
    LOCKED = 3


class AuditEventType:
    FAILURE_RECORDED = "failure_recorded"
    COOLDOWN_STARTED = "cooldown_started"
    STAGE_ADVANCED = "stage_advanced"
    BACKUP_FACTOR_ACCEPTED = "backup_factor_accepted"
    BACKUP_FACTOR_REJECTED = "backup_factor_rejected"
    RECOVERED = "recovered"
    MANUAL_UNLOCK = "manual_unlock"
    MANUAL_UNLOCK_REJECTED = "manual_unlock_rejected"
    ATTEMPT_REJECTED = "attempt_rejected"


@dataclass
class FallbackRecord:
    """
    One row of the fallback state table:
    credential -> failure count -> fallback stage -> unlock credential
    """

    credential_id: bytes
    failure_count: int = 0
    stage: FallbackStage = FallbackStage.ACTIVE
    unlock_credential: Optional[str] = None
    cooldown_until: float = 0.0
    episode: int = 0
    updated_at: float = 0.0


@dataclass
class AuditEvent:
    """An auditable transition or decision made during fallback"""

    timestamp: float
    credential_id: bytes
    event_type: str
    from_stage: FallbackStage
    to_stage: FallbackStage
    detail: str = ""
    episode: int = 0
    extra: dict = field(default_factory=dict)
