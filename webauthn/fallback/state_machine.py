from webauthn.helpers.exceptions import WebAuthnException

from .structs import FallbackStage


class IllegalStageTransition(WebAuthnException):
    pass


# Fallback stages only advance in one direction within an episode.
# Recovery to ACTIVE is not a transition handled here; it is a reset that
# starts a new episode (see FallbackManager._recover).
_ALLOWED_ADVANCES = {
    FallbackStage.ACTIVE: {FallbackStage.COOLDOWN},
    FallbackStage.COOLDOWN: {FallbackStage.BACKUP_FACTOR},
    FallbackStage.BACKUP_FACTOR: {FallbackStage.LOCKED},
    FallbackStage.LOCKED: set(),
}


def can_advance(from_stage: FallbackStage, to_stage: FallbackStage) -> bool:
    """Whether a one-way stage advance is permitted"""
    return to_stage in _ALLOWED_ADVANCES[from_stage]


def advance_stage(from_stage: FallbackStage, to_stage: FallbackStage) -> FallbackStage:
    """
    Advance the fallback stage, enforcing one-way progression.

    Raises:
        `IllegalStageTransition` if the move is not a permitted forward step
    """
    if not can_advance(from_stage, to_stage):
        raise IllegalStageTransition(
            f"Cannot move fallback stage from {from_stage.name} to {to_stage.name}; "
            "stages only advance one way"
        )
    return to_stage
