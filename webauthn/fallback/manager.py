import hmac
import secrets
import time
from typing import Any, Callable, List, Optional

from .state_machine import advance_stage
from .store import FallbackStore
from .structs import (
    AuditEvent,
    AuditEventType,
    FallbackRecord,
    FallbackStage,
)


class FallbackManager:
    """
    Drives the credential fallback state machine.

    Flow within an episode (stages only advance one way):

        ACTIVE --(failures reach threshold)--> COOLDOWN
        COOLDOWN --(failure after cooldown expires)--> BACKUP_FACTOR
        BACKUP_FACTOR --(backup factor rejected)--> LOCKED

    Recovery back to ACTIVE is a reset that starts a new episode and happens
    only via an explicit path: a successful primary assertion, an accepted
    backup factor, automatic recovery once the cooldown elapses, or a manual
    unlock with the credential's unlock credential.
    """

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        cooldown_seconds: float = 300.0,
        backup_factor_verifier: Optional[Callable[[bytes, Any], bool]] = None,
        store: Optional[FallbackStore] = None,
        audit_sink: Optional[Callable[[AuditEvent], None]] = None,
        time_fn: Callable[[], float] = time.time,
    ) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be at least 1")
        self.failure_threshold = failure_threshold
        self.cooldown_seconds = cooldown_seconds
        self.backup_factor_verifier = backup_factor_verifier
        self.store = store or FallbackStore()
        self.audit_sink = audit_sink
        self.time_fn = time_fn
        self.audit_log: List[AuditEvent] = []

    def _emit(
        self,
        record: FallbackRecord,
        event_type: str,
        from_stage: FallbackStage,
        detail: str = "",
        extra: Optional[dict] = None,
    ) -> None:
        event = AuditEvent(
            timestamp=self.time_fn(),
            credential_id=record.credential_id,
            event_type=event_type,
            from_stage=from_stage,
            to_stage=record.stage,
            detail=detail,
            episode=record.episode,
            extra=extra or {},
        )
        self.audit_log.append(event)
        if self.audit_sink is not None:
            self.audit_sink(event)

    def _recover(self, record: FallbackRecord, event_type: str, detail: str) -> None:
        """Reset a record to ACTIVE, starting a new episode"""
        from_stage = record.stage
        record.stage = FallbackStage.ACTIVE
        record.failure_count = 0
        record.cooldown_until = 0.0
        record.episode += 1
        record.updated_at = self.time_fn()
        self._emit(record, event_type, from_stage, detail)

    def get_record(self, credential_id: bytes) -> FallbackRecord:
        """Current table row for a credential (created on first access)"""
        return self.store.get_or_create(credential_id)

    def set_unlock_credential(self, credential_id: bytes, unlock_credential: str) -> None:
        """Provision the unlock credential used for manual unlock"""
        with self.store.lock:
            record = self.store.get_or_create(credential_id)
            record.unlock_credential = unlock_credential
            record.updated_at = self.time_fn()

    def is_attempt_allowed(self, credential_id: bytes) -> bool:
        """
        Whether a primary-factor attempt may proceed right now. Attempts are
        blocked while the cooldown timer is running and once LOCKED.
        """
        now = self.time_fn()
        with self.store.lock:
            record = self.store.get_or_create(credential_id)
            if record.stage == FallbackStage.LOCKED:
                self._emit(
                    record,
                    AuditEventType.ATTEMPT_REJECTED,
                    record.stage,
                    "credential is locked and requires manual unlock",
                )
                return False
            if record.stage == FallbackStage.COOLDOWN and now < record.cooldown_until:
                self._emit(
                    record,
                    AuditEventType.ATTEMPT_REJECTED,
                    record.stage,
                    "cooldown has not elapsed",
                )
                return False
            return True

    def record_failure(self, credential_id: bytes) -> FallbackRecord:
        """Record a failed primary-factor verification and advance the stage"""
        now = self.time_fn()
        with self.store.lock:
            record = self.store.get_or_create(credential_id)
            record.failure_count += 1
            record.updated_at = now
            self._emit(
                record,
                AuditEventType.FAILURE_RECORDED,
                record.stage,
                f"failure_count={record.failure_count}",
            )

            if record.stage == FallbackStage.ACTIVE:
                if record.failure_count >= self.failure_threshold:
                    record.stage = advance_stage(record.stage, FallbackStage.COOLDOWN)
                    record.cooldown_until = now + self.cooldown_seconds
                    self._emit(
                        record,
                        AuditEventType.COOLDOWN_STARTED,
                        FallbackStage.ACTIVE,
                        f"cooldown until {record.cooldown_until}",
                    )
            elif record.stage == FallbackStage.COOLDOWN and now >= record.cooldown_until:
                record.stage = advance_stage(record.stage, FallbackStage.BACKUP_FACTOR)
                self._emit(
                    record,
                    AuditEventType.STAGE_ADVANCED,
                    FallbackStage.COOLDOWN,
                    "failure after cooldown elapsed; backup factor required",
                )
            elif record.stage == FallbackStage.BACKUP_FACTOR:
                self._escalate_to_locked(record, "primary factor failed again")
            return record

    def record_success(self, credential_id: bytes) -> FallbackRecord:
        """Record a successful primary-factor verification and recover"""
        with self.store.lock:
            record = self.store.get_or_create(credential_id)
            if record.stage != FallbackStage.ACTIVE or record.failure_count > 0:
                self._recover(record, AuditEventType.RECOVERED, "primary factor succeeded")
            return record

    def verify_backup_factor(self, credential_id: bytes, proof: Any) -> bool:
        """
        Verify a backup factor while in the BACKUP_FACTOR stage. Acceptance
        recovers the credential; rejection escalates to LOCKED.
        """
        with self.store.lock:
            record = self.store.get_or_create(credential_id)
            if record.stage != FallbackStage.BACKUP_FACTOR:
                return False
            verifier = self.backup_factor_verifier
            accepted = verifier is not None and bool(verifier(credential_id, proof))
            if accepted:
                self._emit(
                    record,
                    AuditEventType.BACKUP_FACTOR_ACCEPTED,
                    record.stage,
                )
                self._recover(record, AuditEventType.RECOVERED, "backup factor accepted")
                return True
            self._emit(record, AuditEventType.BACKUP_FACTOR_REJECTED, record.stage)
            self._escalate_to_locked(record, "backup factor rejected")
            return False

    def _escalate_to_locked(self, record: FallbackRecord, detail: str) -> None:
        from_stage = record.stage
        record.stage = advance_stage(record.stage, FallbackStage.LOCKED)
        if record.unlock_credential is None:
            record.unlock_credential = secrets.token_urlsafe(32)
            self._emit(
                record,
                AuditEventType.STAGE_ADVANCED,
                from_stage,
                f"{detail}; unlock credential generated",
                extra={"unlock_credential": record.unlock_credential},
            )
        else:
            self._emit(record, AuditEventType.STAGE_ADVANCED, from_stage, detail)

    def manual_unlock(self, credential_id: bytes, unlock_credential: str) -> bool:
        """
        Administratively unlock a credential using its unlock credential.
        Serialized with automatic recovery under the store lock; if automatic
        recovery wins the race the unlock is treated as already done.
        """
        with self.store.lock:
            record = self.store.get_or_create(credential_id)
            expected = record.unlock_credential
            if expected is None or not hmac.compare_digest(expected, unlock_credential):
                self._emit(
                    record,
                    AuditEventType.MANUAL_UNLOCK_REJECTED,
                    record.stage,
                    "unlock credential mismatch",
                )
                return False
            if record.stage == FallbackStage.ACTIVE and record.failure_count == 0:
                # Automatic recovery (or a concurrent unlock) already ran
                self._emit(
                    record,
                    AuditEventType.MANUAL_UNLOCK,
                    record.stage,
                    "already recovered",
                )
                return True
            self._recover(record, AuditEventType.MANUAL_UNLOCK, "manual unlock")
            return True

    def sweep(self) -> int:
        """
        Automatically recover every credential whose cooldown has elapsed.
        Returns the number of credentials recovered. Runs as a single O(n)
        pass under the store lock so concurrent manual unlocks are serialized.
        """
        now = self.time_fn()
        recovered: List[FallbackRecord] = []

        def _visit(record: FallbackRecord) -> None:
            if record.stage == FallbackStage.COOLDOWN and now >= record.cooldown_until:
                from_stage = record.stage
                record.stage = FallbackStage.ACTIVE
                record.failure_count = 0
                record.cooldown_until = 0.0
                record.episode += 1
                record.updated_at = now
                recovered.append(record)
                self._emit(
                    record,
                    AuditEventType.RECOVERED,
                    from_stage,
                    "cooldown elapsed; automatic recovery",
                )

        self.store.mutate_all(_visit)
        return len(recovered)
