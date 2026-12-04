import threading
import time
from unittest import TestCase

from webauthn import (
    FallbackManager,
    FallbackStage,
    verify_authentication_response_with_fallback,
)
from webauthn.fallback import (
    AuditEventType,
    FallbackRecord,
    IllegalStageTransition,
    advance_stage,
    can_advance,
)
from webauthn.helpers import base64url_to_bytes
from webauthn.helpers.exceptions import (
    AuthenticationLocked,
    InvalidAuthenticationResponse,
)

CREDENTIAL_ID = base64url_to_bytes(
    "EDx9FfAbp4obx6oll2oC4-CZuDidRVV4gZhxC529ytlnqHyqCStDUwfNdm1SNHAe3X5KvueWQdAX3x9R1a2b9Q"
)

VALID_CREDENTIAL_JSON = """{
    "id": "EDx9FfAbp4obx6oll2oC4-CZuDidRVV4gZhxC529ytlnqHyqCStDUwfNdm1SNHAe3X5KvueWQdAX3x9R1a2b9Q",
    "rawId": "EDx9FfAbp4obx6oll2oC4-CZuDidRVV4gZhxC529ytlnqHyqCStDUwfNdm1SNHAe3X5KvueWQdAX3x9R1a2b9Q",
    "response": {
        "authenticatorData": "SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2MBAAAATg",
        "clientDataJSON": "eyJjaGFsbGVuZ2UiOiJ4aTMwR1BHQUZZUnhWRHBZMXNNMTBEYUx6VlFHNjZudi1fN1JVYXpIMHZJMll2RzhMWWdERW52TjVmWlpOVnV2RUR1TWk5dGUzVkxxYjQyTjBma0xHQSIsImNsaWVudEV4dGVuc2lvbnMiOnt9LCJoYXNoQWxnb3JpdGhtIjoiU0hBLTI1NiIsIm9yaWdpbiI6Imh0dHA6Ly9sb2NhbGhvc3Q6NTAwMCIsInR5cGUiOiJ3ZWJhdXRobi5nZXQifQ",
        "signature": "MEUCIGisVZOBapCWbnJJvjelIzwpixxIwkjCCb5aCHafQu68AiEA88v-2pJNNApPFwAKFiNuf82-2hBxYW5kGwVweeoxCwo"
    },
    "type": "public-key",
    "clientExtensionResults": {}
}"""

VALID_CHALLENGE = base64url_to_bytes(
    "xi30GPGAFYRxVDpY1sM10DaLzVQG66nv-_7RUazH0vI2YvG8LYgDEnvN5fZZNVuvEDuMi9te3VLqb42N0fkLGA"
)
VALID_PUBLIC_KEY = base64url_to_bytes(
    "pQECAyYgASFYIIeDTe-gN8A-zQclHoRnGFWN8ehM1b7yAsa8I8KIvmplIlgg4nFGT5px8o6gpPZZhO01wdy9crDSA_Ngtkx0vGpvPHI"
)


class FakeClock:
    def __init__(self, start: float = 1_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def make_manager(clock=None, **kwargs) -> FallbackManager:
    clock = clock or FakeClock()
    kwargs.setdefault("failure_threshold", 3)
    kwargs.setdefault("cooldown_seconds", 60.0)
    return FallbackManager(time_fn=clock, **kwargs)


class TestFallbackStateMachine(TestCase):
    def test_stages_only_advance_one_way(self):
        assert can_advance(FallbackStage.ACTIVE, FallbackStage.COOLDOWN)
        assert can_advance(FallbackStage.COOLDOWN, FallbackStage.BACKUP_FACTOR)
        assert can_advance(FallbackStage.BACKUP_FACTOR, FallbackStage.LOCKED)
        assert not can_advance(FallbackStage.COOLDOWN, FallbackStage.ACTIVE)
        assert not can_advance(FallbackStage.BACKUP_FACTOR, FallbackStage.COOLDOWN)
        assert not can_advance(FallbackStage.LOCKED, FallbackStage.BACKUP_FACTOR)
        assert not can_advance(FallbackStage.ACTIVE, FallbackStage.LOCKED)
        with self.assertRaises(IllegalStageTransition):
            advance_stage(FallbackStage.LOCKED, FallbackStage.COOLDOWN)
        with self.assertRaises(IllegalStageTransition):
            advance_stage(FallbackStage.BACKUP_FACTOR, FallbackStage.ACTIVE)

    def test_failure_exactly_at_threshold_enters_cooldown(self):
        clock = FakeClock()
        manager = make_manager(clock, failure_threshold=3)

        manager.record_failure(CREDENTIAL_ID)
        manager.record_failure(CREDENTIAL_ID)
        record = manager.get_record(CREDENTIAL_ID)
        assert record.stage == FallbackStage.ACTIVE
        assert record.failure_count == 2

        manager.record_failure(CREDENTIAL_ID)
        record = manager.get_record(CREDENTIAL_ID)
        assert record.stage == FallbackStage.COOLDOWN
        assert record.failure_count == 3
        assert record.cooldown_until == clock.now + 60.0

        event_types = [e.event_type for e in manager.audit_log]
        assert event_types.count(AuditEventType.FAILURE_RECORDED) == 3
        assert AuditEventType.COOLDOWN_STARTED in event_types

    def test_attempt_rejected_during_cooldown(self):
        clock = FakeClock()
        manager = make_manager(clock, failure_threshold=1)
        manager.record_failure(CREDENTIAL_ID)
        assert manager.get_record(CREDENTIAL_ID).stage == FallbackStage.COOLDOWN
        assert not manager.is_attempt_allowed(CREDENTIAL_ID)
        rejected = [
            e for e in manager.audit_log
            if e.event_type == AuditEventType.ATTEMPT_REJECTED
        ]
        assert len(rejected) == 1

    def test_success_during_cooldown_recovers(self):
        clock = FakeClock()
        manager = make_manager(clock, failure_threshold=2)
        manager.record_failure(CREDENTIAL_ID)
        manager.record_failure(CREDENTIAL_ID)
        assert manager.get_record(CREDENTIAL_ID).stage == FallbackStage.COOLDOWN

        # Cooldown elapses, then a successful assertion arrives while the
        # credential is still in the COOLDOWN stage
        clock.advance(61.0)
        assert manager.is_attempt_allowed(CREDENTIAL_ID)
        manager.record_success(CREDENTIAL_ID)

        record = manager.get_record(CREDENTIAL_ID)
        assert record.stage == FallbackStage.ACTIVE
        assert record.failure_count == 0
        assert record.episode == 1
        recovered = [
            e for e in manager.audit_log
            if e.event_type == AuditEventType.RECOVERED
        ]
        assert len(recovered) == 1
        assert recovered[0].from_stage == FallbackStage.COOLDOWN
        assert recovered[0].to_stage == FallbackStage.ACTIVE

    def test_backup_factor_also_fails_escalates_to_locked(self):
        clock = FakeClock()
        manager = make_manager(
            clock,
            failure_threshold=1,
            backup_factor_verifier=lambda cid, proof: proof == "correct",
        )
        manager.record_failure(CREDENTIAL_ID)
        clock.advance(61.0)
        # First failure after cooldown elapsed escalates to BACKUP_FACTOR
        manager.record_failure(CREDENTIAL_ID)
        record = manager.get_record(CREDENTIAL_ID)
        assert record.stage == FallbackStage.BACKUP_FACTOR

        # Backup factor also fails -> LOCKED with an unlock credential
        assert not manager.verify_backup_factor(CREDENTIAL_ID, "wrong")
        record = manager.get_record(CREDENTIAL_ID)
        assert record.stage == FallbackStage.LOCKED
        assert record.unlock_credential is not None

        event_types = [e.event_type for e in manager.audit_log]
        assert AuditEventType.BACKUP_FACTOR_REJECTED in event_types
        assert AuditEventType.STAGE_ADVANCED in event_types

        # Locked credentials reject further primary attempts
        assert not manager.is_attempt_allowed(CREDENTIAL_ID)

    def test_backup_factor_success_recovers(self):
        clock = FakeClock()
        manager = make_manager(
            clock,
            failure_threshold=1,
            backup_factor_verifier=lambda cid, proof: proof == "correct",
        )
        manager.record_failure(CREDENTIAL_ID)
        clock.advance(61.0)
        manager.record_failure(CREDENTIAL_ID)
        assert manager.get_record(CREDENTIAL_ID).stage == FallbackStage.BACKUP_FACTOR

        assert manager.verify_backup_factor(CREDENTIAL_ID, "correct")
        record = manager.get_record(CREDENTIAL_ID)
        assert record.stage == FallbackStage.ACTIVE
        assert record.failure_count == 0
        event_types = [e.event_type for e in manager.audit_log]
        assert AuditEventType.BACKUP_FACTOR_ACCEPTED in event_types

    def test_manual_unlock_requires_matching_unlock_credential(self):
        clock = FakeClock()
        manager = make_manager(clock, failure_threshold=1)
        manager.record_failure(CREDENTIAL_ID)
        clock.advance(61.0)
        manager.record_failure(CREDENTIAL_ID)
        manager.verify_backup_factor(CREDENTIAL_ID, "anything")
        record = manager.get_record(CREDENTIAL_ID)
        assert record.stage == FallbackStage.LOCKED

        assert not manager.manual_unlock(CREDENTIAL_ID, "wrong-token")
        assert manager.get_record(CREDENTIAL_ID).stage == FallbackStage.LOCKED
        rejected = [
            e for e in manager.audit_log
            if e.event_type == AuditEventType.MANUAL_UNLOCK_REJECTED
        ]
        assert len(rejected) == 1

        assert manager.manual_unlock(CREDENTIAL_ID, record.unlock_credential)
        record = manager.get_record(CREDENTIAL_ID)
        assert record.stage == FallbackStage.ACTIVE
        assert record.failure_count == 0
        unlocked = [
            e for e in manager.audit_log
            if e.event_type == AuditEventType.MANUAL_UNLOCK
        ]
        assert len(unlocked) == 1

    def test_manual_unlock_concurrent_with_automatic_recovery(self):
        manager = make_manager(FakeClock(), failure_threshold=1, cooldown_seconds=0.0)
        manager.set_unlock_credential(CREDENTIAL_ID, "admin-token")

        for _ in range(200):
            manager.record_failure(CREDENTIAL_ID)
            assert manager.get_record(CREDENTIAL_ID).stage == FallbackStage.COOLDOWN

            barrier = threading.Barrier(2)
            errors = []

            def auto_recover():
                try:
                    barrier.wait()
                    manager.sweep()
                except Exception as exc:  # pragma: no cover
                    errors.append(exc)

            def manual_unlock():
                try:
                    barrier.wait()
                    manager.manual_unlock(CREDENTIAL_ID, "admin-token")
                except Exception as exc:  # pragma: no cover
                    errors.append(exc)

            t1 = threading.Thread(target=auto_recover)
            t2 = threading.Thread(target=manual_unlock)
            t1.start()
            t2.start()
            t1.join()
            t2.join()

            assert not errors
            record = manager.get_record(CREDENTIAL_ID)
            # Whoever wins the race, the credential ends up recovered and is
            # never regressed back into a degraded stage
            assert record.stage == FallbackStage.ACTIVE
            assert record.failure_count == 0

    def test_automatic_recovery_via_sweep(self):
        clock = FakeClock()
        manager = make_manager(clock, failure_threshold=1)
        manager.record_failure(CREDENTIAL_ID)
        assert manager.sweep() == 0
        clock.advance(61.0)
        assert manager.sweep() == 1
        record = manager.get_record(CREDENTIAL_ID)
        assert record.stage == FallbackStage.ACTIVE
        assert record.failure_count == 0

    def test_audit_events_cover_full_fallback_journey(self):
        clock = FakeClock()
        manager = make_manager(clock, failure_threshold=2)
        manager.record_failure(CREDENTIAL_ID)
        manager.record_failure(CREDENTIAL_ID)
        clock.advance(61.0)
        manager.record_failure(CREDENTIAL_ID)
        manager.verify_backup_factor(CREDENTIAL_ID, "bad")
        record = manager.get_record(CREDENTIAL_ID)
        manager.manual_unlock(CREDENTIAL_ID, record.unlock_credential)

        event_types = [e.event_type for e in manager.audit_log]
        for expected in [
            AuditEventType.FAILURE_RECORDED,
            AuditEventType.COOLDOWN_STARTED,
            AuditEventType.STAGE_ADVANCED,
            AuditEventType.BACKUP_FACTOR_REJECTED,
            AuditEventType.MANUAL_UNLOCK,
        ]:
            assert expected in event_types, expected
        for event in manager.audit_log:
            assert event.credential_id == CREDENTIAL_ID
            assert event.timestamp > 0

    def test_sweep_performance_50k_credentials(self):
        manager = FallbackManager(failure_threshold=1, cooldown_seconds=0.0)
        for i in range(50_000):
            manager.store.upsert(
                FallbackRecord(
                    credential_id=i.to_bytes(8, "big"),
                    failure_count=1,
                    stage=FallbackStage.COOLDOWN,
                    cooldown_until=time.time() - 1,
                )
            )
        start = time.perf_counter()
        recovered = manager.sweep()
        elapsed = time.perf_counter() - start
        assert recovered == 50_000
        assert elapsed < 0.2, f"sweep of 50k credentials took {elapsed:.3f}s"


class TestVerifyWithFallback(TestCase):
    def _verify(self, manager, **overrides):
        kwargs = dict(
            fallback_manager=manager,
            credential=VALID_CREDENTIAL_JSON,
            expected_challenge=VALID_CHALLENGE,
            expected_rp_id="localhost",
            expected_origin="http://localhost:5000",
            credential_public_key=VALID_PUBLIC_KEY,
            credential_current_sign_count=77,
        )
        kwargs.update(overrides)
        return verify_authentication_response_with_fallback(**kwargs)

    def test_success_returns_verified_authentication_and_recovers(self):
        manager = make_manager()
        manager.record_failure(CREDENTIAL_ID)
        verification = self._verify(manager)
        assert verification.credential_id == CREDENTIAL_ID
        assert verification.new_sign_count == 78
        record = manager.get_record(CREDENTIAL_ID)
        assert record.stage == FallbackStage.ACTIVE
        assert record.failure_count == 0

    def test_failure_is_recorded_and_reraised(self):
        manager = make_manager()
        with self.assertRaises(InvalidAuthenticationResponse):
            self._verify(manager, expected_challenge=b"wrong-challenge")
        assert manager.get_record(CREDENTIAL_ID).failure_count == 1

    def test_locked_credential_raises_authentication_locked(self):
        clock = FakeClock()
        manager = make_manager(clock, failure_threshold=1)
        manager.record_failure(CREDENTIAL_ID)
        # Cooldown has not elapsed: attempts are rejected before verification
        with self.assertRaises(AuthenticationLocked):
            self._verify(manager)
        # Failure count unchanged because verification never ran
        assert manager.get_record(CREDENTIAL_ID).failure_count == 1
