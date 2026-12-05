import json
import os
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import fields

from webauthn import (
    ChallengeAlreadyConsumed,
    ChallengeExpired,
    ChallengeSessionMismatch,
    ChallengeStore,
    EmptyChallenge,
    generate_registration_options,
    verify_registration_response,
)
from webauthn.challenge_store import (
    CHALLENGE_TABLE_COLUMNS,
    ChallengeManager,
    ChallengeRecord,
    ChallengeRegistry,
    ChallengeTable,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.exceptions import (
    ChallengeError,
    ChallengeNotFound,
    InvalidRegistrationResponse,
    InvalidChallenge,
)

# A real, fully-verifiable "none" attestation registration fixture (same one
# used by tests/test_verify_registration_response.py). Its clientDataJSON
# signs over the challenge decoded below.
NONE_ATTESTATION_CREDENTIAL = {
    "id": "9y1xA8Tmg1FEmT-c7_fvWZ_uoTuoih3OvR45_oAK-cwHWhAbXrl2q62iLVTjiyEZ7O7n-CROOY494k7Q3xrs_w",
    "rawId": "9y1xA8Tmg1FEmT-c7_fvWZ_uoTuoih3OvR45_oAK-cwHWhAbXrl2q62iLVTjiyEZ7O7n-CROOY494k7Q3xrs_w",
    "response": {
        "attestationObject": (
            "o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVjESZYN5YgOjGh0NBcPZHZgW4_"
            "krrmihjLHmVzzuoMdl2NFAAAAFwAAAAAAAAAAAAAAAAAAAAAAQPctcQPE5oNRRJk_"
            "nO_371mf7qE7qIodzr0eOf6ACvnMB1oQG165dqutoi1U44shGezu5_gkTjmOPeJO0N8a7P-"
            "lAQIDJiABIVggSFbUJF-42Ug3pdM8rDRFu_N5oiVEysPDB6n66r_7dZAiWCDUVnB39FlGypL-qAoIO9xWHtJygo2jfDmHl-"
            "_eKFRLDA"
        ),
        "clientDataJSON": (
            "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiVHdON240V1R5R0tMYzRaWS1xR3NGcUtuSE00"
            "bmdscXN5VjBJQ0psTjJUTzlYaVJ5RnRya2FEd1V2c3FsLWdrTEpYUDZmbkYxTWxyWjUzTW00UjdDdnciLCJvcmlnaW4iOiJodHRwOi8vbG9j"
            "YWxob3N0OjUwMDAiLCJjcm9zc09yaWdpbiI6ZmFsc2V9"
        ),
    },
    "type": "public-key",
    "clientExtensionResults": {},
    "transports": ["nfc", "usb"],
}
NONE_FIXTURE_CHALLENGE = base64url_to_bytes(
    "TwN7n4WTyGKLc4ZY-qGsFqKnHM4nglqsyV0ICJlN2TO9XiRyFtrkaDwUvsql-gkLJXP6fnF1MlrZ53Mm4R7Cvw"
)
NONE_FIXTURE_ORIGIN = "http://localhost:5000"
NONE_FIXTURE_RP_ID = "localhost"


class FakeClock:
    """Deterministic clock for expiry boundary tests."""

    def __init__(self, start: float = 1_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class TestChallengeTableStructure(unittest.TestCase):
    def test_table_columns_are_challenge_session_expiry_consumed(self) -> None:
        self.assertEqual(
            CHALLENGE_TABLE_COLUMNS,
            ("challenge", "session_id", "expires_at", "consumed"),
        )
        field_names = [f.name for f in fields(ChallengeRecord)]
        for column in CHALLENGE_TABLE_COLUMNS:
            self.assertIn(column, field_names)

    def test_store_exposes_dict_table_of_records(self) -> None:
        store = ChallengeStore()
        challenge = store.issue(session_id="sess-1")

        self.assertIsInstance(store.table, dict)
        self.assertIn(challenge, store.table)
        record = store.table[challenge]
        self.assertIsInstance(record, ChallengeRecord)
        self.assertEqual(record.challenge, challenge)
        self.assertEqual(record.session_id, "sess-1")
        self.assertIsInstance(record.expires_at, float)
        self.assertFalse(record.consumed)
        self.assertGreater(record.expires_at, time.time())

    def test_class_aliases_share_implementation(self) -> None:
        self.assertIs(ChallengeTable, ChallengeStore)
        self.assertIs(ChallengeManager, ChallengeStore)
        self.assertIs(ChallengeRegistry, ChallengeStore)

    def test_importable_from_all_expected_paths(self) -> None:
        from webauthn.helpers.challenge_store import ChallengeStore as HelperStore
        from webauthn.registration.challenge_store import ChallengeStore as RegistrationStore
        from webauthn.challenge_store import ChallengeStore as RootModuleStore

        self.assertIs(HelperStore, ChallengeStore)
        self.assertIs(RegistrationStore, ChallengeStore)
        self.assertIs(RootModuleStore, ChallengeStore)


class TestChallengeIssuance(unittest.TestCase):
    def test_issue_returns_64_random_bytes_and_unique_rows(self) -> None:
        store = ChallengeStore()
        first = store.issue(session_id="s")
        second = store.issue(session_id="s")

        self.assertEqual(type(first), bytes)
        self.assertEqual(len(first), 64)
        self.assertNotEqual(first, second)
        self.assertEqual(len(store), 2)

    def test_issue_respects_custom_ttl(self) -> None:
        clock = FakeClock()
        store = ChallengeStore(ttl_seconds=300, clock=clock)
        challenge = store.issue(session_id="s", now=clock.now)
        record = store.get(challenge)
        assert record is not None
        self.assertAlmostEqual(record.expires_at, clock.now + 300, places=6)

        short = ChallengeStore(ttl=5, clock=clock)
        challenge2 = short.issue(session_id="s")
        record2 = short.get(challenge2)
        assert record2 is not None
        self.assertAlmostEqual(record2.expires_at, clock.now + 5, places=6)

    def test_add_allows_crafting_arbitrary_rows(self) -> None:
        store = ChallengeStore()
        past = store.add(b"expired-key", session_id="s", expires_at=1.0)
        self.assertEqual(past.expires_at, 1.0)
        consumed = store.add(b"used-key", session_id="s", consumed=True, expires_at=9999999999.0)
        self.assertTrue(consumed.consumed)

    def test_invalid_ttl_rejected(self) -> None:
        with self.assertRaises(ValueError):
            ChallengeStore(ttl_seconds=0)
        store = ChallengeStore()
        with self.assertRaises(ValueError):
            store.add(b"k", ttl_seconds=-1)


class TestChallengeBoundaryCases(unittest.TestCase):
    """The four required boundary conditions, covered one by one."""

    def test_duplicate_submission_of_same_challenge_rejected(self) -> None:
        store = ChallengeStore()
        challenge = store.issue(session_id="sess-A")

        first = store.consume(challenge, session_id="sess-A")
        self.assertTrue(first.consumed)
        # The table row is the same object and stays flagged consumed.
        self.assertIs(store.table[challenge], first)
        self.assertTrue(store.table[challenge].consumed)

        with self.assertRaises(ChallengeAlreadyConsumed) as ctx:
            store.consume(challenge, session_id="sess-A")
        self.assertIn("already been consumed", str(ctx.exception))

        # Repeated replays keep being rejected.
        for _ in range(5):
            with self.assertRaises(ChallengeAlreadyConsumed):
                store.consume(challenge, session_id="sess-A")

    def test_submission_after_timeout_rejected(self) -> None:
        clock = FakeClock(start=5000.0)
        store = ChallengeStore(ttl_seconds=60, clock=clock)
        challenge = store.issue(session_id="sess-A", now=clock.now)

        # Still valid just before the deadline.
        clock.advance(59)
        record = store.consume(challenge, session_id="sess-A", now=clock.now)
        self.assertTrue(record.consumed)

        # A fresh challenge that crosses the deadline is rejected as expired.
        fresh = store.issue(session_id="sess-A", ttl_seconds=10, now=clock.now)
        clock.advance(11)
        with self.assertRaises(ChallengeExpired) as ctx:
            store.consume(fresh, session_id="sess-A", now=clock.now)
        self.assertIn("expired", str(ctx.exception))

    def test_expiry_deadline_is_inclusive(self) -> None:
        clock = FakeClock()
        store = ChallengeStore(clock=clock)
        challenge = store.add(b"boundary", session_id="s", expires_at=clock.now + 10).challenge
        with self.assertRaises(ChallengeExpired):
            store.consume(challenge, session_id="s", now=clock.now + 10)

    def test_real_time_ttl_expiry(self) -> None:
        store = ChallengeStore(ttl_seconds=0.05)
        challenge = store.issue(session_id="s")
        time.sleep(0.08)
        with self.assertRaises(ChallengeExpired):
            store.consume(challenge, session_id="s")

    def test_submission_from_different_session_rejected(self) -> None:
        store = ChallengeStore()
        challenge = store.issue(session_id="sess-A")

        with self.assertRaises(ChallengeSessionMismatch) as ctx:
            store.consume(challenge, session_id="sess-B")
        self.assertIn("different session", str(ctx.exception))

        # The challenge remains unconsumed and still works for its owner.
        self.assertFalse(store.table[challenge].consumed)
        record = store.consume(challenge, session_id="sess-A")
        self.assertTrue(record.consumed)

    def test_empty_challenge_rejected(self) -> None:
        store = ChallengeStore()
        store.issue(session_id="sess-A")

        empty_values = [b"", None, "", bytearray(), memoryview(b"")]
        for empty in empty_values:
            with self.subTest(empty=repr(empty)):
                with self.assertRaises(EmptyChallenge):
                    store.consume(empty, session_id="sess-A")

        # Empty input is also a ValueError via the exception hierarchy.
        with self.assertRaises(ValueError):
            store.consume(b"", session_id="sess-A")

    def test_unknown_challenge_rejected(self) -> None:
        store = ChallengeStore()
        with self.assertRaises(ChallengeNotFound):
            store.consume(b"never-issued-challenge", session_id="s")

    def test_exception_hierarchy_is_catchable_as_invalid_challenge(self) -> None:
        self.assertTrue(issubclass(ChallengeAlreadyConsumed, InvalidChallenge))
        self.assertTrue(issubclass(ChallengeExpired, ChallengeError))
        self.assertTrue(issubclass(ChallengeSessionMismatch, ValueError))


class TestChallengeStoreMaintenance(unittest.TestCase):
    def test_purge_expired_removes_only_dead_rows(self) -> None:
        clock = FakeClock()
        store = ChallengeStore(ttl_seconds=10, clock=clock)
        fresh = store.issue(session_id="s", now=clock.now)
        expired = store.issue(session_id="s", now=clock.now - 100)

        removed = store.purge_expired(now=clock.now)
        self.assertEqual(removed, 1)
        self.assertNotIn(expired, store.table)
        self.assertIn(fresh, store.table)

    def test_clear_and_contains(self) -> None:
        store = ChallengeStore()
        challenge = store.issue(session_id="s")
        self.assertIn(challenge, store)
        self.assertEqual(len(store), 1)
        store.clear()
        self.assertEqual(len(store), 0)
        self.assertNotIn(challenge, store)

    def test_is_valid_is_non_mutating_probe(self) -> None:
        store = ChallengeStore()
        challenge = store.issue(session_id="s")
        self.assertTrue(store.is_valid(challenge, session_id="s"))
        # Probe does not consume.
        self.assertFalse(store.table[challenge].consumed)
        self.assertFalse(store.is_valid(challenge, session_id="other"))
        self.assertTrue(store.is_valid(challenge, session_id="s"))
        store.consume(challenge, session_id="s")
        self.assertFalse(store.is_valid(challenge, session_id="s"))


class TestChallengeConcurrencyAndPerformance(unittest.TestCase):
    def test_ten_thousand_concurrent_validations_under_200_ms(self) -> None:
        count = 10_000
        store = ChallengeStore()
        items = [(store.issue(session_id=f"session-{i}"), f"session-{i}") for i in range(count)]

        worker_count = min(32, (os.cpu_count() or 4) + 4)
        started = time.perf_counter()
        with ThreadPoolExecutor(max_workers=worker_count) as executor:
            futures = [
                executor.submit(store.consume, challenge, session) for challenge, session in items
            ]
            consumed_records = [future.result() for future in as_completed(futures)]
        elapsed_ms = (time.perf_counter() - started) * 1000

        self.assertEqual(len(consumed_records), count)
        self.assertTrue(all(record.consumed for record in consumed_records))
        self.assertEqual(len(store), count)
        self.assertLess(
            elapsed_ms,
            200.0,
            msg=f"10k concurrent challenge validations took {elapsed_ms:.1f} ms (limit 200 ms)",
        )
        print(f"\n[perf] 10,000 concurrent challenge validations: {elapsed_ms:.2f} ms")

    def test_same_challenge_concurrent_submissions_exactly_one_consumes(self) -> None:
        participants = 200
        store = ChallengeStore()
        challenge = store.issue(session_id="sess-race")
        barrier = threading.Barrier(participants)
        outcomes = {"ok": 0, "replay": 0, "other": 0}
        lock = threading.Lock()

        def worker() -> None:
            barrier.wait()
            try:
                store.consume(challenge, session_id="sess-race")
                with lock:
                    outcomes["ok"] += 1
            except ChallengeAlreadyConsumed:
                with lock:
                    outcomes["replay"] += 1
            except Exception:
                with lock:
                    outcomes["other"] += 1

        threads = [threading.Thread(target=worker) for _ in range(participants)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)

        self.assertEqual(outcomes["ok"], 1)
        self.assertEqual(outcomes["replay"], participants - 1)
        self.assertEqual(outcomes["other"], 0)
        self.assertTrue(store.table[challenge].consumed)

    def test_parallel_distinct_challenges_all_succeed(self) -> None:
        count = 500
        store = ChallengeStore()
        items = [(store.issue(session_id="s"), "s") for _ in range(count)]

        with ThreadPoolExecutor(max_workers=16) as executor:
            results = list(executor.map(lambda item: store.consume(item[0], item[1]), items))
        self.assertEqual(len(results), count)
        self.assertTrue(all(record.consumed for record in results))


class TestVerifyRegistrationResponseStoreIntegration(unittest.TestCase):
    def _credential_dict(self) -> dict:
        return json.loads(json.dumps(NONE_ATTESTATION_CREDENTIAL))

    def test_classic_verify_without_store_remains_compatible(self) -> None:
        verification = verify_registration_response(
            credential=self._credential_dict(),
            expected_challenge=NONE_FIXTURE_CHALLENGE,
            expected_origin=NONE_FIXTURE_ORIGIN,
            expected_rp_id=NONE_FIXTURE_RP_ID,
        )
        self.assertEqual(verification.fmt, "none")

    def test_store_verify_success_then_replay_is_rejected(self) -> None:
        store = ChallengeStore(ttl_seconds=300)
        store.add(NONE_FIXTURE_CHALLENGE, session_id="sess-A")

        first = verify_registration_response(
            credential=self._credential_dict(),
            expected_challenge=NONE_FIXTURE_CHALLENGE,
            expected_origin=NONE_FIXTURE_ORIGIN,
            expected_rp_id=NONE_FIXTURE_RP_ID,
            challenge_store=store,
            session_id="sess-A",
        )
        self.assertEqual(first.fmt, "none")
        self.assertTrue(store.table[NONE_FIXTURE_CHALLENGE].consumed)

        with self.assertRaises(InvalidRegistrationResponse) as ctx:
            verify_registration_response(
                credential=self._credential_dict(),
                expected_challenge=NONE_FIXTURE_CHALLENGE,
                expected_origin=NONE_FIXTURE_ORIGIN,
                expected_rp_id=NONE_FIXTURE_RP_ID,
                challenge_store=store,
                session_id="sess-A",
            )
        self.assertIn("already been consumed", str(ctx.exception))

    def test_store_verify_wrong_session_rejected(self) -> None:
        store = ChallengeStore()
        store.add(NONE_FIXTURE_CHALLENGE, session_id="sess-A")

        with self.assertRaises(InvalidRegistrationResponse) as ctx:
            verify_registration_response(
                credential=self._credential_dict(),
                expected_challenge=NONE_FIXTURE_CHALLENGE,
                expected_origin=NONE_FIXTURE_ORIGIN,
                expected_rp_id=NONE_FIXTURE_RP_ID,
                challenge_store=store,
                session_id="sess-B",
            )
        self.assertIn("different session", str(ctx.exception))
        # Failed verification must not consume the challenge for its owner.
        self.assertFalse(store.table[NONE_FIXTURE_CHALLENGE].consumed)

    def test_store_verify_expired_rejected(self) -> None:
        clock = FakeClock()
        store = ChallengeStore(clock=clock)
        store.add(
            NONE_FIXTURE_CHALLENGE,
            session_id="sess-A",
            expires_at=clock.now - 1,
        )

        with self.assertRaises(InvalidRegistrationResponse) as ctx:
            verify_registration_response(
                credential=self._credential_dict(),
                expected_challenge=NONE_FIXTURE_CHALLENGE,
                expected_origin=NONE_FIXTURE_ORIGIN,
                expected_rp_id=NONE_FIXTURE_RP_ID,
                challenge_store=store,
                session_id="sess-A",
            )
        self.assertIn("expired", str(ctx.exception))

    def test_store_verify_empty_challenge_rejected(self) -> None:
        store = ChallengeStore()
        # Build a credential whose clientDataJSON carries an empty challenge.
        raw_id = bytes_to_base64url(b"empty-challenge-raw-id")
        credential = {
            "id": raw_id,
            "rawId": raw_id,
            "response": {
                "attestationObject": bytes_to_base64url(b"dummy-attestation"),
                "clientDataJSON": bytes_to_base64url(
                    json.dumps(
                        {
                            "type": "webauthn.create",
                            "challenge": "",
                            "origin": NONE_FIXTURE_ORIGIN,
                        }
                    ).encode("utf-8")
                ),
            },
            "type": "public-key",
        }

        with self.assertRaises(InvalidRegistrationResponse) as ctx:
            verify_registration_response(
                credential=credential,
                expected_rp_id=NONE_FIXTURE_RP_ID,
                expected_origin=NONE_FIXTURE_ORIGIN,
                challenge_store=store,
                session_id="sess-A",
            )
        self.assertIn("empty", str(ctx.exception).lower())

    def test_store_accepts_alternative_keyword_names(self) -> None:
        store = ChallengeStore()
        store.add(NONE_FIXTURE_CHALLENGE, session_id="sess-A")

        verification = verify_registration_response(
            credential=self._credential_dict(),
            expected_origin=NONE_FIXTURE_ORIGIN,
            expected_rp_id=NONE_FIXTURE_RP_ID,
            challenge_manager=store,
            session="sess-A",
        )
        self.assertEqual(verification.fmt, "none")

    def test_unknown_kwargs_still_raise_type_error(self) -> None:
        with self.assertRaises(TypeError):
            verify_registration_response(
                credential=self._credential_dict(),
                expected_challenge=NONE_FIXTURE_CHALLENGE,
                expected_origin=NONE_FIXTURE_ORIGIN,
                expected_rp_id=NONE_FIXTURE_RP_ID,
                totally_made_up_option=123,
            )

    def test_missing_challenge_and_store_raises_invalid_response(self) -> None:
        with self.assertRaises(InvalidRegistrationResponse):
            verify_registration_response(
                credential=self._credential_dict(),
                expected_origin=NONE_FIXTURE_ORIGIN,
                expected_rp_id=NONE_FIXTURE_RP_ID,
            )


class TestGenerateOptionsStoreIntegration(unittest.TestCase):
    def test_generate_options_issues_and_binds_challenge(self) -> None:
        store = ChallengeStore()
        options = generate_registration_options(
            rp_id="example.com",
            rp_name="Example",
            user_name="alice",
            challenge_store=store,
            session_id="sess-xyz",
        )
        challenge = options.challenge
        self.assertIn(challenge, store.table)
        self.assertEqual(store.table[challenge].session_id, "sess-xyz")
        self.assertFalse(store.table[challenge].consumed)

        # The options challenge is directly consumable with the bound session.
        record = store.consume(challenge, session_id="sess-xyz")
        self.assertTrue(record.consumed)

    def test_generate_options_registers_explicit_challenge(self) -> None:
        store = ChallengeStore()
        explicit = bytes(range(32))
        options = generate_registration_options(
            rp_id="example.com",
            rp_name="Example",
            user_name="bob",
            challenge=explicit,
            challenge_store=store,
            session_id="sess-1",
        )
        self.assertEqual(options.challenge, explicit)
        self.assertEqual(store.table[explicit].session_id, "sess-1")

    def test_generate_options_without_store_keeps_legacy_behavior(self) -> None:
        options = generate_registration_options(
            rp_id="example.com",
            rp_name="Example",
            user_name="carol",
        )
        self.assertEqual(len(options.challenge), 64)


if __name__ == "__main__":
    unittest.main()
