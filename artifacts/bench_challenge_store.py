#!/usr/bin/env python3
"""
Reproducible performance gate for the py_webauthn challenge lifecycle store.

Scenario from the task: 10,000 concurrent registration challenge validations
must complete within 200 ms. Each registration owns a distinct challenge bound
to its own session, matching the real registration-ceremony workload.

Run from the repository root:

    python artifacts/bench_challenge_store.py

The script only uses the standard library plus the local ``webauthn`` package.
"""

import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

# Make the local checkout importable regardless of the script's directory.
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from webauthn import ChallengeStore  # noqa: E402

TARGET_COUNT = 10_000
LIMIT_MS = 200.0


def bench_distinct_challenges(worker_count: int) -> float:
    """Time validation+consumption of 10k distinct, session-bound challenges."""
    store = ChallengeStore()
    items = [
        (store.issue(session_id=f"session-{index}"), f"session-{index}")
        for index in range(TARGET_COUNT)
    ]

    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = [
            executor.submit(store.consume, challenge, session_id)
            for challenge, session_id in items
        ]
        for future in as_completed(futures):
            record = future.result()
            assert record.consumed
    elapsed_ms = (time.perf_counter() - started) * 1000
    return elapsed_ms


def bench_same_challenge_contention(participants: int = 500) -> tuple[float, int]:
    """Hammer one challenge concurrently; exactly one consume may succeed."""
    import threading

    store = ChallengeStore()
    challenge = store.issue(session_id="shared-session")
    barrier = threading.Barrier(participants)
    successes = 0
    lock = threading.Lock()

    def worker() -> None:
        nonlocal successes
        barrier.wait()
        try:
            store.consume(challenge, session_id="shared-session")
            with lock:
                successes += 1
        except Exception:
            pass

    started = time.perf_counter()
    threads = [threading.Thread(target=worker) for _ in range(participants)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    elapsed_ms = (time.perf_counter() - started) * 1000
    return elapsed_ms, successes


def main() -> int:
    cpu_count = os.cpu_count() or 4
    print(f"CPUs available: {cpu_count}; target: {TARGET_COUNT} validations <= {LIMIT_MS:.0f} ms")
    print()

    worst = 0.0
    for workers in (8, min(32, cpu_count + 4)):
        elapsed = bench_distinct_challenges(workers)
        worst = max(worst, elapsed)
        status = "PASS" if elapsed <= LIMIT_MS else "FAIL"
        print(f"[distinct] workers={workers:2d}  {elapsed:8.2f} ms  [{status}]")

    contention_ms, successes = bench_same_challenge_contention()
    print(
        f"[contention] {500} threads on one challenge: {contention_ms:8.2f} ms; "
        f"successful consumes={successes} (expected 1)"
    )

    print()
    if worst <= LIMIT_MS and successes == 1:
        print(f"RESULT: PASS (worst distinct-run {worst:.2f} ms <= {LIMIT_MS:.0f} ms)")
        return 0
    print(f"RESULT: FAIL (worst distinct-run {worst:.2f} ms; successes={successes})")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
