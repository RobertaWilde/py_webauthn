import threading
from typing import Callable, Dict, Iterator, Optional

from .structs import FallbackRecord


class FallbackStore:
    """
    Thread-safe table of fallback records keyed by credential ID.

    Rows map a credential to its failure count, fallback stage, and unlock
    credential. All mutations happen under a single reentrant lock so that
    concurrent recovery paths (e.g. manual unlock racing automatic stage
    advancement) are serialized.
    """

    def __init__(self) -> None:
        self._records: Dict[bytes, FallbackRecord] = {}
        self._lock = threading.RLock()

    @property
    def lock(self) -> threading.RLock:
        return self._lock

    def get(self, credential_id: bytes) -> Optional[FallbackRecord]:
        with self._lock:
            return self._records.get(credential_id)

    def get_or_create(self, credential_id: bytes) -> FallbackRecord:
        with self._lock:
            record = self._records.get(credential_id)
            if record is None:
                record = FallbackRecord(credential_id=credential_id)
                self._records[credential_id] = record
            return record

    def upsert(self, record: FallbackRecord) -> None:
        with self._lock:
            self._records[record.credential_id] = record

    def delete(self, credential_id: bytes) -> None:
        with self._lock:
            self._records.pop(credential_id, None)

    def snapshot(self) -> Iterator[FallbackRecord]:
        with self._lock:
            return iter(list(self._records.values()))

    def mutate_all(self, fn: Callable[[FallbackRecord], None]) -> int:
        """
        Apply `fn` to every record while holding the lock. Returns the number
        of records visited. Designed to stay O(n) with minimal per-row work so
        batch stage advancement over tens of thousands of credentials is fast.
        """
        count = 0
        with self._lock:
            for record in self._records.values():
                fn(record)
                count += 1
        return count

    def __len__(self) -> int:
        with self._lock:
            return len(self._records)
