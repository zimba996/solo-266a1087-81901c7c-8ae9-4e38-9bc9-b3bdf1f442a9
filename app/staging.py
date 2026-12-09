"""Shared, configurable in-memory staging budget for hotfix mode.

Every expanded byte chunk that arrives from a decoder subprocess is admitted
to the shared staging area *before* it is spooled to the per-request result
file, and released once spooled.  When ``cap`` is set, ``acquire`` blocks
(back-pressure) until enough bytes have been drained by the spooler threads;
this gives concurrent big+small packets zero failures while keeping the
observed staging high-water mark at or below the configured cap.

In legacy (pre-hotfix) mode the budget is uncapped (``cap is None``), which
models the old decoder's unbounded staging growth.
"""

from __future__ import annotations

import threading
from typing import Optional


class StagingBudget:
    def __init__(self, cap_bytes: Optional[int] = None):
        self._lock = threading.Condition(threading.Lock())
        self._cap: Optional[int] = cap_bytes
        self._current = 0
        self._peak = 0
        self._session_peak = 0
        self._acquires = 0
        self._releases = 0

    def set_cap(self, cap_bytes: Optional[int], reset_peak: bool = True) -> None:
        with self._lock:
            self._cap = cap_bytes
            if reset_peak:
                # A hotfix session starts with a fresh capped high-water mark.
                self._session_peak = self._current
            self._lock.notify_all()

    @property
    def cap(self) -> Optional[int]:
        with self._lock:
            return self._cap

    def acquire(self, n: int, timeout: Optional[float] = None) -> None:
        if n <= 0:
            return
        with self._lock:
            if self._cap is not None and n > self._cap:
                raise ValueError(
                    f"staging chunk {n} bytes exceeds cap {self._cap}; "
                    "raise staging_cap_bytes or shrink chunk size")
            while self._cap is not None and self._current + n > self._cap:
                self._lock.wait(timeout=timeout)
            self._current += n
            self._acquires += 1
            if self._current > self._peak:
                self._peak = self._current
            if self._current > self._session_peak:
                self._session_peak = self._current

    def release(self, n: int) -> None:
        if n <= 0:
            return
        with self._lock:
            self._current -= n
            self._releases += 1
            if self._current < 0:  # defensive: accounting must never go negative
                self._current = 0
            self._lock.notify_all()

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "cap_bytes": self._cap,
                "current_bytes": self._current,
                "peak_bytes": self._peak,
                "session_peak_bytes": self._session_peak,
                "acquires": self._acquires,
                "releases": self._releases,
            }

    def reset_lifetime_peak(self) -> None:
        with self._lock:
            self._peak = self._current
            self._session_peak = self._current
