"""In-memory request registry and disk-spooling chunk sink.

Expanded text is spooled to ``<data_dir>/results/<request_id>.log`` as chunks
arrive, while the shared :class:`StagingBudget` accounts for bytes currently
held in the in-memory staging queues.  The sink itself computes the main
process-side SHA-256 / byte / line counters, which are cross-checked against the
decoder child's final meta frame.
"""

from __future__ import annotations

import hashlib
import os
import queue
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .staging import StagingBudget

STATUS_QUEUED = "queued"
STATUS_DISPATCHED = "dispatched"
STATUS_STUCK = "stuck"
STATUS_EXPANDING = "expanding"
STATUS_DONE = "done"
STATUS_ERROR = "error"

TERMINAL_STATUSES = {STATUS_DONE, STATUS_ERROR}
ACTIVE_STATUSES = {
    STATUS_QUEUED,
    STATUS_DISPATCHED,
    STATUS_STUCK,
    STATUS_EXPANDING,
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def new_request_id() -> str:
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"req-{ts}-{uuid.uuid4().hex[:8]}"


class SpoolSink:
    """Stages chunks through a bounded queue and spools them to a result file."""

    def __init__(self, result_path: Path, budget: StagingBudget) -> None:
        self.path = result_path
        self.tmp_path = result_path.with_name(result_path.name + ".part")
        self.budget = budget
        self._q: "queue.Queue[Optional[bytes]]" = queue.Queue()
        self._hasher = hashlib.sha256()
        self.bytes = 0
        self.lines = 0
        self.error: Optional[str] = None
        self._f = self.tmp_path.open("wb", buffering=1 << 20)
        self._thread = threading.Thread(
            target=self._run, name=f"spool-{result_path.stem}", daemon=True)
        self._thread.start()

    def submit(self, chunk: bytes) -> None:
        # Admission against the shared cap blocks here -> end-to-end backpressure.
        self.budget.acquire(len(chunk))
        self._q.put(chunk)

    def _run(self) -> None:
        try:
            while True:
                chunk = self._q.get()
                if chunk is None:
                    break
                self._f.write(chunk)
                self._hasher.update(chunk)
                self.bytes += len(chunk)
                self.lines += chunk.count(b"\n")
                self.budget.release(len(chunk))
        except Exception as exc:  # pragma: no cover - disk failure
            self.error = f"{type(exc).__name__}: {exc}"
        finally:
            try:
                self._f.close()
            except Exception:
                pass

    def finish(self, keep: bool = True, join_timeout: float = 15.0) -> dict:
        self._q.put(None)
        self._thread.join(join_timeout)
        digest = self._hasher.hexdigest()
        if keep and self.error is None:
            os.replace(self.tmp_path, self.path)
        else:
            try:
                self.tmp_path.unlink()
            except FileNotFoundError:
                pass
        return {"bytes": self.bytes, "lines": self.lines, "sha256": digest,
                "error": self.error}


def _iso(ts: Optional[float]) -> Optional[str]:
    if ts is None:
        return None
    return (datetime.fromtimestamp(ts, timezone.utc)
            .strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z")


class RequestRecord:
    def __init__(self, request_id: str, name: str, packet_b64: str,
                 packet_bytes: int, source: str,
                 max_expanded_bytes: Optional[int] = None) -> None:
        self.id = request_id
        self.name = name
        self.packet_b64 = packet_b64
        self.packet_bytes = packet_bytes
        self.source = source
        self.max_expanded_bytes = max_expanded_bytes

        self.created_at = time.time()
        self.created_iso = utc_now_iso()
        self.status = STATUS_QUEUED
        self.queue_position: Optional[int] = None

        self.worker_id: Optional[int] = None
        self.worker_pid: Optional[int] = None
        self.dispatched_at: Optional[float] = None
        self.stall_since: Optional[float] = None
        self.stall_ended_at: Optional[float] = None
        self.last_progress_at: Optional[float] = None
        self.finished_at: Optional[float] = None

        self.lines: Optional[int] = None
        self.nbytes: Optional[int] = None
        self.sha256: Optional[str] = None
        self.child_sha256: Optional[str] = None
        self.child_lines: Optional[int] = None
        self.path_used: Optional[str] = None
        self.error: Optional[str] = None
        self.error_code: Optional[str] = None
        self.error_offset: Optional[int] = None

        self.result_path: Optional[Path] = None
        self.sink: Optional[SpoolSink] = None
        self.child_staging = 0
        self.child_staging_peak = 0

    def stall_duration(self, now: float) -> float:
        if self.stall_since is None:
            return 0.0
        if self.status == STATUS_STUCK:
            return max(0.0, now - self.stall_since)
        end = self.stall_ended_at or self.finished_at or now
        return max(0.0, end - self.stall_since)

    def age(self, now: float) -> float:
        return max(0.0, now - self.created_at)

    def active_duration(self, now: float) -> float:
        start = self.dispatched_at or self.created_at
        end = self.finished_at or now
        return max(0.0, end - start)

    def to_dict(self, now: float) -> dict:
        return {
            "request_id": self.id,
            "name": self.name,
            "source": self.source,
            "status": self.status,
            "queue_position": self.queue_position,
            "packet_bytes": self.packet_bytes,
            "max_expanded_bytes": self.max_expanded_bytes,
            "worker_id": self.worker_id,
            "worker_pid": self.worker_pid,
            "created_at": self.created_iso,
            "age_seconds": round(self.age(now), 3),
            "dispatched_at": _iso(self.dispatched_at),
            "active_duration_seconds": round(self.active_duration(now), 3),
            "stalled": self.status == STATUS_STUCK,
            "stall_since": _iso(self.stall_since),
            "stall_duration_seconds": round(self.stall_duration(now), 3),
            "last_progress_at": self.last_progress_at,
            "finished_at": _iso(self.finished_at),
            "lines": self.lines,
            "bytes": self.nbytes,
            "sha256": self.sha256,
            "child_sha256": self.child_sha256,
            "expansion_path": self.path_used,
            "child_staging_bytes": self.child_staging,
            "child_staging_peak_bytes": self.child_staging_peak,
            "error": self.error,
            "error_code": self.error_code,
            "error_offset": self.error_offset,
            "error_byte_offset": self.error_offset,
        }


class ServiceState:
    """Process-wide registry + mode flags.  One RLock guards all fields."""

    def __init__(self, data_dir: str | Path, budget: StagingBudget) -> None:
        self.data_dir = Path(data_dir)
        self.results_dir = self.data_dir / "results"
        self.packets_dir = self.data_dir / "packets"
        self.logs_dir = self.data_dir / "logs"
        for d in (self.results_dir, self.packets_dir, self.logs_dir):
            d.mkdir(parents=True, exist_ok=True)

        self.lock = threading.RLock()
        self.budget = budget
        self.records: dict[str, RequestRecord] = {}
        self.order: list[str] = []
        self.pending: list[str] = []  # FIFO pending request ids (guarded by lock)
        self.queue_event = threading.Event()

        self.main_pid = os.getpid()
        self.started_at = time.time()
        self.hotfix_enabled = False
        self.hotfix_since: Optional[float] = None
        self.hotfix_toggle_count = 0

        self.memory_current_bytes = 0
        self.memory_peak_bytes = 0

    def add(self, rec: RequestRecord) -> None:
        with self.lock:
            self.records[rec.id] = rec
            self.order.append(rec.id)
            self.pending.append(rec.id)
        self.queue_event.set()

    def get(self, rid: str) -> Optional[RequestRecord]:
        with self.lock:
            return self.records.get(rid)

    def active_records(self) -> list[RequestRecord]:
        with self.lock:
            return [r for r in self.records.values()
                    if r.status in ACTIVE_STATUSES]

    def snapshot_requests(self) -> list[dict]:
        now = time.time()
        with self.lock:
            return [self.records[r].to_dict(now) for r in self.order]
