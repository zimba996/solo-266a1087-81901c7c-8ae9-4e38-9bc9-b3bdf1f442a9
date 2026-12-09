"""Fixed-size pool of resident decoder subprocesses.

The pool is created once at service startup and never restarts its workers as
a result of a hotfix toggle.  The hotfix is delivered *in place* over each
child's control frame channel; a child parked in the legacy runaway path
observes the switch and finishes the same request with the fixed expansion in
the same process (same PID, same process group).
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Optional

from . import framing
from .framing import (
    KIND_ACK,
    KIND_CHUNK,
    KIND_ERROR,
    KIND_META,
    KIND_PROGRESS,
    read_event_frame,
    write_json_frame,
)
from .state import (
    ACTIVE_STATUSES,
    STATUS_DISPATCHED,
    STATUS_DONE,
    STATUS_ERROR,
    STATUS_EXPANDING,
    STATUS_QUEUED,
    STATUS_STUCK,
    RequestRecord,
    ServiceState,
    SpoolSink,
)

LOG = logging.getLogger("ecb.pool")

ROOT = Path(__file__).resolve().parent.parent


class Worker:
    """One resident decoder subprocess and its reader thread."""

    def __init__(self, wid: int, pool: "WorkerPool") -> None:
        self.wid = wid
        self.pool = pool
        self.proc: Optional[subprocess.Popen] = None
        self.pid: Optional[int] = None
        self.alive = False
        self.write_lock = threading.Lock()
        self.active_rid: Optional[str] = None
        self.hotfix_enabled: Optional[bool] = None
        self.last_ack_at: float = 0.0
        self.ready = False
        self.child_staging = 0
        self.child_staging_peak = 0
        self.log_path = pool.state.logs_dir / f"worker-{wid}.log"
        self._log_fh = None
        self._reader: Optional[threading.Thread] = None
        self.hotfix_ack_event = threading.Event()
        self.spawn()

    def spawn(self) -> None:
        env = os.environ.copy()
        env["ECB_WORKER_ID"] = str(self.wid)
        env["PYTHONUNBUFFERED"] = "1"
        env["PYTHONPATH"] = str(ROOT) + (
            os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        env.setdefault("ECB_LEGACY_THRESHOLD_BYTES",
                       os.environ.get("LEGACY_STALL_THRESHOLD_BYTES", "2000000"))
        env.setdefault("ECB_STALL_TICK",
                       os.environ.get("STALL_TICK_SECONDS", "0.2"))
        env.setdefault("ECB_STALL_GROW_BYTES",
                       os.environ.get("STALL_GROW_BYTES", "65536"))

        self._log_fh = self.log_path.open("ab", buffering=0)
        p = subprocess.Popen(
            [sys.executable, "-m", "app.worker"],
            cwd=str(ROOT),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self._log_fh,
            close_fds=True,
            start_new_session=False,
        )
        self.proc = p
        self.pid = p.pid
        self.alive = True
        self.ready = False
        self.active_rid = None
        self.hotfix_ack_event.clear()
        LOG.info("spawned decoder worker %d pid=%d", self.wid, self.pid)
        self._reader = threading.Thread(
            target=self._read_loop, name=f"worker-{self.wid}-reader", daemon=True)
        self._reader.start()

    def send_json(self, obj: dict) -> None:
        if self.proc is None or self.proc.stdin is None:
            raise BrokenPipeError(f"worker {self.wid} has no stdin")
        write_json_frame(self.proc.stdin, obj, self.write_lock)

    def terminate(self) -> None:
        try:
            self.send_json({"type": "shutdown"})
        except Exception:
            pass
        p = self.proc
        if p is not None and p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=5)
        if self._log_fh is not None:
            try:
                self._log_fh.close()
            except Exception:
                pass
        self.alive = False

    def _read_loop(self) -> None:
        try:
            assert self.proc is not None and self.proc.stdout is not None
            while not self.pool.stopping:
                event = read_event_frame(self.proc.stdout)
                if event is None:
                    break
                kind, rid, body = event
                self.pool.handle_event(self, kind, rid, body)
        except Exception as exc:
            if not self.pool.stopping:
                LOG.exception("worker %d reader error: %s", self.wid, exc)
        finally:
            self.pool.on_worker_eof(self)

    def snapshot(self, now: float) -> dict:
        with self.pool.state.lock:
            rec = None
            if self.active_rid:
                rec = self.pool.state.records.get(self.active_rid)
            return {
                "worker_id": self.wid,
                "pid": self.pid,
                "alive": self.alive and (self.proc is None or self.proc.poll() is None),
                "state": "busy" if self.active_rid else "idle",
                "active_request_id": self.active_rid,
                "active_request_status": rec.status if rec else None,
                "active_duration_seconds": (
                    round(rec.active_duration(now), 3) if rec else 0.0),
                "stalled": bool(rec and rec.status == STATUS_STUCK),
                "stall_duration_seconds": (
                    round(rec.stall_duration(now), 3) if rec else 0.0),
                "hotfix_active": self.hotfix_enabled,
                "last_hotfix_ack_age_ms": (
                    int((time.time() - self.last_ack_at) * 1000)
                    if self.last_ack_at else None),
                "child_staging_bytes": self.child_staging,
                "child_staging_peak_bytes": self.child_staging_peak,
                "log_file": str(self.log_path),
            }


class WorkerPool:
    def __init__(self, state: ServiceState, worker_count: int = 3) -> None:
        self.state = state
        self.worker_count = max(1, int(worker_count))
        self.stopping = False
        self.workers: list[Worker] = []
        for wid in range(self.worker_count):
            self.workers.append(Worker(wid, self))

        self._dispatcher = threading.Thread(
            target=self._dispatch_loop, name="dispatcher", daemon=True)
        self._dispatcher.start()
        self._sampler = threading.Thread(
            target=self._sample_loop, name="memory-sampler", daemon=True)
        self._sampler.start()
        self._supervisor = threading.Thread(
            target=self._supervise_loop, name="worker-supervisor", daemon=True)
        self._supervisor.start()

    # ------------------------------------------------------------------ submit

    def submit(self, rec: RequestRecord) -> None:
        self.state.add(rec)
        self.state.queue_event.set()
        self._pump()

    # ------------------------------------------------------------- dispatch

    def _dispatch_loop(self) -> None:
        while not self.stopping:
            self.state.queue_event.wait(timeout=1.0)
            self.state.queue_event.clear()
            try:
                self._pump()
            except Exception:
                LOG.exception("dispatch pump failed")

    def _pump(self) -> None:
        assignments: list[tuple[Worker, RequestRecord]] = []
        with self.state.lock:
            for w in self.workers:
                if w.active_rid is not None or not w.alive:
                    continue
                while self.state.pending:
                    rid = self.state.pending[0]
                    rec = self.state.records.get(rid)
                    if rec is None or rec.status != STATUS_QUEUED:
                        self.state.pending.pop(0)
                        continue
                    self.state.pending.pop(0)
                    rec.status = STATUS_DISPATCHED
                    rec.dispatched_at = time.time()
                    rec.worker_id = w.wid
                    rec.worker_pid = w.pid
                    w.active_rid = rid
                    assignments.append((w, rec))
                    break  # one job per resident worker at a time
            for pos, rid in enumerate(self.state.pending):
                rec = self.state.records.get(rid)
                if rec is not None:
                    rec.queue_position = pos

        for w, rec in assignments:
            try:
                w.send_json({
                    "type": "job",
                    "req_id": rec.id,
                    "dict_id": 0,
                    "packet_b64": rec.packet_b64,
                    "name": rec.name,
                    "max_expanded_bytes": rec.max_expanded_bytes,
                })
                LOG.info("dispatched %s -> worker %d pid=%d (%s)",
                         rec.id, w.wid, w.pid, rec.name)
            except Exception as exc:
                LOG.error("failed to dispatch %s to worker %d: %s",
                          rec.id, w.wid, exc)
                with self.state.lock:
                    rec.status = STATUS_ERROR
                    rec.error = f"dispatch_failed: {exc}"
                    rec.finished_at = time.time()
                    w.active_rid = None
                self.state.queue_event.set()

    # ------------------------------------------------------------ event route

    def handle_event(self, w: Worker, kind: bytes, rid: str, body: bytes) -> None:
        if kind == KIND_CHUNK:
            self._on_chunk(w, rid, body)
        elif kind == KIND_PROGRESS:
            self._on_progress(w, rid, body)
        elif kind == KIND_META:
            self._on_meta(w, rid, body, ok=True)
        elif kind == KIND_ERROR:
            self._on_meta(w, rid, body, ok=False)
        elif kind == KIND_ACK:
            self._on_ack(w, body)

    def _on_chunk(self, w: Worker, rid: str, chunk: bytes) -> None:
        rec = self.state.get(rid)
        if rec is None:
            LOG.warning("chunk for unknown request %s", rid)
            return
        if rec.sink is None:
            rec.result_path = self.state.results_dir / f"{rid}.log"
            rec.sink = SpoolSink(rec.result_path, self.state.budget)
        with self.state.lock:
            if rec.status == STATUS_STUCK:
                rec.stall_ended_at = time.time()
            if rec.status in (STATUS_DISPATCHED, STATUS_STUCK):
                rec.status = STATUS_EXPANDING
            rec.last_progress_at = time.time()
        # Admission may block on the shared cap -> applies back-pressure to the
        # worker reader and, through the pipe, to the decoder child.
        rec.sink.submit(chunk)

    def _on_progress(self, w: Worker, rid: str, body: bytes) -> None:
        try:
            obj = json.loads(body.decode("utf-8"))
        except Exception:
            return
        now = time.time()
        with self.state.lock:
            rec = self.state.records.get(rid)
            if rec is None:
                return
            rec.last_progress_at = now
            phase = obj.get("phase")
            staged = int(obj.get("staged_bytes", 0) or 0)
            if phase == "legacy_runaway":
                rec.child_staging = staged
                rec.child_staging_peak = max(rec.child_staging_peak, staged)
                w.child_staging = staged
                w.child_staging_peak = max(w.child_staging_peak, staged)
                if rec.status == STATUS_DISPATCHED:
                    rec.status = STATUS_STUCK
                    rec.stall_since = now
                elif rec.status == STATUS_STUCK and rec.stall_since is None:
                    rec.stall_since = now

    def _on_meta(self, w: Worker, rid: str, body: bytes, ok: bool) -> None:
        try:
            obj = json.loads(body.decode("utf-8")) if body else {}
        except Exception:
            obj = {}
        rec = self.state.get(rid)
        sink = rec.sink if rec is not None else None
        stats = {"bytes": 0, "lines": 0, "sha256": None}
        if sink is not None:
            stats = sink.finish(keep=ok)

        now = time.time()
        with self.state.lock:
            if rec is None:
                w.active_rid = None
                return
            if ok:
                if sink is not None and stats.get("sha256"):
                    rec.lines = stats["lines"]
                    rec.nbytes = stats["bytes"]
                    rec.sha256 = stats["sha256"]
                else:
                    rec.lines = obj.get("lines")
                    rec.nbytes = obj.get("bytes")
                    rec.sha256 = obj.get("sha256")
                rec.child_sha256 = obj.get("sha256")
                rec.child_lines = obj.get("lines")
                rec.path_used = obj.get("path")
                child_sha = obj.get("sha256")
                if (sink is not None and child_sha and rec.sha256
                        and child_sha != rec.sha256):
                    rec.status = STATUS_ERROR
                    rec.error = (f"sha256 mismatch main={rec.sha256} "
                                 f"child={child_sha}")
                    LOG.error("hash mismatch for %s", rid)
                elif sink is not None and stats.get("error"):
                    rec.status = STATUS_ERROR
                    rec.error = f"spool_error: {stats['error']}"
                else:
                    rec.status = STATUS_DONE
            else:
                rec.status = STATUS_ERROR
                rec.error = str(obj.get("message") or obj.get("reason")
                                or obj.get("error")
                                or "decoder reported an error")
                rec.error_code = str(obj.get("error_code")
                                     or obj.get("error") or "decoder_error")
                offset = obj.get("offset", obj.get("byte_offset"))
                if offset is None and isinstance(obj.get("byte_offset"), int):
                    offset = obj["byte_offset"]
                try:
                    rec.error_offset = int(offset) if offset is not None else None
                except (TypeError, ValueError):
                    rec.error_offset = None
            rec.finished_at = now
            if rec.stall_since is not None and rec.stall_ended_at is None:
                rec.stall_ended_at = now
            w.active_rid = None
            w.child_staging = 0
        LOG.info("request %s -> %s (%s bytes, %s lines, path=%s)",
                 rid, rec.status, rec.nbytes, rec.lines, rec.path_used)
        self.state.queue_event.set()

    def _on_ack(self, w: Worker, body: bytes) -> None:
        try:
            obj = json.loads(body.decode("utf-8"))
        except Exception:
            return
        now = time.time()
        with self.state.lock:
            atype = obj.get("type")
            if atype == "hotfix_ack":
                w.hotfix_enabled = bool(obj.get("enabled"))
                w.last_ack_at = now
                w.hotfix_ack_event.set()
                LOG.info("worker %d pid=%d acknowledged hotfix enabled=%s",
                         w.wid, w.pid, w.hotfix_enabled)
            elif atype == "ready":
                w.ready = True
                w.last_ack_at = now
            elif atype == "pong":
                w.last_ack_at = now

    # ------------------------------------------------------------- lifecycle

    def on_worker_eof(self, w: Worker) -> None:
        LOG.warning("worker %d pid=%d stdout EOF", w.wid, w.pid)
        w.alive = False
        with self.state.lock:
            rid = w.active_rid
            if rid:
                rec = self.state.records.get(rid)
                if rec is not None and rec.status in ACTIVE_STATUSES:
                    rec.status = STATUS_ERROR
                    rec.error = f"decoder worker pid={w.pid} exited unexpectedly"
                    rec.finished_at = time.time()
                    if rec.sink is not None:
                        try:
                            rec.sink.finish(keep=False)
                        except Exception:
                            pass
            w.active_rid = None
        self.state.queue_event.set()

    def _supervise_loop(self) -> None:
        while not self.stopping:
            time.sleep(0.5)
            for w in self.workers:
                if self.stopping:
                    return
                if w.proc is not None and w.proc.poll() is not None and not w.alive:
                    LOG.warning("worker %d died (rc=%s); respawning",
                                w.wid, w.proc.returncode)
                    try:
                        w.spawn()
                    except Exception:
                        LOG.exception("respawn worker %d failed", w.wid)

    def _sample_loop(self) -> None:
        while not self.stopping:
            time.sleep(0.25)
            try:
                b = self.state.budget.snapshot()
                with self.state.lock:
                    child_total = sum(w.child_staging for w in self.workers)
                    current = b["current_bytes"] + child_total
                    self.state.memory_current_bytes = current
                    if current > self.state.memory_peak_bytes:
                        self.state.memory_peak_bytes = current
            except Exception:
                pass

    # ------------------------------------------------------------- hotfix

    def set_hotfix(self, enabled: bool, cap_bytes: Optional[int],
                   ack_timeout: float = 6.0) -> dict:
        """Broadcast the live hotfix switch to every resident worker.

        Never spawns or kills a worker.  Returns per-worker acknowledgements.
        """
        acks = []
        for w in self.workers:
            w.hotfix_ack_event.clear()
        for w in self.workers:
            try:
                w.send_json({"type": "hotfix", "enabled": enabled,
                             "staging_cap_bytes": cap_bytes})
            except Exception as exc:
                acks.append({"worker_id": w.wid, "pid": w.pid,
                             "acked": False, "error": str(exc)})
        deadline = time.time() + ack_timeout
        for w in self.workers:
            remaining = max(0.1, deadline - time.time())
            got = w.hotfix_ack_event.wait(timeout=remaining)
            acks.append({
                "worker_id": w.wid,
                "pid": w.pid,
                "acked": bool(got),
                "enabled": w.hotfix_enabled,
            })
        return {"workers": acks, "all_acked": all(a.get("acked") for a in acks)}

    def active_count(self) -> int:
        with self.state.lock:
            return sum(1 for w in self.workers if w.active_rid is not None)

    def shutdown(self) -> None:
        self.stopping = True
        self.state.queue_event.set()
        for w in self.workers:
            w.terminate()
        LOG.info("worker pool shut down")

    # ---------------------------------------------------------- diagnostics

    def diagnostics(self) -> dict:
        now = time.time()
        with self.state.lock:
            req_dicts = [self.state.records[r].to_dict(now)
                         for r in self.state.order]
            queued_ids = [r.id for r in self.state.records.values()
                          if r.status == STATUS_QUEUED]
            stuck_ids = [r.id for r in self.state.records.values()
                         if r.status == STATUS_STUCK]
            active_ids = [r.id for r in self.state.records.values()
                          if r.status in ACTIVE_STATUSES]
            counts = {
                "total": len(self.state.records),
                "queued": len(queued_ids),
                "stuck": len(stuck_ids),
                "expanding": sum(1 for r in self.state.records.values()
                                 if r.status == STATUS_EXPANDING),
                "dispatched": sum(1 for r in self.state.records.values()
                                  if r.status == STATUS_DISPATCHED),
                "done": sum(1 for r in self.state.records.values()
                            if r.status == STATUS_DONE),
                "error": sum(1 for r in self.state.records.values()
                             if r.status == STATUS_ERROR),
            }
            budget = self.state.budget.snapshot()
            mem_current = self.state.memory_current_bytes
            mem_lifetime_peak = max(self.state.memory_peak_bytes,
                                    budget["peak_bytes"])
            hotfix_on = self.state.hotfix_enabled
            cap = budget["cap_bytes"]
            # Headline staging peak is scoped to the governing mode:
            #  - legacy: unbounded lifetime high-water (the stuck incident);
            #  - hotfix: the capped shared-budget session high-water (<= cap).
            governing_peak = (budget["session_peak_bytes"]
                              if hotfix_on else mem_lifetime_peak)
            hotfix = {
                "enabled": hotfix_on,
                "since": (time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                        time.gmtime(self.state.hotfix_since))
                          if self.state.hotfix_since else None),
                "toggle_count": self.state.hotfix_toggle_count,
                "staging_cap_bytes": cap,
                "staging_current_bytes": budget["current_bytes"],
                "staging_peak_bytes": budget["session_peak_bytes"],
                "staging_lifetime_peak_bytes": budget["peak_bytes"],
                "capped": cap is not None,
            }
        workers = [w.snapshot(now) for w in self.workers]
        return {
            "service": "ecb-tracker",
            "version": "1.0.0",
            "time_utc": time.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
            "uptime_seconds": round(now - self.state.started_at, 3),
            "main_pid": self.state.main_pid,
            "main_process_pid": self.state.main_pid,
            "worker_count": len(self.workers),
            "workers": workers,
            "pids": [self.state.main_pid] + [w.pid for w in self.workers],
            "main_pid_alias": self.state.main_pid,
            "worker_pids": [w.pid for w in self.workers],
            "hotfix": hotfix,
            "requests": {
                "counts": counts,
                "active_request_ids": active_ids,
                "stuck_request_ids": stuck_ids,
                "queued_request_ids": queued_ids,
                "details": req_dicts,
            },
            # Flat, convention-friendly aliases for the required fields.
            "stuck_requests": stuck_ids,
            "queued_requests": queued_ids,
            "stuck_request_ids": stuck_ids,
            "queued_request_ids": queued_ids,
            "stuck": [r for r in req_dicts if r["status"] == STATUS_STUCK],
            "queued": [r for r in req_dicts if r["status"] == STATUS_QUEUED],
            "memory": {
                "current_bytes": mem_current,
                "peak_bytes": governing_peak,
                "lifetime_peak_bytes": mem_lifetime_peak,
                "cap_bytes": cap,
                "capped": cap is not None and hotfix_on,
                "hotfix_session_peak_bytes": budget["session_peak_bytes"],
            },
            "memory_staging_current_bytes": mem_current,
            "memory_staging_peak_bytes": governing_peak,
            "memory_staging_peak_lifetime_bytes": mem_lifetime_peak,
            "staging_current_bytes": mem_current,
            "staging_peak_bytes": governing_peak,
            "staging_cap_bytes": cap,
            "queue_depth": len(queued_ids),
        }
