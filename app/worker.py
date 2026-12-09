"""Resident decoder subprocess entry point.

Each worker is a long-lived process spawned by the main service
(``python -m app.worker``).  It reads JSON envelopes from stdin:

* ``{"type":"job", ...}``           -> decode + expand one tracking packet
* ``{"type":"hotfix","enabled":…}`` -> flip the in-process hotfix switch
* ``{"type":"ping"}`` / ``shutdown``

and emits compact event frames on stdout (chunks / meta / progress / ack).

The legacy decoder's high-expansion path is a *cooperative runaway stall*
that periodically observes the hotfix flag.  When the flag flips while a
legacy job is parked, the SAME process discards the defective staging and
re-runs the identical request through the correct expansion — no restart, no
new PID, no dropped request.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import os
import queue
import sys
import threading
import time

from . import codec
from .framing import (
    KIND_ACK,
    KIND_CHUNK,
    KIND_ERROR,
    KIND_META,
    KIND_PROGRESS,
    read_json_frame,
    write_event_frame,
    write_json_event,
)

LOG = logging.getLogger(f"ecb.worker.{os.environ.get('ECB_WORKER_ID', '?')}")

CHUNK_BYTES = 16 * 1024


class WorkerState:
    def __init__(self) -> None:
        self.hotfix_enabled = False
        self.staging_cap_bytes: int | None = None
        self.shutdown = False
        self.legacy_threshold = int(
            os.environ.get("ECB_LEGACY_THRESHOLD_BYTES", "2000000"))
        self.stall_tick = float(os.environ.get("ECB_STALL_TICK", "0.2"))
        self.stall_grow = int(os.environ.get("ECB_STALL_GROW_BYTES", "65536"))


class EventWriter:
    def __init__(self, out, lock: threading.Lock) -> None:
        self.out = out
        self.lock = lock

    def chunk(self, rid: str, data: bytes) -> None:
        write_event_frame(self.out, KIND_CHUNK, rid, data, self.lock)

    def meta(self, rid: str, obj: dict) -> None:
        write_json_event(self.out, KIND_META, rid, obj, self.lock)

    def error(self, rid: str, obj: dict) -> None:
        write_json_event(self.out, KIND_ERROR, rid, obj, self.lock)

    def progress(self, rid: str, obj: dict) -> None:
        write_json_event(self.out, KIND_PROGRESS, rid, obj, self.lock)

    def ack(self, obj: dict) -> None:
        write_json_event(self.out, KIND_ACK, "", obj, self.lock)


def _split_chunks(data: bytes, size: int = CHUNK_BYTES):
    for i in range(0, len(data), size):
        yield data[i:i + size]


def run_correct_expansion(rid: str, events, writer: EventWriter,
                          path: str,
                          max_bytes: int | None = None) -> dict:
    """The fixed hotfix expansion: single ordered pass, streamed, hashed.

    ``max_bytes`` bounds the per-request expanded size; the streaming codec
    rejects an over-limit expansion (and any invalid UTF-8) before more than
    one chunk is staged.
    """
    digest = hashlib.sha256()
    total = 0
    lines = 0
    t0 = time.monotonic()
    for big in codec.iter_expanded(events, max_bytes=max_bytes,
                                   validate_utf8=True):
        for piece in _split_chunks(big):
            digest.update(piece)
            total += len(piece)
            lines += piece.count(b"\n")
            writer.chunk(rid, piece)  # blocks on pipe back-pressure
    meta = {
        "req_id": rid,
        "path": path,
        "bytes": total,
        "lines": lines,
        "sha256": digest.hexdigest(),
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "pid": os.getpid(),
        "max_expanded_bytes": max_bytes,
    }
    writer.meta(rid, meta)
    return meta


def _buggy_block(events, tick: int, grow: int) -> bytes:
    """One metered slice of the defective legacy staging growth.

    The old decoder prepended the running prefix to every fragment
    (duplicate-prefix defect) and concatenated into an unbounded buffer.
    The block is built from the packet's own dictionary text so the growth is
    tied to the packet; size is metered so the stall stays observable without
    exhausting memory before the operator enables the hotfix.
    """
    sample = codec.ENTRIES[codec.BURST_ENTRY_INDEX].text.encode("utf-8")
    marker = f"[LEGACY-BUG prefix-dup tick={tick}] ".encode("utf-8")
    unit = marker + sample + b"\n"
    if len(unit) >= grow:
        return unit[:grow]
    repeats = grow // len(unit) + 1
    return (unit * repeats)[:grow]


def run_legacy_runaway(rid: str, events, state: WorkerState,
                      writer: EventWriter, estimated: int) -> bool:
    """Park in the buggy high-expansion path.

    Returns ``True`` if the hotfix switch was observed (caller must re-run the
    job with the fixed expansion in this same process), ``False`` on shutdown.
    """
    staging = bytearray()
    tick = 0
    LOG.warning("legacy runaway engaged for %s (estimated=%d bytes, pid=%d)",
                rid, estimated, os.getpid())
    while not state.shutdown:
        if state.hotfix_enabled:
            LOG.warning("hotfix observed mid-stall for %s after %d ticks; "
                        "discarding %d buggy staging bytes and re-running",
                        rid, tick, len(staging))
            return True
        tick += 1
        staging.extend(_buggy_block(events, tick, state.stall_grow))
        writer.progress(rid, {
            "phase": "legacy_runaway",
            "tick": tick,
            "staged_bytes": len(staging),
            "estimated_bytes": estimated,
            "tick_seconds": state.stall_tick,
            "pid": os.getpid(),
        })
        time.sleep(state.stall_tick)
    return False


def _packet_error_payload(exc: Exception) -> dict:
    """Structured error frame carrying reason + packet byte offset."""
    payload = {
        "error": "bad_packet",
        "error_code": "bad_packet",
        "message": f"{type(exc).__name__}: {exc}",
    }
    if isinstance(exc, codec.PacketError):
        payload["message"] = exc.message
        payload["reason"] = exc.message
        payload["offset"] = exc.offset
        payload["byte_offset"] = exc.offset
    return payload


def process_job(msg: dict, state: WorkerState, writer: EventWriter) -> None:
    rid = str(msg.get("req_id", ""))
    raw_limit = msg.get("max_expanded_bytes")
    try:
        max_bytes = int(raw_limit) if raw_limit is not None else None
    except (TypeError, ValueError):
        max_bytes = None
    if max_bytes is not None and max_bytes <= 0:
        max_bytes = None
    try:
        packet = base64.b64decode(msg.get("packet_b64", ""), validate=True)
        _dict_id, events = codec.decode_packet(packet)
        # Full bounded validation *before* any legacy/hotfix path decision:
        # malformed packets (bad refs, invalid UTF-8, over-limit expansion)
        # are rejected immediately and can never park a worker.
        codec.validate_packet(packet, max_bytes=max_bytes)
    except Exception as exc:  # malformed packet: report, keep worker alive
        LOG.warning("rejected job %s: %s", rid, exc)
        writer.error(rid, _packet_error_payload(exc))
        return

    estimated = codec.estimate_expanded_bytes(events)
    try:
        if state.hotfix_enabled:
            run_correct_expansion(rid, events, writer, path="hotfix",
                                  max_bytes=max_bytes)
            return
        if estimated >= state.legacy_threshold:
            switched = run_legacy_runaway(
                rid, events, state, writer, estimated)
            if switched:
                run_correct_expansion(rid, events, writer,
                                      path="hotfix-recovered",
                                      max_bytes=max_bytes)
            # if shutting down, the parent will terminate us
            return
        run_correct_expansion(rid, events, writer, path="legacy-correct",
                              max_bytes=max_bytes)
    except BrokenPipeError:
        LOG.error("stdout pipe closed while processing %s", rid)
        raise
    except Exception as exc:
        LOG.exception("worker job failed: %s", rid)
        try:
            payload = {"error": "worker_exception",
                       "error_code": "worker_exception",
                       "message": f"{type(exc).__name__}: {exc}"}
            if isinstance(exc, codec.PacketError):
                payload.update({
                    "error": "bad_packet", "error_code": "bad_packet",
                    "message": exc.message, "reason": exc.message,
                    "offset": exc.offset, "byte_offset": exc.offset,
                })
            writer.error(rid, payload)
        except Exception:
            pass


def control_reader(stdin, job_q: "queue.Queue[dict | None]",
                   state: WorkerState, writer: EventWriter) -> None:
    while True:
        try:
            msg = read_json_frame(stdin)
        except Exception as exc:
            LOG.error("control reader frame error: %s", exc)
            return
        if msg is None:
            LOG.info("stdin closed; worker %s exiting", os.environ.get("ECB_WORKER_ID"))
            state.shutdown = True
            job_q.put(None)
            return
        mtype = msg.get("type")
        if mtype == "job":
            job_q.put(msg)
        elif mtype == "hotfix":
            enabled = bool(msg.get("enabled"))
            cap = msg.get("staging_cap_bytes")
            state.hotfix_enabled = enabled
            state.staging_cap_bytes = cap
            LOG.info("hotfix switch -> enabled=%s cap=%s (pid=%d)",
                     enabled, cap, os.getpid())
            writer.ack({
                "type": "hotfix_ack",
                "enabled": enabled,
                "staging_cap_bytes": cap,
                "worker_id": int(os.environ.get("ECB_WORKER_ID", "0")),
                "pid": os.getpid(),
            })
        elif mtype == "ping":
            writer.ack({"type": "pong", "pid": os.getpid(),
                        "worker_id": int(os.environ.get("ECB_WORKER_ID", "0")),
                        "hotfix": state.hotfix_enabled})
        elif mtype == "shutdown":
            LOG.info("shutdown command received (pid=%d)", os.getpid())
            state.shutdown = True
            job_q.put(None)
            return
        else:
            LOG.warning("unknown control message: %r", mtype)


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    wid = int(os.environ.get("ECB_WORKER_ID", "0"))
    state = WorkerState()
    out_lock = threading.Lock()
    writer = EventWriter(sys.stdout.buffer, out_lock)
    job_q: "queue.Queue[dict | None]" = queue.Queue()

    reader = threading.Thread(
        target=control_reader,
        args=(sys.stdin.buffer, job_q, state, writer),
        name=f"worker-{wid}-control",
        daemon=True,
    )
    reader.start()

    LOG.info("decoder worker %d resident pid=%d ready", wid, os.getpid())
    writer.ack({"type": "ready", "worker_id": wid, "pid": os.getpid()})

    while True:
        msg = job_q.get()
        if msg is None:
            break
        process_job(msg, state, writer)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
