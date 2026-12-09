"""Length-prefixed frame transport between the HTTP main process and workers.

Two frame flavors share the same outer envelope ``[u32 BE payload_len][payload]``:

* stdin  (parent -> child): payload is a UTF-8 JSON control/job envelope.
* stdout (child -> parent): compact event payload
    ``kind:u8 | rid_len:u8 | request_id:utf8 | body``
  where ``kind`` is one of ``C`` chunk (raw expanded bytes), ``M`` final meta
  JSON, ``E`` error JSON, ``P`` progress/heartbeat JSON, ``A`` control ack JSON.

Binary chunks stay raw bytes end-to-end, so no byte is lost or re-encoded.
"""

from __future__ import annotations

import json
import struct
from typing import Optional, Tuple

LEN_STRUCT = struct.Struct(">I")
HEADER_SIZE = 4

KIND_CHUNK = b"C"
KIND_META = b"M"
KIND_ERROR = b"E"
KIND_PROGRESS = b"P"
KIND_ACK = b"A"


class FrameError(IOError):
    pass


def _read_exact(stream, n: int) -> Optional[bytes]:
    """Read exactly n bytes; return None on clean EOF before any byte."""
    buf = bytearray()
    while len(buf) < n:
        chunk = stream.read(n - len(buf))
        if not chunk:
            if not buf:
                return None
            raise FrameError(f"unexpected EOF after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def write_frame(stream, payload: bytes, lock=None) -> None:
    header = LEN_STRUCT.pack(len(payload))
    if lock is not None:
        with lock:
            stream.write(header)
            stream.write(payload)
            stream.flush()
    else:
        stream.write(header)
        stream.write(payload)
        stream.flush()


def read_frame(stream) -> Optional[bytes]:
    header = _read_exact(stream, HEADER_SIZE)
    if header is None:
        return None
    (length,) = LEN_STRUCT.unpack(header)
    if length > 256 * 1024 * 1024:  # 256 MiB sanity bound per frame
        raise FrameError(f"frame too large: {length}")
    payload = _read_exact(stream, length)
    if payload is None:
        raise FrameError("truncated frame payload")
    return payload


# ---- JSON envelopes (parent -> child on stdin) -----------------------------

def write_json_frame(stream, obj: dict, lock=None) -> None:
    write_frame(stream, json.dumps(obj, ensure_ascii=False,
                                  separators=(",", ":")).encode("utf-8"), lock)


def read_json_frame(stream) -> Optional[dict]:
    payload = read_frame(stream)
    if payload is None:
        return None
    return json.loads(payload.decode("utf-8"))


# ---- compact event frames (child -> parent on stdout) ----------------------

def write_event_frame(stream, kind: bytes, request_id: str,
                      body: bytes = b"", lock=None) -> None:
    rid_b = request_id.encode("utf-8")
    if len(rid_b) > 255:
        raise FrameError("request id too long for event frame")
    payload = bytearray()
    payload += kind
    payload.append(len(rid_b))
    payload += rid_b
    payload += body
    write_frame(stream, bytes(payload), lock)


def write_json_event(stream, kind: bytes, request_id: str, obj: dict,
                     lock=None) -> None:
    write_event_frame(stream, kind, request_id,
                      json.dumps(obj, ensure_ascii=False,
                                 separators=(",", ":")).encode("utf-8"), lock)


def read_event_frame(stream) -> Optional[Tuple[bytes, str, bytes]]:
    payload = read_frame(stream)
    if payload is None:
        return None
    if len(payload) < 2:
        raise FrameError("event frame too short")
    kind = payload[0:1]
    rid_len = payload[1]
    if len(payload) < 2 + rid_len:
        raise FrameError("event frame truncated request id")
    rid = payload[2:2 + rid_len].decode("utf-8")
    body = payload[2 + rid_len:]
    return kind, rid, body
