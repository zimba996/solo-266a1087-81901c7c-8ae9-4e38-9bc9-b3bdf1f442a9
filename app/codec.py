"""TKP1 compact tracking-packet codec, built-in dictionary, expansion and packing.

The compact packet is a small length-framed binary event stream.  It is the
*same* format used by the built-in samples and by custom submissions (the HTTP
layer transports the bytes as base64/hex or as an equivalent event JSON).

Wire layout
-----------
    magic    : 4 bytes  ``b"TKP1"``
    version  : u8       ``0x01``
    dict_id  : u8       dictionary registry index (``0`` = built-in ecb-v1)
    flags    : u8       reserved (must be ``0``)
    events   : frames until EOF (an optional ``TAG_END`` terminates):

    tag 0x00            END (optional; no bytes may follow it)
    tag 0x01 DICT       uvarint dictionary index
    tag 0x02 LITERAL    uvarint byte length + raw UTF-8 bytes
    tag 0x03 NEWLINE    emits one LF (``0x0a``)
    tag 0x04 BACKREF    uvarint distance + uvarint length
                        * distance: 1..65536, counted backwards inside the
                          already expanded byte stream;
                        * length  : non-zero number of bytes to copy;
                        * length MAY exceed distance: the copied window is
                          re-read as it grows (overlapping / LZ-style copy).

All integers are unsigned LEB128 varints (max 64 bits).  Expansion is a single
ordered pass: dictionary text / literal bytes / newlines / back-reference
copies are concatenated in stream order.  The expansion working set is bounded
by :data:`MAX_BACKREF_DISTANCE` plus one chunk, so decoder memory does not grow
with the expanded length.

Every malformed-packet failure is raised as :class:`PacketError` carrying both
a human-readable reason and the byte offset inside the packet at which the
problem was detected (``offset`` is ``None`` only for failures that have no
single packet position, e.g. a non-bytes argument).
"""

from __future__ import annotations

import codecs
import hashlib
from array import array
from dataclasses import dataclass
from typing import Iterator, List, Optional, Sequence, Tuple

MAGIC = b"TKP1"
VERSION = 1
DICT_ID_ECB_V1 = 0
HEADER_SIZE = 7

TAG_END = 0x00
TAG_DICT = 0x01
TAG_LITERAL = 0x02
TAG_NEWLINE = 0x03
TAG_BACKREF = 0x04

TAG_NAMES = {
    TAG_END: "END",
    TAG_DICT: "DICT",
    TAG_LITERAL: "LITERAL",
    TAG_NEWLINE: "NEWLINE",
    TAG_BACKREF: "BACKREF",
}

CHUNK_SIZE = 64 * 1024
MAX_BACKREF_DISTANCE = 65536
MAX_VARINT_BYTES = 10


class PacketError(ValueError):
    """Raised when a compact packet is malformed or references bad data.

    ``offset`` is the zero-based byte offset inside the packet where the
    problem was detected.
    """

    def __init__(self, message: str, offset: Optional[int] = None) -> None:
        super().__init__(message)
        self.message = message
        self.offset = offset

    def __str__(self) -> str:  # pragma: no cover - trivial
        if self.offset is None:
            return self.message
        return f"{self.message} (byte offset {self.offset})"


# ---------------------------------------------------------------------------
# varint
# ---------------------------------------------------------------------------

def encode_uvarint(n: int) -> bytes:
    if not isinstance(n, int) or isinstance(n, bool) or n < 0:
        raise PacketError(f"invalid uvarint value: {n!r}")
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def uvarint_size(n: int) -> int:
    """Number of bytes ``encode_uvarint`` would emit for ``n``."""
    if n < 0:
        raise PacketError(f"invalid uvarint value: {n!r}")
    size = 1
    while n > 0x7F:
        n >>= 7
        size += 1
    return size


def decode_uvarint(buf: bytes, pos: int) -> Tuple[int, int]:
    """Decode one unsigned LEB128 at ``pos``; return ``(value, new_pos)``."""
    result = 0
    shift = 0
    while True:
        if pos >= len(buf):
            raise PacketError("truncated uvarint: packet ends inside varint",
                              offset=pos)
        b = buf[pos]
        if shift == 63:
            # Tenth byte carries at most one value bit and no continuation.
            if b & 0x80 or b > 0x01:
                raise PacketError("uvarint exceeds 64 bits", offset=pos)
            result |= (b & 0x7F) << 63
            return result, pos + 1
        result |= (b & 0x7F) << shift
        pos += 1
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift > 63:  # defensive; the shift==63 branch is the real bound
            raise PacketError("uvarint exceeds 64 bits", offset=pos)


# ---------------------------------------------------------------------------
# Built-in dictionary: 电控板 (electronic control board) tracking log phrases
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DictEntry:
    index: int
    code: str
    text: str

    @property
    def utf8(self) -> bytes:
        return self.text.encode("utf-8")

    @property
    def utf8_len(self) -> int:
        return len(self.utf8)


DICT_NAME = "ecb-v1"
DICT_VERSION = "2026.12.09"

# (short code, full plaintext log fragment).  Each entry is one log-line
# *body*; NEWLINE events supply the line terminator.
_DICT_RAW: Sequence[Tuple[str, str]] = (
    ("SYS_BOOT",
     "[2026-12-09 08:00:00.123] [ECB/BOOT] 电控板上电自检开始 board=ECB-A7 "
     "fw=v3.2.1 build=20261120.4381 mcu=STM32H743 coreclk=480MHz"),
    ("ECB_INIT",
     "[2026-12-09 08:00:00.210] [ECB/INIT] 外设初始化完成 gpio=128 adc=16 can=2 "
     "uart=6 spi=4 i2c=3 watchdog=on"),
    ("DICT_LOAD",
     "[2026-12-09 08:00:00.268] [DICT] 跟踪词典加载完成 dict=ecb-v1 entries=24 "
     "checksum=9f3c2a71 map=compact/tkp1"),
    ("CAN_OPEN",
     "[2026-12-09 08:00:00.301] [CAN] 总线通道打开 can0=500kbps can1=250kbps "
     "fd=on sample-point=87.5%"),
    ("CAN_RX_FRAME",
     "[2026-12-09 08:00:01.042] [CAN/RX] id=0x18FF50E5 dlc=8 "
     "data=01 2A FF 00 7C 11 09 3B seq=000128 rssi=-67dBm"),
    ("CAN_TX_FRAME",
     "[2026-12-09 08:00:01.055] [CAN/TX] id=0x18EF0021 dlc=8 "
     "data=00 10 00 00 C8 02 00 00 seq=000129 ack=1"),
    ("SENSOR_TEMP",
     "[2026-12-09 08:00:01.204] [SENS/TEMP] 功率模块温度=42.6C 散热器=38.1C "
     "环境=25.4C threshold=85.0C status=normal"),
    ("SENSOR_VOLT",
     "[2026-12-09 08:00:01.210] [SENS/VOLT] 母线电压=537.2V 12V轨=12.04V "
     "5V轨=5.01V 3V3轨=3.30V ripple=18mV"),
    ("SENSOR_CURR",
     "[2026-12-09 08:00:01.216] [SENS/CURR] U相电流=12.4A V相=11.9A W相=12.1A "
     "母线电流=20.7A range=±60A"),
    ("MOTOR_RUN",
     "[2026-12-09 08:00:02.001] [MOTOR/RUN] 驱动电机启动 mode=FOC target=1500rpm "
     "actual=1498rpm torque=4.8Nm pid=kp1.20 ki0.08 kd0.02"),
    ("MOTOR_FAULT",
     "[2026-12-09 08:00:02.331] [MOTOR/FAULT] 过流保护触发 phase=W current=61.2A "
     "limit=60.0A trip=I2T latch=1 输出已封锁"),
    ("FAULT_DTC",
     "[2026-12-09 08:00:02.340] [DTC] 故障码 P0A3F 驱动电机位置传感器电路 "
     "counter=1 freeze-frame=08:00:02.331"),
    ("WATCHDOG",
     "[2026-12-09 08:00:02.402] [WDT] 独立看门狗喂狗周期=1000ms reset_cause=POR "
     "last_reset=power-on"),
    ("FLASH_WRITE",
     "[2026-12-09 08:00:02.512] [FLASH] 事件日志写入 sector=0x080E0000 "
     "offset=0x0004A200 bytes=512 crc32=0x7D2B1190"),
    ("HEARTBEAT",
     "[2026-12-09 08:00:03.000] [HB] 主循环心跳 tick=10245 cpu=12% heap=184KiB "
     "stack=12KiB q_depth=0"),
    ("UART_TRACE",
     "[2026-12-09 08:00:03.118] [UART/6] 上位机跟踪通道就绪 baud=921600 "
     "frame=tkp1 dict=ecb-v1"),
    ("ADC_SAMPLE",
     "[2026-12-09 08:00:03.205] [ADC] 采样组A 16通道完成 rate=10kHz "
     "samples=16000 dma=ok overflow=0"),
    ("RELAY_CTRL",
     "[2026-12-09 08:00:03.300] [RELAY] 主继电器闭合 coil=24V feedback=closed "
     "precharge=1.8s bus_cap=470uF"),
    # Long high-frequency telemetry line — the main expansion amplifier.
    ("TELEMETRY_HF",
     "[2026-12-09 08:00:00.000] [TLM/HF] seq={SEQ:06d} ts={TS:012d} "
     "board=ECB-A7 fw=v3.2.1 "
     "temp_pm=4{ TEMP }C temp_hs=38.1C temp_amb=25.4C "
     "vbus=537.2V v12=12.04V v5=5.01V v33=3.30V "
     "iU=12.4A iV=11.9A iW=12.1A iBus=20.7A "
     "rpm=1498 target=1500 torque=4.8Nm "
     "can0_rx=1024 can0_tx=980 can1_rx=512 "
     "adc_rate=10000 hb=10245 cpu=12% heap=184KiB "
     "flags=0x00 state=RUN mode=FOC dtc=none crc=A1B2C3D4"),
    ("CHECKSUM_OK",
     "[2026-12-09 08:00:04.000] [CHK] 跟踪包完整性校验通过 sha256=auto "
     "lines=unknown bytes=unknown"),
    ("PACKET_SEQ",
     "[2026-12-09 08:00:04.012] [SEQ] 紧凑跟踪包序号回绕检查 seq=000001 "
     "window=4096 loss=0 dup=0"),
    ("THERMAL_WARN",
     "[2026-12-09 08:00:05.000] [THERM] 散热器温度预警 threshold=75.0C "
     "actual=76.2C fan=80% derate=on"),
    ("POWER_RAIL",
     "[2026-12-09 08:00:05.100] [PWR] 电源轨监测正常 24V=24.10V 12V=12.04V "
     "5V=5.01V 3V3=3.30V 功耗=186W"),
    ("SHUTDOWN",
     "[2026-12-09 08:00:09.999] [ECB/STOP] 电控板正常下电 reason=command "
     "save_logs=1 relay=open"),
)

ENTRIES: List[DictEntry] = [
    DictEntry(index=i, code=code, text=text)
    for i, (code, text) in enumerate(_DICT_RAW)
]
ENTRY_BY_INDEX = {e.index: e for e in ENTRIES}

# Repeated reference used by the high-expansion sample.
BURST_ENTRY_INDEX = next(i for i, e in enumerate(ENTRIES)
                         if e.code == "TELEMETRY_HF")


def format_document() -> dict:
    return {
        "magic": "TKP1",
        "version": VERSION,
        "integer_encoding": "unsigned LEB128 varint (max 64 bits)",
        "max_backref_distance": MAX_BACKREF_DISTANCE,
        "tags": [
            {"tag": "0x00", "name": "END", "payload": "none",
             "note": "optional terminator; no bytes may follow it"},
            {"tag": "0x01", "name": "DICT", "payload": "uvarint index",
             "note": f"index in 0..{len(ENTRIES) - 1} (built-in {DICT_NAME})"},
            {"tag": "0x02", "name": "LITERAL",
             "payload": "uvarint byte length + raw UTF-8 bytes",
             "note": "bytes must be valid UTF-8 in the expanded stream"},
            {"tag": "0x03", "name": "NEWLINE", "payload": "none",
             "note": "emits one 0x0A byte"},
            {"tag": "0x04", "name": "BACKREF",
             "payload": "uvarint distance + uvarint length",
             "note": "distance 1..65536 backwards into already expanded "
                     "bytes; length non-zero; length may exceed distance "
                     "(overlapping copy)"},
        ],
    }


def dictionary_document() -> dict:
    return {
        "dict_id": DICT_ID_ECB_V1,
        "name": DICT_NAME,
        "version": DICT_VERSION,
        "format": "tkp1",
        "entry_count": len(ENTRIES),
        "entries": [
            {"index": e.index, "code": e.code, "text": e.text,
             "utf8_bytes": e.utf8_len}
            for e in ENTRIES
        ],
        "packet_format": format_document(),
    }


# ---------------------------------------------------------------------------
# Building packets from event specs
# ---------------------------------------------------------------------------
# A spec is one of:
#   ("d", dict_index)          dictionary reference
#   ("l", "text" | b"bytes")   literal UTF-8 / raw bytes
#   ("n",)                     newline
#   ("r", distance, length)    back-reference
#   ("end",)                   explicit terminator (optional)

def dict_ref(index: int) -> bytes:
    return bytes([TAG_DICT]) + encode_uvarint(int(index))


def literal(data) -> bytes:
    if isinstance(data, str):
        data = data.encode("utf-8")
    if not isinstance(data, (bytes, bytearray)):
        raise PacketError("literal must be str or bytes")
    data = bytes(data)
    return bytes([TAG_LITERAL]) + encode_uvarint(len(data)) + data


def newline() -> bytes:
    return bytes([TAG_NEWLINE])


def backref(distance: int, length: int) -> bytes:
    distance = int(distance)
    length = int(length)
    if not (1 <= distance <= MAX_BACKREF_DISTANCE):
        raise PacketError(
            f"backref distance must be in 1..{MAX_BACKREF_DISTANCE}, got {distance}")
    if length < 1:
        raise PacketError(f"backref length must be non-zero, got {length}")
    return (bytes([TAG_BACKREF]) + encode_uvarint(distance)
            + encode_uvarint(length))


def encode_event(spec: Sequence) -> bytes:
    kind = spec[0]
    if kind == "d":
        return dict_ref(spec[1])
    if kind == "l":
        return literal(spec[1])
    if kind == "n":
        return newline()
    if kind == "r":
        return backref(spec[1], spec[2])
    if kind == "end":
        return bytes([TAG_END])
    raise PacketError(f"unknown event spec: {spec!r}")


def build_packet(specs: Sequence[Sequence],
                 dict_id: int = DICT_ID_ECB_V1,
                 flags: int = 0) -> bytes:
    out = bytearray(MAGIC)
    out.append(VERSION)
    out.append(int(dict_id) & 0xFF)
    out.append(int(flags) & 0xFF)
    for spec in specs:
        out += encode_event(spec)
    return bytes(out)


# ---------------------------------------------------------------------------
# Parsing (offset-aware)
# ---------------------------------------------------------------------------
# Decoded event tuples carry the tag's byte offset as their last element:
#   ("d", index, offset)
#   ("l", payload_bytes, offset)
#   ("n", offset)
#   ("r", distance, length, offset)

def event_offset(ev: Sequence) -> Optional[int]:
    kind = ev[0]
    if kind == "r":
        return ev[3] if len(ev) > 3 else None
    if kind == "n":
        return ev[1] if len(ev) > 1 else None
    return ev[2] if len(ev) > 2 else None


def decode_packet(data: bytes) -> Tuple[int, List[Tuple]]:
    """Strictly parse a TKP1 packet.

    Returns ``(dict_id, events)``.  Raises :class:`PacketError` with a byte
    offset for any bad magic/header field, truncation, over-long varint,
    out-of-range dictionary/back-reference or trailing bytes after END.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise PacketError("packet must be bytes")
    data = bytes(data)
    if len(data) < HEADER_SIZE:
        if len(data) < 4 or data[:4] == MAGIC[:len(data)]:
            raise PacketError(
                f"truncated TKP1 header: need {HEADER_SIZE} bytes, "
                f"got {len(data)}", offset=len(data))
        raise PacketError("bad TKP1 magic (expected b'TKP1')", offset=0)
    if data[:4] != MAGIC:
        raise PacketError("bad TKP1 magic (expected b'TKP1')", offset=0)
    if data[4] != VERSION:
        raise PacketError(
            f"unsupported TKP1 version: {data[4]} (supported: {VERSION})",
            offset=4)
    dict_id = data[5]
    if dict_id != DICT_ID_ECB_V1:
        raise PacketError(
            f"unknown dictionary id {dict_id} (supported: 0 = {DICT_NAME})",
            offset=5)
    flags = data[6]
    if flags != 0:
        raise PacketError(f"unsupported flags byte 0x{flags:02x} (must be 0x00)",
                          offset=6)

    pos = HEADER_SIZE
    events: List[Tuple] = []
    end_offset: Optional[int] = None
    while pos < len(data):
        tag_offset = pos
        tag = data[pos]
        pos += 1
        if tag == TAG_END:
            end_offset = tag_offset
            if pos < len(data):
                raise PacketError(
                    f"trailing {len(data) - pos} byte(s) after 0x00 END tag",
                    offset=pos)
            break
        if tag == TAG_DICT:
            idx, pos = decode_uvarint(data, pos)
            if idx >= len(ENTRIES):
                raise PacketError(
                    f"dictionary index out of range: {idx} "
                    f"(valid 0..{len(ENTRIES) - 1})", offset=tag_offset)
            events.append(("d", idx, tag_offset))
        elif tag == TAG_LITERAL:
            n, pos = decode_uvarint(data, pos)
            if n > len(data) - pos:
                raise PacketError(
                    f"truncated literal payload: need {n} byte(s), "
                    f"{len(data) - pos} available", offset=tag_offset)
            events.append(("l", data[pos:pos + n], tag_offset))
            pos += n
        elif tag == TAG_NEWLINE:
            events.append(("n", tag_offset))
        elif tag == TAG_BACKREF:
            distance, pos = decode_uvarint(data, pos)
            length, pos = decode_uvarint(data, pos)
            if not (1 <= distance <= MAX_BACKREF_DISTANCE):
                raise PacketError(
                    f"backref distance out of range: {distance} "
                    f"(valid 1..{MAX_BACKREF_DISTANCE})", offset=tag_offset)
            if length < 1:
                raise PacketError("backref length must be non-zero",
                                  offset=tag_offset)
            events.append(("r", distance, length, tag_offset))
        else:
            raise PacketError(
                f"unknown event tag 0x{tag:02x}", offset=tag_offset)
    return dict_id, events


def specs_from_json(obj) -> List[Tuple]:
    """Convert the convenient JSON event form into codec specs.

    Accepted forms per event:
      {"t": "dict", "i": 3}        / {"t":"d","index":3}
      {"t": "lit", "s": ".."}      / {"t":"l","text":".."}  (UTF-8)
      {"t": "nl"}                   / {"t":"n"}
      {"t": "r", "distance": D, "length": L}
        (aliases: backref/back; dist/d; length/copy/len/l)
    """
    if not isinstance(obj, list):
        raise PacketError("events must be a JSON list")
    specs: List[Tuple] = []
    for ev in obj:
        if not isinstance(ev, dict):
            raise PacketError(f"bad event: {ev!r}")
        t = ev.get("t", ev.get("type"))
        if t in ("dict", "d"):
            idx = ev.get("i", ev.get("index"))
            if idx is None:
                raise PacketError("dict event missing index")
            specs.append(("d", int(idx)))
        elif t in ("lit", "l", "literal"):
            text = ev.get("s", ev.get("text", ev.get("data", "")))
            if isinstance(text, str):
                specs.append(("l", text))
            elif isinstance(text, (bytes, bytearray)):
                specs.append(("l", bytes(text)))
            else:
                raise PacketError("literal event needs string data")
        elif t in ("nl", "n", "newline"):
            specs.append(("n",))
        elif t in ("r", "ref", "backref", "back"):
            distance = ev.get("distance", ev.get("dist", ev.get("d")))
            length = ev.get("length", ev.get("copy",
                                             ev.get("len", ev.get("l"))))
            if distance is None or length is None:
                raise PacketError(
                    "backref event needs distance and length")
            distance, length = int(distance), int(length)
            if not (1 <= distance <= MAX_BACKREF_DISTANCE):
                raise PacketError(
                    f"backref distance must be in 1..{MAX_BACKREF_DISTANCE}")
            if length < 1:
                raise PacketError("backref length must be non-zero")
            specs.append(("r", distance, length))
        else:
            raise PacketError(f"unknown event type: {t!r}")
    return specs


# ---------------------------------------------------------------------------
# Correct single-pass expansion (the hotfix implementation)
# ---------------------------------------------------------------------------

def iter_expanded(events: Sequence[Tuple],
                  entries: Sequence[DictEntry] = ENTRIES,
                  chunk_size: int = CHUNK_SIZE,
                  max_bytes: Optional[int] = None,
                  validate_utf8: bool = False) -> Iterator[bytes]:
    """Yield expanded plaintext as bounded byte chunks, in exact order.

    The working set is bounded regardless of the expanded length:

    * ``out`` holds at most ``chunk_size`` plus one emitted piece;
    * ``history`` holds at most :data:`MAX_BACKREF_DISTANCE` already-expanded
      bytes (the legal BACKREF look-behind window);
    * overlapping back-reference copies are tiled into bounded blocks from the
      fixed look-behind window instead of materialising the whole output.

    ``max_bytes`` rejects expansions that would exceed that many output bytes;
    ``validate_utf8`` incrementally verifies that every emitted piece is valid
    UTF-8.  Both failures raise :class:`PacketError` with a byte offset.
    """
    out = bytearray()
    history = bytearray()
    total = 0
    decoder = (codecs.getincrementaldecoder("utf-8")(errors="strict")
               if validate_utf8 else None)

    def _check_limit(add: int, offset: Optional[int]) -> None:
        nonlocal total
        if max_bytes is not None and total + add > max_bytes:
            raise PacketError(
                f"expansion size {total + add} exceeds per-request limit "
                f"of {max_bytes} expanded byte(s)", offset=offset)

    def _emit(piece: bytes) -> Iterator[bytes]:
        """Admit one piece and flush full chunks immediately.

        Because flushing happens inside every emission (including the slices
        of a huge back-reference/literal), ``out`` never exceeds roughly one
        chunk and the working set stays independent of the expanded length.
        """
        nonlocal total
        if decoder is not None:
            try:
                decoder.decode(piece, final=False)
            except UnicodeDecodeError as exc:
                raise PacketError(
                    "expanded byte stream is not valid UTF-8: "
                    f"{exc.reason}", offset=total + exc.start) from exc
        total += len(piece)
        out.extend(piece)
        history.extend(piece)
        if len(history) > MAX_BACKREF_DISTANCE:
            del history[:-MAX_BACKREF_DISTANCE]
        while len(out) >= chunk_size:
            block = bytes(out[:chunk_size])
            del out[:chunk_size]
            yield block

    for ev in events:
        kind = ev[0]
        offset = event_offset(ev)
        if kind == "d":
            idx = ev[1]
            if idx < 0 or idx >= len(entries):
                raise PacketError(
                    f"dictionary index out of range: {idx}", offset=offset)
            _check_limit(len(entries[idx].utf8), offset)
            yield from _emit(entries[idx].utf8)
        elif kind == "l":
            piece = bytes(ev[1])
            _check_limit(len(piece), offset)
            for start in range(0, len(piece), chunk_size):
                yield from _emit(piece[start:start + chunk_size])
        elif kind == "n":
            _check_limit(1, offset)
            yield from _emit(b"\n")
        elif kind == "r":
            distance, length = ev[1], ev[2]
            if distance > len(history):
                raise PacketError(
                    f"backref distance {distance} exceeds {len(history)} "
                    "expanded byte(s) available", offset=offset)
            _check_limit(length, offset)
            # LZ-style overlapping copy: byte k of the copy equals output byte
            # (current_length - distance + k).  Hence the copy is the current
            # look-behind window P (``distance`` bytes) repeated and truncated
            # to ``length`` — including when length > distance.  Blocks are
            # exact multiples of ``distance`` (so the period phase never
            # restarts at a chunk boundary); temporary memory stays bounded to
            # one block (<= chunk_size + distance) regardless of copy length.
            window = bytes(history[-distance:])
            block_reps = max(1, chunk_size // distance)
            block = window * block_reps
            remaining = length
            while remaining >= len(block):
                yield from _emit(block)
                remaining -= len(block)
            if remaining:
                yield from _emit(block[:remaining])
        else:
            raise PacketError(f"unknown decoded event: {kind!r}",
                              offset=offset)

    if decoder is not None:
        try:
            decoder.decode(b"", final=True)
        except UnicodeDecodeError as exc:
            raise PacketError(
                "expanded byte stream is not valid UTF-8: "
                f"{exc.reason}", offset=total + exc.start) from exc
    if out:
        yield bytes(out)


def expand_packet(data: bytes,
                  entries: Sequence[DictEntry] = ENTRIES,
                  max_bytes: Optional[int] = None) -> bytes:
    _, events = decode_packet(data)
    return b"".join(iter_expanded(events, entries, max_bytes=max_bytes,
                                  validate_utf8=True))


def validate_packet(data: bytes, max_bytes: Optional[int] = None) -> None:
    """Full bounded validation pass: structure, references, UTF-8 and cap.

    Consumes the expansion stream without retaining it (bounded memory) and
    raises :class:`PacketError` on the first problem.  Used by decoder workers
    so malformed packets are rejected *before* any legacy/hotfix path decision.
    """
    _dict_id, events = decode_packet(data)
    for _chunk in iter_expanded(events, max_bytes=max_bytes,
                                validate_utf8=True):
        pass


def analyze_packet(data: bytes,
                   entries: Sequence[DictEntry] = ENTRIES,
                   max_bytes: Optional[int] = None) -> dict:
    """Streaming expansion statistics: exact bytes, LF line count, SHA-256."""
    _, events = decode_packet(data)
    digest = hashlib.sha256()
    total = 0
    lines = 0
    for chunk in iter_expanded(events, entries, max_bytes=max_bytes,
                               validate_utf8=True):
        digest.update(chunk)
        total += len(chunk)
        lines += chunk.count(b"\n")
    return {"bytes": total, "lines": lines, "sha256": digest.hexdigest()}


def estimate_expanded_bytes(events: Sequence[Tuple],
                            entries: Sequence[DictEntry] = ENTRIES) -> int:
    """Cheap O(events) size estimate used by the legacy bug-trigger gate."""
    total = 0
    for ev in events:
        if ev[0] == "d":
            idx = ev[1]
            if 0 <= idx < len(entries):
                total += entries[idx].utf8_len
        elif ev[0] == "l":
            total += len(ev[1])
        elif ev[0] == "r":
            total += int(ev[2])
        else:  # newline
            total += 1
    return total


# ---------------------------------------------------------------------------
# Plaintext -> TKP1 packing (UTF-8 API)
# ---------------------------------------------------------------------------

_PACK_HASH_BITS = 16
_PACK_HASH_SIZE = 1 << _PACK_HASH_BITS
_PACK_MIN_MATCH = 4


def _hash4(data: bytes, pos: int) -> int:
    return ((data[pos] << 24) | (data[pos + 1] << 16)
            | (data[pos + 2] << 8) | data[pos + 3]) & (_PACK_HASH_SIZE - 1)


def pack_text(text: str, *, use_dictionary: bool = True) -> bytes:
    """Pack UTF-8 plaintext into a TKP1 packet.

    Single-pass LZ-style encoder with a fixed 64 KiB look-behind window (the
    BACKREF distance limit) and optional built-in dictionary references.
    Memory is bounded by the window plus a fixed-size hash head table, so it
    does not grow with the input length beyond the input/output buffers
    themselves.  Repeated log lines collapse into a few BACKREF bytes each,
    keeping highly repetitive logs well under 5% of the original size.
    """
    if not isinstance(text, str):
        raise PacketError("pack_text expects a UTF-8 str")
    data = text.encode("utf-8")
    n = len(data)

    # Dictionary entries keyed by their first four UTF-8 bytes (entries are
    # long, so a dictionary match always beats emitting literals).
    dict_by_prefix: dict = {}
    if use_dictionary:
        for entry in ENTRIES:
            raw = entry.utf8
            if len(raw) >= 4:
                dict_by_prefix.setdefault(raw[:4], []).append(entry)

    # head[h] = most recent position whose 4-byte hash is h.  Fixed size;
    # stale positions are rejected by the 64 KiB distance check.
    head = array("i", [-1]) * _PACK_HASH_SIZE
    specs: List[Tuple] = []
    literal_run = bytearray()

    def flush_literals() -> None:
        if literal_run:
            specs.append(("l", bytes(literal_run)))
            literal_run.clear()

    i = 0
    while i < n:
        # --- candidate 1: full built-in dictionary entry ------------------
        dict_match_len = 0
        dict_match_idx: Optional[int] = None
        if use_dictionary and i + 4 <= n:
            for entry in dict_by_prefix.get(data[i:i + 4], ()):
                raw = entry.utf8
                if len(raw) > n - i:
                    continue
                if data[i:i + len(raw)] == raw:
                    dict_match_len = len(raw)
                    dict_match_idx = entry.index
                    break

        # --- candidate 2: backward reference inside the 64 KiB window ------
        back_distance = 0
        back_length = 0
        if i + 4 <= n:
            j = head[_hash4(data, i)]
            if j >= 0:
                distance = i - j
                if 1 <= distance <= MAX_BACKREF_DISTANCE:
                    k = 0
                    limit = n - i
                    # Overlapping match: source byte repeats every `distance`.
                    while k < limit and data[i + k] == data[j + (k % distance)]:
                        k += 1
                    cost = 1 + uvarint_size(distance) + uvarint_size(k)
                    if k >= _PACK_MIN_MATCH and k > cost:
                        back_distance, back_length = distance, k

        if dict_match_len >= back_length and dict_match_idx is not None \
                and dict_match_len >= _PACK_MIN_MATCH:
            flush_literals()
            specs.append(("d", dict_match_idx))
            end = i + dict_match_len
        elif back_length > 0:
            flush_literals()
            specs.append(("r", back_distance, back_length))
            end = i + back_length
        else:
            literal_run.append(data[i])
            if i + 4 <= n:
                head[_hash4(data, i)] = i
            i += 1
            continue

        # Record hashes at the match boundaries (bounded work per emission)
        # so the next repetitive region can find its predecessor.
        for p in range(i, min(end, i + 64)):
            if p + 4 <= n:
                head[_hash4(data, p)] = p
        if end - 1 + 4 <= n:
            head[_hash4(data, end - 1)] = end - 1
        i = end

    flush_literals()
    return build_packet(specs)


def pack_stats(text: str, *, use_dictionary: bool = True) -> dict:
    """Pack plaintext and return the packet plus authoritative expansion stats."""
    if not isinstance(text, str):
        raise PacketError("pack_stats expects a UTF-8 str")
    original = text.encode("utf-8")
    packet = pack_text(text, use_dictionary=use_dictionary)
    stats = analyze_packet(packet)
    if stats["bytes"] != len(original):
        # Defensive: the packer must always round-trip byte-exactly.
        raise PacketError(
            f"internal packer round-trip mismatch: {stats['bytes']} vs "
            f"{len(original)} bytes")
    return {
        "packet": packet,
        "packet_bytes": len(packet),
        "expanded_bytes": stats["bytes"],
        "expanded_lines": stats["lines"],
        "expanded_sha256": stats["sha256"],
        "original_bytes": len(original),
        "ratio": (len(packet) / len(original)) if original else 0.0,
    }
