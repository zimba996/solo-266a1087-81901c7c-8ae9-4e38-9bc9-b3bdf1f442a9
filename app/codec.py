"""TKP1 compact tracking-packet codec, built-in dictionary and expansion.

The compact packet is a small length-framed binary event stream.  It is the
*same* format used by the built-in samples and by custom submissions (the HTTP
layer transports the bytes as base64/hex or as an equivalent event JSON).

Wire layout
-----------
    magic    : 4 bytes  ``b"TKP1"``
    version  : u8       ``0x01``
    dict_id  : u8       dictionary registry index (``0`` = built-in ecb-v1)
    flags    : u8       reserved (``0``)
    events   : frames until EOF (an optional ``TAG_END`` terminates):

    tag 0x00            END (optional)
    tag 0x01 DICT       uvarint dictionary index
    tag 0x02 LITERAL    uvarint byte length + raw UTF-8 bytes
    tag 0x03 NEWLINE    emits one LF (``0x0a``)

All integers are unsigned LEB128 varints.  Expansion is a single ordered
pass: dictionary text / literal bytes / newlines are concatenated in stream
order.  The fixed ordering is what guarantees byte-exact output, stable line
counts and a deterministic SHA-256.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Iterator, List, Sequence, Tuple

MAGIC = b"TKP1"
VERSION = 1
DICT_ID_ECB_V1 = 0

TAG_END = 0x00
TAG_DICT = 0x01
TAG_LITERAL = 0x02
TAG_NEWLINE = 0x03

CHUNK_SIZE = 64 * 1024


class PacketError(ValueError):
    """Raised when a compact packet is malformed or references bad data."""


# ---------------------------------------------------------------------------
# varint
# ---------------------------------------------------------------------------

def encode_uvarint(n: int) -> bytes:
    if not isinstance(n, int) or n < 0:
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


def decode_uvarint(buf: bytes, pos: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    while True:
        if pos >= len(buf):
            raise PacketError("truncated uvarint")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift > 63:
            raise PacketError("uvarint too long")


# ---------------------------------------------------------------------------
# Built-in dictionary: 电控板 (electronic control board) tracking log phrases
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DictEntry:
    index: int
    code: str
    text: str

    @property
    def utf8_len(self) -> int:
        return len(self.text.encode("utf-8"))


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
    }


# ---------------------------------------------------------------------------
# Building packets from event specs
# ---------------------------------------------------------------------------
# A spec is one of:
#   ("d", dict_index)          dictionary reference
#   ("l", "text" | b"bytes")   literal UTF-8 / raw bytes
#   ("n",)                     newline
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


def encode_event(spec: Sequence) -> bytes:
    kind = spec[0]
    if kind == "d":
        return dict_ref(spec[1])
    if kind == "l":
        return literal(spec[1])
    if kind == "n":
        return newline()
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


def decode_packet(data: bytes) -> Tuple[int, List[Tuple]]:
    """Return ``(dict_id, events)`` where events are ``("d", i)`` etc."""
    if not isinstance(data, (bytes, bytearray)):
        raise PacketError("packet must be bytes")
    data = bytes(data)
    if len(data) < 7 or data[:4] != MAGIC:
        raise PacketError("bad TKP1 magic (expected b'TKP1')")
    version = data[4]
    if version != VERSION:
        raise PacketError(f"unsupported TKP1 version: {version}")
    dict_id = data[5]
    # flags = data[6]
    pos = 7
    events: List[Tuple] = []
    while pos < len(data):
        tag = data[pos]
        pos += 1
        if tag == TAG_END:
            break
        if tag == TAG_DICT:
            idx, pos = decode_uvarint(data, pos)
            events.append(("d", idx))
        elif tag == TAG_LITERAL:
            n, pos = decode_uvarint(data, pos)
            if n > len(data) - pos:
                raise PacketError("truncated literal payload")
            events.append(("l", data[pos:pos + n]))
            pos += n
        elif tag == TAG_NEWLINE:
            events.append(("n",))
        else:
            raise PacketError(f"unknown event tag 0x{tag:02x} at offset {pos - 1}")
    return dict_id, events


def specs_from_json(obj) -> List[Tuple]:
    """Convert the convenient JSON event form into codec specs.

    Accepted forms per event:
      {"t": "dict", "i": 3}      / {"t":"d","index":3}
      {"t": "lit", "s": ".."}    / {"t":"l","text":".."}  (UTF-8)
      {"t": "nl"}                 / {"t":"n"}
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
        else:
            raise PacketError(f"unknown event type: {t!r}")
    return specs


# ---------------------------------------------------------------------------
# Correct single-pass expansion (the hotfix implementation)
# ---------------------------------------------------------------------------

def iter_expanded(events: Sequence[Tuple],
                  entries: Sequence[DictEntry] = ENTRIES,
                  chunk_size: int = CHUNK_SIZE) -> Iterator[bytes]:
    """Yield expanded plaintext as bounded byte chunks, in exact order."""
    buf = bytearray()

    def extend_with(text: str) -> None:
        buf.extend(text.encode("utf-8"))

    for ev in events:
        kind = ev[0]
        if kind == "d":
            idx = ev[1]
            if idx < 0 or idx >= len(entries):
                raise PacketError(f"dictionary index out of range: {idx}")
            extend_with(entries[idx].text)
        elif kind == "l":
            buf.extend(ev[1])
        elif kind == "n":
            buf.append(0x0A)
        else:
            raise PacketError(f"unknown decoded event: {kind!r}")
        while len(buf) >= chunk_size:
            yield bytes(buf[:chunk_size])
            del buf[:chunk_size]
    if buf:
        yield bytes(buf)


def expand_packet(data: bytes,
                  entries: Sequence[DictEntry] = ENTRIES) -> bytes:
    _, events = decode_packet(data)
    return b"".join(iter_expanded(events, entries))


def analyze_packet(data: bytes,
                   entries: Sequence[DictEntry] = ENTRIES) -> dict:
    """Streaming expansion statistics: exact bytes, LF line count, SHA-256."""
    _, events = decode_packet(data)
    digest = hashlib.sha256()
    total = 0
    lines = 0
    for chunk in iter_expanded(events, entries):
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
        else:  # newline
            total += 1
    return total

