#!/usr/bin/env python3
"""Generate the built-in TKP1 sample packets and the malformed corpus.

Run from the repository root:

    python3 tools/make_samples.py

Writes:

* ``samples/ecb-v1-short.tkp1(.json)``        regular short tracking packet;
* ``samples/ecb-v1-burst.tkp1(.json)``        16 MiB dictionary-burst packet;
* ``samples/ecb-v1-backref-short.tkp1(.json)``  legal 0x04 back-reference packet;
* ``samples/ecb-v1-backref-burst.tkp1(.json)``  high-expansion back-reference
  packet (a few hundred bytes -> ~16 MiB via overlapping BACKREF copies);
* ``samples/malformed/*.tkp1`` + ``manifest.json`` — the malformed corpus,
  each entry annotated with its category, expected reason fragment and the
  byte offset where the codec must reject it.
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import codec  # noqa: E402

SAMPLES_DIR = ROOT / "samples"
MALFORMED_DIR = SAMPLES_DIR / "malformed"

# Target expanded size for the high-expansion samples (~16 MiB of log text).
BURST_TARGET_BYTES = 16 * 1024 * 1024


def short_specs():
    """A realistic short tracking packet: boot -> CAN -> sensors -> heartbeat."""
    d = lambda i: ("d", i)  # noqa: E731
    n = ("n",)
    specs = [
        d(0), n,                                   # SYS_BOOT
        d(1), n,                                   # ECB_INIT
        d(2), n,                                   # DICT_LOAD
        d(15), n,                                  # UART_TRACE
        d(3), n,                                   # CAN_OPEN
        d(4), n,                                   # CAN_RX_FRAME
        ("l", "TRACE-ID=short-demo-0001 "), d(19), n,
        d(6), n,                                   # SENSOR_TEMP
        d(7), n,                                   # SENSOR_VOLT
        d(8), n,                                   # SENSOR_CURR
        d(16), n,                                  # ADC_SAMPLE
        d(14), n,                                  # HEARTBEAT
        d(20), n,                                  # PACKET_SEQ
        d(18), n,                                  # TELEMETRY_HF (one line)
        d(19), n,                                  # CHECKSUM_OK
        d(23), n,                                  # SHUTDOWN
    ]
    return specs


def burst_specs(repeat: int):
    """Header lines + ``repeat`` copies of the long HF telemetry line."""
    d = lambda i: ("d", i)  # noqa: E731
    n = ("n",)
    specs = [
        d(0), n,
        d(1), n,
        d(2), n,
        d(15), n,
        d(3), n,
        ("l", "TRACE-ID=burst-demo-0002 "),
    ]
    for _ in range(repeat):
        specs.append(("d", codec.BURST_ENTRY_INDEX))
        specs.append(n)
    specs.append(d(19))
    specs.append(n)
    specs.append(d(23))
    specs.append(n)
    return specs


def backref_short_specs():
    """Legal 0x04 BACKREF usage, including an overlapping (length > distance)
    copy and a dictionary + back-reference combination."""
    d = lambda i: ("d", i)  # noqa: E731
    n = ("n",)
    return [
        ("l", "BACKREF-SHORT-0003 "),
        d(14), n,                                   # HEARTBEAT line
        # Repeat the heartbeat line several times via a back-reference whose
        # length covers multiple periods (overlapping window copy).
        ("r", codec.ENTRIES[14].utf8_len + 1,
         (codec.ENTRIES[14].utf8_len + 1) * 3),
        n,
        ("l", "PERIOD-ABCD "),
        # Small periodic pattern: "ABCD" then 16 more bytes copied with
        # distance 4 -> "ABCDABCDABCDABCDABCD".
        ("r", 4, 16),
        n,
        d(23), n,                                   # SHUTDOWN
    ]


def backref_burst_specs():
    """A high-expansion packet built almost entirely from BACKREF events.

    One dictionary line is emitted, then a single overlapping BACKREF keeps
    replaying the same line until the expanded output reaches ~16 MiB.  The
    whole packet is only a few hundred bytes, yet it exercises the legacy
    runaway threshold exactly like the dictionary burst — and completes in
    bounded memory on the hotfix path.
    """
    d = lambda i: ("d", i)  # noqa: E731
    n = ("n",)
    period = codec.ENTRIES[codec.BURST_ENTRY_INDEX].utf8_len + 1
    specs = [
        d(0), n,
        d(1), n,
        ("l", "TRACE-ID=backref-burst-0004 "),
        d(codec.BURST_ENTRY_INDEX), n,
    ]
    target_copies = BURST_TARGET_BYTES // period
    specs.append(("r", period, period * (target_copies - 1)))
    specs.append(d(19))
    specs.append(n)
    specs.append(d(23))
    specs.append(n)
    return specs


def write_sample(sample_id: str, name: str, description: str, specs) -> dict:
    packet = codec.build_packet(specs)
    stats = codec.analyze_packet(packet)
    pkt_path = SAMPLES_DIR / f"{sample_id}.tkp1"
    desc_path = SAMPLES_DIR / f"{sample_id}.json"
    pkt_path.write_bytes(packet)
    desc = {
        "id": sample_id,
        "name": name,
        "description": description,
        "format": "tkp1",
        "file": pkt_path.name,
        "packet_b64": base64.b64encode(packet).decode("ascii"),
        "packet_bytes": len(packet),
        "event_count": len(specs),
        "expected_lines": stats["lines"],
        "expected_bytes": stats["bytes"],
        "expected_sha256": stats["sha256"],
    }
    desc_path.write_text(json.dumps(desc, ensure_ascii=False, indent=2) + "\n",
                         encoding="utf-8")
    print(f"wrote {pkt_path.name}: packet={len(packet)} bytes, "
          f"expanded={stats['bytes']} bytes, lines={stats['lines']}, "
          f"sha256={stats['sha256'][:16]}...")
    return desc


def _header(version: int = codec.VERSION, dict_id: int = 0,
            flags: int = 0) -> bytes:
    return codec.MAGIC + bytes([version, dict_id, flags])


def malformed_cases() -> list[dict]:
    """Return ``(id, description, category, expected_reason, packet)`` rows.

    Offsets are asserted by the generator against the live codec, so the
    manifest always documents the exact byte position the service reports.
    """
    period = codec.ENTRIES[14].utf8_len + 1
    return [
        ("bad-magic", "魔数错误（非 TKP1）", "bad_magic",
         "magic", b"XXXX\x01\x00\x00" + codec.newline()),
        ("bad-version", "版本号不支持", "bad_header",
         "version", _header(version=2) + codec.newline()),
        ("bad-dict-id", "词典 id 未知", "bad_header",
         "dictionary id", _header(dict_id=9) + codec.newline()),
        ("bad-flags", "保留 flags 非零", "bad_header",
         "flags", _header(flags=1) + codec.newline()),
        ("truncated-header", "头部截断（不足 7 字节）", "truncated",
         "truncated TKP1 header", b"TKP1\x01\x00"),
        ("truncated-varint", "varint 在包尾截断", "truncated",
         "truncated uvarint",
         _header() + bytes([codec.TAG_DICT, 0x80])),
        ("truncated-literal", "LITERAL 载荷截断", "truncated",
         "truncated literal",
         _header() + codec.TAG_LITERAL.to_bytes(1, "little")
         + codec.encode_uvarint(5) + b"abc"),
        ("truncated-backref", "BACKREF 第二个 varint 截断", "truncated",
         "truncated uvarint",
         _header() + codec.TAG_BACKREF.to_bytes(1, "little")
         + codec.encode_uvarint(4) + b"\x80"),
        ("varint-over-64bit", "varint 超过 64 位", "varint_overflow",
         "64 bits",
         _header() + bytes([codec.TAG_DICT]) + b"\xff" * 9 + b"\x02"),
        ("unknown-tag", "未知事件 tag 0x09", "bad_tag",
         "unknown event tag", _header() + b"\x09"),
        ("dict-index-out-of-range", "词典下标越界", "dict_out_of_range",
         "dictionary index out of range",
         _header() + codec.dict_ref(len(codec.ENTRIES))),
        ("backref-distance-zero", "回引距离为 0（合法域 1..65536）",
         "backref_out_of_range", "distance",
         _header() + codec.backref(1, 1)[:1]
         + codec.encode_uvarint(0) + codec.encode_uvarint(1)),
        ("backref-distance-too-large", "回引距离超过 65536",
         "backref_out_of_range", "distance",
         _header() + codec.backref(1, 1)[:1]
         + codec.encode_uvarint(65537) + codec.encode_uvarint(1)),
        ("backref-length-zero", "回引复制长度为 0",
         "backref_out_of_range", "length",
         _header() + codec.backref(1, 1)[:1]
         + codec.encode_uvarint(1) + codec.encode_uvarint(0)),
        ("backref-no-history", "已展开字节不足，回引越界",
         "backref_out_of_range", "expanded byte",
         _header() + codec.backref(1, 1)),
        ("backref-history-short", "回引距离大于当前已展开长度",
         "backref_out_of_range", "expanded byte",
         _header() + codec.literal(b"abc")
         + codec.backref(4, 2)),
        ("trailing-after-end", "0x00 END 后存在多余字节",
         "trailing_bytes", "trailing",
         _header() + bytes([codec.TAG_END, 0x00])),
        ("invalid-utf8", "展开结果不是合法 UTF-8",
         "invalid_utf8", "UTF-8",
         _header() + codec.literal(b"\xff\xfe\xfd") + codec.newline()),
        ("expansion-over-limit", "展开字节数超过请求上限",
         "expansion_limit", "exceeds per-request limit",
         _header() + codec.literal(b"ab") + codec.backref(2, 10000)),
        ("legal-backref-control", "控制组：合法回引（不得出现在畸形语料中）",
         "control", "",
         _header() + codec.literal(b"ABCD") + codec.backref(4, 8)
         + codec.newline()),
    ]


def write_malformed_corpus(limit_bytes: int = 100) -> dict:
    MALFORMED_DIR.mkdir(parents=True, exist_ok=True)
    manifest_cases = []
    for cid, desc, category, reason_fragment, packet in malformed_cases():
        pkt_path = MALFORMED_DIR / f"{cid}.tkp1"
        pkt_path.write_bytes(packet)
        case_limit = limit_bytes if category == "expansion_limit" else None
        if category == "control":
            # The control packet must validate successfully.
            codec.validate_packet(packet)
            expected_offset = None
            expected_reason = ""
        else:
            try:
                codec.validate_packet(packet, max_bytes=case_limit)
                raise RuntimeError(f"{cid} was expected to be rejected")
            except codec.PacketError as exc:
                assert reason_fragment in exc.message, (cid, exc.message)
                expected_offset = exc.offset
                expected_reason = reason_fragment
        manifest_cases.append({
            "id": cid,
            "file": pkt_path.name,
            "description": desc,
            "category": category,
            "expected_category": category,
            "expected_reason_contains": expected_reason,
            "expected_offset": expected_offset,
            "validate_max_bytes": case_limit,
            "submit_max_expanded_bytes": case_limit,
            "packet_bytes": len(packet),
            "packet_b64": base64.b64encode(packet).decode("ascii"),
        })
        print(f"malformed/{cid}.tkp1: reject offset={expected_offset} "
              f"reason~={expected_reason!r}")
    manifest = {"format": "tkp1", "count": len(manifest_cases),
                "cases": manifest_cases}
    (MALFORMED_DIR / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8")
    print(f"wrote manifest with {len(manifest_cases)} corpus entries")
    return manifest


def main() -> int:
    SAMPLES_DIR.mkdir(parents=True, exist_ok=True)
    write_sample(
        "ecb-v1-short",
        "短包 · 常规跟踪",
        "内置短跟踪包：15 行左右的电控板启动/采样/心跳日志，正常秒回。",
        short_specs(),
    )

    line_len = codec.ENTRIES[codec.BURST_ENTRY_INDEX].utf8_len + 1  # +LF
    repeat = max(1, BURST_TARGET_BYTES // line_len)
    write_sample(
        "ecb-v1-burst",
        "高膨胀样包 · 词典突发",
        f"内置高膨胀包：同一高频遥测词典条目重复 {repeat} 次，"
        f"紧凑包约 {line_len * repeat // 4096} KiB 展开为约 "
        f"{BURST_TARGET_BYTES // 1024 // 1024} MiB 明文，触发旧解码路径卡死。",
        burst_specs(repeat),
    )
    write_sample(
        "ecb-v1-backref-short",
        "回引样包 · 合法 0x04",
        "内置回引样包：演示 0x04 BACKREF 的普通复制与长度超过距离的重叠复制，"
        "始终走正确单遍展开路径。",
        backref_short_specs(),
    )
    write_sample(
        "ecb-v1-backref-burst",
        "高膨胀样包 · 回引突发",
        "内置回引高膨胀包：一条遥测词典行后用单个重叠 BACKREF 回放出约 "
        f"{BURST_TARGET_BYTES // 1024 // 1024} MiB 明文；未热修时复现旧路径"
        "卡死，热修后以有界内存单遍展开完成。",
        backref_burst_specs(),
    )
    write_malformed_corpus()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
