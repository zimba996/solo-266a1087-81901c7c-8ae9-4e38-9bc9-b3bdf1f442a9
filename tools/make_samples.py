#!/usr/bin/env python3
"""Generate the built-in short and high-expansion TKP1 sample packets.

Run from the repository root:

    python3 tools/make_samples.py

Writes ``samples/ecb-v1-short.tkp1``, ``samples/ecb-v1-burst.tkp1`` and
``samples/*.json`` descriptors (with authoritative expected line/byte/SHA-256
values produced by the same correct expansion used by the hotfix path).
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

# Target expanded size for the high-expansion sample (~16 MiB of log text).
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
        "高膨胀样包 · 突发",
        f"内置高膨胀包：同一高频遥测词典条目重复 {repeat} 次，"
        f"紧凑包约 {line_len * repeat // 4096} KiB 展开为约 "
        f"{BURST_TARGET_BYTES // 1024 // 1024} MiB 明文，触发旧解码路径卡死。",
        burst_specs(repeat),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
