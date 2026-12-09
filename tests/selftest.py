#!/usr/bin/env python3
"""End-to-end acceptance self-test for the ECB tracker + live hotfix service.

Runs entirely with the Python standard library and the repository's own codec
as the oracle.  By default it spawns a fresh service on an ephemeral port with
a temporary data directory; use ``--base-url http://127.0.0.1:8080`` to test
an already running service (e.g. one started via Docker Compose).

Exit code 0 means every check passed.

Usage:
    python3 tests/selftest.py                 # spawn its own server
    python3 tests/selftest.py --base-url URL   # test a running server
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import codec  # noqa: E402

BURST_SAMPLE = "ecb-v1-burst"
SHORT_SAMPLE = "ecb-v1-short"
BACKREF_SHORT_SAMPLE = "ecb-v1-backref-short"
BACKREF_BURST_SAMPLE = "ecb-v1-backref-burst"
CAP_SMALL = 1 * 1024 * 1024  # 1 MiB shared staging cap for the stress phase


class Checker:
    def __init__(self) -> None:
        self.passes = 0
        self.failures: list[tuple[str, str]] = []

    def check(self, cond: bool, name: str, detail: str = "") -> None:
        if cond:
            self.passes += 1
            print(f"  \033[32mPASS\033[0m  {name}" + (f"  ({detail})" if detail else ""))
        else:
            self.failures.append((name, detail))
            print(f"  \033[31mFAIL\033[0m  {name}  -- {detail}")

    def summary(self) -> int:
        print(f"\n==== {self.passes} passed, {len(self.failures)} failed ====")
        for name, detail in self.failures:
            print(f"  FAILED: {name} :: {detail}")
        return 1 if self.failures else 0


def call(base: str, method: str, path: str, body=None, timeout: float = 120.0):
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            ctype = resp.headers.get("Content-Type", "")
            if "application/json" in ctype:
                return resp.status, json.loads(raw.decode("utf-8")), resp.headers
            return resp.status, raw, resp.headers
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception:
            parsed = raw
        return exc.code, parsed, exc.headers
    except urllib.error.URLError as exc:
        return 0, {"error": {"code": "connection_error", "message": str(exc.reason)}}, {}
    except OSError as exc:  # e.g. raw ConnectionReset under a flaky loopback shim
        return 0, {"error": {"code": "os_error", "message": repr(exc)}}, {}


def wait_until(predicate, timeout: float, interval: float = 0.2):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = predicate()
        if last:
            return last
        time.sleep(interval)
    return last


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class SpawnedServer:
    def __init__(self) -> None:
        self.port = free_port()
        self.tmp = Path(tempfile.mkdtemp(prefix="ecb-selftest-"))
        self.log_path = self.tmp / "server.log"
        env = os.environ.copy()
        env.update({
            "PYTHONPATH": str(ROOT),
            "DATA_DIR": str(self.tmp / "data"),
            "PORTS": str(self.port),
            "WORKER_COUNT": "3",
            "STALL_TICK_SECONDS": "0.08",
            "STALL_GROW_BYTES": "131072",
            "HOTFIX_STAGING_CAP_BYTES": str(32 * 1024 * 1024),
            "LOG_LEVEL": "WARNING",
        })
        self.log_fh = self.log_path.open("wb")
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "app"], cwd=str(ROOT), env=env,
            stdout=self.log_fh, stderr=subprocess.STDOUT)
        self.base = f"http://127.0.0.1:{self.port}"

    def wait_health(self, timeout: float = 40.0) -> bool:
        return bool(wait_until(
            lambda: (call(self.base, "GET", "/api/health", timeout=2)[0] == 200),
            timeout, 0.25))

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=12)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.log_fh.close()


def proc_ppid(pid: int) -> int | None:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
        # comm may contain spaces/parens; split after the closing ')'.
        rest = stat[stat.rfind(")") + 2:]
        return int(rest.split()[1])
    except Exception:
        return None


def proc_cmdline(pid: int) -> str:
    try:
        return Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode()
    except Exception:
        return ""


def fetch_text(base: str, rid: str):
    status, body, headers = call(base, "GET", f"/api/requests/{rid}/text", timeout=120)
    return status, body if isinstance(body, bytes) else b"", headers


def wait_done(base: str, rid: str, timeout: float = 120.0) -> dict:
    def pred():
        st, m, _ = call(base, "GET", f"/api/requests/{rid}")
        if st == 200 and m.get("status") in ("done", "error"):
            return m
        return None
    return wait_until(pred, timeout, 0.2) or {"status": "TIMEOUT"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", default=None)
    args = ap.parse_args()
    chk = Checker()

    server = None
    try:
        if args.base_url:
            base = args.base_url.rstrip("/")
            spawned_pid = None
            print(f"[selftest] targeting running server {base}")
            st, health, _ = call(base, "GET", "/api/health", timeout=5)
            chk.check(st == 200 and isinstance(health, dict) and health.get("ok"),
                      "server reachable", f"status={st}")
        else:
            server = SpawnedServer()
            base = server.base
            spawned_pid = server.proc.pid
            print(f"[selftest] spawned server pid={spawned_pid} at {base} "
                  f"data={server.tmp}")
            if not server.wait_health():
                print(server.log_path.read_text(errors="replace")[-4000:])
                chk.check(False, "server health", "did not become healthy")
                return chk.summary()
            chk.check(True, "server spawned and healthy", f"pid={spawned_pid}")

        run_scenario(base, chk, spawned_pid)
    except Exception as exc:  # never leave a spawned server behind
        import traceback
        traceback.print_exc()
        chk.check(False, "selftest harness exception", repr(exc))
    finally:
        if server is not None:
            server.stop()
            time.sleep(0.5)
            try:
                tail = "\n".join(server.log_path.read_text(
                    errors="replace").splitlines()[-8:])
                print(f"[selftest] server stopped; log tail:\n{tail}")
            except Exception:
                pass
    return chk.summary()


def run_scenario(base: str, chk: Checker, spawned_pid: int | None) -> None:
    # ----------------------------------------------------------- 1. topology
    print("\n[1] process topology & read-only diagnostics")
    st, diag, _ = call(base, "GET", "/api/diagnostics")
    chk.check(st == 200 and "workers" in diag, "diagnostics returns 200", f"status={st}")
    main_pid = diag["main_pid"]
    worker_pids = list(diag["worker_pids"])
    chk.check(diag["worker_count"] == 3 and len(worker_pids) == 3,
              "fixed pool of 3 resident subprocesses", str(worker_pids))
    chk.check(len(set([main_pid] + worker_pids)) == 4,
              "main + 3 child PIDs are all distinct", f"main={main_pid} workers={worker_pids}")
    if spawned_pid is not None:
        chk.check(main_pid == spawned_pid, "diagnostics main_pid == spawned server pid",
                  f"{main_pid} vs {spawned_pid}")
    if Path("/proc").exists() and Path(f"/proc/{main_pid}").exists():
        for wpid in worker_pids:
            chk.check(proc_ppid(wpid) == main_pid,
                      f"worker pid {wpid} is a child of main {main_pid}",
                      f"ppid={proc_ppid(wpid)}")
            chk.check("app.worker" in proc_cmdline(wpid),
                      f"pid {wpid} runs app.worker", proc_cmdline(wpid)[:80])
    else:
        print("  (skip /proc process-tree checks: /proc unavailable or pids not visible)")
    pids_legacy = (main_pid, tuple(sorted(worker_pids)))

    # ----------------------------------------------------------- 2. dictionary/samples
    print("\n[2] built-in dictionary and samples")
    st, dic, _ = call(base, "GET", "/api/dictionary")
    chk.check(st == 200 and dic["entry_count"] >= 20 and
              dic["entries"][codec.BURST_ENTRY_INDEX]["code"] == "TELEMETRY_HF",
              "built-in dictionary exposed", f"entries={dic.get('entry_count')}")
    st, sj, _ = call(base, "GET", "/api/samples")
    samples = {s["id"]: s for s in sj["samples"]}
    chk.check(SHORT_SAMPLE in samples and BURST_SAMPLE in samples,
              "short + high-expansion samples present", str(list(samples)))
    for sid in (SHORT_SAMPLE, BURST_SAMPLE):
        f = ROOT / "samples" / f"{sid}.tkp1"
        local_stats = codec.analyze_packet(f.read_bytes())
        s = samples[sid]
        chk.check(local_stats["sha256"] == s["expected_sha256"] and
                  local_stats["lines"] == s["expected_lines"] and
                  local_stats["bytes"] == s["expected_bytes"],
                  f"sample {sid} descriptors match codec oracle",
                  f"lines={s['expected_lines']} bytes={s['expected_bytes']}")

    # ----------------------------------------------------------- 3. short packet
    print("\n[3] single short packet returns byte-exact text")
    st, j, _ = call(base, "POST", f"/api/samples/{SHORT_SAMPLE}/submit")
    chk.check(st == 202 and j.get("request_id"), "short sample accepted", f"status={st}")
    short_rid = j["request_id"]
    m = wait_done(base, short_rid, 30)
    exp_short = samples[SHORT_SAMPLE]
    chk.check(m.get("status") == "done" and m.get("lines") == exp_short["expected_lines"]
              and m.get("bytes") == exp_short["expected_bytes"]
              and m.get("sha256") == exp_short["expected_sha256"],
              "short request metadata exact",
              f"status={m.get('status')} lines={m.get('lines')} err={m.get('error')}")
    st, txt, hdrs = fetch_text(base, short_rid)
    local_short = (ROOT / "samples" / f"{SHORT_SAMPLE}.tkp1").read_bytes()
    chk.check(st == 200 and txt == codec.expand_packet(local_short),
              "short full text byte-identical to oracle", f"{len(txt)} bytes")
    chk.check(hdrs.get("X-SHA256") == exp_short["expected_sha256"],
              "X-SHA256 header exact")

    # malformed + unknown routes
    st, bad, _ = call(base, "POST", "/api/packets", {"packet_b64": "not!!base64??"})
    chk.check(st == 400 and bad["error"]["code"] == "bad_request",
              "malformed packet rejected with 400", f"status={st}")
    st, _, _ = call(base, "GET", "/api/requests/req-does-not-exist")
    chk.check(st == 404, "unknown request -> 404", f"status={st}")

    # ----------------------------------------------------------- 4. custom packets
    print("\n[4] custom packets in the same TKP1 format")
    marker_a = f"CUSTOM-ALPHA-{uuid.uuid4().hex[:10]}"
    custom_events = [
        {"t": "l", "s": f"<<{marker_a}>> "},
        {"t": "d", "i": 0}, {"t": "nl"},
        {"t": "d", "i": 14}, {"t": "nl"},
        {"t": "l", "s": f"<<{marker_a}-END>>"}, {"t": "nl"},
    ]
    st, j, _ = call(base, "POST", "/api/packets",
                    {"name": "custom-alpha", "events": custom_events})
    chk.check(st == 202, "custom events-JSON packet accepted", f"status={st} {j}")
    alpha_rid = j["request_id"]
    m = wait_done(base, alpha_rid, 30)
    chk.check(m.get("status") == "done", "custom alpha done", str(m.get("error")))
    st, txt_a, _ = fetch_text(base, alpha_rid)
    expected_a = codec.build_packet(codec.specs_from_json(custom_events))
    chk.check(txt_a == codec.expand_packet(expected_a),
              "custom (events form) expansion exact")
    chk.check(marker_a.encode() in txt_a and txt_a.count(marker_a.encode()) == 2,
              "custom markers present exactly (no prefix duplication)")

    marker_b = f"CUSTOM-BETA-{uuid.uuid4().hex[:10]}"
    specs_b = [("l", f"<<{marker_b}>>"), ("n",), ("d", 6), ("n",)]
    pkt_b = codec.build_packet(specs_b)
    st, j, _ = call(base, "POST", "/api/packets",
                    {"name": "custom-beta",
                     "packet_b64": base64.b64encode(pkt_b).decode()})
    beta_rid = j["request_id"]
    m = wait_done(base, beta_rid, 30)
    st, txt_b, _ = fetch_text(base, beta_rid)
    chk.check(m.get("status") == "done" and txt_b == codec.expand_packet(pkt_b),
              "custom (base64 form) expansion exact", str(m.get("error")))

    # ------------------------------------------------- 4b. BACKREF 0x04 codec
    print("\n[4b] 0x04 BACKREF codec semantics (incl. overlapping copy)")
    # Independent byte-by-byte LZ reference over an event stream.
    def lz_reference(seed: bytes, distance: int, length: int) -> bytes:
        out = bytearray(seed)
        for _ in range(length):
            out.append(out[-distance])
        return bytes(out)

    for seed_len, distance, length in (
            (6, 3, 10), (1, 1, 5000), (4, 4, 16), (8, 5, 70003),
            (65536, 65536, 200000), (10, 3, 300001)):
        seed = (b"ABCDEFGHIJ" * (seed_len // 10 + 1))[:seed_len]
        pkt = codec.build_packet([("l", seed), ("r", distance, length)])
        chk.check(codec.expand_packet(pkt) == lz_reference(seed, distance, length),
                  f"backref d={distance} l={length} matches byte reference")
    # JSON event form for back-refs round-trips through the service.
    br_events = [{"t": "l", "s": "ABCD"},
                 {"t": "r", "distance": 4, "length": 40}, {"t": "nl"}]
    br_pkt = codec.build_packet(codec.specs_from_json(br_events))
    st, j, _ = call(base, "POST", "/api/packets",
                    {"name": "backref-json", "events": br_events})
    chk.check(st == 202, "backref events-JSON accepted", str(j))
    br_rid = j["request_id"]
    m = wait_done(base, br_rid, 30)
    st, br_txt, _ = fetch_text(base, br_rid)
    chk.check(m.get("status") == "done" and br_txt == codec.expand_packet(br_pkt),
              "backref JSON packet expansion exact", str(m.get("error")))

    # Legal back-reference samples exposed and byte-exact against the oracle.
    st, sj2, _ = call(base, "GET", "/api/samples")
    sample_ids = {s["id"] for s in sj2["samples"]}
    chk.check({BACKREF_SHORT_SAMPLE, BACKREF_BURST_SAMPLE} <= sample_ids,
              "both back-reference samples present", str(sorted(sample_ids)))
    for sid in (BACKREF_SHORT_SAMPLE, BACKREF_BURST_SAMPLE):
        f = ROOT / "samples" / f"{sid}.tkp1"
        local = codec.analyze_packet(f.read_bytes())
        s = next(x for x in sj2["samples"] if x["id"] == sid)
        chk.check(local["sha256"] == s["expected_sha256"]
                  and local["lines"] == s["expected_lines"]
                  and local["bytes"] == s["expected_bytes"],
                  f"{sid} descriptor matches oracle", local["sha256"][:12])

    # --------------------------------------------- 4c. malformed packet corpus
    print("\n[4c] malformed corpus: reason + byte offset, no result left")
    st, mc, _ = call(base, "GET", "/api/malformed")
    cases = mc.get("cases", [])
    mal = [c for c in cases if c["category"] != "control"]
    chk.check(st == 200 and len(mal) >= 15,
              "malformed corpus exposed", f"count={len(mal)}")
    for c in mal:
        body = {"name": c["id"], "packet_b64": c["packet_b64"]}
        if c.get("submit_max_expanded_bytes") is not None:
            body["max_expanded_bytes"] = c["submit_max_expanded_bytes"]
        st, doc, _ = call(base, "POST", "/api/packets", body)
        ok = (st == 400 and doc.get("error", {}).get("code") == "bad_packet"
              and isinstance(doc["error"].get("offset"), int))
        chk.check(ok, f"malformed {c['id']} -> 400 with offset",
                  f"status={st} offset={doc.get('error', {}).get('offset')} "
                  f"want={c['expected_offset']}")
        if ok:
            chk.check(doc["error"]["offset"] == c["expected_offset"],
                      f"malformed {c['id']} offset exact",
                      f"{doc['error']['offset']} vs {c['expected_offset']}")
    # The control (legal) packet must be accepted and expand fine.
    ctrl = next(c for c in cases if c["category"] == "control")
    st, j, _ = call(base, "POST", "/api/packets",
                    {"name": "ctrl", "packet_b64": ctrl["packet_b64"]})
    chk.check(st == 202, "legal control packet accepted", str(st))
    m = wait_done(base, j["request_id"], 30)
    chk.check(m.get("status") == "done", "control packet expands",
              str(m.get("error")))
    # A rejected request never creates a request id or a result file.
    st, doc, _ = call(base, "POST", "/api/packets",
                      {"name": "nope", "packet_b64": mal[0]["packet_b64"]})
    chk.check(st == 400 and "request_id" not in doc,
              "rejected packet returns no request id")

    # -------------------------------------------------- 4d. UTF-8 packing API
    print("\n[4d] UTF-8 plaintext packing API + <=5% size guarantee")
    rep_text = (codec.ENTRIES[codec.BURST_ENTRY_INDEX].text + "\n") * 2000
    st, pk, _ = call(base, "POST", "/api/pack", {"name": "rep", "text": rep_text})
    chk.check(st == 200 and pk.get("roundtrip_ok") is True,
              "pack API returns a round-trippable packet", str(st))
    chk.check(pk["ratio_pct"] <= 5.0,
              "repeated log packs to <=5% of original",
              f"{pk['ratio_pct']}% ({pk['packet_bytes']}/{pk['original_bytes']})")
    chk.check(pk["expanded_sha256"] ==
              hashlib.sha256(rep_text.encode("utf-8")).hexdigest()
              and pk["expanded_lines"] == rep_text.count("\n"),
              "pack stats match original lines + SHA-256")
    # Repack the full 16 MiB burst plaintext; must stay tiny and round-trip.
    burst_plain = codec.expand_packet(
        base64.b64decode(samples[BURST_SAMPLE]["packet_b64"])).decode("utf-8")
    st, pk2, _ = call(base, "POST", "/api/pack",
                      {"name": "burst-repack", "text": burst_plain})
    chk.check(st == 200 and pk2["ratio_pct"] <= 5.0 and pk2["roundtrip_ok"],
              "16 MiB burst plaintext packs to <=5% and round-trips",
              f"{pk2['ratio_pct']}%")
    chk.check(pk2["expanded_sha256"] == samples[BURST_SAMPLE]["expected_sha256"],
              "repacked burst SHA-256 identical to original expansion")
    # Pack + submit in one call, then fetch exact text.
    st, pk3, _ = call(base, "POST", "/api/pack",
                      {"name": "pack-submit", "text": rep_text, "submit": True})
    chk.check(st == 200 and pk3.get("request_id"), "pack+submit accepted", str(st))
    m = wait_done(base, pk3["request_id"], 60)
    st, p_txt, _ = fetch_text(base, pk3["request_id"])
    chk.check(m.get("status") == "done" and p_txt.decode("utf-8") == rep_text,
              "packed+submitted text re-expands byte-identically",
              str(m.get("error")))
    # Unique (incompressible) text still round-trips even if larger.
    uniq = "".join(f"line-{i:09d}-{uuid.uuid4().hex}\n" for i in range(800))
    st, pk4, _ = call(base, "POST", "/api/pack",
                      {"name": "uniq", "text": uniq, "use_dictionary": False})
    chk.check(st == 200 and pk4["roundtrip_ok"],
              "unique text still round-trips", str(st))
    chk.check(codec.expand_packet(
        base64.b64decode(pk4["packet_b64"])).decode() == uniq,
        "unique packed bytes oracle-equal")

    # ------------------------------------------- 4e. per-request expansion cap
    print("\n[4e] per-request expanded-byte limit (over-limit leaves nothing)")
    cap_pkt = codec.build_packet([("l", b"ab"), ("r", 2, 5000)])
    st, doc, _ = call(base, "POST", "/api/packets",
                      {"name": "capped",
                       "packet_b64": base64.b64encode(cap_pkt).decode(),
                       "max_expanded_bytes": 100})
    chk.check(st == 400 and doc["error"]["code"] == "bad_packet"
              and isinstance(doc["error"]["offset"], int),
              "over-limit expansion rejected synchronously with offset",
              str(doc.get("error")))
    # Exact boundary is allowed.
    boundary_pkt = codec.build_packet([("l", "abcdef"), ("r", 3, 4)])  # 10 B
    st, j, _ = call(base, "POST", "/api/packets",
                    {"name": "boundary",
                     "packet_b64": base64.b64encode(boundary_pkt).decode(),
                     "max_expanded_bytes": 10})
    m = wait_done(base, j["request_id"], 30)
    chk.check(m.get("status") == "done" and m.get("bytes") == 10,
              "expansion exactly at the limit succeeds", str(m.get("status")))
    st, doc, _ = call(base, "POST", "/api/packets",
                      {"name": "badlimit",
                       "packet_b64": base64.b64encode(boundary_pkt).decode(),
                       "max_expanded_bytes": 0})
    chk.check(st == 400, "non-positive limit rejected with 400", str(st))

    # ----------------------------------------------------------- 5. reproduce stuck
    print("\n[5] high-expansion burst fills workers -> stuck + queued")
    burst_rids = []
    for i in range(3):
        st, j, _ = call(base, "POST", f"/api/samples/{BURST_SAMPLE}/submit")
        chk.check(st == 202, f"burst #{i+1} accepted", j.get("request_id", ""))
        burst_rids.append(j["request_id"])
    st, j, _ = call(base, "POST", f"/api/samples/{SHORT_SAMPLE}/submit")
    queued_rid = j["request_id"]
    st, j2, _ = call(base, "POST", "/api/packets",
                     {"name": "queued-custom", "events": [
                         {"t": "l", "s": "QUEUED-SHORT-MARKER"}, {"t": "nl"},
                         {"t": "d", "i": 14}, {"t": "nl"}]})
    queued_custom = j2["request_id"]

    def stuck_seen():
        st, d, _ = call(base, "GET", "/api/diagnostics")
        if st != 200:
            return None
        if all(r in d["stuck_requests"] for r in burst_rids) and \
           queued_rid in d["queued_requests"] and \
           queued_custom in d["queued_requests"]:
            return d
        return None

    d = wait_until(stuck_seen, 20, 0.25)
    chk.check(d is not None, "3 bursts stuck and 2 shorts queued",
              f"stuck={d['stuck_requests'] if d else None} "
              f"queued={d['queued_requests'] if d else None}")
    if d:
        by_id = {r["request_id"]: r for r in d["requests"]["details"]}
        assigned_pids = {by_id[r]["worker_pid"] for r in burst_rids}
        chk.check(assigned_pids <= set(worker_pids) and len(assigned_pids) == 3,
                  "each stuck packet occupies a distinct resident worker pid",
                  str(assigned_pids))
        chk.check(by_id[queued_rid]["worker_pid"] is None and
                  by_id[queued_custom]["worker_pid"] is None,
                  "queued requests have no assigned worker yet")
        stall0 = by_id[burst_rids[0]]["stall_duration_seconds"]
        t0 = time.time()
        time.sleep(1.2)
        st, d2, _ = call(base, "GET", "/api/diagnostics")
        by_id2 = {r["request_id"]: r for r in d2["requests"]["details"]}
        stall1 = by_id2[burst_rids[0]]["stall_duration_seconds"]
        wall = time.time() - t0
        chk.check(stall1 > 0.8 and (stall1 - stall0) > 0.7 and
                  abs((stall1 - stall0) - wall) < 1.0,
                  "stall duration advances with wall clock while stuck",
                  f"{stall0:.2f} -> {stall1:.2f}s over {wall:.2f}s")
        chk.check(d["memory_staging_peak_bytes"] > 0,
                  "memory staging peak reported while stuck",
                  f"peak={d['memory_staging_peak_bytes']}B")
        for w in d["workers"]:
            try:
                os.kill(w["pid"], 0)
                alive = True
            except OSError:
                alive = False
            chk.check(w["alive"] and alive,
                      f"worker pid {w['pid']} still alive (no exit)")
        # read-only: repeated diagnostics must not change the stuck set / data
        st, d3, _ = call(base, "GET", "/api/diagnostics")
        chk.check(set(d3["stuck_requests"]) == set(burst_rids),
                  "diagnostics is read-only and stable")
        pids_now = (d3["main_pid"], tuple(sorted(d3["worker_pids"])))
        chk.check(pids_now == pids_legacy, "no process restart during stuck observation")

    # ----------------------------------------------------------- 6. enable hotfix
    print("\n[6] live-enable hotfix (no restart) -> stuck/queued complete in place")
    st, hf, _ = call(base, "POST", "/api/hotfix/enable",
                     {"staging_cap_bytes": 2 * 1024 * 1024})
    chk.check(st == 200 and hf.get("all_acked") is True,
              "hotfix enabled and all workers acked live", f"status={st} {hf.get('workers')}")
    chk.check(hf.get("main_pid") == main_pid and
              tuple(sorted(hf.get("worker_pids", []))) == tuple(sorted(worker_pids)),
              "PIDs unchanged after enabling hotfix")
    st, dh, _ = call(base, "GET", "/api/diagnostics")
    chk.check(dh["hotfix"]["enabled"] is True, "diagnostics reflects hotfix on")

    recover_ids = burst_rids + [queued_rid, queued_custom]
    results = {}
    for rid in recover_ids:
        results[rid] = wait_done(base, rid, 120)
    all_ok = all(m.get("status") == "done" for m in results.values())
    chk.check(all_ok, "all stuck big packets and queued shorts completed",
              str({r: m.get("status") for r, m in results.items()}))
    exp_burst = samples[BURST_SAMPLE]
    for rid in burst_rids:
        m = results[rid]
        chk.check(m.get("sha256") == exp_burst["expected_sha256"] and
                  m.get("lines") == exp_burst["expected_lines"] and
                  m.get("bytes") == exp_burst["expected_bytes"],
                  f"recovered burst {rid[-8:]} exact lines/bytes/sha",
                  f"path={m.get('expansion_path')}")
        chk.check(m.get("expansion_path") == "hotfix-recovered",
                  "stuck job was re-run inside the original child",
                  m.get("expansion_path"))
    chk.check(results[queued_rid].get("sha256") == exp_short["expected_sha256"] and
              results[queued_rid].get("expansion_path") == "hotfix",
              "queued built-in short completed via hotfix")
    chk.check(results[queued_custom].get("status") == "done",
              "queued custom short completed")
    # Full-text end-to-end verification of every recovered burst (no missing
    # bytes / duplicated prefix / cross-packet mixing).
    local_burst = (ROOT / "samples" / f"{BURST_SAMPLE}.tkp1").read_bytes()
    expected_burst_text = codec.expand_packet(local_burst)
    for rid in burst_rids:
        st, txt, hdrs = fetch_text(base, rid)
        chk.check(st == 200 and txt == expected_burst_text,
                  f"recovered burst {rid[-8:]} full text byte-exact",
                  f"{len(txt)} bytes, hdr={hdrs.get('X-SHA256','')[:12]}")
    st, dd, _ = call(base, "GET", "/api/diagnostics")
    chk.check(dd["requests"]["counts"]["stuck"] == 0 and
              dd["requests"]["counts"]["queued"] == 0 and
              dd["requests"]["counts"]["error"] == 0,
              "pool fully drained after recovery", str(dd["requests"]["counts"]))
    chk.check(dd["hotfix"]["staging_peak_bytes"] <= 2 * 1024 * 1024,
              "hotfix staging peak within 2 MiB session cap",
              f"peak={dd['hotfix']['staging_peak_bytes']}")

    # ----------------------------- 6b. high-expansion BACKREF bomb hotfix flow
    print("\n[6b] high-expansion BACKREF bomb: stuck w/o hotfix, recover in place")
    # Withdraw first to reproduce the legacy stall on the back-reference bomb.
    drained = wait_until(lambda: (
        call(base, "GET", "/api/diagnostics")[1]["requests"]["counts"]
        if call(base, "GET", "/api/diagnostics")[0] == 200 else None),
        10, 0.2)
    # Ensure idle, then disable the hotfix.
    def _idle():
        st, d, _ = call(base, "GET", "/api/diagnostics")
        if st != 200:
            return None
        c = d["requests"]["counts"]
        return d if (c["queued"] + c["stuck"] + c["expanding"]
                     + c["dispatched"]) == 0 else None
    wait_until(_idle, 30, 0.25)
    st, off, _ = call(base, "POST", "/api/hotfix/disable")
    chk.check(st == 200 and off.get("enabled") is False,
              "hotfix withdrawn before backref-bomb reproduction", str(st))
    pids_pre = tuple(sorted(
        call(base, "GET", "/api/diagnostics")[1]["worker_pids"]))
    bomb_rids = []
    for _ in range(3):
        st, j, _ = call(base, "POST",
                        f"/api/samples/{BACKREF_BURST_SAMPLE}/submit")
        chk.check(st == 202, "backref bomb accepted", j.get("request_id", ""))
        bomb_rids.append(j["request_id"])

    def _bomb_stuck():
        st, d, _ = call(base, "GET", "/api/diagnostics")
        if st == 200 and all(r in d["stuck_requests"] for r in bomb_rids):
            return d
        return None
    bd = wait_until(_bomb_stuck, 20, 0.25)
    chk.check(bd is not None, "legal high-expansion backref packets stall "
              "without hotfix", str(bd and bd["stuck_requests"]))
    if bd:
        chk.check(tuple(sorted(bd["worker_pids"])) == pids_pre and
                  all(w["alive"] for w in bd["workers"]),
                  "PIDs alive and unchanged while backref bomb is stuck")
    st, hf, _ = call(base, "POST", "/api/hotfix/enable",
                     {"staging_cap_bytes": CAP_SMALL})
    chk.check(st == 200 and hf.get("all_acked"),
              "hotfix re-enabled live for backref bombs")
    exp_bomb = next(s for s in sj["samples"]
                    if s["id"] == BACKREF_BURST_SAMPLE)
    local_bomb = (ROOT / "samples" / f"{BACKREF_BURST_SAMPLE}.tkp1").read_bytes()
    expected_bomb_text = codec.expand_packet(local_bomb)
    for rid in bomb_rids:
        m = wait_done(base, rid, 120)
        chk.check(m.get("status") == "done"
                  and m.get("sha256") == exp_bomb["expected_sha256"]
                  and m.get("lines") == exp_bomb["expected_lines"]
                  and m.get("bytes") == exp_bomb["expected_bytes"],
                  f"backref bomb {rid[-8:]} exact after recovery",
                  str(m.get("error")))
        chk.check(m.get("expansion_path") == "hotfix-recovered",
                  "backref bomb re-ran in the original child",
                  m.get("expansion_path"))
        st, txt, _ = fetch_text(base, rid)
        chk.check(st == 200 and txt == expected_bomb_text,
                  f"backref bomb {rid[-8:]} full text byte-exact")
    st, fd, _ = call(base, "GET", "/api/diagnostics")
    chk.check(tuple(sorted(fd["worker_pids"])) == pids_pre,
              "PIDs still unchanged after backref-bomb recovery")
    chk.check(fd["hotfix"]["staging_peak_bytes"] <= CAP_SMALL,
              "backref-bomb staging peak within 1 MiB cap",
              f"peak={fd['hotfix']['staging_peak_bytes']}")
    wait_until(_idle, 30, 0.25)
    st, fd, _ = call(base, "GET", "/api/diagnostics")
    chk.check(fd["hotfix"]["staging_current_bytes"] == 0,
              "staging drained back to zero after backref bombs",
              f"current={fd['hotfix']['staging_current_bytes']}")

    # ----------------------------------------------------------- 7. cap concurrency
    print("\n[7] concurrent big+short under shared 1 MiB staging cap")
    st, cfg, _ = call(base, "POST", "/api/hotfix/config",
                      {"staging_cap_bytes": CAP_SMALL})
    chk.check(st == 200 and cfg["staging_cap_bytes"] == CAP_SMALL,
              "shared cap reconfigured to 1 MiB", f"status={st}")

    batch = []  # (label, submit callable, expected_stats, marker)

    def add_sample(sid):
        s = samples[sid]
        stats = {"sha256": s["expected_sha256"], "lines": s["expected_lines"],
                 "bytes": s["expected_bytes"]}
        batch.append((f"sample:{sid}",
                      lambda sid=sid: call(base, "POST", f"/api/samples/{sid}/submit"),
                      stats, None))

    for i in range(4):
        add_sample(BURST_SAMPLE)
    for i in range(4):
        add_sample(SHORT_SAMPLE)

    custom_big = []
    for i in range(4):
        marker = f"CONC-BIG-{i}-{uuid.uuid4().hex[:8]}"
        specs = [("l", f"<<{marker}-START>> ")]
        for _ in range(12000):
            specs.append(("d", codec.BURST_ENTRY_INDEX))
            specs.append(("n",))
        specs.append(("l", f"<<{marker}-END>>"))
        specs.append(("n",))
        pkt = codec.build_packet(specs)
        stats = codec.analyze_packet(pkt)
        custom_big.append((marker, pkt, stats))
        batch.append((f"custom-big-{i}",
                      lambda pkt=pkt: call(base, "POST", "/api/packets",
                                           {"name": f"conc-big-{i}",
                                            "packet_b64": base64.b64encode(pkt).decode()}),
                      stats, marker))
    for i in range(4):
        marker = f"CONC-SHORT-{i}-{uuid.uuid4().hex[:8]}"
        events = [{"t": "l", "s": f"<<{marker}>>"}, {"t": "nl"},
                  {"t": "d", "i": 14}, {"t": "nl"}]
        pkt = codec.build_packet(codec.specs_from_json(events))
        stats = codec.analyze_packet(pkt)
        batch.append((f"custom-short-{i}",
                      lambda events=events: call(base, "POST", "/api/packets",
                                                 {"name": f"conc-short-{i}",
                                                  "events": events}),
                      stats, marker))

    # Sampler records the capped staging current/peak while traffic runs.
    stop_sampler = threading.Event()
    sampled_max_current = 0
    sampled_peak = 0
    sample_lock = threading.Lock()

    def sampler():
        while not stop_sampler.is_set():
            try:
                st, dg, _ = call(base, "GET", "/api/diagnostics", timeout=5)
                if st == 200:
                    with sample_lock:
                        sampled_max_current = max(
                            sampled_max_current, dg["hotfix"]["staging_current_bytes"])
                        sampled_peak = max(
                            sampled_peak, dg["hotfix"]["staging_peak_bytes"])
            except Exception:
                pass
            time.sleep(0.02)

    sampler_t = threading.Thread(target=sampler, daemon=True)
    sampler_t.start()

    submitted = []
    submit_errors = []

    def fire(item):
        label, fn, _stats, _marker = item
        # Connection-level retries guard against flaky loopback shims in some
        # sandboxed CI; a transport failure (status 0) never reached the app's
        # HTTP contract.  Each retry is a fresh submission (the test tracks
        # exactly the rid it receives).
        last = None
        for attempt in range(4):
            try:
                st, j, _ = fn()
                if st != 0:
                    return label, st, j
                last = j
            except Exception as exc:
                last = {"exception": repr(exc)}
            time.sleep(0.15 * (attempt + 1))
        return label, 0, last

    with ThreadPoolExecutor(max_workers=len(batch)) as ex:
        for label, st, j in ex.map(fire, batch):
            if st == 202 and j.get("request_id"):
                submitted.append((label, j["request_id"]))
            else:
                submit_errors.append((label, st, j))
    chk.check(not submit_errors and len(submitted) == len(batch),
              f"all {len(batch)} concurrent submissions accepted",
              f"errors={submit_errors[:2]}")

    # Deterministic refusal: while traffic is in flight, withdrawal must be 409.
    def active_diag():
        st, d, _ = call(base, "GET", "/api/diagnostics")
        if st != 200:
            return None
        c = d["requests"]["counts"]
        return d if (c["queued"] + c["stuck"] + c["expanding"] + c["dispatched"] > 0) else None
    active_d = wait_until(active_diag, 10, 0.05)
    chk.check(active_d is not None, "concurrent traffic observed in flight")
    st, dis, _ = call(base, "POST", "/api/hotfix/disable")
    chk.check(st == 409 and dis["error"]["code"] == "not_drained" and
              len(dis.get("active", [])) > 0,
              "hotfix withdrawal refused while requests occupy the pool",
              f"status={st} active={[a['request_id'] for a in dis.get('active', [])][:5]}")

    # Wait for the whole batch.
    batch_results = {}
    for label, rid in submitted:
        batch_results[(label, rid)] = wait_done(base, rid, 180)
    failed = [(label, rid, m.get("status"), m.get("error"))
              for (label, rid), m in batch_results.items() if m.get("status") != "done"]
    chk.check(not failed, "concurrent big+short batch: zero failures", str(failed[:3]))

    stop_sampler.set()
    sampler_t.join(timeout=2)
    time.sleep(0.3)
    st, df, _ = call(base, "GET", "/api/diagnostics")
    chk.check(df["hotfix"]["staging_peak_bytes"] <= CAP_SMALL,
              "final hotfix staging peak never exceeds configured cap",
              f"peak={df['hotfix']['staging_peak_bytes']} cap={CAP_SMALL}")
    with sample_lock:
        chk.check(sampled_max_current <= CAP_SMALL,
                  "sampled staging current never exceeds cap",
                  f"max_current={sampled_max_current}")
        chk.check(sampled_peak <= CAP_SMALL,
                  "sampled staging peak never exceeds cap",
                  f"sampled_peak={sampled_peak}")
    chk.check(df["hotfix"]["staging_peak_bytes"] > 0, "staging actually exercised",
              f"peak={df['hotfix']['staging_peak_bytes']}")

    # Correctness + no cross-packet mixing for every batch item.
    correctness_fail = []
    rid_by_label = dict(submitted)
    for label, rid in submitted:
        item = next(it for it in batch if it[0] == label)
        expected_stats = item[2]
        marker = item[3]
        m = batch_results[(label, rid)]
        if m.get("sha256") != expected_stats["sha256"] or \
           m.get("lines") != expected_stats["lines"] or \
           m.get("bytes") != expected_stats["bytes"]:
            correctness_fail.append((label, "meta mismatch"))
            continue
        st, txt, _ = fetch_text(base, rid)
        if marker is not None:
            if marker.encode() not in txt:
                correctness_fail.append((label, "marker missing"))
            # Every other batch marker must NOT appear in this packet's text.
            for other_label, _other_rid in submitted:
                other_item = next(it for it in batch if it[0] == other_label)
                om = other_item[3]
                if om and om != marker and om.encode() in txt:
                    correctness_fail.append((label, f"cross-talk from {other_label}"))
                    break
    chk.check(not correctness_fail,
              "all concurrent outputs exact; no cross-packet mixing",
              str(correctness_fail[:3]))
    # Exact oracle equality for the custom big packets (strongest byte check).
    for i, (marker, pkt, stats) in enumerate(custom_big):
        label = f"custom-big-{i}"
        rid = rid_by_label[label]
        st, txt, _ = fetch_text(base, rid)
        chk.check(txt == codec.expand_packet(pkt),
                  f"concurrent custom big {marker[:24]} byte-exact")

    # ----------------------------------------------------------- 8. idle withdraw
    print("\n[8] drain -> withdraw hotfix -> PIDs unchanged -> legacy reproduction")
    def pool_idle():
        st, d, _ = call(base, "GET", "/api/diagnostics")
        if st != 200:
            return None
        c = d["requests"]["counts"]
        active = c["queued"] + c["stuck"] + c["expanding"] + c["dispatched"]
        return d if active == 0 else None
    drained = wait_until(pool_idle, 10, 0.2)
    chk.check(drained is not None, "pool idle before withdrawal")
    st, off, _ = call(base, "POST", "/api/hotfix/disable")
    chk.check(st == 200 and off.get("enabled") is False,
              "hotfix withdrawn after drain", f"status={st} {off.get('error', '')}")
    chk.check(off.get("main_pid") == main_pid and
              tuple(sorted(off.get("worker_pids", []))) == tuple(sorted(worker_pids)),
              "PIDs unchanged after withdrawal",
              f"main={off.get('main_pid')} workers={off.get('worker_pids')}")
    st, dh, _ = call(base, "GET", "/api/hotfix")
    chk.check(dh.get("enabled") is False, "GET /api/hotfix reports off")
    st, dpid, _ = call(base, "GET", "/api/diagnostics")
    chk.check((dpid["main_pid"], tuple(sorted(dpid["worker_pids"]))) == pids_legacy,
              "all PIDs still identical after full toggle cycle")

    # Short packet still succeeds on the legacy path.
    st, j, _ = call(base, "POST", f"/api/samples/{SHORT_SAMPLE}/submit")
    legacy_short = j["request_id"]
    m = wait_done(base, legacy_short, 30)
    chk.check(m.get("status") == "done" and
              m.get("sha256") == samples[SHORT_SAMPLE]["expected_sha256"] and
              m.get("expansion_path") == "legacy-correct",
              "short packet succeeds via legacy path after withdrawal",
              f"status={m.get('status')} path={m.get('expansion_path')} err={m.get('error')}")

    # High-expansion packet reproduces the stuck condition again.
    repro_bids = []
    for _ in range(3):
        st, j, _ = call(base, "POST", f"/api/samples/{BURST_SAMPLE}/submit")
        repro_bids.append(j["request_id"])
    st, j, _ = call(base, "POST", f"/api/samples/{SHORT_SAMPLE}/submit")
    repro_q = j["request_id"]

    def repro_stuck():
        st, d, _ = call(base, "GET", "/api/diagnostics")
        if st != 200:
            return None
        if all(r in d["stuck_requests"] for r in repro_bids) and \
                repro_q in d["queued_requests"]:
            return d
        return None

    repro_d = wait_until(repro_stuck, 20, 0.25)
    chk.check(repro_d is not None, "high-expansion burst reproduces stuck after withdraw",
              f"stuck={repro_d['stuck_requests'] if repro_d else None}")
    if repro_d:
        rp = set(repro_d["worker_pids"])
        chk.check(rp == set(worker_pids), "reproduction uses the same resident PIDs",
                  str(rp))
        time.sleep( 0.8)
        st, dr, _ = call(base, "GET", "/api/diagnostics")
        by = {r["request_id"]: r for r in dr["requests"]["details"]}
        chk.check(by[repro_bids[0]]["stall_duration_seconds"] > 0.5,
                  "reproduced stuck duration is accruing")

    # Re-enable to drain the reproduced stuck traffic (leaves service clean).
    st, hf2, _ = call(base, "POST", "/api/hotfix/enable",
                      {"staging_cap_bytes": 4 * 1024 * 1024})
    chk.check(st == 200 and hf2.get("all_acked"), "hotfix re-enabled for cleanup")
    for rid in repro_bids + [repro_q]:
        m = wait_done(base, rid, 120)
        chk.check(m.get("status") == "done", f"cleanup request {rid[-8:]} done",
                  m.get("error") or m.get("status"))

    print("\n[selftest] scenario complete")


if __name__ == "__main__":
    raise SystemExit(main())
