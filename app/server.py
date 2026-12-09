"""HTTP API for the ECB compact-tracking expansion service.

Endpoints (all JSON unless noted; a small dashboard is served at ``/``):

* ``GET  /api/health``                 liveness + main PID
* ``GET  /api/info``                  configuration and route index
* ``GET  /api/diagnostics``           read-only PIDs / stuck / queued / memory
* ``GET  /api/dictionary``             built-in dictionary and format spec
* ``GET  /api/samples``                built-in short + high-expansion samples
* ``POST /api/samples/<id>/submit``   submit a built-in sample
* ``POST /api/packets``                submit a custom TKP1 packet
* ``GET  /api/requests``              list requests (``?status=`` filter)
* ``GET  /api/requests/<id>``          request metadata (``?wait=N`` long-poll)
* ``GET  /api/requests/<id>/text``    exact expanded plaintext (raw bytes)
* ``GET  /api/requests/<id>/result``   metadata + inline text for small results
* ``GET  /api/requests/<id>/download`` attachment download
* ``GET  /api/hotfix``                 hotfix state
* ``POST /api/hotfix/enable``          live-enable hotfix (``staging_cap_bytes``)
* ``POST /api/hotfix/disable``         drain-checked hotfix withdrawal
* ``POST /api/hotfix``                 toggle ``{"enabled": bool, ...}``
* ``POST /api/hotfix/config``          retune the shared staging cap while on
"""

from __future__ import annotations

import base64
import json
import logging
import os
import signal
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import codec
from .pool import WorkerPool, ROOT
from .staging import StagingBudget
from .state import (
    ACTIVE_STATUSES,
    STATUS_DONE,
    new_request_id,
    RequestRecord,
    ServiceState,
)

LOG = logging.getLogger("ecb.server")


class EcbHTTPServer(ThreadingHTTPServer):
    """Thread-per-connection server with a large accept queue for bursts."""

    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 256
    # Each request gets its own thread; never let a slow client stall accepts.
    block_on_close = False


MAX_BODY_BYTES = 64 * 1024 * 1024
MAX_PACKET_BYTES = 32 * 1024 * 1024
MAX_TEXT_BYTES = 48 * 1024 * 1024
DEFAULT_CAP_BYTES = 32 * 1024 * 1024
MIN_EXPANSION_LIMIT = 1
MAX_EXPANSION_LIMIT = 512 * 1024 * 1024

DASHBOARD_HTML = """<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>电控板跟踪展开 · 原地热修控制台</title>
<style>
:root{--bg:#0e1116;--panel:#161b22;--line:#2a313c;--fg:#e6edf3;--mut:#9aa7b4;
--ok:#3fb950;--warn:#d29922;--bad:#f85149;--acc:#58a6ff;}
*{box-sizing:border-box} body{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.5 -apple-system,"Segoe UI",Roboto,"Noto Sans CJK SC",sans-serif}
header{padding:14px 22px;border-bottom:1px solid var(--line);display:flex;
align-items:center;gap:14px;flex-wrap:wrap}
h1{font-size:18px;margin:0} .pill{padding:2px 10px;border-radius:999px;font-size:12px;
border:1px solid var(--line);color:var(--mut)}
.pill.on{color:#06210f;background:var(--ok);border-color:var(--ok);font-weight:700}
.pill.off{color:var(--mut)} .pid{font-family:ui-monospace,monospace;color:var(--acc)}
main{padding:18px 22px;display:grid;grid-template-columns:1fr 1fr;gap:16px}
section{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
section.wide{grid-column:1/-1} h2{font-size:15px;margin:0 0 10px}
button{background:#21262d;color:var(--fg);border:1px solid var(--line);border-radius:7px;
padding:7px 14px;cursor:pointer;font-size:13px;margin:2px 4px 2px 0}
button:hover{border-color:var(--acc)} button.primary{background:#1f6feb;border-color:#1f6feb;color:#fff}
button.danger{background:#da3633;border-color:#da3633;color:#fff}
button:disabled{opacity:.45;cursor:not-allowed}
input,textarea,select{background:#0d1117;border:1px solid var(--line);color:var(--fg);
border-radius:7px;padding:7px 9px;font:13px ui-monospace,Menlo,monospace;width:100%}
textarea{min-height:120px;resize:vertical}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th,td{text-align:left;padding:5px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mut);font-weight:600} .mono{font-family:ui-monospace,Menlo,monospace}
.badge{padding:1px 8px;border-radius:999px;font-size:11px;font-weight:700}
.b-queued{background:#3d2f00;color:#e3b341}.b-dispatched{background:#1c2d4a;color:#79c0ff}
.b-stuck{background:#4a1414;color:#ff7b72}.b-expanding{background:#123524;color:#56d364}
.b-done{background:#123524;color:#56d364}.b-error{background:#4a1414;color:#ff7b72}
.mut{color:var(--mut)} .ok{color:var(--ok)} .warn{color:var(--warn)} .bad{color:var(--bad)}
.card{border:1px solid var(--line);border-radius:8px;padding:10px;margin:8px 0}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
#log{font-family:ui-monospace,monospace;font-size:12px;white-space:pre-wrap;max-height:180px;
overflow:auto;background:#0d1117;border:1px solid var(--line);border-radius:7px;padding:8px}
a{color:var(--acc)} .small{font-size:12px;color:var(--mut)}
</style></head>
<body>
<header>
  <h1>电控板紧凑跟踪包 · 展开与原地热修</h1>
  <span class="pill off" id="hfPill">热修: 关 (legacy)</span>
  <span class="pill">main PID <span class="pid" id="mainPid">…</span></span>
  <span class="pill" id="uptime">uptime …</span>
  <span style="flex:1"></span>
  <a class="small" href="/api/diagnostics" target="_blank">/api/diagnostics</a>
  <a class="small" href="/api/dictionary" target="_blank">/api/dictionary</a>
  <a class="small" href="/README" target="_blank">README</a>
</header>
<main>
<section>
  <h2>① 热修开关（在线，不重启进程）</h2>
  <div class="row">
    <label class="small">共享内存暂存上限 (MiB)</label>
    <input id="capMiB" type="number" value="32" min="1" style="width:130px">
    <button class="primary" onclick="enableHf()">启用热修</button>
    <button class="danger" onclick="disableHf()">撤回热修（须排空）</button>
    <button onclick="refreshDiag()">刷新诊断</button>
  </div>
  <div id="hfState" class="small" style="margin-top:8px"></div>
  <div id="hfMsg"></div>
</section>
<section>
  <h2>② 内置样包</h2>
  <div id="samples">加载中…</div>
</section>
<section class="wide">
  <h2>③ 自定义同格式包（提交 JSON 体到 /api/packets，支持 0x04 回引 r）</h2>
  <textarea id="customBody">{"name":"custom-demo","events":[{"t":"l","s":"CUSTOM-MARKER-0001\\n"},{"t":"d","i":18},{"t":"nl"},{"t":"d","i":14},{"t":"nl"}]}</textarea>
  <div class="row" style="margin-top:8px">
    <label class="small">展开字节上限(可选)</label>
    <input id="customLimit" type="number" min="1" placeholder="无上限" style="width:160px">
    <button class="primary" onclick="submitCustom()">提交自定义包</button>
    <button onclick="fillBurstEvents()">填入高膨胀事件示例</button>
    <button onclick="fillBackrefEvents()">填入回引事件示例</button>
    <span id="customMsg" class="small"></span>
  </div>
</section>
<section class="wide">
  <h2>③b UTF-8 明文打包（POST /api/pack，LZ 回引 + 词典，重复日志 ≤ 原文 5%）</h2>
  <textarea id="packBody" placeholder="粘贴要打包的 UTF-8 明文日志…"></textarea>
  <div class="row" style="margin-top:8px">
    <button class="primary" onclick="packText()">打包（仅返回 TKP1）</button>
    <button onclick="packAndSubmit()">打包并提交展开</button>
    <label class="small"><input type="checkbox" id="packDict" checked style="width:auto"> 启用内置词典</label>
    <span id="packMsg" class="small"></span>
  </div>
  <pre id="packOut" class="small mono" style="background:#0d1117;border:1px solid var(--line);border-radius:7px;padding:8px;max-height:220px;overflow:auto;white-space:pre-wrap"></pre>
</section>
<section class="wide">
  <h2>④ 只读诊断（PID / 卡住 / 排队 / 卡顿时长 / 内存暂存峰值）</h2>
  <div id="diag"></div>
</section>
<section class="wide">
  <h2>⑤ 请求列表（凭请求号取回全文）</h2>
  <div id="reqs"></div>
</section>
<section class="wide">
  <h2>事件日志</h2>
  <div id="log"></div>
</section>
</main>
<script>
const $=s=>document.querySelector(s);
function log(m){const el=$('#log');el.textContent+=new Date().toLocaleTimeString()+' '+m+'\\n';el.scrollTop=el.scrollHeight;}
async function api(path,opts){const r=await fetch(path,opts);let j=null;try{j=await r.json()}catch(e){}
 if(!r.ok){const msg=(j&&j.error&&(j.error.message||j.error.code))||r.status;throw new Error(msg+(j&&j.active?(' | active='+j.active.map(a=>a.request_id).join(',')):''));}
 return j;}
function esc(s){return String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}
function badge(st){return `<span class="badge b-${st}">${st}</span>`;}
async function loadSamples(){
 const j=await api('/api/samples');
 $('#samples').innerHTML=j.samples.map(s=>`<div class="card">
  <div class="row"><b>${esc(s.name)}</b> <span class="small mono">${s.id}</span>
   <span class="pill">packet ${s.packet_bytes}B</span>
   <span class="pill">展开 ${s.expected_bytes}B / ${s.expected_lines} 行</span></div>
  <div class="small mono" style="margin:4px 0">sha256 ${esc(s.expected_sha256)}</div>
  <div class="small" style="margin-bottom:6px">${esc(s.description)}</div>
  <button class="primary" onclick="submitSample('${s.id}')">提交 ${esc(s.id)}</button>
  <span id="sm-${s.id}" class="small"></span></div>`).join('');
}
async function submitSample(id){
 const el=$('#sm-'+id);el.textContent='提交中…';
 try{const j=await api(`/api/samples/${id}/submit`,{method:'POST'});
  el.innerHTML=`已受理 <a href="/api/requests/${j.request_id}" target="_blank">${j.request_id}</a>`;
  log('submit sample '+id+' -> '+j.request_id);refreshAll();}
 catch(e){el.innerHTML='<span class="bad">'+esc(e.message)+'</span>';}
}
async function submitCustom(){
 $('#customMsg').textContent='提交中…';
 try{const body=JSON.parse($('#customBody').value);
  const lim=parseInt($('#customLimit').value||'',10);
  if(Number.isFinite(lim)&&lim>0)body.max_expanded_bytes=lim;
  const j=await api('/api/packets',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  $('#customMsg').innerHTML=`已受理 <a href="/api/requests/${j.request_id}" target="_blank">${j.request_id}</a>
   <a href="/api/requests/${j.request_id}/text" target="_blank">全文</a>`;
  log('custom submit -> '+j.request_id);refreshAll();}
 catch(e){$('#customMsg').innerHTML='<span class="bad">'+esc(e.message)+'</span>';}
}
function fillBurstEvents(){
 const ev=[];for(let i=0;i<20000;i++){ev.push({t:'d',i:18});ev.push({t:'nl'});}
 $('#customBody').value=JSON.stringify({name:'custom-burst',events:ev});
}
function fillBackrefEvents(){
 // literal "ABCD" then an overlapping backref distance=4 length=40 (period repeat)
 $('#customBody').value=JSON.stringify({name:'backref-demo',events:[
   {t:'l',s:'ABCD'},{t:'r',distance:4,length:40},{t:'nl'}]});
}
async function doPack(submit){
 const text=$('#packBody').value;
 const body={name:'dashboard-pack',text:String(text),use_dictionary:$('#packDict').checked,submit:!!submit};
 const j=await api('/api/pack',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
 $('#packMsg').innerHTML=`packet=<b>${j.packet_bytes}</b>B / 原文 ${j.original_bytes}B，比率 <b>${(j.ratio_pct).toFixed(3)}%</b>，roundtrip=${j.roundtrip_ok}`+
   (j.request_id?`，请求 <a href="/api/requests/${j.request_id}" target="_blank">${j.request_id}</a>`:'');
 $('#packOut').textContent=JSON.stringify({packet_b64:j.packet_b64,packet_hex:j.packet_hex,
   expanded_bytes:j.expanded_bytes,expanded_lines:j.expanded_lines,expanded_sha256:j.expanded_sha256},null,2);
 log('pack '+j.packet_bytes+'B ratio='+j.ratio_pct+'%');
}
function packText(){doPack(false).catch(e=>$('#packMsg').innerHTML='<span class="bad">'+esc(e.message)+'</span>');}
function packAndSubmit(){doPack(true).catch(e=>$('#packMsg').innerHTML='<span class="bad">'+esc(e.message)+'</span>');}
async function enableHf(){
 const cap=Math.max(1,parseInt($('#capMiB').value||'32',10))*1024*1024;
 $('#hfMsg').innerHTML='<span class="mut">正在在线下发热修…</span>';
 try{const j=await api('/api/hotfix/enable',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({staging_cap_bytes:cap})});
  $('#hfMsg').innerHTML='<span class="ok">热修已在线启用，PID 不变：'+j.workers.map(w=>'w'+w.worker_id+'/pid'+w.pid+'(ack='+w.acked+')').join('，')+'</span>';
  log('hotfix enabled cap='+cap);refreshAll();}
 catch(e){$('#hfMsg').innerHTML='<span class="bad">'+esc(e.message)+'</span>';}
}
async function disableHf(){
 $('#hfMsg').innerHTML='<span class="mut">检查排空状态…</span>';
 try{const j=await api('/api/hotfix/disable',{method:'POST'});
  $('#hfMsg').innerHTML='<span class="ok">热修已撤回（空闲），PID 不变：'+j.worker_pids.join(',')+'</span>';
  log('hotfix disabled');refreshAll();}
 catch(e){$('#hfMsg').innerHTML='<span class="bad">撤回被拒绝：'+esc(e.message)+'</span>';log('disable rejected: '+e.message);}
}
async function refreshDiag(){
 const d=await api('/api/diagnostics');
 $('#mainPid').textContent=d.main_pid;
 $('#uptime').textContent='uptime '+d.uptime_seconds.toFixed(1)+'s';
 const h=d.hotfix;
 $('#hfPill').className='pill '+(h.enabled?'on':'off');
 $('#hfPill').textContent=h.enabled?('热修: 开 cap='+(h.staging_cap_bytes/1048576)+'MiB peak='+(h.staging_peak_bytes)+'B'):'热修: 关 (legacy 缺陷路径)';
 $('#hfState').innerHTML=`共享暂存 current=<b>${d.memory_staging_current_bytes}</b>B ｜ 当前口径峰值=<b>${d.memory_staging_peak_bytes}</b>B（上限 ${d.staging_cap_bytes??'∞'}，热修态即封顶会话峰值）｜ 生命周期峰值=<b>${d.memory_staging_peak_lifetime_bytes}</b>B ｜切换次数=${h.toggle_count}`;
 const wrows=d.workers.map(w=>`<tr><td>${w.worker_id}</td><td class="mono">${w.pid}</td>
  <td class="${w.alive?'ok':'bad'}">${w.alive?'alive':'dead'}</td><td>${w.state}</td>
  <td class="mono">${esc(w.active_request_id||'')}</td><td>${badge(w.active_request_status||'idle')}</td>
  <td>${w.stall_duration_seconds.toFixed(2)}s</td><td class="mono">${w.child_staging_peak_bytes}</td></tr>`).join('');
 $('#diag').innerHTML=`<table><thead><tr><th>worker</th><th>PID</th><th>存活</th><th>状态</th><th>占用请求</th><th>请求状态</th><th>卡顿时长</th><th>子进程暂存峰值B</th></tr></thead><tbody>${wrows}</tbody></table>
 <div class="row" style="margin-top:8px">
  <span class="warn">卡住: [${d.stuck_requests.map(esc).join(', ')}]</span>
  <span style="flex:1"></span><span class="bad">排队: [${d.queued_requests.map(esc).join(', ')}]</span>
 </div>
 <div class="small" style="margin-top:6px">计数 ${JSON.stringify(d.requests.counts)}</div>`;
 const rs=d.requests.details.slice().reverse().slice(0,30);
 $('#reqs').innerHTML=`<table><thead><tr><th>请求号</th><th>名称</th><th>状态</th><th>worker/pid</th><th>卡顿s</th><th>行数</th><th>字节</th><th>SHA-256</th><th>全文</th><th>错误</th></tr></thead><tbody>`+
 rs.map(r=>`<tr><td class="mono">${esc(r.request_id)}</td><td>${esc(r.name||'')}</td>
  <td>${badge(r.status)}</td><td class="mono">${r.worker_id??''}/${r.worker_pid??''}</td>
  <td>${r.stall_duration_seconds?r.stall_duration_seconds.toFixed(1):''}</td>
  <td>${r.lines??''}</td><td>${r.bytes??''}</td>
  <td class="mono small">${r.sha256?esc(r.sha256.slice(0,16))+'…':''}</td>
  <td>${r.status==='done'?`<a href="/api/requests/${r.request_id}/text" target="_blank">查看</a>`:''}</td>
  <td class="bad small">${esc(r.error||'')}</td></tr>`).join('')+`</tbody></table>`;
}
async function refreshAll(){try{await refreshDiag()}catch(e){log('diag error '+e.message)}}
loadSamples().catch(e=>log('samples error '+e.message));
refreshAll();setInterval(refreshAll,1000);
</script></body></html>"""


class Service:
    def __init__(self, data_dir: str, worker_count: int,
                 default_cap: int | None, samples_dir: Path) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.budget = StagingBudget(cap_bytes=None)  # legacy starts uncapped
        self.state = ServiceState(self.data_dir, self.budget)
        self.pool = WorkerPool(self.state, worker_count=worker_count)
        self.default_cap = default_cap
        self.samples_dir = Path(samples_dir)
        self.samples = self._load_samples()
        self.malformed = self._load_malformed()
        self.started = time.time()

    def _load_samples(self) -> list[dict]:
        samples: list[dict] = []
        if not self.samples_dir.exists():
            LOG.warning("samples dir missing: %s", self.samples_dir)
            return samples
        for pkt_path in sorted(self.samples_dir.glob("*.tkp1")):
            try:
                packet = pkt_path.read_bytes()
                stats = codec.analyze_packet(packet)
                desc = {}
                desc_path = pkt_path.with_suffix(".json")
                if desc_path.exists():
                    desc = json.loads(desc_path.read_text(encoding="utf-8"))
                sid = desc.get("id") or pkt_path.stem
                samples.append({
                    "id": sid,
                    "name": desc.get("name", sid),
                    "description": desc.get("description", ""),
                    "format": "tkp1",
                    "file": pkt_path.name,
                    "packet_b64": base64.b64encode(packet).decode("ascii"),
                    "packet_bytes": len(packet),
                    "expected_lines": stats["lines"],
                    "expected_bytes": stats["bytes"],
                    "expected_sha256": stats["sha256"],
                })
            except Exception:
                LOG.exception("failed loading sample %s", pkt_path)
        return samples

    def _load_malformed(self) -> list[dict]:
        """Load the built-in malformed-packet corpus (with expected reason)."""
        mal_dir = self.samples_dir / "malformed"
        manifest_path = mal_dir / "manifest.json"
        if not manifest_path.exists():
            return []
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception:
            LOG.exception("failed reading malformed manifest")
            return []
        corpus: list[dict] = []
        for item in manifest.get("cases", []):
            pkt_path = mal_dir / item["file"]
            try:
                blob = pkt_path.read_bytes()
            except Exception:
                LOG.exception("missing malformed sample %s", pkt_path)
                continue
            observed_offset: int | None = None
            observed_reason = ""
            valid = False
            # Some corpus entries are only malformed under a request limit.
            case_limit = item.get("validate_max_bytes")
            try:
                codec.validate_packet(blob, max_bytes=case_limit)
                valid = True
            except codec.PacketError as exc:
                observed_offset = exc.offset
                observed_reason = exc.message
            if item.get("category") == "control":
                # Control packets must validate; they are still exposed so
                # clients can assert the service accepts them.
                if not valid:
                    LOG.error("control corpus entry %s unexpectedly invalid",
                              item["id"])
                    continue
            else:
                # Every other corpus entry must be rejected by the codec.
                if valid:
                    LOG.error("malformed corpus entry %s unexpectedly valid",
                              item["id"])
                    continue
            doc = {
                "id": item["id"],
                "description": item.get("description", ""),
                "category": item.get("category", ""),
                "file": item["file"],
                "packet_b64": base64.b64encode(blob).decode("ascii"),
                "packet_bytes": len(blob),
                "valid": valid,
                "submit_max_expanded_bytes": item.get(
                    "submit_max_expanded_bytes"),
                "expected_category": item.get("expected_category",
                                               item.get("category", "")),
                "expected_offset": item.get("expected_offset",
                                             observed_offset),
                "expected_reason_contains": item.get(
                    "expected_reason_contains", ""),
                "observed_offset": observed_offset,
                "observed_reason": observed_reason,
            }
            corpus.append(doc)
        return corpus

    def find_sample(self, sid: str) -> dict | None:
        return next((s for s in self.samples if s["id"] == sid), None)

    def find_malformed(self, mid: str) -> dict | None:
        return next((m for m in self.malformed if m["id"] == mid), None)

    # ----------------------------------------------------------- hotfix ops

    def enable_hotfix(self, cap_bytes: int | None) -> dict:
        cap = int(cap_bytes) if cap_bytes else self.default_cap
        if cap is not None and cap < 64 * 1024:
            raise ValueError("staging_cap_bytes must be >= 65536 (64 KiB)")
        with self.state.lock:
            first_on = not self.state.hotfix_enabled
            self.state.hotfix_enabled = True
            self.state.hotfix_toggle_count += 1
            if first_on or self.state.hotfix_since is None:
                self.state.hotfix_since = time.time()
        # Reset the capped session high-water mark, then broadcast live.
        self.budget.set_cap(cap, reset_peak=True)
        ack = self.pool.set_hotfix(True, cap)
        LOG.info("hotfix enabled cap=%s ack=%s", cap, ack["all_acked"])
        return {"enabled": True, "staging_cap_bytes": cap, **ack,
                "main_pid": self.state.main_pid,
                "worker_pids": [w.pid for w in self.pool.workers]}

    def disable_hotfix(self) -> dict:
        active = self.state.active_records()
        if active:
            raise DrainConflict([
                {"request_id": r.id, "status": r.status,
                 "worker_id": r.worker_id, "worker_pid": r.worker_pid,
                 "stall_duration_seconds": round(r.stall_duration(time.time()), 3)}
                for r in active
            ])
        with self.state.lock:
            self.state.hotfix_enabled = False
            self.state.hotfix_toggle_count += 1
        self.budget.set_cap(None, reset_peak=False)
        ack = self.pool.set_hotfix(False, None)
        LOG.info("hotfix withdrawn (idle) ack=%s", ack["all_acked"])
        return {"enabled": False, "staging_cap_bytes": None, **ack,
                "main_pid": self.state.main_pid,
                "worker_pids": [w.pid for w in self.pool.workers]}

    def update_cap(self, cap_bytes: int) -> dict:
        if not self.state.hotfix_enabled:
            raise ValueError("hotfix is not enabled; enable it first")
        cap = int(cap_bytes)
        if cap < 64 * 1024:
            raise ValueError("staging_cap_bytes must be >= 65536 (64 KiB)")
        self.budget.set_cap(cap, reset_peak=True)
        return {"enabled": True, "staging_cap_bytes": cap,
                "budget": self.budget.snapshot()}

    @staticmethod
    def normalize_limit(value) -> int | None:
        if value is None or value == "":
            return None
        limit = int(value)
        if limit < MIN_EXPANSION_LIMIT or limit > MAX_EXPANSION_LIMIT:
            raise ValueError(
                f"max_expanded_bytes must be in {MIN_EXPANSION_LIMIT}.."
                f"{MAX_EXPANSION_LIMIT}")
        return limit

    def submit_packet_bytes(self, packet: bytes, name: str, source: str,
                            max_expanded_bytes: int | None = None) -> RequestRecord:
        if len(packet) > MAX_PACKET_BYTES:
            raise ValueError(f"packet too large: {len(packet)} > {MAX_PACKET_BYTES}")
        # Full bounded validation before the request is even registered:
        # bad magic/header, truncation, over-long varints, unknown tags,
        # dictionary/back-reference overflow, trailing bytes after END,
        # non-UTF-8 expansion and over-cap expansions are all rejected
        # synchronously with reason + byte offset (and leave no result).
        # The streaming validator uses a fixed working set, so this never
        # allocates memory proportional to the (potentially huge) expansion.
        try:
            codec.validate_packet(packet, max_bytes=max_expanded_bytes)
        except codec.PacketError as exc:
            raise BadPacket(exc)
        rid = new_request_id()
        rec = RequestRecord(
            request_id=rid, name=name or rid,
            packet_b64=base64.b64encode(packet).decode("ascii"),
            packet_bytes=len(packet), source=source,
            max_expanded_bytes=max_expanded_bytes)
        try:
            (self.state.packets_dir / f"{rid}.tkp1").write_bytes(packet)
        except Exception:
            LOG.warning("could not persist incoming packet %s", rid)
        self.pool.submit(rec)
        return rec

    def pack_plaintext(self, text: str, name: str,
                       use_dictionary: bool,
                       submit: bool,
                       max_expanded_bytes: int | None) -> dict:
        """UTF-8 plaintext -> TKP1 packing (and optional one-step submission)."""
        if not isinstance(text, str):
            raise ValueError("'text' must be a UTF-8 string")
        raw = text.encode("utf-8")
        if len(raw) > MAX_TEXT_BYTES:
            raise ValueError(
                f"plaintext too large: {len(raw)} > {MAX_TEXT_BYTES} bytes")
        result = codec.pack_stats(text, use_dictionary=use_dictionary)
        packet = result["packet"]
        response = {
            "name": name or "packed",
            "format": "tkp1",
            "packet_b64": base64.b64encode(packet).decode("ascii"),
            "packet_hex": packet.hex(),
            "packet_bytes": result["packet_bytes"],
            "original_bytes": result["original_bytes"],
            "ratio": round(result["ratio"], 6),
            "ratio_pct": round(result["ratio"] * 100.0, 4),
            "within_5pct": result["packet_bytes"] <= 1.05 * result["original_bytes"],
            "expanded_bytes": result["expanded_bytes"],
            "expanded_lines": result["expanded_lines"],
            "expanded_sha256": result["expanded_sha256"],
            "roundtrip_ok": codec.expand_packet(packet) == raw,
            "max_expanded_bytes": max_expanded_bytes,
        }
        if submit:
            rec = self.submit_packet_bytes(
                packet, name=name or "packed", source="pack",
                max_expanded_bytes=max_expanded_bytes)
            response["request_id"] = rec.id
            response["status"] = rec.status
            response["poll_url"] = f"/api/requests/{rec.id}"
            response["text_url"] = f"/api/requests/{rec.id}/text"
        return response

    def shutdown(self) -> None:
        self.pool.shutdown()


class DrainConflict(Exception):
    def __init__(self, active: list[dict]) -> None:
        super().__init__("hotfix withdrawal refused: requests not drained")
        self.active = active


class BadPacket(Exception):
    """A packet rejected synchronously with reason + byte offset."""

    def __init__(self, exc: codec.PacketError) -> None:
        super().__init__(exc.message)
        self.reason = exc.message
        self.offset = exc.offset
        self.code = "bad_packet"


def make_handler(service: Service):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):  # noqa: A003
            LOG.info("%s %s", self.address_string(), fmt % args)

        # ------------------------------------------------------------ helpers
        def _send_json(self, status: int, obj: dict | list,
                       extra_headers: dict | None = None) -> None:
            body = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, str(v))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _send_html(self, html: str, status: int = 200) -> None:
            body = html.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _send_bytes(self, status: int, ctype: str, data: bytes,
                        headers: dict | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Access-Control-Allow-Origin", "*")
            for k, v in (headers or {}).items():
                self.send_header(k, str(v))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def _send_file(self, path: Path, ctype: str,
                       headers: dict | None = None) -> None:
            st = path.stat()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(st.st_size))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Cache-Control", "no-store")
            for k, v in (headers or {}).items():
                self.send_header(k, str(v))
            self.end_headers()
            if self.command == "HEAD":
                return
            with path.open("rb") as f:
                while True:
                    chunk = f.read(1 << 20)
                    if not chunk:
                        break
                    self.wfile.write(chunk)

        def _read_json_body(self) -> dict:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length > MAX_BODY_BYTES:
                raise ValueError(f"request body too large: {length}")
            raw = self.rfile.read(length) if length else b""
            if not raw:
                return {}
            try:
                obj = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid JSON body: {exc}")
            if not isinstance(obj, dict):
                raise ValueError("JSON body must be an object")
            return obj

        def _err(self, status: int, code: str, message: str,
                 extra: dict | None = None) -> None:
            obj = {"error": {"code": code, "message": message}}
            if extra:
                obj.update(extra)
            self._send_json(status, obj)

        def _parse_packet_body(self, body: dict) -> bytes:
            if "events" in body and body["events"] is not None:
                specs = codec.specs_from_json(body["events"])
                return codec.build_packet(specs)
            if body.get("packet_b64"):
                try:
                    return base64.b64decode(str(body["packet_b64"]), validate=True)
                except Exception as exc:
                    raise ValueError(f"packet_b64 is not valid base64: {exc}")
            if body.get("packet_hex"):
                try:
                    return bytes.fromhex(str(body["packet_hex"]).strip())
                except Exception as exc:
                    raise ValueError(f"packet_hex is not valid hex: {exc}")
            if body.get("packet"):
                raw = str(body["packet"])
                enc = str(body.get("packet_encoding", "b64")).lower()
                if enc in ("hex",):
                    return bytes.fromhex(raw.strip())
                try:
                    return base64.b64decode(raw, validate=True)
                except Exception:
                    return base64.b64decode(raw + "=" * (-len(raw) % 4))
            raise ValueError(
                "submit body must include one of: events, packet_b64, "
                "packet_hex, packet")

        # ------------------------------------------------------------- routing
        def do_OPTIONS(self):  # noqa: N802
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods",
                             "GET,POST,PUT,PATCH,DELETE,OPTIONS")
            self.send_header("Access-Control-Allow-Headers",
                             "Content-Type,X-Request-Id")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_HEAD(self):  # noqa: N802
            self.do_GET()

        def do_GET(self):  # noqa: N802
            try:
                self._route_get()
            except DrainConflict as exc:
                self._send_json(409, {"error": {"code": "not_drained",
                                                "message": str(exc)},
                                      "active": exc.active})
            except _HttpError as exc:
                self._err(exc.status, exc.code, exc.message)
            except Exception as exc:
                LOG.exception("GET %s failed", self.path)
                self._err(500, "internal_error", f"{type(exc).__name__}: {exc}")

        def do_POST(self):  # noqa: N802
            try:
                self._route_post()
            except DrainConflict as exc:
                self._send_json(409, {"error": {"code": "not_drained",
                                                "message": str(exc)},
                                      "active": exc.active})
            except BadPacket as exc:
                self._send_json(400, {"error": {
                    "code": exc.code, "message": exc.reason,
                    "offset": exc.offset, "byte_offset": exc.offset}})
            except _HttpError as exc:
                self._err(exc.status, exc.code, exc.message)
            except ValueError as exc:
                self._err(400, "bad_request", str(exc))
            except Exception as exc:
                LOG.exception("POST %s failed", self.path)
                self._err(500, "internal_error", f"{type(exc).__name__}: {exc}")

        def do_PUT(self):  # noqa: N802
            if self.path.rstrip("/") in ("/api/hotfix", "/api/v1/hotfix"):
                self._route_hotfix_toggle()
            else:
                self._err(404, "not_found", f"unknown route: {self.path}")

        def do_DELETE(self):  # noqa: N802
            path = urlparse(self.path).path.rstrip("/")
            if path in ("/api/hotfix", "/api/v1/hotfix"):
                try:
                    self._send_json(200, service.disable_hotfix())
                except DrainConflict as exc:
                    self._send_json(409, {"error": {"code": "not_drained",
                                                    "message": str(exc)},
                                          "active": exc.active})
            else:
                self._err(404, "not_found", f"unknown route: {self.path}")

        # ------------------------------------------------------------ GET routes
        def _route_get(self):
            parsed = urlparse(self.path)
            path = parsed.path
            q = parse_qs(parsed.query)
            if path in ("/", "/index.html", "/dashboard"):
                return self._send_html(DASHBOARD_HTML)
            if path in ("/README", "/README.md"):
                readme = ROOT / "README.md"
                if readme.exists():
                    return self._send_file(readme, "text/markdown; charset=utf-8")
                return self._send_html(DASHBOARD_HTML)
            if path in ("/api", "/api/", "/api/v1", "/api/v1/"):
                return self._send_json(200, self._api_index())
            if path in ("/api/health", "/health", "/healthz", "/api/healthz"):
                return self._send_json(200, {"ok": True, "service": "ecb-tracker",
                                             "main_pid": os.getpid(),
                                             "time_utc": time.strftime(
                                                 "%Y-%m-%dT%H:%M:%SZ",
                                                 time.gmtime())})
            if path in ("/api/info", "/api/config"):
                return self._send_json(200, self._info())
            if path in ("/api/diagnostics", "/api/status", "/api/diag",
                        "/diagnostics", "/api/v1/diagnostics"):
                return self._send_json(200, service.pool.diagnostics())
            if path in ("/api/dictionary", "/api/dict",
                        "/api/dictionary/ecb-v1", "/api/dictionaries/ecb-v1"):
                return self._send_json(200, codec.dictionary_document())
            if path in ("/api/samples", "/api/samples/", "/api/v1/samples"):
                return self._send_json(200, {"samples": service.samples})
            if path in ("/api/malformed", "/api/samples/malformed",
                        "/api/v1/malformed", "/api/malformed-samples"):
                return self._send_json(200, {
                    "count": len(service.malformed),
                    "cases": service.malformed})
            m = _match(r"^/api/malformed/([A-Za-z0-9._-]+)$", path)
            if m:
                doc = service.find_malformed(m.group(1))
                if not doc:
                    raise _HttpError(404, "malformed_case_not_found",
                                     f"unknown malformed case: {m.group(1)}")
                return self._send_json(200, doc)
            m = _match(r"^/api/samples/([A-Za-z0-9._-]+)$", path)
            if m:
                s = service.find_sample(m.group(1))
                if not s:
                    raise _HttpError(404, "sample_not_found",
                                     f"unknown sample: {m.group(1)}")
                return self._send_json(200, s)
            m = _match(r"^/api/samples/([A-Za-z0-9._-]+)/submit$", path)
            if m:
                return self._err(405, "method_not_allowed",
                                 "use POST to submit a sample")
            if path in ("/api/requests", "/api/request", "/api/v1/requests",
                        "/api/track/requests"):
                return self._list_requests(q)
            m = _match(r"^/api/requests/([A-Za-z0-9_-]+)/(text|raw|content|download)$",
                       path)
            if m:
                return self._request_text(m.group(1), m.group(2), q)
            m = _match(r"^/api/requests/([A-Za-z0-9_-]+)/result$", path)
            if m:
                return self._request_result(m.group(1), q)
            m = _match(r"^/api/requests/([A-Za-z0-9_-]+)$", path)
            if m or _match(r"^/api/request/([A-Za-z0-9_-]+)$", path):
                rid = m.group(1) if m else _match(
                    r"^/api/request/([A-Za-z0-9_-]+)$", path).group(1)
                return self._request_meta(rid, q)
            if path in ("/api/hotfix", "/api/v1/hotfix", "/hotfix"):
                d = service.pool.diagnostics()
                return self._send_json(200, d["hotfix"])
            if path in ("/openapi.json", "/api/openapi.json"):
                return self._send_json(200, self._openapi())
            self._err(404, "not_found", f"unknown route: {path}")

        def _list_requests(self, q) -> None:
            status_filter = q.get("status", [None])[0]
            recs = service.state.snapshot_requests()
            if status_filter:
                recs = [r for r in recs if r["status"] == status_filter]
            self._send_json(200, {"count": len(recs), "requests": recs})

        def _request_meta(self, rid: str, q) -> None:
            rec = service.state.get(rid)
            if rec is None:
                raise _HttpError(404, "request_not_found", f"unknown request: {rid}")
            wait = float(q.get("wait", ["0"])[0] or 0)
            if wait > 0 and rec.status not in ("done", "error"):
                deadline = time.time() + min(wait, 120)
                while time.time() < deadline:
                    time.sleep(0.1)
                    rec = service.state.get(rid)
                    if rec is None or rec.status in ("done", "error"):
                        break
            self._send_json(200, rec.to_dict(time.time()))

        def _request_result(self, rid: str, q) -> None:
            rec = service.state.get(rid)
            if rec is None:
                raise _HttpError(404, "request_not_found", f"unknown request: {rid}")
            doc = rec.to_dict(time.time())
            doc["text_url"] = f"/api/requests/{rid}/text"
            if rec.status == STATUS_DONE and rec.result_path and \
                    rec.result_path.exists() and (rec.nbytes or 0) <= 2 * 1024 * 1024:
                doc["text"] = rec.result_path.read_bytes().decode("utf-8", "replace")
            self._send_json(200, doc)

        def _request_text(self, rid: str, kind: str, q) -> None:
            rec = service.state.get(rid)
            if rec is None:
                raise _HttpError(404, "request_not_found", f"unknown request: {rid}")
            if rec.status != STATUS_DONE or not rec.result_path or \
                    not rec.result_path.exists():
                raise _HttpError(409, "result_not_ready",
                                 f"request {rid} status={rec.status}")
            headers = {
                "X-Request-Id": rid,
                "X-SHA256": rec.sha256 or "",
                "X-Lines": str(rec.lines or 0),
                "X-Bytes": str(rec.nbytes or 0),
                "X-Expansion-Path": rec.path_used or "",
            }
            if kind == "download" or q.get("download"):
                headers["Content-Disposition"] = f'attachment; filename="{rid}.log"'
            else:
                headers["Content-Disposition"] = f'inline; filename="{rid}.log"'
            self._send_file(rec.result_path, "text/plain; charset=utf-8", headers)

        # ----------------------------------------------------------- POST routes
        def _route_post(self):
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            if path in ("/api/pack", "/api/v1/pack", "/api/packets/pack",
                        "/api/tkp1/pack", "/api/encode"):
                return self._pack_plaintext()
            if path in ("/api/packets", "/api/submit", "/api/track",
                        "/api/v1/packets", "/api/v1/submit",
                        "/api/tracking/packets", "/api/track-packet"):
                return self._submit_custom()
            m = _match(r"^/api/samples/([A-Za-z0-9._-]+)/submit$", path)
            if m:
                return self._submit_sample(m.group(1))
            if path in ("/api/hotfix/enable", "/api/v1/hotfix/enable",
                        "/hotfix/enable"):
                return self._route_hotfix_enable()
            if path in ("/api/hotfix/disable", "/api/v1/hotfix/disable",
                        "/hotfix/disable"):
                try:
                    return self._send_json(200, service.disable_hotfix())
                except DrainConflict as exc:
                    self._send_json(409, {"error": {"code": "not_drained",
                                                    "message": str(exc)},
                                          "active": exc.active})
                    return
            if path in ("/api/hotfix/config", "/api/v1/hotfix/config"):
                body = self._read_json_body()
                cap = body.get("staging_cap_bytes", body.get("cap_bytes"))
                if cap is None:
                    raise ValueError("staging_cap_bytes required")
                return self._send_json(200, service.update_cap(int(cap)))
            if path in ("/api/hotfix", "/api/v1/hotfix", "/hotfix"):
                return self._route_hotfix_toggle()
            self._err(404, "not_found", f"unknown route: {self.path}")

        def _limit_from_body(self, body: dict):
            raw = body.get("max_expanded_bytes",
                           body.get("expansion_limit_bytes",
                                    body.get("max_bytes")))
            if raw is None:
                return None
            try:
                return service.normalize_limit(raw)
            except ValueError:
                raise

        def _submit_custom(self):
            body = self._read_json_body()
            packet = self._parse_packet_body(body)
            name = str(body.get("name") or body.get("label") or "custom")
            limit = self._limit_from_body(body)
            rec = service.submit_packet_bytes(
                packet, name=name, source="custom",
                max_expanded_bytes=limit)
            self._send_json(202, {
                "request_id": rec.id,
                "status": rec.status,
                "name": rec.name,
                "packet_bytes": rec.packet_bytes,
                "max_expanded_bytes": rec.max_expanded_bytes,
                "poll_url": f"/api/requests/{rec.id}",
                "text_url": f"/api/requests/{rec.id}/text",
            }, extra_headers={"Location": f"/api/requests/{rec.id}"})

        def _pack_plaintext(self):
            body = self._read_json_body()
            if "text" not in body or not isinstance(body["text"], str):
                raise ValueError("body must contain a UTF-8 string field 'text'")
            text = body["text"]
            name = str(body.get("name") or body.get("label") or "packed")
            use_dict = bool(body.get("use_dictionary",
                                     body.get("dictionary", True)))
            submit = bool(body.get("submit", body.get("dispatch", False)))
            limit = self._limit_from_body(body)
            result = service.pack_plaintext(
                text, name=name, use_dictionary=use_dict, submit=submit,
                max_expanded_bytes=limit)
            self._send_json(200, result)

        def _submit_sample(self, sid: str):
            s = service.find_sample(sid)
            if not s:
                raise _HttpError(404, "sample_not_found", f"unknown sample: {sid}")
            packet = base64.b64decode(s["packet_b64"])
            body = {}
            if int(self.headers.get("Content-Length", "0") or 0) > 0:
                body = self._read_json_body()
            limit = self._limit_from_body(body) if body else None
            rec = service.submit_packet_bytes(
                packet, name=f"sample:{sid}", source=f"sample:{sid}",
                max_expanded_bytes=limit)
            self._send_json(202, {
                "request_id": rec.id,
                "status": rec.status,
                "sample_id": sid,
                "name": rec.name,
                "expected_lines": s["expected_lines"],
                "expected_bytes": s["expected_bytes"],
                "expected_sha256": s["expected_sha256"],
                "poll_url": f"/api/requests/{rec.id}",
                "text_url": f"/api/requests/{rec.id}/text",
            }, extra_headers={"Location": f"/api/requests/{rec.id}"})

        def _route_hotfix_enable(self):
            body = {}
            if int(self.headers.get("Content-Length", "0") or 0) > 0:
                body = self._read_json_body()
            cap = body.get("staging_cap_bytes", body.get("cap_bytes"))
            result = service.enable_hotfix(None if cap is None else int(cap))
            self._send_json(200, result)

        def _route_hotfix_toggle(self):
            body = self._read_json_body()
            enabled = body.get("enabled")
            if enabled is None:
                raise ValueError("body must contain boolean 'enabled'")
            if bool(enabled):
                cap = body.get("staging_cap_bytes", body.get("cap_bytes"))
                result = service.enable_hotfix(None if cap is None else int(cap))
            else:
                try:
                    result = service.disable_hotfix()
                except DrainConflict as exc:
                    self._send_json(409, {"error": {"code": "not_drained",
                                                    "message": str(exc)},
                                          "active": exc.active})
                    return
            self._send_json(200, result)

        # ------------------------------------------------------------ meta docs
        def _api_index(self) -> dict:
            return {
                "service": "ecb-tracker", "version": "1.1.0",
                "format": {
                    "id": "tkp1", "magic": "TKP1",
                    "transport": "JSON field packet_b64/packet_hex or events[]",
                    "dictionary": "/api/dictionary",
                    "expansion": "ordered single-pass "
                                 "dictionary/literal/newline/backref(0x04)",
                    "backref": "tag 0x04 + uvarint distance(1..65536) + "
                               "uvarint length(non-zero; overlap allowed)",
                    "packing": "POST /api/pack packs UTF-8 plaintext into TKP1",
                    "sha256": "SHA-256 over exact expanded bytes",
                },
                "endpoints": [
                    "GET /api/health", "GET /api/info",
                    "GET /api/diagnostics", "GET /api/dictionary",
                    "GET /api/samples", "GET /api/malformed",
                    "POST /api/samples/{id}/submit",
                    "POST /api/packets", "POST /api/pack",
                    "GET /api/requests",
                    "GET /api/requests/{id}", "GET /api/requests/{id}/text",
                    "GET /api/requests/{id}/result",
                    "GET /api/hotfix", "POST /api/hotfix/enable",
                    "POST /api/hotfix/disable", "POST /api/hotfix/config",
                    "POST /api/hotfix",
                ],
            }

        def _info(self) -> dict:
            return {
                "service": "ecb-tracker", "version": "1.1.0",
                "main_pid": os.getpid(),
                "listen_ports": [p for p in _PORTS],
                "worker_count": service.pool.worker_count,
                "data_dir": str(service.data_dir),
                "samples_dir": str(service.samples_dir),
                "default_staging_cap_bytes": service.default_cap,
                "legacy_stall_threshold_bytes": int(
                    os.environ.get("LEGACY_STALL_THRESHOLD_BYTES", "2000000")),
                "max_packet_bytes": MAX_PACKET_BYTES,
                "max_text_bytes": MAX_TEXT_BYTES,
                "expansion_limit": {
                    "min": MIN_EXPANSION_LIMIT,
                    "max": MAX_EXPANSION_LIMIT,
                    "request_field": "max_expanded_bytes",
                },
                "backref": codec.format_document(),
                "samples": [{"id": s["id"], "packet_bytes": s["packet_bytes"],
                             "expected_bytes": s["expected_bytes"],
                             "expected_lines": s["expected_lines"],
                             "expected_sha256": s["expected_sha256"]}
                            for s in service.samples],
                "malformed_cases": [m["id"] for m in service.malformed],
            }

        def _openapi(self) -> dict:
            return {
                "openapi": "3.0.0",
                "info": {"title": "ECB tracker expansion + hotfix API",
                         "version": "1.0.0"},
                "paths": {
                    "/api/health": {"get": {"summary": "liveness"}},
                    "/api/diagnostics": {"get": {"summary": "read-only diagnostics"}},
                    "/api/dictionary": {"get": {"summary": "built-in dictionary"}},
                    "/api/samples": {"get": {"summary": "built-in samples"}},
                    "/api/malformed": {"get": {"summary": "malformed packet corpus"}},
                    "/api/samples/{id}/submit": {"post": {"summary": "submit sample"}},
                    "/api/packets": {"post": {"summary": "submit custom TKP1 packet"}},
                    "/api/pack": {"post": {"summary": "pack UTF-8 plaintext into TKP1"}},
                    "/api/requests/{id}": {"get": {"summary": "request metadata"}},
                    "/api/requests/{id}/text": {"get": {"summary": "expanded text"}},
                    "/api/hotfix": {"get": {"summary": "hotfix state"},
                                    "post": {"summary": "toggle hotfix"}},
                    "/api/hotfix/enable": {"post": {"summary": "enable hotfix"}},
                    "/api/hotfix/disable": {"post": {"summary": "withdraw hotfix"}},
                },
            }

    return Handler


class _HttpError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def _match(pattern: str, path: str):
    import re
    return re.match(pattern + r"$", path)


_PORTS: list[int] = []


def _build_httpd(host: str, port: int, handler, service: Service):
    httpd = EcbHTTPServer((host, port), handler)
    httpd.service = service
    return httpd


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    global _PORTS
    host = os.environ.get("HOST", "0.0.0.0")
    ports_env = os.environ.get("PORTS", os.environ.get("PORT", "8080"))
    _PORTS = [int(p) for p in str(ports_env).split(",") if p.strip()]
    worker_count = int(os.environ.get("WORKER_COUNT", "3"))
    data_dir = os.environ.get("DATA_DIR", str(ROOT / ".data"))
    samples_dir = Path(os.environ.get("SAMPLES_DIR", str(ROOT / "samples")))
    cap_env = os.environ.get("HOTFIX_STAGING_CAP_BYTES", str(DEFAULT_CAP_BYTES))
    default_cap = int(cap_env) if cap_env and cap_env != "0" else None

    service = Service(data_dir, worker_count, default_cap, samples_dir)
    handler = make_handler(service)

    httpds = []
    primary = None
    for idx, port in enumerate(_PORTS):
        try:
            httpd = _build_httpd(host, port, handler, service)
            httpds.append(httpd)
            LOG.info("HTTP listening on http://%s:%d (main_pid=%d, workers=%d)",
                     host, port, os.getpid(), worker_count)
            if idx == 0:
                primary = httpd
            else:
                t = threading.Thread(target=httpd.serve_forever,
                                     name=f"http-alt-{port}", daemon=True)
                t.start()
        except OSError as exc:
            LOG.warning("cannot bind port %d: %s", port, exc)
    if primary is None:
        LOG.error("no HTTP port could be bound")
        service.shutdown()
        return 2

    def _on_signal(signum, _frame):
        LOG.info("signal %s received; stopping pool and exiting", signum)
        try:
            service.shutdown()
        finally:
            os._exit(0)

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    try:
        primary.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        service.shutdown()
        for httpd in httpds:
            httpd.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
