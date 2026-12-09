# 电控板紧凑跟踪包 · 字典/回引展开、明文打包与原地热修

把电控板（ECB）的 **TKP1 紧凑跟踪包**按内置词典与 **0x04 回引（BACKREF）**
展开为明文日志的本地服务，并提供 **UTF-8 明文 → TKP1 打包 API**。服务复用固定
数量的**常驻解码子进程**；复现并修复了「高膨胀突发包把解码子进程卡在旧缺陷路径、
占满 worker 后连短包也排队」的事故，提供**在线、不重启进程**的热修开关、只读诊断、
凭请求号取回全文（行数 / 字节 / SHA-256 精确）、**按请求设置展开字节上限**以及
热修态下**共享内存暂存字节上限**的并发背压。

* 纯 Python 标准库实现（Python ≥ 3.10，开发验证于 3.11），无第三方依赖。
* 可直接 `python3 -m app` 运行，也可 `docker compose up --build` 启动。
* 内置词典 `ecb-v1`（24 条电控板日志短语）、短包 `ecb-v1-short`
  （82 B → 16 行 / 2022 B）、高膨胀词典样包 `ecb-v1-burst`
  （132 505 B → **44 157 行 / 16 777 790 B ≈ 16 MiB**，SHA-256
  `f409fe9c339887beca52df8ec4269b03ac23709f63c094c37ad6135c031d6c94`）、
  合法回引样包 `ecb-v1-backref-short` 与**回引高膨胀样包
  `ecb-v1-backref-burst`（59 B → 约 16 MiB，单包重叠回引）**，外加 19 个
  带原因与字节偏移的**畸形样包语料**（另含 1 个合法控制包，均在
  `samples/malformed/`）。
* 解码工作集恒定：无论展开多少字节，单次展开的临时内存只保留 64 KiB 回引窗口
  加一个输出块，**额外内存不随展开长度增长**（实测 1→32 MiB 展开 worker RSS
  零增长）。

---

## 1. 快速开始

### Docker Compose（推荐，与验收方式一致）

```bash
docker compose up --build        # 构建并启动；主 API 在 http://localhost:8080
                                 # 另在 8000 提供同构别名端口
docker compose ps                # 健康检查通过后即为 ready
curl -s http://localhost:8080/api/health
```

数据（展开全文 spool、入包、worker 日志）保存在命名卷 `ecb-data:/data`。
浏览器打开 <http://localhost:8080/> 有内置控制台（提交样包、切换热修、
查看诊断与请求全文）。

### 本地直接运行

```bash
./run.sh                         # 默认 0.0.0.0:8080 与 8000，数据在 ./.data
# 或：
PYTHONPATH=. DATA_DIR=./.data PORTS=8080 python3 -m app
```

### 一键自检

```bash
python3 tests/selftest.py                         # 自起临时服务，168 项检查
python3 tests/selftest.py --base-url http://127.0.0.1:8080   # 测已运行的服务
bash tests/scenario.sh                           # curl 全流程脚本，59 项断言
```

`tests/selftest.py` 用仓库内同一个 `app.codec` 作为独立 oracle，逐字节比对
展开全文与 SHA-256，并校验 `/proc/<pid>/stat` 的父子进程关系。

---

## 2. 事故模型与实现结构

```
HTTP 主线程 (app/server.py, ThreadingHTTPServer)
  │  受理 / 登记请求 / 诊断聚合 / 全文取回
  │  调度线程：FIFO 待发队列 → 空闲 worker（每个 worker 同时只跑 1 个任务）
  │
  ├── Worker 0  ── resident subprocess: python -m app.worker  (PID 固定)
  ├── Worker 1  ── resident subprocess: python -m app.worker  (PID 固定)
  └── Worker 2  ── resident subprocess: python -m app.worker  (PID 固定)
```

* 主进程在启动时一次性 `subprocess.Popen` 固定数量（`WORKER_COUNT`，默认 3）
  的常驻解码子进程；父子之间用长度前缀帧通信：
  * 父→子（子进程 stdin，JSON 信封）：`job` / `hotfix` / `ping` / `shutdown`；
  * 子→父（子进程 stdout，紧凑二进制事件帧）：`C` 数据块（原始展开字节）、
    `M` 完成元数据、`E` 错误、`P` 进度心跳、`A` 控制应答。
* 每个子进程内有一个独立的**控制读取线程**，因此即使 worker 线程正卡在旧
  缺陷路径，热修开关也能即时送达并被协作式检查到。
* 展开数据块经主进程的 **`StagingBudget` 共享暂存预算**准入后进入每请求的
  内存队列，由 spool 线程写入 `<data>/results/<request_id>.log`；主进程同时
  增量计算 SHA-256 / 字节数 / 行数，并与子进程 `M` 帧交叉校验。
* 子进程 stderr 落 `<data>/logs/worker-<id>.log`。

### 旧缺陷路径（热修关闭时的默认行为）

短包的估计展开量低于 `LEGACY_STALL_THRESHOLD_BYTES`（默认 2 MiB）时，
旧路径本就正确（`path=legacy-correct`），所以单发短包始终正常。

高膨胀包命中阈值后进入 `legacy_runaway`：旧解码器的「前缀重复拼接 +
无界暂存」缺陷以**计量的协作式挂起**表现——每个 tick（默认 0.2 s）追加一段
由本包词典文本构成的重复前缀块（默认 64 KiB），并发送 `P` 心跳
（`phase=legacy_runaway, staged_bytes=…`）。主进程据此把请求标记为 `stuck`、
记录 `stall_since` 与子进程暂存峰值；三个 worker 被占满后，新请求留在主进程
FIFO 队列中成为 `queued`。进程始终存活（不退出），卡顿时长持续增长。

> 挂起被设计成协作式而非不可中断死循环：这正是「在线热修后，已卡住的大包
> 与排队短包在**原进程组**上继续完成」的前提。

### 原地热修（不重启主进程 / 任何子进程）

`POST /api/hotfix/enable` 时：

1. 主进程把共享暂存预算切换为可配置上限 `staging_cap_bytes`
   （默认取 `HOTFIX_STAGING_CAP_BYTES=32 MiB`，最小 64 KiB），并清零本热修
   会话的峰值高水位；
2. 向**每一个**常驻 worker 广播 `hotfix enabled=true`，等待各自的 `hotfix_ack`
   （不 spawn、不 kill、PID 不变）；
3. 卡在 `legacy_runaway` 的任务在下一个 tick 观察到开关，丢弃缺陷暂存，
   在**同一子进程**内用正确的单遍展开重跑同一请求（元数据
   `path=hotfix-recovered`）；排队短包被调度到 worker 后直接走
   `path=hotfix` 的正确路径。

热修态下所有并发请求的展开块共用一个 `StagingBudget`：`acquire(n)` 在
`current+n > cap` 时阻塞等待 spool 线程释放，形成从磁盘 spool → 主进程
暂存队列 → 管道背压 → 子进程展开的端到端背压。因此大包再多也**零失败**，
且快照中的暂存当前/峰值恒不超过 `cap`（自检在 1 MiB 上限、16 路并发
（4×16 MiB 样包 + 4×短样包 + 4×约 5 MiB 自定义大包 + 4×自定义短包）下
实测服务端会话峰值恰好 `1048576`）。

### 撤回保护

`POST /api/hotfix/disable` 先做排空检查：只要存在任何非终态请求
（`queued/dispatched/stuck/expanding`），返回 **409 `not_drained`** 并在
`active` 中列出请求号、状态、所占 worker/PID、卡顿时长。全部 `done/error`
后才广播 `hotfix off`；此后所有 PID 不变，短包走 `legacy-correct` 照常成功，
再提交高膨胀包会再次进入 `stuck`，可完整复现事故。

---

## 3. TKP1 紧凑包格式（自定义包同格式）

字节布局（整数均为无符号 LEB128 varint，最大 64 位）：

```
magic   4 B   b"TKP1"
version u8    0x01
dict_id u8    0 = 内置词典 ecb-v1（其它值按头字段错误拒绝）
flags   u8    0（保留，非 0 按头字段错误拒绝）
events  ...   帧序列直到 EOF（可选 0x00 END，END 后不得再有字节）：
  tag 0x01 DICT     + uvarint 词典下标
  tag 0x02 LITERAL  + uvarint 字节长度 + 原始 UTF-8 字节
  tag 0x03 NEWLINE  + 无载荷（展开为 0x0A）
  tag 0x04 BACKREF  + uvarint distance + uvarint length
```

### 0x04 回引（BACKREF）

* `distance`：在**已经展开出来的字节**内向回的距离，合法域 `1..65536`；
* `length`：非零复制长度（字节数）；
* **允许 `length > distance` 的重叠复制**：语义为 LZ 风格，复制第 k 个字节时
  取当前输出 `(当前长度 - distance + k)` 处的字节，即源窗口会随着本次复制的
  产出向前滑动（周期重复）。例如先有 `ABCD`，再 `distance=4, length=16`
  展开为 `ABCDABCDABCDABCD`；
* 回引越界（距离为 0、超过 65536、或大于当前已展开字节数）、长度为 0 都会在
  **该 tag 的字节偏移**处被拒绝。

展开是**严格有序单遍拼接**：词典条目的 UTF-8 文本 / LITERAL 原始字节 / LF /
回引复制按事件顺序连接。没有任何前缀重复或跨包共享缓冲；行数按 LF 计数
（样包每行均以 LF 结尾，与 `splitlines()` 行数一致），SHA-256 对展开后的精确
字节计算。解码器只保留最近 64 KiB 已展开字节作为回引窗口，按块流式产出，
因此**工作集与展开总长度无关**。

### 严格校验与字节偏移

所有畸形情形都抛出带**原因与包内字节偏移**的错误，且**不留任何结果**
（同步拒绝时连请求号都不生成；异步校验失败时删除 `.part` 临时文件）：

| 情形 | 典型偏移 |
| --- | --- |
| 坏魔数 / 坏版本 / 坏 dict_id / 坏 flags | 0 / 4 / 5 / 6 |
| 头部截断、varint 截断、LITERAL/BACKREF 载荷截断 | 截断处 |
| varint 超过 64 位（第 10 字节仍续位或超 1 个值位） | 该 varint 处 |
| 未知 tag、词典下标越界 | 该 tag 处 |
| 回引距离越界 / 长度为 0 / 已展开字节不足 | 该 0x04 tag 处 |
| 0x00 END 后多余字节 | END 之后 |
| 展开结果非合法 UTF-8 | 首个非法字节的展开偏移 |
| 展开字节数超过请求上限 | 触发超限的事件 tag 处 |

词典全文（下标、code、文本）与完整格式说明见 `GET /api/dictionary`
（含 `packet_format.tags`），也是独立计算预期 SHA-256 的依据。样包文件在
`samples/*.tkp1`，描述符 `samples/*.json` 内含 `packet_b64` 与权威预期值；
畸形语料在 `samples/malformed/`（`manifest.json` 标注每个用例的分类、原因
片段与 `expected_offset`）；可用 `python3 tools/make_samples.py` 重新生成。

提交自定义包支持三种等价传参（`POST /api/packets` 的 JSON 体），并可带
`max_expanded_bytes` 设置**本请求的展开字节上限**：

```json
{ "name": "my-packet",
  "packet_b64": "<TKP1 字节的 base64>",
  "max_expanded_bytes": 1048576 }
```

```json
{ "name": "my-packet",
  "packet_hex": "544b503101000003011203" }
```

```json
{ "name": "my-packet",
  "events": [
    {"t": "l", "s": "TRACE-ID=abc "},
    {"t": "dict", "i": 18},
    {"t": "nl"},
    {"t": "d", "index": 14},
    {"t": "n"},
    {"t": "r", "distance": 4, "length": 40}
  ] }
```

`events` 元素也接受 `{"t":"d","i":N}` / `{"t":"lit","text":"…"}` /
`{"t":"nl"}` / 回引 `{"t":"r","distance":D,"length":L}`（别名 `ref/backref`、
`dist/d`、`copy/len/l`）等。服务端会解码校验并以同一编解码器规范化后派发。

### UTF-8 明文打包（`POST /api/pack`）

把任意 UTF-8 明文日志打包成 TKP1：单遍 LZ 风格编码器，使用固定 64 KiB
回看窗口产出合法 0x04 回引，并优先引用内置词典条目。请求体：

```json
{ "name": "packed",
  "text": "<UTF-8 明文>",
  "use_dictionary": true,
  "submit": false,
  "max_expanded_bytes": null }
```

返回 `packet_b64 / packet_hex / packet_bytes / original_bytes / ratio_pct /
within_5pct / expanded_bytes / expanded_lines / expanded_sha256 /
roundtrip_ok`；`submit:true` 时同时派发展开并返回 `request_id`。高膨胀样包
全文与重复日志的打包结果**远小于原文的 5%**（实测 16 MiB 重复遥测打包后
数百字节，比率 ≪ 0.1%），再展开后行数、全文与 SHA-256 与原文完全一致。

---

## 4. HTTP API 参考

所有响应为 JSON（全文端点除外），带 `Access-Control-Allow-Origin: *`。
主端口 `8080`，别名端口 `8000`（同一服务）。

| 方法 & 路径 | 说明 |
| --- | --- |
| `GET /` | 内置中文控制台（提交样包/自定义包、明文打包、热修开关、诊断与请求表，1 s 刷新） |
| `GET /api/health` | 存活检查，返回 `main_pid` |
| `GET /api/info` | 配置、端口、样包预期值、回引格式与展开上限范围 |
| `GET /api` / `GET /openapi.json` | 路由索引 / 简化 OpenAPI 描述 |
| `GET /api/diagnostics` | **只读诊断**（见下），重复调用不改动在途数据 |
| `GET /api/dictionary` | 内置词典与 TKP1 格式说明（含 0x04 BACKREF） |
| `GET /api/samples` | 内置样包列表（含 `packet_b64` 与预期行数/字节/SHA-256） |
| `GET /api/malformed` | 畸形样包语料（每例含原因片段、字节偏移与建议提交上限） |
| `GET /api/malformed/<id>` | 单个畸形样包 |
| `POST /api/samples/<id>/submit` | 提交内置样包（体可选 `{"max_expanded_bytes":N}`），返回 `request_id` |
| `POST /api/packets` | 提交自定义 TKP1 包（三种传参 + 可选 `max_expanded_bytes`），`202` + `request_id`；畸形同步 `400`（带 `error.offset`） |
| `POST /api/pack` | **UTF-8 明文打包**：`{"text":…,"use_dictionary":true,"submit":false,"max_expanded_bytes":…}` |
| `GET /api/requests?status=` | 请求摘要列表（错误请求含 `error_code/error_offset`） |
| `GET /api/requests/<id>` | 单个请求元数据；`?wait=30` 可长轮询到终态 |
| `GET /api/requests/<id>/text` | **展开全文（`text/plain` 原始字节）**，响应头 `X-SHA256 / X-Lines / X-Bytes / X-Request-Id`；`?download=1` 带附件名 |
| `GET /api/requests/<id>/result` | 元数据 + 小结果（≤2 MiB）内联 `text` |
| `GET /api/hotfix` | 热修状态（开关、上限、本会话峰值、切换次数） |
| `POST /api/hotfix/enable` | 在线启用；体可选 `{"staging_cap_bytes": 2097152}`；返回各 worker ack 与 PID |
| `POST /api/hotfix/disable` | 排空检查后撤回；在途时 `409 not_drained` + `active[]` |
| `POST /api/hotfix/config` | 热修态下调整共享上限（`{"staging_cap_bytes":N}`） |
| `POST /api/hotfix` | 统一开关：`{"enabled":true,"staging_cap_bytes":N}` / `{"enabled":false}` |
| `DELETE /api/hotfix` | 等价撤回（带排空保护） |

兼容别名：`/api/status`、`/api/diag`、`/diagnostics`、`/api/dict`、
`/api/submit`、`/api/track`、`/api/v1/packets`、`/api/v1/submit`、
`/api/v1/pack`、`/api/encode`、`/api/v1/malformed` 等。

### 畸形包错误响应

同步校验失败统一返回 `400`，错误体带原因与**字节偏移**，且不生成请求号、
不落任何结果文件：

```json
{ "error": {
    "code": "bad_packet",
    "message": "backref distance 254 exceeds 0 expanded byte(s) available",
    "offset": 7, "byte_offset": 7 } }
```

请求级展开上限超限同理（偏移指向触发超限的事件 tag）。

### 典型流程（curl）

```bash
B=http://localhost:8080

# 1) 看初始进程拓扑
curl -s $B/api/diagnostics | python3 -m json.tool

# 2) 提交高膨胀样包 x3（占满 3 个 worker）+ 一个短包（排队）
for i in 1 2 3; do curl -s -X POST $B/api/samples/ecb-v1-burst/submit; echo; done
curl -s -X POST $B/api/samples/ecb-v1-short/submit; echo

# 3) 观察卡住 / 排队 / 卡顿时长 / 内存暂存峰值
watch -n 1 "curl -s $B/api/diagnostics | python3 -m json.tool"

# 4) 在线热修（PID 不变），卡住与排队请求在原进程组完成
curl -s -X POST $B/api/hotfix/enable -H 'Content-Type: application/json' \
     -d '{"staging_cap_bytes":2097152}' | python3 -m json.tool

# 5) 凭请求号取回全文并校验
RID=<request_id>
curl -s -D - -o /tmp/out.log $B/api/requests/$RID/text
sha256sum /tmp/out.log

# 6) 有在途请求时撤回 -> 409；排空后撤回 -> 200 且 PID 不变
curl -s -w '\n%{http_code}\n' -X POST $B/api/hotfix/disable
```

### 诊断字段（`GET /api/diagnostics`）

```jsonc
{
  "main_pid": 2667,                 // 主进程 PID
  "worker_pids": [2668, 2670, 2672], // 各常驻解码子进程 PID
  "pids": [2667, 2668, 2670, 2672],
  "workers": [{
    "worker_id": 0, "pid": 2668, "alive": true,
    "state": "busy",              // idle | busy
    "active_request_id": "req-…",  // 所占请求号
    "active_request_status": "stuck",
    "stalled": true,
    "stall_duration_seconds": 4.82,   // 卡顿时长（实时增长）
    "hotfix_active": false,
    "child_staging_bytes": 655360,    // 子进程缺陷暂存
    "child_staging_peak_bytes": 1966080,
    "log_file": "/data/logs/worker-0.log"
  }],
  "stuck_requests": ["req-…", …],      // 卡住请求号（另有 stuck_request_ids 别名）
  "queued_requests": ["req-…"],        // 排队请求号（另有 queued_request_ids 别名）
  "stuck": [ { …请求快照, 含 worker_pid / stall_duration_seconds } ],
  "queued": [ { … } ],
  "requests": { "counts": { "total":…, "queued":…, "stuck":…,
                             "expanding":…, "dispatched":…,
                             "done":…, "error":… },
                "stuck_request_ids": […], "queued_request_ids": […],
                "details": [ … ] },
  "memory": { "current_bytes": …,
              "peak_bytes": …,                 // 当前口径峰值（见下）
              "lifetime_peak_bytes": …,        // 进程启动以来高水位
              "cap_bytes": 2097152, "capped": true,
              "hotfix_session_peak_bytes": 720896 },
  "memory_staging_current_bytes": …,   // 主暂存队列 + 子进程暂存实时值
  "memory_staging_peak_bytes": …,      // ★当前口径峰值：legacy=生命周期高水位（卡住时增长）；
                                       //   热修态=封顶的本会话共享暂存峰值（恒 ≤ cap）
  "memory_staging_peak_lifetime_bytes": …, // 不论模式的生命周期高水位
  "staging_cap_bytes": 2097152,        // 热修共享上限（legacy 时为 null）
  "staging_peak_bytes": …,             // 同 memory_staging_peak_bytes 的简写
  "hotfix": { "enabled": true, "since": …, "toggle_count": 2,
              "staging_cap_bytes": 2097152,
              "staging_current_bytes": 0,
              "staging_peak_bytes": 720896,   // 本热修会话封顶峰值，≤ cap
              "staging_lifetime_peak_bytes": 2539520,
              "capped": true },
  "queue_depth": 1,
  "uptime_seconds": 123.4
}
```

> 口径说明：诊断中的「内存暂存峰值」 headline 字段随模式切换——事故复现的
> legacy 阶段它反映无界缺陷暂存的增长；一旦启用热修，它切换为受
> `staging_cap_bytes` 约束的共享暂存会话峰值，因此压测中可直接断言
> `memory_staging_peak_bytes <= staging_cap_bytes`。`memory_staging_peak_lifetime_bytes`
> 始终保留启动以来的最大值供排查。诊断接口只加锁拍快照、不写任何请求状态；
> 轮询不会改变在途数据。

---

## 5. 配置（环境变量 / Compose）

| 变量 | 默认 | 含义 |
| --- | --- | --- |
| `HOST` | `0.0.0.0` | 监听地址 |
| `PORTS` | `8080,8000` | 监听端口列表（逗号分隔；也兼容 `PORT`） |
| `WORKER_COUNT` | `3` | 常驻解码子进程数量 |
| `DATA_DIR` | `./.data`（镜像内 `/data`） | 结果 spool、入包、worker 日志目录 |
| `SAMPLES_DIR` | `<repo>/samples`（镜像内 `/srv/samples`） | 内置样包目录 |
| `HOTFIX_STAGING_CAP_BYTES` | `33554432`（32 MiB） | 启用热修时未显式给 cap 的默认共享暂存上限（≥ 65536） |
| `LEGACY_STALL_THRESHOLD_BYTES` | `2000000` | 旧路径触发卡死的估计展开量阈值 |
| `STALL_TICK_SECONDS` | `0.2` | 旧缺陷挂起的协作 tick |
| `STALL_GROW_BYTES` | `65536` | 每 tick 计量增长的缺陷暂存字节 |
| `LOG_LEVEL` | `INFO` | 主进程日志级别 |

请求级展开上限不使用环境变量，而在每次提交的 JSON 体中以
`max_expanded_bytes`（别名 `expansion_limit_bytes` / `max_bytes`）给出，
合法域 `1..536870912`（512 MiB）；缺省即不限制。

热修上限也可在每次 `enable` 的请求体或 `/api/hotfix/config` 中按请求调整，
立即对所有并发请求生效。

---

## 6. 验收要点与自检覆盖

| 需求 | 实现位置 | 自检覆盖 |
| --- | --- | --- |
| 内置词典 / 短包 / 高膨胀样包 / 同格式自定义包 / 请求号取全文 | `app/codec.py`, `app/server.py`, `samples/` | selftest §2–4、§7 |
| **0x04 回引：1..65536 距离、非零长度、长度超距离的重叠复制** | `app/codec.py::iter_expanded`（滑动窗口 + 分块平铺） | selftest §4b（独立逐字节 LZ 参考、含 65536 边界与 >chunk 长度） |
| **UTF-8 明文打包 API；重复日志/高膨胀全文 ≤ 原文 5%，再展开行数/全文/SHA 一致** | `app/codec.py::pack_text/pack_stats`, `POST /api/pack` | selftest §4d；scenario §2b |
| **合法回引样包 + 畸形样包语料（原因 + 字节偏移）** | `samples/malformed/`, `tools/make_samples.py`, `GET /api/malformed` | selftest §4b/§4c；scenario §2b |
| **按请求设展开字节上限；坏魔数/头、截断、varint>64 位、词典/回引越界、END 后余字节、非 UTF-8、超上限均报原因与偏移且不留结果；畸形不卡死子进程** | `app/codec.py::decode_packet/validate_packet`, `app/worker.py`, `app/server.py` | selftest §4c/§4e；scenario §2b |
| **合法高膨胀回引包未热修仍卡住，可原地热修完成（PID 不变、有界内存）** | `app/worker.py` 协作切换 + 回引流式展开 | selftest §6b；scenario §6b |
| 诊断：主+各子 PID、卡住/排队请求号、所占子进程、卡顿时长、内存暂存峰值；只读 | `app/pool.py::diagnostics`, `app/state.py` | selftest §1、§5；scenario §0/§3 |
| 在线热修不重启主/子进程；卡住大包与排队短包在原进程组完成 | `app/worker.py` 控制线程 + 协作切换；`app/pool.py::set_hotfix` | selftest §6（前后 PID 比对、`hotfix-recovered`） |
| 行数/全文/SHA-256 准确，不漏字节、不重复前缀、不串包 | 单遍有序展开 + 主进程增量哈希 + 子进程交叉校验 + 磁盘原文 | selftest §3/§4/§6/§7（与 codec oracle 逐字节相等、标记互斥） |
| 并发混跑打包/合法/坏包时主子进程 PID 存活不变 | 同步校验在主进程拦截畸形；常驻 worker 不重启 | selftest §4c/§7 + 混跑压测（24 路、96 受理/24 拒绝、PID 不变） |
| **额外内存不随展开长度增长** | 64 KiB 回引窗口 + 单输出块的有界工作集 | selftest 压测：1→32 MiB 展开 worker RSS 零增长；`tracemalloc` 峰值平坦 |
| 热修态并发共用可配置内存暂存上限，大包短包零失败、峰值不超限、排空归零 | `app/staging.py` 共享预算 + 队列/spool 背压 | selftest §6b/§7（1 MiB cap、采样 + 服务端峰值断言、current 归零） |
| 有请求占用未排空时拒绝撤回；空闲撤回后 PID 不变、短包成功、大包可复现 | `service.disable_hotfix` 排空检查（409 `not_drained`） | selftest §7 拒绝、§8 撤回/复现；scenario §3b/§5/§6 |
| Docker Compose 启动 | `Dockerfile`, `docker-compose.yml`（健康检查、命名卷、双端口） | `docker compose config` 校验；等价环境双端口冒烟 |

最近一次在本机（Python 3.11.2，无 Docker daemon 的代理容器内）的验证结果：

* `python3 tests/selftest.py`（自起等价 Compose 环境的临时服务）：
  **168 passed, 0 failed**；
* `BASE=http://127.0.0.1:18099 bash tests/scenario.sh`：**59 passed, 0 failed**；
* 16 MiB 词典样包与 16 MiB 回引样包恢复后全文均与 `codec` oracle 逐字节相同；
  回引重叠复制经 500 组随机用例对照独立逐字节 LZ 参考全部一致；
* 16 MiB 重复遥测明文打包后仅数百字节（比率 ≪ 0.1%，远低于 5% 上限），
  再展开 SHA-256 与原文一致；
* 1→32 MiB 回引展开过程 worker `/proc` RSS 零增长，`tracemalloc` 峰值
  平坦（约 0.5 MiB，与展开长度无关）；热修 cap=1 MiB 并发压测服务端暂存
  峰值不超限、排空归零、零失败、无串包；
* 多次热修启用/撤回周期中主进程与 3 个子进程 PID 始终不变，`/proc` 中
  worker 的 PPID 始终为主进程。

> 环境备注：在本 Agent 的前台命令沙箱内，由测试脚本临时派生的 HTTP 服务
> 在 32 路瞬时并发下曾出现个别 loopback `Connection reset`（用一个与本服务
> 无关的裸 `ThreadingHTTPServer` 可同样复现；由后台任务托管的服务与 Docker
> 容器网络中不复现）。因此推荐用 `docker compose up` 后以
> `selftest.py --base-url` 验收；selftest 对连接级错误也做了容错与显式报告。

---

## 7. 目录结构

```
app/
  __init__.py / __main__.py
  codec.py      TKP1 编解码、0x04 回引、有界单遍展开、UTF-8 打包、统计与严格校验
  framing.py   长度前缀帧（stdin JSON 信封 / stdout 二进制事件）
  staging.py   可配置共享内存暂存预算（背压 + 峰值）
  state.py      请求记录、SpoolSink（落盘 + 主侧哈希）、ServiceState
  worker.py     常驻解码子进程：旧缺陷协作挂起 + 热修正确路径（含展开上限）
  pool.py       Worker/WorkerPool：派生、调度、路由、热修广播、监护、诊断
  server.py     HTTP 路由、控制台页面、打包 API、Service 装配、进程入口
samples/
  ecb-v1-short.tkp1(.json)        常规短包
  ecb-v1-burst.tkp1(.json)        词典高膨胀样包（≈16 MiB）
  ecb-v1-backref-short.tkp1(.json) 合法回引样包（含重叠复制）
  ecb-v1-backref-burst.tkp1(.json) 回引高膨胀样包（59 B → ≈16 MiB）
  malformed/                      19 个畸形样包 + 1 控制包 + manifest.json（原因/偏移）
tools/make_samples.py  重新生成全部样包与畸形语料
tests/selftest.py     168 项端到端验收（可自起服务或 --base-url）
tests/scenario.sh     curl 全流程 59 项断言
Dockerfile / docker-compose.yml / .dockerignore / run.sh / verify.sh
```
