# TECH_SPEC: `astrbot_plugin_tracker_workbench`

## 1. 需求与定位（JTBD）
- 主 AI 可编程的事件追踪 DAG 工作流引擎（Python 代码节点 + Gemini 决策模型节点），接管群聊主动唤醒并经进程内 `SentinelWakeGrant` 联动 `qq_admin_tools`。
- 提供本机 `:8120` 可视化工作台，支持零手输免密打开、编辑、Dry-Run 与 Trace 回放。

## 2. Non-Goals
- 不向公网暴露 `:8120`；不引入 Windows `multiprocessing` 子进程重沙箱牺牲群聊毫秒级实时过滤；不剥夺 `[SILENCE]` 消极自由或主人显式 `trust_mode_allow_http` 能力。

## 3. 接口与安全契约
- **`:8120` 鉴权与防跨站**：
  - 严格 `Host` 白名单（`127.0.0.1`/`localhost`/`::1` + 端口，支持 IPv6 `[::1]:8120`）防 DNS Rebinding；
  - 严格 `Origin` 白名单（仅 loopback + `tauri.localhost`，禁用 `Origin: null`、禁用前缀 `startswith` 匹配、全局移除 `Access-Control-Allow-Private-Network: true`）；
  - `POST /api/session_ticket`（需 `X-Tracker-Ctrl-Token`，签发 30s 单次票据）→ `GET /enter?ticket=...`（消费即焚，种 `HttpOnly; SameSite=Lax; Path=/` `_wb_sid` Cookie 并 302 至 `/`）；所有 `/api/*` 未持有效 Cookie 或 Token 一律 `401`。
- **跨插件桥接**：`dag_engine._WakeGrant._aliases` 与 `qq_admin_tools/auth_bridge.py` 100% 同步（含 `qq_set_group_portrait` 与 `qq_set_self_avatar`）；`inject_chat_wake_context` 显式 `priority=10` 且不标 `_no_save`。

## 4. 沙箱与存储边界
- **AST 协作式超时**：编译期在 `For`/`While`/`FunctionDef`/推导式插入 `_guard_tick()`（总步数上限 `50_000` + `code_node_timeout_ms` 截止时间，超时抛 `CodeNodeTimeoutError`）；重写 `**` 与 `pow()` 为 `_safe_pow` 拦截超大幂运算炸弹。
- **`_SafeRe` 正则护栏**：输入上限 16 KiB + 嵌套量词静态拦截 + 优先使用 `regex` 库原生 `timeout`。
- **`traces.jsonl` 轮转与启动尾读**：写锁 `threading.RLock()` 内超 `5 MiB` 原子轮转为 `traces.jsonl.1`（总盘 ≤ 10 MiB，Windows 偶发 `PermissionError` 降级延迟重试）；启动仅尾读最后 512 KiB。

## 5. ADR：打补丁 vs 改机制
- **沙箱超时 → 选轻机制（AST 协作插桩 + `_SafeRe`）**：避免 Windows `spawn` 200-500ms 延迟与 `ReadOnlyWindowView` 不可 pickle 债务；可逆退路：未来可无痛切常驻 Worker Pool。
- **Trace 膨胀 → 选轻机制（JSONL 原子轮转 + 尾读）**：保留 JSONL 人类可读/流式契约，规避 SQLite 迁移债。
- **Web 鉴权 → 选单次票据→HttpOnly Cookie**：复刻 Wave 0 已验证模式，侧栏与新窗口双场景零手输免密。

## 6. SLO 与测试隔离
- 死循环 code node 中断耗时 ≤ `code_timeout_ms + 80ms`；超大乘方与 ReDoS 拦截率 100%；`Origin: null` / 伪造前缀 / DNS Rebinding / 无鉴权写 DAG 拦截率 100%。
- 单测使用临时 `storage_dir` + `skip_local_config_sync=True`，双跑对生产 `local_config.js`/`workflows.yaml`/`traces.jsonl` 零污染。
