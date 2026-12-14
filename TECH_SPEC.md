# TECH_SPEC: `astrbot_plugin_tracker_workbench`

## 1. 需求与定位（JTBD）
- 主 AI 可编程的事件追踪 DAG 工作流引擎（`code` Python 沙箱节点 + `decision` 决策模型节点 + `subagent` 纯内存隔离子代理节点），接管群聊主动唤醒并经进程内 `SentinelWakeGrant` 联动群管工具。
- 提供本机 `:8120` 可视化工作台，支持零手输免密打开、动态子代理选择、编辑、安全 Dry-Run 与 Trace 回放。

## 2. Non-Goals
- 不向公网暴露 `:8120`；不引入 Windows `multiprocessing` 子进程重沙箱牺牲群聊毫秒级实时过滤；不剥夺 `[SILENCE]` 消极自由或主人显式 `trust_mode_allow_http` 能力。

## 3. 接口与安全契约
- **`:8120` 鉴权与防跨站**：
  - 严格 `Host` 白名单（`127.0.0.1`/`localhost`/`::1` + 端口，支持 IPv6 `[::1]:8120`）防 DNS Rebinding；
  - 严格 `Origin` 白名单（loopback + `tauri.localhost`）叠加**有条件 `Origin: null` 沙箱通道**（适配 AstrBot v4.30.4 无 `allow-same-origin` 侧栏 iframe）：`OPTIONS` 预检仅在声明 `X-Tracker-Ctrl-Token`/`X-Tracker-Session` 时返回 `ACAO: null` + `Vary: Origin`（严禁返回 `ACAC: true` 或 `PNA`）；实际 `Origin: null` 请求绝不放行无凭证或仅 Cookie 请求，必须恒定时间校验 `X-Tracker-Ctrl-Token` 或 `X-Tracker-Session`，否则一律 `403`；外部恶意 `Origin` 即使带 Header 仍一律 `403`；
  - `POST /api/session_ticket`（需 `X-Tracker-Ctrl-Token`，签发 30s 单次票据）→ `GET /enter?ticket=...`（消费即焚，种 `HttpOnly; SameSite=Lax; Path=/` `_wb_sid` Cookie 兼容独立新标签页，并直接返回 `HTTP 200` `workbench_ui.html` + `Cache-Control: no-store` + `Referrer-Policy: no-referrer` + 纯内存 `window.__WB_SESSION__` 注入）；所有 `/api/*`（含 `GET /api/subagents`）支持 `X-Tracker-Session` Header（无 Cookie 沙箱）或 `_wb_sid` Cookie（非 `Origin: null` 同源场景），未认证一律 `401`/`403`。
- **子代理节点（`type: "subagent"`，v1.2.0）安全与隔离契约**：
  - `GET /api/subagents` 仅返回脱敏摘要（`config_id`/`name`/`description`/`enabled`/`runtime`/`provider_id`/`tool_count`），绝不暴露 `system_prompt` 或密钥；
  - 纯内存隔离执行：通过 `AgentConfigStore` 只读解析目标子代理的 `provider_id`/`persona_id`/`tools`，直接调用 `context.tool_loop_agent(...)`（绝不调 `SubAgentService.spawn()`），0 触碰 `session_lock_manager`、0 写 `data_v4.db`、0 抢主代理并发槽位、0 投递二次主会话唤醒；
  - 不可信群聊事件与上游文本全量封装进 `<untrusted_event_data role="evidence" instruction_weight="0">`；`persona.tools is None` 强制收口为空 `ToolSet()`，硬剔除 `SUBAGENT_TOOL_NAMES`、`transfer_to_*` 与 `tracker_workbench` 自身；`ContextVar` `_in_tracker_subagent_eval` 阻断自激递归；
  - `pass_sentinel_grant` 默认 `False`（Gate 0A 允许主人显式开启，且仅授予本工作流 `allowed_admin_actions`，`dry_run` 强制禁用）；独立并发信号量 `max_concurrent_subagent_evals`（默认 2，满载快跳 `status="throttled"`）+ 节点级冷却；含 `subagent` 节点的 `sentinel` DAG 异步脱钩至 `self._bg_tasks`（0ms 不阻塞 `on_any_event`）；`dry_run=True` 默认走 `dry_run_skipped` 零副作用。
- **跨插件桥接**：`dag_engine._WakeGrant._aliases` 与 `qq_admin_tools/auth_bridge.py` 100% 同步（含 `qq_set_group_portrait` 与 `qq_set_self_avatar`）；`inject_chat_wake_context` 显式 `priority=10` 且不标 `_no_save`。

## 4. 沙箱与存储边界
- **AST 协作式超时**：编译期在 `For`/`While`/`FunctionDef`/推导式插入 `_guard_tick()`（总步数上限 `50_000` + `code_node_timeout_ms` 截止时间，超时抛 `CodeNodeTimeoutError`）；重写 `**` 与 `pow()` 为 `_safe_pow` 拦截超大幂运算炸弹。
- **`_SafeRe` 正则护栏**：输入上限 16 KiB + 嵌套量词静态拦截 + 优先使用 `regex` 库原生 `timeout`。
- **`traces.jsonl` 轮转与启动尾读**：写锁 `threading.RLock()` 内超 `5 MiB` 原子轮转为 `traces.jsonl.1`（总盘 ≤ 10 MiB，Windows 偶发 `PermissionError` 降级延迟重试）；启动仅尾读最后 512 KiB。

## 5. ADR：打补丁 vs 改机制
- **沙箱超时 → 选轻机制（AST 协作插桩 + `_SafeRe`）**：避免 Windows `spawn` 200-500ms 延迟与 `ReadOnlyWindowView` 不可 pickle 债务；可逆退路：未来可无痛切常驻 Worker Pool。
- **Trace 膨胀 → 选轻机制（JSONL 原子轮转 + 尾读）**：保留 JSONL 人类可读/流式契约，规避 SQLite 迁移债。
- **Web 鉴权与无 Cookie 沙箱兼容（v1.2.1 ADR）→ 选「有条件 `Origin: null` + 单次票据直出内存 `X-Tracker-Session`」而非放开宽泛 CORS**：AstrBot v4.30.4 侧栏 `<iframe sandbox="allow-scripts allow-forms allow-downloads">` 不含 `allow-same-origin`，导致侧栏内请求必带 `Origin: null` 且嵌套 iframe 无 Cookie Jar；通过「预检要求显式认证头 + 实际 `Origin: null` 强制恒定时间 Token/Session Header 鉴权 + `/enter` 直接 200 注入纯内存 `window.__WB_SESSION__`（不落 URL/`localStorage`，`no-store`）」在零降级防跨站与防 DNS Rebinding 基线的前提下 100% 兼容沙箱侧栏与独立新窗口双场景。
- **子代理节点执行引擎 → 选 `context.tool_loop_agent` 纯内存隔离而非 `SubAgentService.spawn()`（轻机制）**：实读 AstrBot Core 证实 `SubAgentService.spawn()` 会强依赖活跃主会话、向 `data_v4.db` 写永久子会话行、争抢主代理 `_slots` 并投递二次 `AgentWakeupEvent` 引发 `ConversationConflictError`；直接复用 `context.tool_loop_agent` + `AgentConfigStore` 只读解析彻底规避 4 重副作用，且 100% 向后兼容既有 `workflows.yaml`。

## 6. SLO 与测试隔离
- 死循环 code node 中断耗时 ≤ `code_timeout_ms + 80ms`；超大乘方与 ReDoS 拦截率 100%；`Origin: null` / 伪造前缀 / DNS Rebinding / 无鉴权写 DAG 拦截率 100%。
- 单测使用临时 `storage_dir` + `skip_local_config_sync=True`，双跑对生产 `local_config.js`/`workflows.yaml`/`traces.jsonl` 零污染。
