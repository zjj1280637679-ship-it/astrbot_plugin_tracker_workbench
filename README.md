<div align="center">

<img src="https://raw.githubusercontent.com/zjj1280637679-ship-it/astrbot_plugin_tracker_workbench/main/logo.png" width="116" height="116" alt="读空气工作台 Logo" />

# 🧭 读空气工作台 (`astrbot_plugin_tracker_workbench`)

**让机器人真正学会「读空气」：二维感知×理解异常值唤醒坐标系 + 可编程 DAG 事件追踪引擎 + 侧栏可视化工作台**

[![Version](https://img.shields.io/badge/version-v1.2.0-3b82f6?style=flat-square)](https://github.com/zjj1280637679-ship-it/astrbot_plugin_tracker_workbench)
[![AstrBot](https://img.shields.io/badge/AstrBot-%3E%3D4.29.4-10b981?style=flat-square)](https://github.com/AstrBotDevs/AstrBot)
[![LLM Tools](https://img.shields.io/badge/LLM%20Tools-1%20单槽位统一编排-8b5cf6?style=flat-square)](#主-ai-单工具极简槽位)
[![Security](https://img.shields.io/badge/Workbench-127.0.0.1%20%2B%20Token-f59e0b?style=flat-square)](#安全设计与架构边界)
[![License](https://img.shields.io/badge/License-MIT-64748b?style=flat-square)](LICENSE)

</div>

---

## 为什么要做「读空气工作台」？

把 AI 机器人放进活跃大群，最头疼的永远是**什么时候该插嘴、什么时候该安静**：
1. **关键词/随机概率太死板**：要不一直装死，要不群友随口提一句就疯狂刷屏；
2. **每条群消息都调主模型太烧钱**：一小时几百条闲聊，Token 账单直接起飞，还拖慢响应；
3. **写死在代码里的规则难观测**：到底哪条消息触发了、为什么没触发、决策模型打了多少分，全靠翻日志盲猜。

**读空气工作台 v1.2.0** 用「**二维感知 × 理解异常值坐标系**」搭配「**任意层级 DAG 三节点引擎（Code + Decision + Subagent）**」解决这一矛盾：先用微秒级 0 成本代码追踪器做感知初筛，过线后再按需调用轻量决策模型合批理解或派发**纯内存隔离的子代理节点**先行取证/静默运维；机器人发言后自动进入**活性态**（低阈值丝滑接续多轮），随时间平滑衰减回**惰性态**（高阈值安静潜伏）；所有曲线、散点、节点与 Trace 都能在 AstrBot 侧栏实时看见、安全试跑。

---

## 核心架构与二维唤醒流水线

```mermaid
flowchart LR
    MSG["群聊实时消息流"] --> X["X 轴 · 感知异常值 (0 成本)<br/>词表 · 疑问 · 多媒体 · 净文本密度 · 群脉冲"]
    X -->|未过初筛阈值| DROP["静默潜伏 (0 Token)"]
    X -->|过线 + 冷却放行| DAG["DAG 调度引擎<br/>拓扑排序 · 短路剪枝 · 同层合批"]
    DAG --> CODE["Code 追踪器<br/>安全 Python 沙箱 (微秒级)"]
    DAG --> DEC["Decision 追踪器<br/>context.decision (noul/choice/score)"]
    DAG --> SUB["Subagent 子代理节点 (v1.2.0)<br/>纯内存隔离 tool_loop_agent"]
    CODE --> Y["Y 轴 · 理解异常值 × 活性/惰性动态曲线"]
    DEC --> Y
    SUB --> Y
    Y -->|触发唤醒| WAKE["携带防注入证据包唤醒主 AI<br/>+ 自动挂起 Followup Watch 追听"]
    DAG -.->|全链路遥测| UI["AstrBot 侧栏 / 127.0.0.1:8120<br/>二维散点图 · DAG 编排 · Dry-Run · Trace"]
```

### 传统随机唤醒 vs 读空气工作台 v1.2.0

| 维度 | 传统关键词 / 随机概率 | 🧭 读空气工作台 v1.2.0 |
|---|---|---|
| **Token 消耗** | 全量进主模型或随机瞎调 | **X 轴 0 成本初筛 + 同层决策自动合批 + 热群冷却** |
| **多轮接续体验** | 回复完下一句就断片 | **活性 / 惰性指数衰减曲线 + Followup Watch 自动追听** |
| **编排自由度** | 硬编码 if-else | **任意深度 DAG**（`depends_on` + `ALL`/`ANY`/`NOT` + 短路剪枝） |
| **可观测性与调试** | 盲猜黑盒 | **原生侧栏可视化看板**：实时二维散点图、在线 Dry-Run 点亮节点、完整 Trace 审计 |
| **主模型槽位占用** | 一堆增删改查工具占满上下文 | **仅占 1 个统一工具 `tracker_workbench`** |

---

## 核心能力速览

### 1. 三节点追踪器自由编排（Code / Decision / Subagent DAG）
- **代码追踪器（`code`）**：受控 Python 沙箱（仅开放 `re` / `math` / `json` / `time` / `datetime` + `event` / `window` / `upstream`，禁止文件系统与网络访问），微秒级处理正则、频次、成员特征与多路汇聚；
- **决策模型追踪器（`decision`）**：原生对接 AstrBot `context.decision`（推荐搭配 [astrbot_plugin_gemini_decision](https://github.com/zjj1280637679-ship-it/astrbot_plugin_gemini_decision) 实现 0 输出 Token 毫秒级并发评估），支持 `noul` / `choice` / `score` 与多模态图片输入；
- **子代理节点（`subagent`，v1.2.0 新增）**：动态读取 AstrBot 已配置子代理，通过纯内存隔离 `context.tool_loop_agent` 执行前置查证或静默后台运维（0 写数据库、0 争抢主会话锁、默认防注入证据信封与独立并发/冷却护栏）。

### 2. 主 AI 单工具极简槽位
- 仅暴露单个结构化工具 `tracker_workbench`，统一支持：`list` / `get` / `upsert` / `toggle` / `delete` / `dry_run` / `traces` / `telemetry` 等全部工作流与异常值遥测管理；
- 触发唤醒时自动封装**防 Prompt 注入证据包**，避免群聊恶意文本伪造系统指令。

### 3. 原生侧栏内嵌 + 独立可视化工作台
- 安装启用后自动注册 AstrBot 侧栏页面 **`读空气工作台`**，兼容桌面端与浏览器 iframe 沙箱；
- 默认监听 `http://127.0.0.1:8120`（严格环回绑定 + 随机鉴权 Token）。

---

## 安全设计与架构边界

- **严格本机环回与鉴权**：工作台 HTTP/SSE 服务仅绑定 `127.0.0.1`，所有写接口与敏感查询强制校验随机生成的一次性控制 Token（恒定时间比对），禁用 `Origin: null` 与宽松 CORS；
- **代码追踪器沙箱隔离**：内置 AST 与运行时白名单校验，阻断 `__import__`、属性逃逸、文件与子进程调用；
- **运行时数据不入库**：`workflows.yaml`、`traces.jsonl*`、`views/dashboard/local_config.js` 等本机状态均已纳入 `.gitignore`。
- 完整架构契约与验收指标见 [TECH_SPEC.md](TECH_SPEC.md)。

---

## 快速安装与测试

1. 在 AstrBot 插件管理页输入仓库地址安装：
   ```text
   https://github.com/zjj1280637679-ship-it/astrbot_plugin_tracker_workbench
   ```
2. 推荐搭配安装 [astrbot_plugin_gemini_decision](https://github.com/zjj1280637679-ship-it/astrbot_plugin_gemini_decision)，在插件配置中指定 `default_decision_provider_id`。
3. 启用后在 AstrBot 侧栏点击 **读空气工作台** 或访问 `http://127.0.0.1:8120` 即可使用。

运行单元测试：

```bash
python -B test_tracker_workbench.py
```

## 开源许可

[MIT License](LICENSE)
