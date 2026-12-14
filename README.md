# astrbot_plugin_tracker_workbench

<p align="center">
  <img src="./logo.png" width="160" alt="astrbot_plugin_tracker_workbench logo" />
</p>

**统一事件追踪 DAG 工作流引擎、二维「感知 × 理解」奇异值唤醒坐标系与可视化 Web 工作台**（适用于 AstrBot `>=4.29.4`）。

---

## 核心特性

### 1. 二维「感知 × 理解」奇异值唤醒坐标系
解决活跃大群中传统关键词/随机概率唤醒“要么太死板、要么狂刷屏烧 Token”的痛点：
- **X 轴 · 感知奇异值（确定性 0 成本）**：基于词表命中、疑问求助、多媒体/链接、第二人称指代、净文本密度（自动剥离原始 `[CQ:...]` 码）与群聊脉冲实时计算；
- **Y 轴 · 理解奇异值（轻量决策模型）**：过 X 轴初筛后，按需调用 AstrBot 原生决策模型供应商（推荐搭配 [astrbot_plugin_gemini_decision](https://github.com/zjj1280637679-ship-it/astrbot_plugin_gemini_decision)）结合多轮群聊窗口打分；
- **活性 / 惰性动态曲线 + 节流冷却**：机器人刚发言后自动进入**活性态**（低阈值平滑接续多轮对话），随时间指数衰减回**惰性态**（高阈值安静潜伏），配合热群冷却机制彻底杜绝高并发空烧。

### 2. 双追踪器自由编排（任意层级 DAG）
- **代码追踪器 (`code`)**：安全 Python 沙箱（内置 `re`/`math`/`json`/`time`/`datetime` + `event`/`window`/`upstream`），微秒级处理正则、频次、成员特征与多路汇聚；
- **决策模型追踪器 (`decision`)**：调用 AstrBot `context.decision`，支持 `noul` / `choice` / `score` 题型、上下文窗口、上游结果注入与多模态图片输入；
- **DAG 调度引擎**：支持 `depends_on` + `ALL` / `ANY` / `NOT` 任意深度依赖树，具备拓扑排序、环路检测、**短路剪枝**、**同层决策自动合批**、全链路 Trace 轨迹与在线 Dry-Run 试跑。

### 3. 主 AI 可编程控制（单工具极简槽位）
- 通过单个结构化工具 `tracker_workbench` 统一管理工作流（列表、详情、创建/更新、启停、删除、试跑、查看 Trace 与奇异值坐标系遥测），最大化节省主模型上下文与工具槽位；
- 支持**回复后自动追听（Followup Watch）**与过线自动携带防注入证据包唤醒主 AI。

### 4. AstrBot 原生侧栏内嵌 + 独立可视化 Web 工作台
- **原生侧栏嵌入 (`plugin_page`)**：安装启用后直接在 AstrBot WebUI 侧栏打开可视化看板，兼容桌面端沙箱环境；
- **独立本地工作台**：默认运行于 `http://127.0.0.1:8120`（严格环回防护），支持实时观测奇异值二维散点图、在线拖拽/编辑 DAG 节点、Dry-Run 实时点亮节点与 Trace 审计流。

---

## 快速安装

1. 在 AstrBot 插件管理页输入本仓库地址安装，或克隆至 `data/plugins/astrbot_plugin_tracker_workbench`：
   ```bash
   git clone https://github.com/zjj1280637679-ship-it/astrbot_plugin_tracker_workbench.git
   ```
2. 推荐同时安装决策模型供应商插件 [astrbot_plugin_gemini_decision](https://github.com/zjj1280637679-ship-it/astrbot_plugin_gemini_decision)，并在本插件配置中指定 `default_decision_provider_id`。
3. 启用插件后，在 AstrBot WebUI 侧栏或浏览器访问 `http://127.0.0.1:8120` 即可打开可视化工作台。

---

## 运行单元测试

```bash
python test_tracker_workbench.py
```

## License

[MIT](./LICENSE)
