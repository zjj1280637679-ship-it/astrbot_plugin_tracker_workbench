from __future__ import annotations

import ast
import asyncio
import json
import sys
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import aiohttp

PLUGIN_DIR = Path(__file__).resolve().parent
PLUGINS_PARENT = PLUGIN_DIR.parent
_candidate_paths = [str(PLUGINS_PARENT)]
if len(PLUGIN_DIR.parents) > 2:
    _candidate_paths.insert(0, str(PLUGIN_DIR.parents[2]))
for p in _candidate_paths:
    if p not in sys.path:
        sys.path.insert(0, p)

from astrbot_plugin_tracker_workbench.dag_engine import (  # noqa: E402
    TrackerWorkflowEngine,
    WorkflowSpec,
    validate_and_toposort,
    validate_code_tracker_source,
)
from astrbot_plugin_tracker_workbench.web_workbench import TrackerWebWorkbench  # noqa: E402


@dataclass
class _FakeBoolAns:
    probability: float
    confidence: float


@dataclass
class _FakeChoiceAns:
    choice: str
    probability: float
    confidence: float
    probabilities: dict[str, float]


@dataclass
class _FakeScoreAns:
    score: float
    confidence: float


class FakeDecisionService:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    async def ask(
        self,
        questions: dict[str, Any],
        state: Any = None,
        provider_id: str | None = None,
    ) -> dict[str, Any]:
        self.calls.append({"qids": sorted(questions.keys()), "provider_id": provider_id, "state": state})
        text = json.dumps(state, ensure_ascii=False)
        out: dict[str, Any] = {}
        for qid, q in questions.items():
            cls = type(q).__name__
            if "Boolean" in cls:
                p = 0.94 if ("兼职" in text or "广告" in text or "骂" in text) else 0.08
                out[qid] = _FakeBoolAns(probability=p, confidence=max(p, 1 - p))
            elif "Choice" in cls:
                choice = "reject" if "广告" in text else "approve"
                out[qid] = _FakeChoiceAns(choice=choice, probability=0.91, confidence=0.91, probabilities={choice: 0.91})
            else:
                sc = 2.8 if "教程" in text else 0.7
                out[qid] = _FakeScoreAns(score=sc, confidence=0.88)
        return out


class TestTrackerWorkbench(unittest.TestCase):
    def test_01_cycle_detection_and_sandbox_security(self):
        # Cycle must be rejected
        cyclic = WorkflowSpec.from_dict(
            {
                "id": "wf_cyc",
                "name": "Cyclic",
                "nodes": [
                    {"id": "a", "name": "A", "type": "code", "depends_on": ["b"], "config": {"code": "result=True"}},
                    {"id": "b", "name": "B", "type": "code", "depends_on": ["a"], "config": {"code": "result=True"}},
                ],
            }
        )
        with self.assertRaises(ValueError):
            validate_and_toposort(cyclic)

        # Dangerous code must be rejected by AST sandbox
        for bad in (
            "import os\nresult=True",
            "result = open('/etc/passwd').read()",
            "result = ().__class__.__bases__",
            "result = eval('1+1')",
        ):
            with self.assertRaises(ValueError, msg=f"Should block: {bad}"):
                validate_code_tracker_source(bad)
        print("  [PASS] 1. DAG 循环依赖拦截 + Python 沙箱 AST 安全拦截通过")

    def test_02_short_circuit_pruning_and_zero_ai_calls(self):
        with tempfile.TemporaryDirectory() as tmp:
            dec = FakeDecisionService()
            eng = TrackerWorkflowEngine(Path(tmp), decision_service=dec)
            wf = eng.get_workflow("wf_ad_and_flood_guard")
            self.assertIsNotNone(wf)

            # Plain casual chat ("哈哈哈哈") must be pruned by L0 code node -> 0 decision API calls!
            pkt = {
                "event_type": "message.group",
                "group_id": "1001",
                "user_id": "2001",
                "sender_name": "Alice",
                "message_id": "m1",
                "text": "哈哈哈哈今天天气不错",
                "urls": [],
                "images": [],
                "timestamp": 1000.0,
            }
            trace = asyncio.run(eng.execute_workflow(wf, pkt, dry_run=True))
            self.assertFalse(trace.triggered)
            self.assertEqual(trace.decision_api_calls, 0)
            self.assertEqual(trace.node_results["dec_ad_judge"]["status"], "pruned")
            self.assertEqual(len(dec.calls), 0)

            # Spam ad passes L0 -> triggers L1 decision -> passes merge_risk -> triggers wake!
            pkt_ad = dict(pkt, text="兼职日结加V: xyz999 领红包", message_id="m2")
            trace2 = asyncio.run(eng.execute_workflow(wf, pkt_ad, dry_run=True))
            self.assertTrue(trace2.triggered)
            self.assertEqual(trace2.decision_api_calls, 1)
            self.assertEqual(trace2.node_results["dec_ad_judge"]["status"], "passed")
            self.assertEqual(trace2.node_results["merge_risk"]["status"], "passed")
        print("  [PASS] 2. L0 短路剪枝 (0次AI调用) + 三层 DAG 过线触发通过")

    def test_03_same_wave_decision_auto_coalescing_and_multi_level_tree(self):
        """Two parallel decision nodes in the same wave with identical state coalesce into 1 API call!"""
        with tempfile.TemporaryDirectory() as tmp:
            dec = FakeDecisionService()
            eng = TrackerWorkflowEngine(Path(tmp), decision_service=dec)
            wf = eng.upsert_workflow(
                {
                    "id": "wf_parallel_coalesce",
                    "name": "并行双决策合批 + 后置代码汇聚",
                    "enabled": True,
                    "event_types": ["message.group"],
                    "nodes": [
                        {"id": "c0", "name": "入口", "type": "code", "depends_on": [], "config": {"code": "result=True"}},
                        {
                            "id": "d1",
                            "name": "判广告",
                            "type": "decision",
                            "depends_on": ["c0"],
                            "config": {"question_type": "noul", "threshold": 0.8, "instructions": "是否广告？", "include_context_n": 0, "include_upstream": False},
                        },
                        {
                            "id": "d2",
                            "name": "判骂人",
                            "type": "decision",
                            "depends_on": ["c0"],
                            "config": {"question_type": "noul", "threshold": 0.8, "instructions": "是否骂人？", "include_context_n": 0, "include_upstream": False},
                        },
                        {
                            "id": "c_final",
                            "name": "后置加权汇聚",
                            "type": "code",
                            "depends_on": ["d1", "d2"],
                            "combine": "ALL",
                            "config": {"code": "s = upstream['d1']['score'] + upstream['d2']['score']; result = {'passed': s >= 1.5, 'score': s}"},
                        },
                    ],
                }
            )
            pkt = {"event_type": "message.group", "group_id": "1", "user_id": "2", "text": "兼职广告还骂人", "urls": [], "images": []}
            trace = asyncio.run(eng.execute_workflow(wf, pkt, dry_run=True))
            self.assertTrue(trace.triggered)
            self.assertEqual(trace.decision_api_calls, 1)  # Coalesced 2 parallel decision nodes into 1!
            self.assertEqual(len(dec.calls), 1)
            self.assertEqual(dec.calls[0]["qids"], ["d1", "d2"])
            self.assertTrue(trace.node_results["d1"]["coalesced_batch"])
            self.assertGreaterEqual(trace.node_results["c_final"]["score"], 1.8)
        print("  [PASS] 3. 同层并行决策自动合批 (2节点=1次API) + 多层依赖树汇聚通过")

    def test_04_web_workbench_http_api_e2e(self):
        async def run():
            with tempfile.TemporaryDirectory() as tmp:
                dec = FakeDecisionService()
                eng = TrackerWorkflowEngine(Path(tmp), decision_service=dec)
                wb = TrackerWebWorkbench(eng, host="127.0.0.1", port=18129, skip_local_config_sync=True)
                await wb.start()
                try:
                    auth_hdrs = {"X-Tracker-Ctrl-Token": wb._ctrl_token}
                    async with aiohttp.ClientSession(headers=auth_hdrs) as sess:
                        async with sess.get("http://127.0.0.1:18129/") as r:
                            self.assertEqual(r.status, 200)
                            html = await r.text()
                            self.assertIn("读空气工作台", html)
                        async with sess.get("http://127.0.0.1:18129/api/workflows") as r:
                            d = await r.json()
                            self.assertTrue(d["ok"])
                            self.assertGreaterEqual(len(d["workflows"]), 3)
                        async with sess.post(
                            "http://127.0.0.1:18129/api/workflows/wf_ad_and_flood_guard/dry_run",
                            json={"event": {"event_type": "message.group", "text": "兼职刷单加V: 12345"}},
                        ) as r:
                            d = await r.json()
                            self.assertTrue(d["ok"])
                            self.assertTrue(d["trace"]["triggered"])
                finally:
                    await wb.stop()

        asyncio.run(run())
        print("  [PASS] 4. 本地 Web 可视化工作台 HTML + REST API + Dry-Run 端到端通过")

    def test_05_marketplace_ast_logger_compliance(self):
        for py_file in PLUGIN_DIR.glob("*.py"):
            if py_file.name.startswith("test_"):
                continue
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom):
                    for a in node.names:
                        if a.name == "logger":
                            self.assertEqual(node.module, "astrbot.api")
                    self.assertNotIn(node.module or "", {"logging", "loguru"})
                elif isinstance(node, ast.Import):
                    for a in node.names:
                        self.assertNotIn(a.name, {"logging", "loguru"})
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotEqual(node.func.id, "print")
        print("  [PASS] 5. AstrBot 插件市场 AST 日志规范审计通过")

    def test_06_strict_per_session_isolation_end_to_end(self):
        """Verify strict session isolation across window state, workflow execution,
        cooldowns, batch counters, traces, cloning, and AI tool calls."""
        from types import SimpleNamespace
        from astrbot_plugin_tracker_workbench.main import TrackerWorkbenchPlugin

        class FakeEvent:
            def __init__(self, umo: str, gid: str = "", uid: str = "888888"):
                self.unified_msg_origin = umo
                self._gid = gid
                self._uid = uid

            def is_admin(self) -> bool:
                return True

            def get_group_id(self) -> str:
                return self._gid

            def get_sender_id(self) -> str:
                return self._uid

        class FakeCtx:
            decision = FakeDecisionService()

            def get_config(self) -> dict[str, Any]:
                return {"admins_id": ["888888"]}

        with tempfile.TemporaryDirectory() as tmp:
            dec = FakeDecisionService()
            eng = TrackerWorkflowEngine(Path(tmp), decision_service=dec)

            # 1. Create two session-bound workflows (Group A & Private B)
            wf_a = eng.upsert_workflow(
                {
                    "id": "wf_sess_a",
                    "name": "群A专属哨兵",
                    "session_id": "aiocqhttp:GroupMessage:10001",
                    "enabled": True,
                    "event_types": ["message.*"],
                    "cooldown_seconds": 60,
                    "batch_every_n": 2,
                    "nodes": [
                        {
                            "id": "c_check",
                            "name": "检查本会话窗口",
                            "type": "code",
                            "depends_on": [],
                            "config": {
                                "code": (
                                    "hist = window.history(10)\n"
                                    "texts = [m['text'] for m in hist]\n"
                                    "leaked = any('SECRET_B' in t for t in texts)\n"
                                    "result = {'passed': not leaked and len(texts) >= 1, 'reason': f'hist={len(texts)},leaked={leaked}'}"
                                )
                            },
                        }
                    ],
                }
            )
            wf_b = eng.upsert_workflow(
                {
                    "id": "wf_sess_b",
                    "name": "私聊B专属哨兵",
                    "session_id": "aiocqhttp:FriendMessage:90002",
                    "enabled": True,
                    "event_types": ["message.*"],
                    "cooldown_seconds": 60,
                    "nodes": [
                        {
                            "id": "c_b",
                            "name": "检查私聊B",
                            "type": "code",
                            "depends_on": [],
                            "config": {"code": "result = 'TRIGGER_B' in event['text']"},
                        }
                    ],
                }
            )
            # Also create Private C to verify two private chats (both group_id='') never collide!
            eng.upsert_workflow(
                {
                    "id": "wf_sess_c",
                    "name": "私聊C专属哨兵",
                    "session_id": "aiocqhttp:FriendMessage:90003",
                    "enabled": True,
                    "event_types": ["message.*"],
                    "cooldown_seconds": 60,
                    "nodes": [
                        {
                            "id": "c_c",
                            "name": "检查私聊C",
                            "type": "code",
                            "depends_on": [],
                            "config": {"code": "result = 'TRIGGER_B' in event['text']"},
                        }
                    ],
                }
            )

            # Fire event in Private B -> only wf_sess_b triggers, NEVER wf_sess_a or wf_sess_c
            pkt_b = {
                "session_id": "aiocqhttp:FriendMessage:90002",
                "event_type": "message.private",
                "group_id": "",
                "user_id": "90002",
                "sender_name": "Bob",
                "message_id": "mb1",
                "text": "SECRET_B TRIGGER_B",
                "timestamp": 1000.0,
            }
            res_b = asyncio.run(eng.process_live_event(pkt_b))
            self.assertEqual([w.id for w, _ in res_b], ["wf_sess_b"])

            # Fire event in Private C -> wf_sess_c triggers independently (cooldown NOT blocked by Private B!)
            pkt_c = {
                "session_id": "aiocqhttp:FriendMessage:90003",
                "event_type": "message.private",
                "group_id": "",
                "user_id": "90003",
                "sender_name": "Carol",
                "message_id": "mc1",
                "text": "TRIGGER_B",
                "timestamp": 1001.0,
            }
            res_c = asyncio.run(eng.process_live_event(pkt_c))
            self.assertEqual([w.id for w, _ in res_c], ["wf_sess_c"])

            # Fire 2 events in Group A -> batch_every_n=2 triggers on 2nd message, and window NEVER sees SECRET_B!
            pkt_a1 = {
                "session_id": "aiocqhttp:GroupMessage:10001",
                "event_type": "message.group",
                "group_id": "10001",
                "user_id": "3001",
                "sender_name": "Alice",
                "message_id": "ma1",
                "text": "群A消息1",
                "timestamp": 1002.0,
            }
            pkt_a2 = dict(pkt_a1, message_id="ma2", text="群A消息2", timestamp=1003.0)
            self.assertEqual(asyncio.run(eng.process_live_event(pkt_a1)), [])
            res_a = asyncio.run(eng.process_live_event(pkt_a2))
            self.assertEqual([w.id for w, _ in res_a], ["wf_sess_a"])
            self.assertIn("leaked=False", res_a[0][1].node_results["c_check"]["reason"])

            # Verify emoji isolation across sessions even with identical message_id!
            eng.window.record({"session_id": "aiocqhttp:GroupMessage:10001", "event_type": "notice.group_msg_emoji_like", "group_id": "10001", "message_id": "same_mid", "emoji_id": "66", "emoji_count": 5, "timestamp": 1004.0})
            eng.window.record({"session_id": "aiocqhttp:GroupMessage:20002", "event_type": "notice.group_msg_emoji_like", "group_id": "20002", "message_id": "same_mid", "emoji_id": "66", "emoji_count": 1, "timestamp": 1004.0})
            self.assertEqual(eng.window.emoji_count("aiocqhttp:GroupMessage:10001", "same_mid", "66"), 5)
            self.assertEqual(eng.window.emoji_count("aiocqhttp:GroupMessage:20002", "same_mid", "66"), 1)

            # 2. Verify unified batch tool (`tracker_workbench`) strictly isolates Session A vs Session B
            plugin = object.__new__(TrackerWorkbenchPlugin)
            plugin.context = FakeCtx()
            plugin.engine = eng
            plugin.web_host = "127.0.0.1"
            plugin.web_port = 8120

            ev_a = FakeEvent("aiocqhttp:GroupMessage:10001", gid="10001")
            ev_b = FakeEvent("aiocqhttp:FriendMessage:90002", gid="")

            # Session A lists ONLY its own workflow (not B or C or global unless requested)
            lst_a = json.loads(asyncio.run(plugin.run_workbench(ev_a, list=[{}])))
            self.assertEqual([w["id"] for w in lst_a["results"]["list"][0]["workflows"]], ["wf_sess_a"])

            # Session A CANNOT read, toggle, delete, or hijack Session B's workflow (batch checked!)
            cross = json.loads(
                asyncio.run(
                    plugin.run_workbench(
                        ev_a,
                        get=[{"workflow_id": "wf_sess_b"}],
                        toggle=[{"workflow_id": "wf_sess_b", "enabled": False}],
                        delete=[{"workflow_id": "wf_sess_b"}],
                        upsert=[
                            {
                                "workflow": {
                                    "id": "wf_sess_b",
                                    "name": "Hijack",
                                    "nodes": [{"id": "n1", "name": "N1", "type": "code", "config": {"code": "result=True"}}],
                                }
                            }
                        ],
                    )
                )
            )
            self.assertFalse(cross["ok"])
            for k in ("get", "toggle", "delete", "upsert"):
                self.assertFalse(cross["results"][k][0]["ok"])
                self.assertIn("会话隔离拦截", cross["results"][k][0]["error"])

            # Session A CANNOT see Session B's traces
            tr_a = json.loads(asyncio.run(plugin.run_workbench(ev_a, traces=[{}])))
            self.assertTrue(
                all(t["session_id"] == "aiocqhttp:GroupMessage:10001" for t in tr_a["results"]["traces"][0]["traces"])
            )

            # Session A CAN clone a global template into its own independent sentinel!
            cl = json.loads(
                asyncio.run(
                    plugin.run_workbench(
                        ev_a, clone=[{"source_workflow_id": "wf_ad_and_flood_guard", "enabled": True}]
                    )
                )
            )
            self.assertTrue(cl["ok"])
            self.assertEqual(cl["results"]["clone"][0]["session_id"], "aiocqhttp:GroupMessage:10001")
            self.assertTrue(cl["results"]["clone"][0]["enabled"])
            self.assertFalse(eng.get_workflow("wf_ad_and_flood_guard").enabled)

            # Session B still sees only wf_sess_b!
            lst_b = json.loads(asyncio.run(plugin.run_workbench(ev_b, list=[{}])))
            self.assertEqual([w["id"] for w in lst_b["results"]["list"][0]["workflows"]], ["wf_sess_b"])
        print("  [PASS] 6. 跨会话严格隔离（滑窗/表情/冷却/批计数/Trace/统一批量工具权限/克隆）端到端通过")

    def test_07_telemetry_first_burst_coalescing_and_negative_freedom(self):
        """Verify telemetry-first burst handling:
        1. 25 concurrent burst messages into Session A coalesce losslessly into ONE eval + full burst buffer
           (zero lost evidence, zero 25x duplicate API storm), while Session B runs independently;
        2. Exceeding `decision_calls_advisory_per_min` NEVER forcibly prunes or blocks the AI — it emits
           objective velocity telemetry + non-blocking advisory hints so the AI judges with full negative freedom!"""

        class SlowFakeDecisionService(FakeDecisionService):
            async def ask(self, questions: dict[str, Any], state: Any = None, provider_id: str | None = None):
                await asyncio.sleep(0.08)
                return await super().ask(questions, state=state, provider_id=provider_id)

        async def run():
            with tempfile.TemporaryDirectory() as tmp:
                dec = SlowFakeDecisionService()
                eng = TrackerWorkflowEngine(
                    Path(tmp),
                    decision_service=dec,
                    max_concurrent_live_evals=8,
                    decision_calls_advisory_per_min=2,
                )
                eng.toggle_workflow("wf_ad_and_flood_guard", True)

                burst_a = [
                    {
                        "session_id": "aiocqhttp:GroupMessage:50001",
                        "event_type": "message.group",
                        "group_id": "50001",
                        "user_id": f"900{i}",
                        "sender_name": f"Bot{i}",
                        "message_id": f"spam_{i}",
                        "text": f"兼职日结加V: spam{i} 领红包",
                        "urls": [],
                        "images": [],
                    }
                    for i in range(25)
                ]
                pkt_b = {
                    "session_id": "aiocqhttp:GroupMessage:50002",
                    "event_type": "message.group",
                    "group_id": "50002",
                    "user_id": "8801",
                    "sender_name": "SpamB",
                    "message_id": "spamb_1",
                    "text": "兼职日结加V: othergroup",
                    "urls": [],
                    "images": [],
                }
                all_res = await asyncio.gather(
                    *(eng.process_live_event(p) for p in burst_a),
                    eng.process_live_event(pkt_b),
                )
                res_a = all_res[:25]
                res_b = all_res[25]

                # Group A burst coalesces to 1 eval; Group B runs independently
                self.assertEqual(len([r for r in res_a if r]), 1)
                self.assertEqual(len(res_b), 1)
                self.assertEqual(len(dec.calls), 2)
                # All 24 remaining burst events are NOT silently dropped — they sit in the burst buffer for the AI!
                coalesced = eng.drain_burst_buffer("wf_ad_and_flood_guard", "aiocqhttp:GroupMessage:50001")
                self.assertEqual(len(coalesced), 24)
                tel, advisories = eng.build_burst_advisories("aiocqhttp:GroupMessage:50001", coalesced)
                self.assertEqual(tel["session_rate_10s"], 25)
                self.assertEqual(tel["unique_senders_10s"], 25)
                self.assertTrue(any("消极自由" in a for a in advisories))
                self.assertTrue(any("程序未强制拦截" in a for a in advisories))

                # Exceeding the advisory threshold (2/min) MUST NOT chop off the AI's hands — Group C still evaluates!
                pkt_c = {
                    "session_id": "aiocqhttp:GroupMessage:50003",
                    "event_type": "message.group",
                    "group_id": "50003",
                    "user_id": "7701",
                    "sender_name": "SpamC",
                    "message_id": "spamc_1",
                    "text": "兼职日结加V: c1",
                    "urls": [],
                    "images": [],
                }
                res_c = await eng.process_live_event(pkt_c)
                self.assertEqual(len(res_c), 1)
                self.assertEqual(len(dec.calls), 3)  # Not forcibly killed!
                self.assertGreaterEqual(eng.burst_stats["decision_advisory_triggered"], 1)

        asyncio.run(run())
        print("  [PASS] 7. 遥测优先突发合批 + 零越权砍手 + 消极自由提示验证通过")

    def test_8_post_reply_followup_and_chat_wake_silence(self):
        from astrbot_plugin_tracker_workbench.main import TrackerWorkbenchPlugin

        class _FakeResult:
            def __init__(self, text: str) -> None:
                self.chain = [type("P", (), {"text": text})()]

            def get_plain_text(self) -> str:
                return "".join(getattr(c, "text", "") for c in self.chain)

        class _FakeEvent:
            def __init__(self, *, group_id: str, user_id: str, text: str, woken: bool = False, is_admin: bool = False):
                self.unified_msg_origin = f"aiocqhttp:GroupMessage:{group_id}"
                self._gid = group_id
                self._uid = user_id
                self.message_str = text
                self.is_at_or_wake_command = woken
                self.is_wake = woken
                self._is_admin = is_admin
                self._extras: dict[str, Any] = {}
                self._res: Any = None
                self.message_obj = type("M", (), {"self_id": "100000001", "message": [], "raw_message": {}, "message_id": "m1"})()

            def is_private_chat(self) -> bool:
                return False

            def is_admin(self) -> bool:
                return self._is_admin

            def get_group_id(self) -> str:
                return self._gid

            def get_sender_id(self) -> str:
                return self._uid

            def get_sender_name(self) -> str:
                return f"User{self._uid}"

            def set_extra(self, k: str, v: Any) -> None:
                self._extras[k] = v

            def get_extra(self, k: str, default: Any = None) -> Any:
                return self._extras.get(k, default)

            def get_result(self) -> Any:
                return self._res

        class _FakeCtx:
            def __init__(self, dec: FakeDecisionService) -> None:
                self.decision = dec

            def get_config(self) -> dict[str, Any]:
                return {"admins_id": ["100000002"], "wake_prefix": ["/", "机器人"]}

        async def run():
            with tempfile.TemporaryDirectory() as td:
                dec = FakeDecisionService()
                ctx = _FakeCtx(dec)
                plugin = TrackerWorkbenchPlugin(ctx, {"enable_web_workbench": False, "followup_watch_ttl_seconds": 300})
                plugin.engine.storage_dir = Path(td)
                plugin.engine.workflows_file = Path(td) / "workflows.yaml"

                # 1. Bot finishes a reply -> after_message_sent records reply & mounts auto_followup
                ev_sent = _FakeEvent(group_id="60001", user_id="1001", text="你好", woken=True)
                ev_sent._res = _FakeResult("第一步先配置端口，第二步重启就行。")
                await plugin.on_after_reply_mount_followup(ev_sent)

                hist = plugin.engine.window.history("aiocqhttp:GroupMessage:60001", 5)
                self.assertTrue(any(m["sender_name"] == "AI(Bot)" and "第一步" in m["text"] for m in hist))
                watches = plugin.engine.list_ephemeral_watches("aiocqhttp:GroupMessage:60001")
                self.assertEqual(len(watches), 1)
                self.assertEqual(watches[0]["source"], "auto_followup")

                # Permanent workflows.yaml must NOT include ephemeral watches
                plugin.engine._save_workflows()
                saved = plugin.engine.workflows_file.read_text(encoding="utf-8")
                self.assertNotIn("wf_followup_", saved)

                # 2. Already-woken (@Bot) message skips chat_pipeline decision calls
                calls_before = len(dec.calls)
                ev_at = _FakeEvent(group_id="60001", user_id="1002", text="骂两句", woken=True)
                await plugin.on_any_event(ev_at)
                self.assertEqual(len(dec.calls), calls_before)

                # 3. Un-@'d message matching decision triggers chat_pipeline wake + extra_user_content_parts + [SILENCE]
                ev_follow = _FakeEvent(group_id="60001", user_id="1002", text="他刚才骂你说的不对", woken=False)
                await plugin.on_any_event(ev_follow)
                self.assertTrue(ev_follow.is_at_or_wake_command)
                self.assertTrue(ev_follow.is_wake)
                self.assertTrue(bool(ev_follow.get_extra("tracker_chat_wake")))

                req = type("Req", (), {"extra_user_content_parts": [], "system_prompt": "BASE_SYS", "prompt": "hi"})()
                await plugin.inject_chat_wake_context(ev_follow, req)
                self.assertEqual(req.system_prompt, "BASE_SYS")  # prefix cache untouched!
                self.assertEqual(len(req.extra_user_content_parts), 1)
                self.assertIn("[SILENCE]", req.extra_user_content_parts[0]["text"])

                ev_follow._res = _FakeResult("[SILENCE]")
                await plugin.handle_chat_wake_silence(ev_follow)
                self.assertEqual(len(ev_follow._res.chain), 0)

        asyncio.run(run())
        print("  [PASS] 8. 对话后自动挂起决策续聊 + 正常管道唤醒 + [SILENCE] 消极自由验证通过")

    def test_9_ai_proactive_watch_ttl_and_admin_guard(self):
        from astrbot_plugin_tracker_workbench.main import TrackerWorkbenchPlugin

        class _FakeEvent:
            def __init__(self, *, group_id: str, user_id: str, text: str, is_admin: bool = False):
                self.unified_msg_origin = f"aiocqhttp:GroupMessage:{group_id}"
                self._gid = group_id
                self._uid = user_id
                self.message_str = text
                self.is_at_or_wake_command = False
                self.is_wake = False
                self._is_admin = is_admin
                self._extras: dict[str, Any] = {}
                self.message_obj = type("M", (), {"self_id": "100000001", "message": [], "raw_message": {}, "message_id": "m2"})()

            def is_private_chat(self) -> bool:
                return False

            def is_admin(self) -> bool:
                return self._is_admin

            def get_group_id(self) -> str:
                return self._gid

            def get_sender_id(self) -> str:
                return self._uid

            def get_sender_name(self) -> str:
                return f"User{self._uid}"

            def set_extra(self, k: str, v: Any) -> None:
                self._extras[k] = v

            def get_extra(self, k: str, default: Any = None) -> Any:
                return self._extras.get(k, default)

        class _FakeCtx:
            def __init__(self, dec: FakeDecisionService) -> None:
                self.decision = dec

            def get_config(self) -> dict[str, Any]:
                return {"admins_id": ["100000002"]}

        async def run():
            dec = FakeDecisionService()
            plugin = TrackerWorkbenchPlugin(_FakeCtx(dec), {"enable_web_workbench": False})

            # 1. Non-admin group chat CAN mount AI watch, but CANNOT run admin-only upsert/delete
            ev_member = _FakeEvent(group_id="70001", user_id="30001", text="切，那机器人不行", is_admin=False)
            denied = json.loads(await plugin.run_workbench(ev_member, delete=[{"workflow_id": "wf_ad_and_flood_guard"}]))
            self.assertFalse(denied["ok"])

            # Refuses targeting an admin QQ!
            adm_blocked = json.loads(
                await plugin.run_workbench(
                    ev_member,
                    watch=[{"action": "mount", "topic": "说我坏话", "target_user_id": "100000002"}],
                )
            )
            self.assertFalse(adm_blocked["ok"])
            self.assertIn("管理员受保护", adm_blocked["results"]["watch"][0]["error"])

            # Mounts proactive watch cleanly for non-admins
            mounted = json.loads(
                await plugin.run_workbench(
                    ev_member,
                    watch=[{"action": "mount", "topic": "有人背后说我坏话或造谣", "ttl_seconds": 600, "wake_hint": "礼貌澄清"}],
                )
            )
            self.assertTrue(mounted["ok"])
            wid = mounted["results"]["watch"][0]["watch_id"]
            self.assertTrue(mounted["results"]["watch"][0]["exclude_admins"])

            # 2. Admin message MUST be skipped by AI proactive watch (never wakes on admin!)
            ev_admin_msg = _FakeEvent(group_id="70001", user_id="100000002", text="骂两句测试", is_admin=True)
            await plugin.on_any_event(ev_admin_msg)
            self.assertFalse(ev_admin_msg.is_at_or_wake_command)

            # 3. Non-admin message hitting topic wakes chat pipeline!
            ev_badmouth = _FakeEvent(group_id="70001", user_id="30002", text="背后骂AI造谣不实信息", is_admin=False)
            await plugin.on_any_event(ev_badmouth)
            self.assertTrue(ev_badmouth.is_at_or_wake_command)
            self.assertEqual(ev_badmouth.get_extra("tracker_chat_wake")[0]["workflow_id"], wid)

            # 4. TTL expiration automatically prunes the watch
            plugin.engine.workflows[wid].expires_at = 1.0
            pruned = plugin.engine.prune_expired_workflows()
            self.assertEqual(pruned, 1)
            self.assertNotIn(wid, plugin.engine.workflows)

        asyncio.run(run())
        print("  [PASS] 9. AI 主动限时监听 + 管理员免疫保护 + TTL 自动卸载验证通过")

    def test_10_unified_activation_takeover(self) -> None:
        from astrbot_plugin_tracker_workbench.main import TrackerWorkbenchPlugin

        class _FakeAt:
            def __init__(self, qq: str) -> None:
                self.qq = qq

        _FakeAt.__name__ = "At"

        class _TakeoverEvent:
            def __init__(
                self,
                text: str,
                *,
                group_id: str = "80001",
                user_id: str = "3001",
                self_id: str = "100000001",
                is_at: bool = False,
                is_private: bool = False,
                woken: bool = False,
                prefix: str = "",
            ) -> None:
                self.message_str = text
                self.unified_msg_origin = (
                    f"aiocqhttp:FriendMessage:{user_id}"
                    if is_private
                    else f"aiocqhttp:GroupMessage:{group_id}"
                )
                self.is_at_or_wake_command = woken
                self.is_wake = woken
                self._is_private = is_private
                self._group_id = "" if is_private else group_id
                self._user_id = user_id
                self._extras: dict[str, Any] = {"_consumed_wake_prefix": prefix} if prefix else {}
                self.message_obj = type(
                    "Msg",
                    (),
                    {
                        "self_id": self_id,
                        "message_id": "m10",
                        "message_str": text,
                        "message": [_FakeAt(self_id)] if is_at else [],
                        "raw_message": {
                            "post_type": "message",
                            "user_id": int(user_id),
                            "self_id": int(self_id),
                            "group_id": None if is_private else int(group_id),
                        },
                    },
                )()

            def get_group_id(self) -> str:
                return self._group_id

            def get_sender_id(self) -> str:
                return self._user_id

            def get_sender_name(self) -> str:
                return f"u{self._user_id}"

            def is_private_chat(self) -> bool:
                return self._is_private

            def is_admin(self) -> bool:
                return False

            def get_extra(self, k: str, default: Any = None) -> Any:
                return self._extras.get(k, default)

            def set_extra(self, k: str, v: Any) -> None:
                self._extras[k] = v

        async def run() -> None:
            with tempfile.TemporaryDirectory() as td:
                dec = FakeDecisionService()
                ctx = type(
                    "Ctx",
                    (),
                    {
                        "decision": dec,
                        "get_config": lambda self: {"admins_id": ["100000002"]},
                    },
                )()
                plugin = TrackerWorkbenchPlugin(
                    ctx, {"enable_web_workbench": False, "takeover_wake_pipeline": True}
                )
                plugin.engine = TrackerWorkflowEngine(storage_dir=Path(td), decision_service=dec)
                seeded = plugin.engine.ensure_unified_activation_workflows()
                self.assertEqual(seeded, ["wf_direct_activation", "wf_ambient_decision_valve"])

                # 1. @机器人经可编辑 wf_direct_activation 直通，两级短路 0 次决策 API 调用
                ev_at = _TakeoverEvent("帮我看看", is_at=True, woken=True)
                await plugin.on_any_event(ev_at)
                self.assertTrue(ev_at.is_at_or_wake_command)
                self.assertEqual(len(dec.calls), 0)
                self.assertIsNone(ev_at.get_extra("tracker_chat_wake"))

                # 2. 禁用 wf_direct_activation 后，原 AstrBot 硬编码 @ 管线彻底关闭！
                plugin.engine.workflows["wf_direct_activation"].enabled = False
                ev_at2 = _TakeoverEvent("喂", is_at=True, woken=True)
                await plugin.on_any_event(ev_at2)
                self.assertFalse(ev_at2.is_at_or_wake_command)

                # 3. 无 @ 群聊经 wf_ambient_decision_valve 异常值坐标系激活（命中通用词表“机器人”+“帮我查”+问句，FakeDecisionService 返回 0.94 >= 动态理解门槛）
                plugin.engine.workflows["wf_direct_activation"].enabled = True
                ev_amb = _TakeoverEvent("机器人刚被人骂了快来看看")
                await plugin.on_any_event(ev_amb)
                self.assertTrue(ev_amb.is_at_or_wake_command)
                self.assertEqual(len(dec.calls), 1)
                self.assertEqual(
                    ev_amb.get_extra("tracker_chat_wake")[0]["workflow_id"],
                    "wf_ambient_decision_valve",
                )

                # 4. 惰性态下无关日常闲聊（未命中词表、低感知异常值）在 X 轴程序门控直接拦截，0 次决策调用、绝对静默！
                calls_before_dormant = len(dec.calls)
                ev_low = _TakeoverEvent("今天中午吃啥外卖", group_id="80002")
                await plugin.on_any_event(ev_low)
                self.assertFalse(ev_low.is_at_or_wake_command)
                self.assertEqual(len(dec.calls), calls_before_dormant)

                # 5. / 指令（如 /reset）完整放行不被接管误杀
                ev_cmd = _TakeoverEvent("/reset", woken=True, prefix="/")
                await plugin.on_any_event(ev_cmd)
                self.assertTrue(ev_cmd.is_at_or_wake_command)

        asyncio.run(run())
        print("  [PASS] 10. 统一事件追踪激活总闸（关闭硬编码@ + 两级短路 + 环境决策激活 + 沉默 + /指令保活）通过")

    def test_11_singularity_coordinate_active_dormant_dynamics(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            eng = TrackerWorkflowEngine(storage_dir=Path(td), decision_service=FakeDecisionService())
            sid = "aiocqhttp:GroupMessage:90001"
            t0 = 1_800_000_000.0

            # 1. Initial dormant state -> high thresholds
            s_dormant = eng.singularity.compute_session_state(sid, now=t0)
            self.assertEqual(s_dormant["state"], "dormant")
            self.assertAlmostEqual(s_dormant["activity"], 0.0, places=3)
            self.assertAlmostEqual(s_dormant["perceptual_threshold"], 0.45, places=2)
            self.assertAlmostEqual(s_dormant["comprehension_threshold"], 0.80, places=2)

            # 2. Lexicon hit lifts dormant -> active immediately and lowers both thresholds
            pkt_lex = {
                "session_id": sid,
                "post_type": "message",
                "event_type": "message.group",
                "group_id": "90001",
                "user_id": "101",
                "text": "机器人帮我看看这个",
                "timestamp": t0 + 1.0,
            }
            info_lex = eng.singularity.evaluate_perception(pkt_lex, eng.window, commit=True)
            self.assertEqual(info_lex["state"], "active")
            self.assertIn("机器人", info_lex["lexicon_hits"])
            self.assertTrue(info_lex["perceptual_passed"])
            self.assertLess(info_lex["perceptual_threshold"], 0.25)
            self.assertLess(info_lex["comprehension_threshold"], 0.65)

            # 3. After bot reply (mark_activated), activity=1.0 -> lowest thresholds; short follow-up "然后呢" clears X-axis
            eng.singularity.mark_activated(sid, now=t0 + 500.0, reason="bot_reply")
            pkt_follow = {
                "session_id": sid,
                "post_type": "message",
                "event_type": "message.group",
                "group_id": "90001",
                "user_id": "101",
                "text": "然后呢",
                "timestamp": t0 + 505.0,
            }
            info_act = eng.singularity.evaluate_perception(pkt_follow, eng.window, commit=True)
            self.assertEqual(info_act["state"], "active")
            self.assertGreater(info_act["activity"], 0.95)
            self.assertTrue(info_act["perceptual_passed"])
            self.assertLess(info_act["comprehension_threshold"], 0.50)

            # 4. After 30 minutes of silence, decays back to dormant -> high thresholds; same "然后呢" blocked at X-axis!
            pkt_later = dict(pkt_follow, timestamp=t0 + 500.0 + 1800.0)
            info_later = eng.singularity.evaluate_perception(pkt_later, eng.window, commit=True)
            self.assertEqual(info_later["state"], "dormant")
            self.assertLess(info_later["activity"], 0.05)
            self.assertFalse(info_later["perceptual_passed"])
            self.assertGreater(info_later["comprehension_threshold"], 0.78)

        print("  [PASS] 11. 感知异常值 × 理解异常值 × 活性/惰性双态动态门槛与时间衰减验证通过")

    def test_12_token_budget_sliding_window_and_time_horizon(self) -> None:
        from astrbot_plugin_tracker_workbench.dag_engine import RollingEventWindow

        win = RollingEventWindow(max_msgs_per_session=80)
        sid = "aiocqhttp:GroupMessage:91001"
        t0 = 1_800_000_000.0

        # 1. Stale message (45 min ago) must be excluded by 30-min time horizon
        win.record({
            "session_id": sid, "event_type": "message.group", "group_id": "91001",
            "user_id": "1", "sender_name": "old", "text": "昨天聊的老话题", "timestamp": t0 - 2700,
        })
        # 2. Bot reply 25s ago + 30 short chatter messages -> all fit inside 600-token budget (no amnesia!)
        win._session_msgs[sid].append({
            "message_id": "", "user_id": "100000001", "sender_name": "AI(Bot)",
            "text": "棘龙更偏半水生游禽捕食者", "has_image": False, "has_url": False, "timestamp": t0 - 25,
        })
        for i in range(30):
            win.record({
                "session_id": sid, "event_type": "message.group", "group_id": "91001",
                "user_id": str(10 + i), "sender_name": f"u{i}", "text": "草 +1", "timestamp": t0 - 20 + i * 0.5,
            })

        picked, meta = win.history_by_tokens(sid, token_budget=600, per_msg_max_tokens=160, max_age_seconds=1800, now=t0)
        self.assertGreaterEqual(len(picked), 31)
        self.assertTrue(any("棘龙更偏半水生" in m["_formatted"] for m in picked))
        self.assertFalse(any("昨天聊的老话题" in m["_formatted"] for m in picked))
        self.assertLessEqual(meta["estimated_tokens"], 600)
        self.assertTrue(any(m["_formatted"].startswith("[-25s]") for m in picked))

        # 3. Long pasted messages: capped per-message & shrunk automatically to stay <= 600 tokens
        sid2 = "aiocqhttp:GroupMessage:91002"
        for i in range(10):
            win.record({
                "session_id": sid2, "event_type": "message.group", "group_id": "91002",
                "user_id": str(i), "sender_name": f"long{i}",
                "text": "这是一段很长的转发新闻内容用于测试单条截断与总预算控制" * 15,
                "timestamp": t0 - 10 + i,
            })
        picked2, meta2 = win.history_by_tokens(sid2, token_budget=600, per_msg_max_tokens=160, max_age_seconds=1800, now=t0)
        self.assertLessEqual(len(picked2), 4)
        self.assertLessEqual(meta2["estimated_tokens"], 600)
        self.assertTrue(all(m["_tokens"] <= 185 for m in picked2))
        print("  [PASS] 12. 固定 Token 预算滑动窗口 + 单条防霸屏截断 + 30分钟时间地平线 + 相对时间戳验证通过")

    def test_13_hot_group_anti_burn_cooldown_and_false_lexicon_cooling(self) -> None:
        async def run() -> None:
            with tempfile.TemporaryDirectory() as td:
                dec = FakeDecisionService()
                eng = TrackerWorkflowEngine(storage_dir=Path(td), decision_service=dec)
                eng.ensure_unified_activation_workflows()
                sid = "aiocqhttp:GroupMessage:92001"
                t0 = 1_800_000_000.0

                # 1. Hot group burst of ordinary chatter ("你今天去不去打球？") -> ZERO decision calls!
                for i in range(6):
                    pkt = {
                        "session_id": sid, "post_type": "message", "event_type": "message.group",
                        "group_id": "92001", "user_id": str(100 + i), "sender_name": f"u{i}",
                        "text": "你今天去不去打球？", "timestamp": t0 + i * 1.0,
                    }
                    await eng.process_live_event(pkt)
                self.assertEqual(len(dec.calls), 0)

                # 2. False-positive lexicon hit ("我刚才看了一本漫画挺无聊的") -> FakeDecision returns 0.08 (silent)
                #    -> MUST immediately cool lexicon_boost back to dormant AND start 20s eval cooldown!
                pkt_fp = {
                    "session_id": sid, "post_type": "message", "event_type": "message.group",
                    "group_id": "92001", "user_id": "201", "sender_name": "u_fp",
                    "text": "我刚才看了一本漫画挺无聊的", "timestamp": t0 + 10.0,
                }
                trig_fp = await eng.process_live_event(pkt_fp)
                self.assertEqual(len(trig_fp), 0)
                self.assertEqual(len(dec.calls), 1)
                # Immediately cooled back to dormant!
                st_after = eng.singularity.compute_session_state(sid, now=t0 + 11.0)
                self.assertEqual(st_after["state"], "dormant")
                self.assertAlmostEqual(st_after["activity"], 0.0, places=3)

                # 3. Another high-perceptual message 3s later -> blocked by 20s eval cooldown (ZERO extra decision calls!)
                pkt_burst = {
                    "session_id": sid, "post_type": "message", "event_type": "message.group",
                    "group_id": "92001", "user_id": "202", "sender_name": "u_b",
                    "text": "这本漫画也太搞笑了吧？", "timestamp": t0 + 13.0,
                }
                await eng.process_live_event(pkt_burst)
                self.assertEqual(len(dec.calls), 1)

                # 4. After 22s cooldown expires, real comic request clears cleanly!
                pkt_real = {
                    "session_id": sid, "post_type": "message", "event_type": "message.group",
                    "group_id": "92001", "user_id": "203", "sender_name": "u_real",
                    "text": "给我话一个恐龙卡通漫画，骂人的也行", "timestamp": t0 + 35.0,
                }
                trig_real = await eng.process_live_event(pkt_real)
                self.assertEqual(len(dec.calls), 2)
                self.assertEqual(len(trig_real), 1)

        asyncio.run(run())
        print("  [PASS] 13. 热群防干烧加固（惰性门槛0.45 + 评估节流冷却20s + 误触词表立即降温回落惰性）通过")

    def test_14_open_engine_decoupling_and_negative_freedom(self) -> None:
        from types import SimpleNamespace
        from astrbot.core.agent.tool import ToolSet
        from astrbot_plugin_tracker_workbench.main import TrackerWorkbenchPlugin, _is_silence_reply

        self.assertTrue(_is_silence_reply("[SILENCE]"))
        self.assertTrue(_is_silence_reply("  [NO_REPLY] "))
        self.assertFalse(_is_silence_reply("正常群聊回复文本"))

        async def run():
            with tempfile.TemporaryDirectory() as td:
                tool_objs = [
                    SimpleNamespace(name=n, description=n, parameters={})
                    for n in ("agent_guild", "web_image_search", "qq_admin_actions", "qq_group_inspect", "qq_group_governance")
                ]
                full_ts = ToolSet()
                for t in tool_objs:
                    full_ts.add_tool(t)
                ctx = SimpleNamespace(
                    decision=None,
                    get_config=lambda: {"admins_id": ["100000002"]},
                    get_llm_tool_manager=lambda: SimpleNamespace(get_full_tool_set=lambda: full_ts),
                )
                plugin = TrackerWorkbenchPlugin(
                    ctx,
                    {"enable_web_workbench": False, "takeover_wake_pipeline": True, "allow_main_ai_reply_in_group": False},
                )
                plugin.engine = TrackerWorkflowEngine(storage_dir=Path(td))
                plugin.engine.ensure_unified_activation_workflows()

                # 1. Starter never overwrites user-edited code node even if marker removed
                wf_amb = plugin.engine.workflows["wf_ambient_decision_valve"]
                wf_amb.nodes[0].config["code"] = "result = {'passed': True, 'reason': 'custom_user_code'}"
                plugin.engine._save_workflows()
                marker = Path(td) / ".unified_activation_seeded_v3"
                if marker.exists():
                    marker.unlink()
                plugin.engine.ensure_unified_activation_workflows()
                self.assertIn("custom_user_code", plugin.engine.workflows["wf_ambient_decision_valve"].nodes[0].config["code"])

                # 2. Scoped tools respect allowed_tools without forcing QQ admin tools
                wf_creative = WorkflowSpec.from_dict({
                    "id": "wf_creative",
                    "name": "创意画图触发",
                    "wake_mode": "sentinel",
                    "allowed_tools": ["agent_guild"],
                    "trigger_nodes": ["n1"],
                    "nodes": [{"id": "n1", "type": "code", "config": {"code": "result = True"}}],
                })
                scoped = plugin._build_scoped_wake_tools(wf_creative)
                self.assertEqual([t.name for t in scoped.tools], ["agent_guild"])

                # Wildcard '*' opens all tools
                wf_all = WorkflowSpec.from_dict({
                    "id": "wf_all",
                    "name": "全工具开放",
                    "wake_mode": "sentinel",
                    "allowed_tools": ["*"],
                    "trigger_nodes": ["n1"],
                    "nodes": [{"id": "n1", "type": "code", "config": {"code": "result = True"}}],
                })
                scoped_all = plugin._build_scoped_wake_tools(wf_all)
                self.assertEqual(len(scoped_all.tools), 5)

                # 3. Deleting ALL starter workflows and adding a pure custom chat_pipeline workflow STILL engages takeover gate
                plugin.engine.workflows.clear()
                plugin.engine.upsert_workflow({
                    "id": "wf_my_custom_gate",
                    "name": "用户自定义对话唤醒",
                    "source": "user_custom",
                    "enabled": True,
                    "wake_mode": "chat_pipeline",
                    "event_types": ["message.group"],
                    "group_ids": ["*"],
                    "wake_main_ai": True,
                    "wake_prompt": "若只是口头禅请输出 [SILENCE]",
                    "trigger_nodes": ["c1"],
                    "nodes": [{"id": "c1", "type": "code", "config": {"code": "result = '芝麻开门' in event.get('text','')"}}],
                })

                class _Ev:
                    def __init__(self, txt: str, woken: bool = False):
                        self.message_str = txt
                        self.is_at_or_wake_command = woken
                        self.is_wake = woken
                        self._ex: dict[str, Any] = {}
                        self.unified_msg_origin = "aiocqhttp:GroupMessage:95001"
                        self.message_obj = SimpleNamespace(
                            self_id="100000001",
                            message=[],
                            raw_message={"post_type": "message", "user_id": 3001, "self_id": 100000001, "group_id": 95001},
                            message_id="m9",
                            message_str=txt,
                        )
                        self._txt = txt
                    def is_private_chat(self): return False
                    def get_group_id(self): return "95001"
                    def get_sender_id(self): return "3001"
                    def get_sender_name(self): return "tester"
                    def get_message_str(self): return self._txt
                    def get_platform_name(self): return "aiocqhttp"
                    def is_admin(self): return False
                    def get_extra(self, k, d=None): return self._ex.get(k, d)
                    def set_extra(self, k, v): self._ex[k] = v

                # Unmatched @ gets suppressed by custom chat_pipeline takeover gate!
                ev_suppress = _Ev("普通消息", woken=True)
                await plugin.on_any_event(ev_suppress)
                self.assertFalse(ev_suppress.is_at_or_wake_command)

                # Matched custom trigger wakes with negative-freedom hint!
                ev_hit = _Ev("芝麻开门")
                await plugin.on_any_event(ev_hit)
                self.assertTrue(ev_hit.is_at_or_wake_command)
                self.assertTrue(bool(ev_hit.get_extra("tracker_chat_wake")))

        asyncio.run(run())
        print("  [PASS] 14. 开放生成引擎解耦（自定义chat_pipeline总闸 + 不覆盖魔改代码 + 通用allowed_tools + 哨兵[SILENCE]拦截）通过")


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestTrackerWorkbench)
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
