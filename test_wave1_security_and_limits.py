from __future__ import annotations

import hashlib
from pathlib import Path
import sys
import tempfile
import time
import unittest

from aiohttp.test_utils import AioHTTPTestCase

PLUGIN_DIR = Path(__file__).resolve().parent
PLUGINS_PARENT = PLUGIN_DIR.parent
ASTRBOT_CORE = PLUGIN_DIR.parents[2]
for p in (str(ASTRBOT_CORE), str(PLUGINS_PARENT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from astrbot_plugin_tracker_workbench.dag_engine import (  # noqa: E402
    NodeSpec,
    RollingEventWindow,
    TrackerWorkflowEngine,
    WorkflowTrace,
    _run_code_node_sync,
    activate_shared_sentinel_grant,
)
from astrbot_plugin_tracker_workbench.web_workbench import TrackerWebWorkbench  # noqa: E402


class TestTrackerSandboxAndTraces(unittest.TestCase):
    def test_01_infinite_loop_aborts_within_timeout_budget(self) -> None:
        node = NodeSpec(id="n_loop", name="loop", type="code", config={"code": "while True:\n    x = 1\nresult = True"})
        t0 = time.perf_counter()
        res = _run_code_node_sync(node, {"text": "hi"}, RollingEventWindow(), {}, timeout_ms=60)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertEqual(res.status, "error")
        self.assertLess(elapsed_ms, 500.0)

    def test_02_huge_exponentiation_blocked(self) -> None:
        for code in ("result = 10 ** 10 ** 10", "result = pow(10, 100000)", "x = 2\nx **= 100000\nresult = x"):
            node = NodeSpec(id="n_pow", name="pow", type="code", config={"code": code})
            res = _run_code_node_sync(node, {"text": "hi"}, RollingEventWindow(), {}, timeout_ms=100)
            self.assertEqual(res.status, "error", f"Should block huge pow: {code}")

    def test_03_redos_pattern_and_oversized_input_blocked(self) -> None:
        node_redos = NodeSpec(
            id="n_redos",
            name="redos",
            type="code",
            config={"code": "result = bool(re.search(r'(a+)+$', 'a' * 30 + '!'))"},
        )
        res = _run_code_node_sync(node_redos, {"text": "hi"}, RollingEventWindow(), {}, timeout_ms=100)
        self.assertEqual(res.status, "error")

        node_big = NodeSpec(
            id="n_big",
            name="big",
            type="code",
            config={"code": "result = bool(re.search(r'abc', 'x' * 20000))"},
        )
        res2 = _run_code_node_sync(node_big, {"text": "hi"}, RollingEventWindow(), {}, timeout_ms=100)
        self.assertEqual(res2.status, "error")

    def test_04_traces_jsonl_rotates_and_tail_loads(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            eng = TrackerWorkflowEngine(Path(td), max_trace_file_bytes=4096)
            for i in range(40):
                tr = WorkflowTrace(
                    trace_id=f"tr_{i}",
                    workflow_id="wf_test",
                    workflow_name="test",
                    session_id="qq:GroupMessage:1",
                    timestamp=time.time(),
                    dry_run=False,
                    triggered=False,
                    woke_main_ai=False,
                    total_elapsed_ms=1.0,
                    decision_api_calls=0,
                    node_results={},
                    event_summary="x" * 200,
                )
                eng._append_trace(tr)
            backup = Path(td) / "traces.jsonl.1"
            self.assertTrue(backup.exists(), "traces.jsonl.1 rotation backup should exist")
            self.assertLessEqual(eng.traces_file.stat().st_size, 8192)

            # New engine instance tail-loads cleanly
            eng2 = TrackerWorkflowEngine(Path(td), max_trace_file_bytes=4096)
            self.assertGreater(len(eng2.traces), 0)

    def test_05_wake_grant_aliases_synced_with_qq_admin_tools(self) -> None:
        var, tok = activate_shared_sentinel_grant(
            workflow_id="wf_1",
            workflow_name="w",
            group_id="1001",
            allowed_actions=["group_portraits", "self_avatar"],
        )
        try:
            grant = var.get()
            self.assertTrue(grant.allows_action("qq_set_group_portrait"))
            self.assertTrue(grant.allows_action("qq_set_self_avatar"))
        finally:
            var.reset(tok)


class TestTrackerWebWorkbenchSecurity(AioHTTPTestCase):
    async def get_application(self):
        self._td = tempfile.TemporaryDirectory()
        self.engine = TrackerWorkflowEngine(Path(self._td.name))
        self.wb = TrackerWebWorkbench(
            self.engine,
            context=None,
            host="127.0.0.1",
            port=8120,
            skip_local_config_sync=True,
        )
        return self.wb.app

    async def tearDownAsync(self) -> None:
        self._td.cleanup()
        await super().tearDownAsync()

    async def test_06_origin_null_prefix_spoof_dns_rebinding_and_unauth_blocked(self) -> None:
        # 1) DNS Rebinding Host -> 403
        r_host = await self.client.get("/api/status", headers={"Host": "evil.com:8120"})
        self.assertEqual(r_host.status, 403)

        # 2) Origin: null -> 403 (fixes sandbox iframe RCE!)
        r_null = await self.client.post(
            "/api/workflows",
            headers={"Host": "127.0.0.1:8120", "Origin": "null"},
            json={"id": "evil"},
        )
        self.assertEqual(r_null.status, 403)
        self.assertNotIn("Access-Control-Allow-Private-Network", r_null.headers)

        # 3) Prefix spoof Origin -> 403
        r_spoof = await self.client.get(
            "/api/status",
            headers={"Host": "127.0.0.1:8120", "Origin": "http://127.0.0.1.evil.com"},
        )
        self.assertEqual(r_spoof.status, 403)

        # 4) Unauthenticated write DAG -> 401
        r_unauth = await self.client.post(
            "/api/workflows",
            headers={"Host": "127.0.0.1:8120"},
            json={"id": "unauth"},
        )
        self.assertEqual(r_unauth.status, 401)

        # 5) IPv6 loopback Host accepted (authenticated)
        r_v6 = await self.client.get(
            "/api/status",
            headers={"Host": "[::1]:8120", "X-Tracker-Ctrl-Token": self.wb._ctrl_token},
        )
        self.assertEqual(r_v6.status, 200)

    async def test_07_single_use_ticket_cookie_flow_and_replay_blocked(self) -> None:
        cfg_js = PLUGIN_DIR / "views" / "dashboard" / "local_config.js"
        h_before = hashlib.sha256(cfg_js.read_bytes()).hexdigest() if cfg_js.exists() else None

        r_tkt = await self.client.post(
            "/api/session_ticket",
            headers={
                "Host": "127.0.0.1:8120",
                "Origin": "http://127.0.0.1:6185",
                "X-Tracker-Ctrl-Token": self.wb._ctrl_token,
            },
        )
        self.assertEqual(r_tkt.status, 200)
        self.assertNotIn("Access-Control-Allow-Private-Network", r_tkt.headers)
        tkt = (await r_tkt.json())["ticket"]

        r_enter = await self.client.get(
            f"/enter?ticket={tkt}",
            headers={"Host": "127.0.0.1:8120"},
            allow_redirects=False,
        )
        self.assertEqual(r_enter.status, 200)
        self.assertEqual(r_enter.headers.get("Cache-Control"), "no-store")
        self.assertEqual(r_enter.headers.get("Referrer-Policy"), "no-referrer")
        body = await r_enter.text()
        self.assertIn("window.__WB_SESSION__", body)
        self.assertIn(self.wb._session_id, body)
        sc = r_enter.headers.get("Set-Cookie", "")
        self.assertIn("_wb_sid=", sc)
        self.assertIn("HttpOnly", sc)
        self.assertIn("SameSite=Lax", sc)

        # Replay rejected
        r_rep = await self.client.get(
            f"/enter?ticket={tkt}",
            headers={"Host": "127.0.0.1:8120"},
            allow_redirects=False,
        )
        self.assertEqual(r_rep.status, 401)

        # Authenticated session reads /api/status via cookie (non-null origin)
        r_ok = await self.client.get("/api/status", headers={"Host": "127.0.0.1:8120"})
        self.assertEqual(r_ok.status, 200)

        h_after = hashlib.sha256(cfg_js.read_bytes()).hexdigest() if cfg_js.exists() else None
        self.assertEqual(h_before, h_after)

    async def test_08_sandbox_origin_null_e2e_and_malicious_origin_blocked(self) -> None:
        # 1) Preflight with Origin: null declaring auth header -> 204 + ACAO: null (no ACAC / PNA)
        r_pre_ok = await self.client.options(
            "/api/session_ticket",
            headers={
                "Host": "127.0.0.1:8120",
                "Origin": "null",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "X-Tracker-Ctrl-Token",
            },
        )
        self.assertEqual(r_pre_ok.status, 204)
        self.assertEqual(r_pre_ok.headers.get("Access-Control-Allow-Origin"), "null")
        self.assertEqual(r_pre_ok.headers.get("Vary"), "Origin")
        self.assertNotIn("Access-Control-Allow-Credentials", r_pre_ok.headers)
        self.assertNotIn("Access-Control-Allow-Private-Network", r_pre_ok.headers)

        # 2) Preflight with Origin: null WITHOUT auth header -> 403
        r_pre_bad = await self.client.options(
            "/api/status",
            headers={
                "Host": "127.0.0.1:8120",
                "Origin": "null",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "Content-Type",
            },
        )
        self.assertEqual(r_pre_bad.status, 403)

        # 3) Origin: null without token on /api/session_ticket -> 403
        r_tkt_bad = await self.client.post(
            "/api/session_ticket",
            headers={"Host": "127.0.0.1:8120", "Origin": "null"},
        )
        self.assertEqual(r_tkt_bad.status, 403)

        # 4) Origin: null + valid ctrl token -> 200 + ticket
        r_tkt = await self.client.post(
            "/api/session_ticket",
            headers={
                "Host": "127.0.0.1:8120",
                "Origin": "null",
                "X-Tracker-Ctrl-Token": self.wb._ctrl_token,
            },
        )
        self.assertEqual(r_tkt.status, 200)
        self.assertEqual(r_tkt.headers.get("Access-Control-Allow-Origin"), "null")
        self.assertNotIn("Access-Control-Allow-Credentials", r_tkt.headers)
        tkt = (await r_tkt.json())["ticket"]

        # 5) /enter?ticket=... returns 200 HTML with injected __WB_SESSION__
        r_enter = await self.client.get(
            f"/enter?ticket={tkt}",
            headers={"Host": "127.0.0.1:8120"},
        )
        self.assertEqual(r_enter.status, 200)
        html = await r_enter.text()
        self.assertIn(self.wb._session_id, html)

        # 6) Origin: null with cookie only (no X-Tracker-Session header) -> 403
        r_cookie_only_null = await self.client.get(
            "/api/status",
            headers={"Host": "127.0.0.1:8120", "Origin": "null"},
        )
        self.assertEqual(r_cookie_only_null.status, 403)

        # 7) Origin: null + X-Tracker-Session -> 200 on /api/status, /api/subagents, /api/singularity
        for ep in ("/api/status", "/api/subagents", "/api/singularity"):
            r_ep = await self.client.get(
                ep,
                headers={
                    "Host": "127.0.0.1:8120",
                    "Origin": "null",
                    "X-Tracker-Session": self.wb._session_id,
                },
            )
            self.assertEqual(r_ep.status, 200, f"Expected 200 for {ep}")
            self.assertEqual(r_ep.headers.get("Access-Control-Allow-Origin"), "null")
            self.assertNotIn("Access-Control-Allow-Credentials", r_ep.headers)

        # 8) Malicious external Origin -> 403 even WITH valid auth headers
        r_evil = await self.client.get(
            "/api/status",
            headers={
                "Host": "127.0.0.1:8120",
                "Origin": "https://evil.example",
                "X-Tracker-Ctrl-Token": self.wb._ctrl_token,
                "X-Tracker-Session": self.wb._session_id,
            },
        )
        self.assertEqual(r_evil.status, 403)


if __name__ == "__main__":
    unittest.main(verbosity=2)
