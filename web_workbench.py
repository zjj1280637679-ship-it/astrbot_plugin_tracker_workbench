from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from aiohttp import web

from astrbot.api import logger

from .dag_engine import (
    TrackerWorkflowEngine,
    WorkflowSpec,
    default_starter_workflows,
    validate_and_toposort,
)

UI_HTML_PATH = Path(__file__).resolve().parent / "workbench_ui.html"


class TrackerWebWorkbench:
    """Embedded local aiohttp web server hosting the interactive DAG visual workbench."""

    def __init__(
        self,
        engine: TrackerWorkflowEngine,
        context: Any = None,
        host: str = "127.0.0.1",
        port: int = 8120,
    ) -> None:
        self.engine = engine
        self.context = context
        self.host = host
        self.port = int(port)
        self._runner: web.AppRunner | None = None
        self._site: web.TCPSite | None = None
        self.app = self._build_app()

    def _build_app(self) -> web.Application:
        @web.middleware
        async def _loopback_csrf_guard(
            request: web.Request, handler: Any
        ) -> web.StreamResponse:
            host = (request.host or "").split(":")[0].lower()
            if host and host not in ("127.0.0.1", "localhost", "[::1]", "::1"):
                return web.json_response({"ok": False, "error": "Forbidden host"}, status=403)
            origin = request.headers.get("Origin", "").strip()
            origin_low = origin.lower()
            if origin_low and not (
                origin_low == "null"
                or origin_low.startswith("http://127.0.0.1")
                or origin_low.startswith("http://localhost")
                or origin_low.startswith("http://[::1]")
            ):
                return web.json_response({"ok": False, "error": "Cross-origin request blocked"}, status=403)
            if request.method == "OPTIONS":
                resp: web.StreamResponse = web.Response(status=204)
            else:
                resp = await handler(request)
            if not resp.prepared and origin:
                resp.headers["Access-Control-Allow-Origin"] = origin
                resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
                req_hdrs = request.headers.get("Access-Control-Request-Headers")
                if req_hdrs:
                    resp.headers["Access-Control-Allow-Headers"] = req_hdrs
                resp.headers["Access-Control-Allow-Private-Network"] = "true"
            return resp

        app = web.Application(middlewares=[_loopback_csrf_guard])
        app.router.add_get("/", self._handle_index)
        app.router.add_get("/api/status", self._handle_status)
        app.router.add_get("/api/sessions", self._handle_sessions)
        app.router.add_get("/api/workflows", self._handle_list_workflows)
        app.router.add_post("/api/workflows", self._handle_upsert_workflow)
        app.router.add_put("/api/workflows/{wf_id}", self._handle_upsert_workflow)
        app.router.add_delete("/api/workflows/{wf_id}", self._handle_delete_workflow)
        app.router.add_post("/api/workflows/{wf_id}/toggle", self._handle_toggle_workflow)
        app.router.add_post("/api/workflows/{wf_id}/clone", self._handle_clone_workflow)
        app.router.add_post("/api/workflows/{wf_id}/dry_run", self._handle_dry_run)
        app.router.add_post("/api/validate", self._handle_validate)
        app.router.add_get("/api/traces", self._handle_traces)
        app.router.add_get("/api/templates", self._handle_templates)
        app.router.add_get("/api/singularity", self._handle_get_singularity)
        app.router.add_post("/api/singularity/config", self._handle_update_singularity)
        app.router.add_post("/api/open_external", self._handle_open_external)
        return app

    async def _handle_open_external(self, request: web.Request) -> web.Response:
        import webbrowser
        url = f"http://{self.host}:{self.port}/"
        webbrowser.open(url)
        return web.json_response({"ok": True, "url": url})

    def _sync_plugin_page_config(self) -> None:
        try:
            cfg_js = Path(__file__).resolve().parent / "views" / "dashboard" / "local_config.js"
            cfg_js.parent.mkdir(parents=True, exist_ok=True)
            url = f"http://{self.host}:{self.port}"
            cfg_js.write_text(
                f"window.__TRACKER_WORKBENCH_URL__ = {json.dumps(url)};\n",
                encoding="utf-8",
            )
        except Exception as exc:
            logger.warning(f"[tracker_workbench] sync plugin_page local_config.js failed: {exc}")

    async def start(self) -> None:
        if self._runner is not None:
            return
        self._sync_plugin_page_config()
        self._runner = web.AppRunner(self.app, shutdown_timeout=1.0)
        await self._runner.setup()
        self._site = web.TCPSite(self._runner, self.host, self.port)
        await self._site.start()
        logger.info(
            f"[tracker_workbench] Web Visual Workbench listening on http://{self.host}:{self.port}"
        )

    async def stop(self) -> None:
        if self._runner is not None:
            await self._runner.cleanup()
            self._runner = None
            self._site = None
            logger.info("[tracker_workbench] Web Visual Workbench stopped.")

    async def _handle_index(self, _request: web.Request) -> web.Response:
        if not UI_HTML_PATH.exists():
            return web.Response(text="workbench_ui.html not found", status=500)
        return web.Response(
            text=UI_HTML_PATH.read_text(encoding="utf-8"),
            content_type="text/html",
            charset="utf-8",
        )

    async def _handle_status(self, _request: web.Request) -> web.Response:
        decision_providers: list[dict[str, str]] = []
        default_dp = ""
        pm = getattr(self.context, "provider_manager", None)
        if pm is not None:
            curr = getattr(pm, "curr_decision_provider_inst", None)
            if curr is not None:
                default_dp = str(curr.meta().id)
            for inst in getattr(pm, "decision_provider_insts", []) or []:
                meta = inst.meta()
                decision_providers.append(
                    {
                        "id": str(meta.id),
                        "model": str(meta.model),
                        "type": str(getattr(meta, "type", "decision")),
                    }
                )

        wfs = self.engine.list_workflows()
        return web.json_response(
            {
                "ok": True,
                "url": f"http://{self.host}:{self.port}",
                "workflow_count": len(wfs),
                "enabled_count": sum(1 for w in wfs if w.get("enabled")),
                "trace_count": len(self.engine.traces),
                "default_decision_provider": default_dp or self.engine.default_provider_id,
                "decision_providers": decision_providers,
                "trust_mode_allow_http": self.engine.trust_mode_allow_http,
                "traffic_telemetry": self.engine.get_traffic_telemetry(),
            }
        )

    async def _handle_sessions(self, _request: web.Request) -> web.Response:
        return web.json_response({"ok": True, "sessions": self.engine.list_sessions()})

    async def _handle_list_workflows(self, request: web.Request) -> web.Response:
        sid = str(request.query.get("session_id", "") or "").strip()
        inc_global = str(request.query.get("include_global", "false")).lower() == "true"
        if not sid or sid == "all":
            wfs = self.engine.list_workflows()
        else:
            wfs = self.engine.list_workflows(session_id=sid, include_global=inc_global)
        return web.json_response({"ok": True, "workflows": wfs})

    async def _handle_clone_workflow(self, request: web.Request) -> web.Response:
        wf_id = request.match_info["wf_id"]
        try:
            body = await request.json()
            target_sid = str(body.get("session_id", "") or "").strip()
            new_id = str(body.get("new_id", "") or "").strip()
            enabled = bool(body.get("enabled", False))
            wf = self.engine.clone_workflow_to_session(
                wf_id, target_sid, new_id=new_id, enabled=enabled
            )
            return web.json_response({"ok": True, "workflow": wf.to_dict()})
        except Exception as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=400)

    async def _handle_templates(self, _request: web.Request) -> web.Response:
        return web.json_response({"ok": True, "templates": default_starter_workflows()})

    async def _handle_validate(self, request: web.Request) -> web.Response:
        try:
            body = await request.json()
            wf = WorkflowSpec.from_dict(body)
            waves = validate_and_toposort(wf)
            return web.json_response(
                {
                    "ok": True,
                    "layers": [[n.id for n in wave] for wave in waves],
                }
            )
        except Exception as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=400)

    async def _handle_upsert_workflow(self, request: web.Request) -> web.Response:
        try:
            body = await request.json()
            wf_id = request.match_info.get("wf_id")
            if wf_id and not body.get("id"):
                body["id"] = wf_id
            wf = self.engine.upsert_workflow(body)
            return web.json_response({"ok": True, "workflow": wf.to_dict()})
        except Exception as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=400)

    async def _handle_delete_workflow(self, request: web.Request) -> web.Response:
        wf_id = request.match_info["wf_id"]
        deleted = self.engine.delete_workflow(wf_id)
        if not deleted:
            return web.json_response(
                {"ok": False, "error": f"工作流 {wf_id} 不存在"}, status=404
            )
        return web.json_response({"ok": True, "deleted": wf_id})

    async def _handle_toggle_workflow(self, request: web.Request) -> web.Response:
        wf_id = request.match_info["wf_id"]
        try:
            body = await request.json()
            enabled = bool(body.get("enabled", True))
            wf = self.engine.toggle_workflow(wf_id, enabled)
            return web.json_response({"ok": True, "workflow": wf.to_dict()})
        except KeyError as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=404)
        except Exception as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=400)

    async def _handle_dry_run(self, request: web.Request) -> web.Response:
        wf_id = request.match_info["wf_id"]
        wf = self.engine.get_workflow(wf_id)
        if wf is None:
            return web.json_response(
                {"ok": False, "error": f"工作流 {wf_id} 不存在"}, status=404
            )
        try:
            body = await request.json()
            # Allow inline unsaved workflow override during editing
            if isinstance(body.get("workflow"), dict):
                wf = WorkflowSpec.from_dict(body["workflow"])
                validate_and_toposort(wf)
            ev_raw = body.get("event") if isinstance(body.get("event"), dict) else body
            text = str(ev_raw.get("text", "") or "")
            import re

            urls = list(ev_raw.get("urls") or re.findall(r"https?://[^\s<>\"'\]）]+", text, re.I))
            images = list(ev_raw.get("images") or [])
            if ev_raw.get("image_url"):
                images.append(str(ev_raw["image_url"]).strip())
            packet: dict[str, Any] = {
                "session_id": str(ev_raw.get("session_id") or (wf.session_id if wf.session_id != "global" else f"group:{ev_raw.get('group_id') or '100001'}")),
                "event_type": str(ev_raw.get("event_type") or "message.group"),
                "post_type": "message",
                "sub_type": str(ev_raw.get("sub_type") or ""),
                "group_id": str(ev_raw.get("group_id") or "100001"),
                "user_id": str(ev_raw.get("user_id") or "200002"),
                "sender_name": str(ev_raw.get("sender_name") or "测试群友"),
                "sender_role": str(ev_raw.get("sender_role") or "member"),
                "is_admin": bool(ev_raw.get("is_admin", False)),
                "message_id": str(ev_raw.get("message_id") or f"sim_{int(time.time())}"),
                "text": text,
                "urls": urls,
                "images": images,
                "audios": list(ev_raw.get("audios") or []),
                "videos": list(ev_raw.get("videos") or []),
                "files": list(ev_raw.get("files") or []),
                "at_ids": list(ev_raw.get("at_ids") or []),
                "reply_id": str(ev_raw.get("reply_id") or ""),
                "emoji_id": str(ev_raw.get("emoji_id") or ""),
                "emoji_count": int(ev_raw.get("emoji_count", 0) or 0),
                "flag": str(ev_raw.get("flag") or "sim_flag_001"),
                "comment": str(ev_raw.get("comment") or text),
                "timestamp": time.time(),
                "raw": {},
            }
            trace = await self.engine.execute_workflow(wf, packet, dry_run=True)
            return web.json_response({"ok": True, "trace": trace.to_dict()})
        except Exception as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=400)

    async def _handle_traces(self, request: web.Request) -> web.Response:
        limit = int(request.query.get("limit", "40"))
        wf_id = str(request.query.get("workflow_id", "") or "").strip()
        sid = str(request.query.get("session_id", "") or "").strip()
        return web.json_response(
            {
                "ok": True,
                "traces": self.engine.get_recent_traces(
                    limit=limit, workflow_id=wf_id, session_id=sid
                ),
            }
        )

    async def _handle_get_singularity(self, _request: web.Request) -> web.Response:
        return web.json_response({"ok": True, **self.engine.singularity.snapshot()})

    async def _handle_update_singularity(self, request: web.Request) -> web.Response:
        try:
            body = await request.json()
            cfg = self.engine.singularity.update_config(body if isinstance(body, dict) else {}, save=True)
            return web.json_response({"ok": True, "config": cfg})
        except Exception as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=400)
