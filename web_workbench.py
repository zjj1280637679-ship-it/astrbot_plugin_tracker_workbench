from __future__ import annotations

import hmac
import json
import secrets
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from aiohttp import web

from astrbot.api import logger

from .dag_engine import (
    TrackerWorkflowEngine,
    WorkflowSpec,
    collect_workflow_warnings,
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
        *,
        skip_local_config_sync: bool = False,
    ) -> None:
        self.engine = engine
        self.context = context
        self.host = host
        self.port = int(port)
        self.skip_local_config_sync = bool(skip_local_config_sync)
        self._ctrl_token = "wb_loc_" + secrets.token_urlsafe(24)
        self._session_id = "wb_sid_" + secrets.token_urlsafe(24)
        self._tickets: dict[str, float] = {}
        self._runner: web.AppRunner | None = None
        self._site: web.TCPSite | None = None
        self.app = self._build_app()

    def _is_allowed_host(self, raw_host: str) -> bool:
        h = (raw_host or "").strip().lower()
        if not h:
            return False
        try:
            parsed = urlsplit(f"http://{h}")
            hostname = (parsed.hostname or "").lower()
            port = parsed.port
        except ValueError:
            return False
        if hostname not in ("127.0.0.1", "localhost", "::1"):
            return False
        return port in (None, self.port)

    @staticmethod
    def _is_allowed_origin(origin: str) -> bool:
        raw = (origin or "").strip().lower().rstrip("/")
        if not raw:
            return True
        try:
            parsed = urlsplit(raw)
        except ValueError:
            return False
        if parsed.scheme not in ("http", "https"):
            return False
        host = (parsed.hostname or "").lower()
        return host in ("127.0.0.1", "localhost", "::1", "tauri.localhost")

    def _has_valid_ctrl_token(self, request: web.Request) -> bool:
        tok = (request.headers.get("X-Tracker-Ctrl-Token") or "").strip()
        return bool(tok and hmac.compare_digest(tok, self._ctrl_token))

    def _has_valid_session_header(self, request: web.Request) -> bool:
        sid = (request.headers.get("X-Tracker-Session") or "").strip()
        return bool(sid and hmac.compare_digest(sid, self._session_id))

    def _has_valid_cookie(self, request: web.Request) -> bool:
        sid = (request.cookies.get("_wb_sid") or "").strip()
        return bool(sid and hmac.compare_digest(sid, self._session_id))

    def _has_valid_auth(self, request: web.Request, *, allow_cookie: bool = True) -> bool:
        if self._has_valid_ctrl_token(request) or self._has_valid_session_header(request):
            return True
        if allow_cookie and self._has_valid_cookie(request):
            return True
        return False

    def _render_ui_html(self, *, inject_session: bool = False) -> str:
        html = UI_HTML_PATH.read_text(encoding="utf-8")
        if inject_session:
            token_script = (
                f"<script>window.__WB_SESSION__ = {json.dumps(self._session_id)};</script>"
            )
            if "<head>" in html:
                html = html.replace("<head>", f"<head>\n{token_script}", 1)
            else:
                html = token_script + "\n" + html
        return html

    def _mint_ticket(self) -> str:
        now = time.monotonic()
        self._tickets = {k: exp for k, exp in self._tickets.items() if exp > now}
        tkt = "wb_tkt_" + secrets.token_urlsafe(24)
        self._tickets[tkt] = now + 30.0
        return tkt

    def _build_app(self) -> web.Application:
        @web.middleware
        async def _loopback_csrf_guard(
            request: web.Request, handler: Any
        ) -> web.StreamResponse:
            # 1. DNS Rebinding guard (supports IPv6 [::1]:port via urlsplit)
            if not self._is_allowed_host(request.headers.get("Host", "") or request.host):
                return web.json_response({"ok": False, "error": "Forbidden host"}, status=403)

            # 2. Strict loopback/Tauri Origin whitelist + conditional Origin: null for sandboxed plugin iframe
            origin = request.headers.get("Origin", "").strip()
            is_null_origin = origin.lower() == "null"
            if origin and not is_null_origin and not self._is_allowed_origin(origin):
                return web.json_response({"ok": False, "error": "Cross-origin request blocked"}, status=403)

            cors_headers: dict[str, str] = {"Vary": "Origin"}
            if request.method == "OPTIONS":
                if is_null_origin:
                    req_hdr_tokens = {
                        h.strip().lower()
                        for h in (request.headers.get("Access-Control-Request-Headers") or "").split(",")
                        if h.strip()
                    }
                    if not (req_hdr_tokens & {"x-tracker-ctrl-token", "x-tracker-session"}):
                        return web.json_response(
                            {"ok": False, "error": "Cross-origin request blocked"},
                            status=403,
                        )
                    cors_headers.update(
                        {
                            "Access-Control-Allow-Origin": "null",
                            "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
                            "Access-Control-Allow-Headers": "Content-Type, X-Tracker-Ctrl-Token, X-Tracker-Session",
                        }
                    )
                    return web.Response(status=204, headers=cors_headers)

                if origin:
                    req_hdrs = (
                        request.headers.get("Access-Control-Request-Headers")
                        or "X-Tracker-Ctrl-Token, X-Tracker-Session, Content-Type, Accept"
                    )
                    cors_headers.update(
                        {
                            "Access-Control-Allow-Origin": origin,
                            "Access-Control-Allow-Credentials": "true",
                            "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
                            "Access-Control-Allow-Headers": req_hdrs,
                        }
                    )
                return web.Response(status=204, headers=cors_headers)

            # 3. Route authentication (Origin: null NEVER allows unauthenticated or cookie-only requests)
            if request.path == "/enter":
                pass
            elif request.path == "/api/session_ticket":
                if not self._has_valid_ctrl_token(request):
                    status = 403 if is_null_origin else 401
                    err_msg = "Cross-origin request blocked" if is_null_origin else "Unauthorized"
                    return web.json_response({"ok": False, "error": err_msg}, status=status)
            else:
                if is_null_origin:
                    if not self._has_valid_auth(request, allow_cookie=False):
                        return web.json_response(
                            {"ok": False, "error": "Cross-origin request blocked"},
                            status=403,
                        )
                elif not self._has_valid_auth(request, allow_cookie=True):
                    return web.json_response({"ok": False, "error": "Unauthorized"}, status=401)

            if is_null_origin:
                cors_headers["Access-Control-Allow-Origin"] = "null"
            elif origin:
                cors_headers.update(
                    {
                        "Access-Control-Allow-Origin": origin,
                        "Access-Control-Allow-Credentials": "true",
                        "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
                        "Access-Control-Allow-Headers": "Content-Type, X-Tracker-Ctrl-Token, X-Tracker-Session",
                    }
                )

            resp = await handler(request)
            if not resp.prepared:
                for k, v in cors_headers.items():
                    resp.headers[k] = v
            return resp

        app = web.Application(middlewares=[_loopback_csrf_guard])
        app.router.add_get("/", self._handle_index)
        app.router.add_get("/enter", self._handle_enter)
        app.router.add_post("/api/session_ticket", self._handle_session_ticket)
        app.router.add_get("/api/status", self._handle_status)
        app.router.add_get("/api/subagents", self._handle_list_subagents)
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

    async def _handle_session_ticket(self, _request: web.Request) -> web.Response:
        return web.json_response({"ok": True, "ticket": self._mint_ticket(), "expires_in": 30})

    async def _handle_enter(self, request: web.Request) -> web.Response:
        ticket = (request.query.get("ticket") or "").strip()
        now = time.monotonic()
        exp = self._tickets.pop(ticket, None)
        if exp is None or exp <= now:
            return web.json_response({"ok": False, "error": "Invalid or expired ticket"}, status=401)
        if not UI_HTML_PATH.exists():
            return web.Response(text="workbench_ui.html not found", status=500)
        resp = web.Response(
            text=self._render_ui_html(inject_session=True),
            status=200,
            content_type="text/html",
            charset="utf-8",
            headers={
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
            },
        )
        resp.set_cookie(
            "_wb_sid",
            self._session_id,
            httponly=True,
            samesite="Lax",
            path="/",
        )
        return resp

    async def _handle_open_external(self, request: web.Request) -> web.Response:
        import webbrowser
        tkt = self._mint_ticket()
        url = f"http://{self.host}:{self.port}/enter?ticket={quote(tkt)}"
        webbrowser.open(url)
        return web.json_response({"ok": True, "url": f"http://{self.host}:{self.port}/"})

    def _sync_plugin_page_config(self) -> None:
        if self.skip_local_config_sync:
            return
        try:
            cfg_js = Path(__file__).resolve().parent / "views" / "dashboard" / "local_config.js"
            cfg_js.parent.mkdir(parents=True, exist_ok=True)
            url = f"http://{self.host}:{self.port}"
            cfg_js.write_text(
                f"window.__TRACKER_WORKBENCH_URL__ = {json.dumps(url)};\n"
                f"window.__TRACKER_WORKBENCH_TOKEN__ = {json.dumps(self._ctrl_token)};\n",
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

    async def _handle_list_subagents(self, _request: web.Request) -> web.Response:
        """Read-only sanitized subagent catalog (never exposes system_prompt or secrets)."""
        try:
            items = await self.engine.list_available_subagents()
            return web.json_response({"ok": True, "subagents": items})
        except Exception as exc:
            return web.json_response({"ok": False, "error": str(exc), "subagents": []}, status=500)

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
                    "warnings": collect_workflow_warnings(wf),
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
            return web.json_response(
                {
                    "ok": True,
                    "workflow": wf.to_dict(),
                    "warnings": collect_workflow_warnings(wf),
                }
            )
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
            execute_subagents = bool(body.get("execute_subagents", False))
            trace = await self.engine.execute_workflow(
                wf, packet, dry_run=True, execute_subagents=execute_subagents
            )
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
