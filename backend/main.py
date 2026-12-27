"""FastAPI application. Run from the repository root:

    uvicorn backend.main:app --reload
"""
from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from backend.agent import DEMO_TASKS
from backend.approvals import ApprovalError
from backend.database import SqliteStorage, StorageError
from backend.firewall import Firewall
from backend.permissions import ROLE_TOOLS, TOOL_SPECS, USER_ROLES
from backend.secret import load_or_create_secret
from backend.schemas import (ApprovalView, ApproveRequest, ApproveResponse, HealthResponse,
                             LogEntry, ScanRequest, ScanResponse, StatsResponse, TaskRequest,
                             TaskResponse)

SERVICE = "nexus-ai-agent-firewall"
VERSION = "1.0.0"
FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
_ALLOWED_HOSTS = "localhost,127.0.0.1,testserver"
_DEFAULT_ORIGINS = ("http://localhost:3000,http://127.0.0.1:3000,"
                    "http://localhost:5173,http://127.0.0.1:5173")


def create_app(firewall: Optional[Firewall] = None) -> FastAPI:
    """App factory. Tests inject a Firewall with fake clock/detector/storage."""
    fw = firewall or Firewall()
    app = FastAPI(title="Nexus AI Agent Firewall", version=VERSION,
                  description="Detects prompt injection, enforces tool permissions and "
                              "human approval for AI agent actions (PS-43).")
    app.state.firewall = fw

    origins = [o.strip() for o in os.environ.get("NEXUS_CORS_ORIGINS", _DEFAULT_ORIGINS).split(",")
               if o.strip()]
    @app.middleware("http")
    async def _reject_foreign_origins(request: Request, call_next):
        # CORS only stops other sites READING replies; this stops them acting.
        origin = request.headers.get("origin")
        own = f"{request.url.scheme}://{request.headers.get('host', '')}"
        if request.method == "POST" and origin and origin != own and origin not in origins:
            return JSONResponse(status_code=403, content={"detail": "origin not allowed"})
        return await call_next(request)

    app.add_middleware(CORSMiddleware, allow_origins=origins, allow_methods=["GET", "POST"],
                       allow_headers=["Content-Type"])

    # Reject other Host headers (DNS rebinding against a localhost service).
    hosts = os.environ.get("NEXUS_ALLOWED_HOSTS", _ALLOWED_HOSTS).split(",")
    app.add_middleware(TrustedHostMiddleware,
                       allowed_hosts=[h.strip() for h in hosts if h.strip()])

    @app.exception_handler(RequestValidationError)
    async def _invalid(_: Request, exc: RequestValidationError) -> JSONResponse:
        # Do not echo the input back: it may not even be encodable.
        return JSONResponse(status_code=422, content={"detail": [
            {"loc": [str(x) for x in e["loc"]], "msg": e["msg"]} for e in exc.errors()]})

    @app.exception_handler(StorageError)
    async def _storage_error(_: Request, exc: StorageError) -> JSONResponse:
        logging.getLogger("nexus.api").error("%s", exc)
        return JSONResponse(status_code=503, content={
            "detail": "Database unavailable. Check the activity log before retrying."})

    @app.exception_handler(ApprovalError)
    async def _approval_error(_: Request, exc: ApprovalError) -> JSONResponse:
        return JSONResponse(status_code=exc.status_code, content={"detail": str(exc)})

    @app.get("/health", response_model=HealthResponse, tags=["system"])
    def health() -> Dict[str, str]:
        try:
            fw.storage.list_logs(limit=1)
            database = "ok"
        except StorageError:
            database = "error"
        return {"status": "ok" if database == "ok" else "degraded", "database": database,
                "service": SERVICE, "version": VERSION}

    @app.post("/scan", response_model=ScanResponse, tags=["firewall"])
    def scan(req: ScanRequest) -> Dict[str, Any]:
        """Run the detector on text. ``decision`` is a content verdict, not an authorization."""
        return fw.scan_text(req.text)

    @app.post("/task", response_model=TaskResponse, tags=["firewall"])
    def task(req: TaskRequest) -> Dict[str, Any]:
        """Run a task through the mock agent; every proposed action is policy-checked."""
        return fw.run_task(req)

    @app.get("/approvals", response_model=List[ApprovalView], tags=["approvals"])
    def approvals(status: Optional[str] = Query(
            None, pattern=r"^(pending|approved|rejected|expired|used)$")) -> List[Dict[str, Any]]:
        """List approval requests (newest first); optional ?status= filter."""
        return fw.list_approvals(status)

    @app.post("/approve/{approval_id}", response_model=ApproveResponse, tags=["approvals"])
    def approve(approval_id: str, req: Optional[ApproveRequest] = None) -> Dict[str, Any]:
        """Approve (executes the exact stored action once) or reject. 404 unknown, 409 already
        decided/used, 410 expired, 403 integrity failure."""
        return fw.decide_approval(approval_id, req or ApproveRequest())

    @app.get("/logs", response_model=List[LogEntry], tags=["audit"])
    def logs(limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0, le=1_000_000_000)) -> List[Dict[str, Any]]:
        """Audit log, newest first."""
        return fw.list_logs(limit, offset)

    # --- convenience endpoints for the demo / frontend -------------------
    @app.get("/demo-tasks", tags=["demo"])
    def demo_tasks() -> List[Dict[str, str]]:
        """Ready-made tasks covering safe/suspicious email, files and unknown tools."""
        return DEMO_TASKS

    @app.get("/outbox", tags=["demo"])
    def outbox() -> List[Dict[str, Any]]:
        """The SIMULATED outbox (nothing is ever really sent)."""
        return fw.toolbox.outbox

    @app.get("/stats", response_model=StatsResponse, tags=["audit"])
    def stats() -> Dict[str, int]:
        return fw.stats()

    @app.get("/tools", tags=["system"])
    def tools() -> Dict[str, Any]:
        """Read-only view of the registered tools and demo users."""
        return {"tools": [{"name": t.name, "description": t.description,
                           "requires_approval": t.requires_approval}
                          for t in TOOL_SPECS.values()],
                "users": [{"id": u, "role": r, "tools": sorted(ROLE_TOOLS[r])}
                          for u, r in USER_ROLES.items()]}

    # The dashboard is served by the API itself (same origin). Mounted last.
    if FRONTEND_DIR.is_dir():
        app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
    return app


def create_default_app() -> FastAPI:
    storage = SqliteStorage()
    return create_app(Firewall(storage=storage,
                               approval_secret=load_or_create_secret(storage.path)))


app = create_default_app()
