from __future__ import annotations

import asyncio
import json

from fastapi import APIRouter, Header
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from api.support import require_admin
from services.register_service import register_service


class RegisterConfigRequest(BaseModel):
    mail: dict | None = None
    proxy: str | None = None
    total: int | None = None
    threads: int | None = None
    mode: str | None = None
    target_quota: int | None = None
    target_available: int | None = None
    check_interval: int | None = None


class OutlookPoolResetRequest(BaseModel):
    scope: str | None = None


class DomainDisableRequest(BaseModel):
    domain: str | None = None
    provider: str | None = None
    disabled: bool = True


class AutoDisableConfigRequest(BaseModel):
    enabled: bool | None = None
    min_attempts: int | None = None
    min_success_rate: float | None = None


def create_router() -> APIRouter:
    router = APIRouter()

    @router.get("/api/register")
    async def get_register_config(authorization: str | None = Header(default=None)):
        require_admin(authorization)
        return {"register": register_service.get()}

    @router.post("/api/register")
    async def update_register_config(body: RegisterConfigRequest, authorization: str | None = Header(default=None)):
        require_admin(authorization)
        return {"register": register_service.update(body.model_dump(exclude_none=True))}

    @router.post("/api/register/start")
    async def start_register(authorization: str | None = Header(default=None)):
        require_admin(authorization)
        return {"register": register_service.start()}

    @router.post("/api/register/stop")
    async def stop_register(authorization: str | None = Header(default=None)):
        require_admin(authorization)
        return {"register": register_service.stop()}

    @router.post("/api/register/reset")
    async def reset_register(authorization: str | None = Header(default=None)):
        require_admin(authorization)
        return {"register": register_service.reset()}

    @router.post("/api/register/outlook-pool/reset")
    async def reset_outlook_pool(body: OutlookPoolResetRequest, authorization: str | None = Header(default=None)):
        require_admin(authorization)
        return {"register": register_service.reset_outlook_pool(body.scope or "all")}

    @router.get("/api/register/events")
    async def register_events(token: str = ""):
        require_admin(f"Bearer {token}")

        async def stream():
            last = ""
            while True:
                payload = json.dumps(register_service.get(), ensure_ascii=False)
                if payload != last:
                    last = payload
                    yield f"data: {payload}\n\n"
                await asyncio.sleep(0.5)

        return StreamingResponse(stream(), media_type="text/event-stream")

    # ── 域名/提供商统计与管理 ──────────────────────────

    @router.get("/api/register/domain-stats")
    async def get_domain_stats(authorization: str | None = Header(default=None)):
        require_admin(authorization)
        cfg = register_service.get()
        return {
            "domain_stats": cfg.get("domain_stats", {}),
            "provider_stats": cfg.get("provider_stats", {}),
            "disabled_domains": cfg.get("disabled_domains", []),
            "disabled_providers": cfg.get("disabled_providers", []),
            "auto_disable": cfg.get("auto_disable", {}),
        }

    @router.post("/api/register/domain/disable")
    async def set_domain_disabled(
        body: DomainDisableRequest,
        authorization: str | None = Header(default=None),
    ):
        require_admin(authorization)
        if body.domain:
            return register_service.set_domain_disabled(body.domain, body.disabled)
        if body.provider:
            return register_service.set_provider_disabled(body.provider, body.disabled)
        return {"error": "请提供 domain 或 provider"}

    @router.post("/api/register/domain-stats/reset")
    async def reset_domain_stats(authorization: str | None = Header(default=None)):
        require_admin(authorization)
        return register_service.reset_domain_stats()

    @router.post("/api/register/auto-disable")
    async def update_auto_disable_config(
        body: AutoDisableConfigRequest,
        authorization: str | None = Header(default=None),
    ):
        require_admin(authorization)
        updates = {}
        if body.enabled is not None:
            updates["enabled"] = body.enabled
        if body.min_attempts is not None:
            updates["min_attempts"] = max(1, body.min_attempts)
        if body.min_success_rate is not None:
            updates["min_success_rate"] = max(0.0, min(100.0, body.min_success_rate))
        if updates:
            current = register_service.get().get("auto_disable", {})
            register_service.update({"auto_disable": {**current, **updates}})
        return register_service.get()

    return router
