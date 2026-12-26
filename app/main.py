from __future__ import annotations

import asyncio
import platform
import secrets
from contextlib import asynccontextmanager
from datetime import date
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlparse
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request, Security
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.security import APIKeyHeader
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool

from app.config import Settings
from app.database import Database
from app.events import ScanEventBus
from app.models import (
    CompareResponse,
    CustomRuleCreateRequest,
    ScanAcceptedResponse,
    ScanRequest,
)
from app.scanner.pipeline import ScanPipeline
from app.scanner.tier3_browser import check_camoufox_status, check_playwright_status
from app.scanner.tier5_rules import RuleEngine
from app.security import SSRFError, validate_url_syntax
from scripts.sync_rules import sync_community_rules

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def create_app(
    settings: Settings | None = None,
    database: str | None = None,
    token: str | None = None,
) -> FastAPI:
    cfg = settings or Settings()
    if database is not None:
        cfg.database_url = database
    if token is not None:
        cfg.app_access_token = token
    cfg.ensure_dirs()

    db = Database(cfg.database_url)
    event_bus = ScanEventBus()
    rule_engine = RuleEngine()
    rule_engine.load(cfg.rules_dir)
    pipeline = ScanPipeline(cfg, db, event_bus, rule_engine)
    active_tasks: set[asyncio.Task[Any]] = set()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        # Jobs live in memory; anything queued/running at boot is stuck.
        try:
            db.mark_interrupted_scans_failed()
        except Exception:
            pass
        if cfg.retention_days > 0:
            db.cleanup_expired(cfg.retention_days, cfg.screenshot_dir)

        async def _retention_loop() -> None:
            while True:
                await asyncio.sleep(24 * 3600)
                if cfg.retention_days > 0:
                    try:
                        await run_in_threadpool(
                            db.cleanup_expired, cfg.retention_days, cfg.screenshot_dir
                        )
                    except Exception:
                        pass

        retention_task = asyncio.create_task(_retention_loop())
        try:
            yield
        finally:
            retention_task.cancel()
            for task in list(active_tasks):
                task.cancel()
            if active_tasks:
                await asyncio.gather(*active_tasks, return_exceptions=True)
            db.dispose()

    app = FastAPI(
        title="TechScan — Deep Tech Stack Scanner API",
        version="2.0.0",
        description=(
            "Personal deep web technology stack scanner with 5-tier recon pipeline "
            "(DNS/TLS, HTTP/Probes, Headless Playwright, Deep Crawl & Safe Cart Probe, "
            "Multi-source Wappalyzer + Custom Rule Engine & Unknown SDK Discovery)."
        ),
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.db = db
    app.state.event_bus = event_bus
    app.state.rule_engine = rule_engine
    app.state.pipeline = pipeline

    def _verify_token(candidate: str | None) -> bool:
        if not cfg.app_access_token:
            return True
        return secrets.compare_digest((candidate or "").encode(), cfg.app_access_token.encode())

    async def authenticate(
        request: Request,
        header_key: str | None = Security(api_key_header),
    ) -> None:
        if not cfg.app_access_token:
            return
        path = request.url.path
        allow_query_key = path.endswith("/events") or "/screenshots/" in path
        candidate = header_key or (request.query_params.get("api_key") if allow_query_key else None)
        if not _verify_token(candidate):
            raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key")

    api = APIRouter(prefix="/api/v1", dependencies=[Depends(authenticate)])

    # Minimal liveness probe (public for Docker/k8s).
    @app.get("/health", tags=["health"])
    def liveness() -> dict[str, str]:
        return {"status": "ok"}

    # Detailed runtime health is behind API auth when APP_ACCESS_TOKEN is enabled.
    @api.get("/health", tags=["health"])
    def health() -> dict[str, Any]:
        pw_status = check_playwright_status()
        cam_status = check_camoufox_status()
        return {
            "status": "ok",
            "sqlite": db.journal_mode(),
            "auth_enabled": bool(cfg.app_access_token),
            "architecture": platform.machine(),
            "python_version": platform.python_version(),
            "playwright": pw_status,
            "camoufox": cam_status,
            "rules": rule_engine.summary(),
            "concurrency": {
                "max_browsers": cfg.max_concurrent_browsers,
                "max_fast_scans": cfg.max_concurrent_fast_scans,
            },
            "retention_days": cfg.retention_days,
        }

    @api.get("/rules")
    def get_rules(
        search: str = "",
        source: Literal["community", "custom", "merged"] | None = None,
        limit: Annotated[int, Query(ge=1, le=2000)] = 500,
    ) -> dict[str, Any]:
        return rule_engine.catalog_view(search=search, source=source, limit=limit)

    @api.post("/rules/custom", status_code=201)
    async def add_custom_rule(payload: CustomRuleCreateRequest) -> dict[str, Any]:
        """Promote an unknown domain/pattern into data/rules/custom/overlay.json and reload."""
        import json as _json
        import os as _os
        import re as _re
        import tempfile as _tempfile

        raw_pat = payload.domain_pattern.strip()
        # Escape plain hostnames (e.g. sdk.vendor.io) so dots match literally.
        if _re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}", raw_pat):
            pattern_str = _re.escape(raw_pat.lower())
        else:
            try:
                _re.compile(raw_pat)
            except _re.error as exc:
                raise HTTPException(status_code=400, detail=f"Invalid regex pattern: {exc}")
            pattern_str = raw_pat

        overlay_path = cfg.rules_dir / "custom" / "overlay.json"
        overlay_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            existing: dict[str, Any] = (
                _json.loads(overlay_path.read_text(encoding="utf-8"))
                if overlay_path.exists()
                else {}
            )
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Could not read overlay.json: {exc}")

        rule_name = payload.name.strip()
        entry = dict(existing.get(rule_name) or {})
        cats = list(dict.fromkeys([*(entry.get("categories") or []), payload.category.strip()]))
        entry["categories"] = cats
        for sig in payload.signal_types:
            prev = entry.get(sig) or []
            if isinstance(prev, str):
                prev = [prev]
            entry[sig] = list(dict.fromkeys([*prev, pattern_str]))
        existing[rule_name] = entry

        with _tempfile.NamedTemporaryFile(
            dir=overlay_path.parent, mode="w", encoding="utf-8", delete=False, suffix=".tmp"
        ) as tmp:
            _json.dump(existing, tmp, ensure_ascii=False, indent=2)
            tmp_path = tmp.name
        _os.replace(tmp_path, overlay_path)

        await run_in_threadpool(rule_engine.load, cfg.rules_dir)
        return {"saved": True, "name": rule_name, "pattern": pattern_str, "rules": rule_engine.summary()}

    @api.post("/rules/sync")
    async def sync_rules(
        local_json: str | None = Query(default=None, description="Optional server-local JSON rule file path"),
    ) -> dict[str, Any]:
        try:
            if local_json:
                # Only allow rule files inside the configured rules dir or the
                # project data dir — never arbitrary paths on the host.
                from app.config import BASE_DIR

                candidate = Path(local_json).resolve()
                allowed_roots = [cfg.rules_dir.resolve(), (BASE_DIR / "data").resolve()]
                if not any(candidate == r or r in candidate.parents for r in allowed_roots):
                    raise HTTPException(
                        status_code=400,
                        detail="local_json must be inside the data/rules directory",
                    )
                meta = await run_in_threadpool(
                    sync_community_rules,
                    cfg.rules_dir,
                    None,
                    candidate,
                )
            else:
                meta = await run_in_threadpool(sync_community_rules, cfg.rules_dir)
            await run_in_threadpool(rule_engine.load, cfg.rules_dir)
            return {"synced": True, "meta": meta, "rules": rule_engine.summary()}
        except HTTPException:
            raise
        except Exception as exc:
            # Even if remote download fails, keep current rules loaded
            raise HTTPException(status_code=502, detail=f"Rule sync failed: {exc}")

    @api.post("/maintenance/cleanup")
    def cleanup(days: Annotated[int, Query(ge=1, le=3650)] | None = None) -> dict[str, Any]:
        retention = days if days is not None else cfg.retention_days
        removed = db.cleanup_expired(retention, cfg.screenshot_dir)
        return {"deleted_scans": removed, "retention_days": retention}

    @api.post("/scans", status_code=202)
    async def create_scan(
        req: ScanRequest,
        wait: bool = Query(default=False, description="Wait for completion and return full report"),
    ) -> Any:
        try:
            validate_url_syntax(req.url)
        except SSRFError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        job_id = str(uuid4())
        domain = (urlparse(req.url).hostname or "").lower()
        db.create_scan(job_id=job_id, url=req.url, domain=domain, depth=req.depth)
        event_bus.publish(job_id, "progress", f"Queued {req.depth} scan for {domain}", progress=1, tier=0)

        if wait:
            report = await pipeline.execute(job_id, req)
            return JSONResponse(status_code=201, content=report)

        task = asyncio.create_task(pipeline.execute(job_id, req))
        active_tasks.add(task)
        task.add_done_callback(active_tasks.discard)

        return ScanAcceptedResponse(
            id=job_id,
            job_id=job_id,
            status="queued",
            domain=domain,
            url=req.url,
            events_url=f"/api/v1/scans/{job_id}/events",
            result_url=f"/api/v1/scans/{job_id}",
        )

    # IMPORTANT: /scans/compare MUST be registered before /scans/{job_id}
    @api.get("/scans/compare", response_model=CompareResponse)
    def compare_scans(a: UUID = Query(...), b: UUID = Query(...)) -> dict[str, Any]:
        rep_a = db.get_scan(str(a))
        rep_b = db.get_scan(str(b))
        if rep_a is None or rep_b is None:
            raise HTTPException(status_code=404, detail="One or both scan IDs were not found")

        tech_a = {t["name"]: t for t in rep_a.get("technologies") or []}
        tech_b = {t["name"]: t for t in rep_b.get("technologies") or []}

        added = [
            {
                "name": name,
                "version": tech_b[name].get("version"),
                "display_group": tech_b[name].get("display_group"),
                "confidence": tech_b[name].get("confidence"),
            }
            for name in sorted(tech_b.keys() - tech_a.keys())
        ]
        removed = [
            {
                "name": name,
                "version": tech_a[name].get("version"),
                "display_group": tech_a[name].get("display_group"),
                "confidence": tech_a[name].get("confidence"),
            }
            for name in sorted(tech_a.keys() - tech_b.keys())
        ]
        version_changed = []
        unchanged_count = 0
        for name in sorted(tech_a.keys() & tech_b.keys()):
            va = tech_a[name].get("version")
            vb = tech_b[name].get("version")
            if va != vb:
                version_changed.append(
                    {
                        "name": name,
                        "display_group": tech_b[name].get("display_group"),
                        "from_version": va,
                        "to_version": vb,
                    }
                )
            else:
                unchanged_count += 1

        score_a = int((rep_a.get("summary") or {}).get("security_score", 0))
        score_b = int((rep_b.get("summary") or {}).get("security_score", 0))
        chal_a = set(rep_a.get("challenge_detected") or [])
        chal_b = set(rep_b.get("challenge_detected") or [])

        return {
            "scan_a": {
                "id": rep_a.get("id"),
                "domain": rep_a.get("domain"),
                "url": rep_a.get("url"),
                "created_at": rep_a.get("created_at"),
                "scan_status": rep_a.get("scan_status"),
                "technology_count": len(tech_a),
                "security_score": score_a,
            },
            "scan_b": {
                "id": rep_b.get("id"),
                "domain": rep_b.get("domain"),
                "url": rep_b.get("url"),
                "created_at": rep_b.get("created_at"),
                "scan_status": rep_b.get("scan_status"),
                "technology_count": len(tech_b),
                "security_score": score_b,
            },
            "added": added,
            "removed": removed,
            "version_changed": version_changed,
            "unchanged_count": unchanged_count,
            "security_score_diff": score_b - score_a,
            "challenge_diff": {
                "added": sorted(chal_b - chal_a),
                "removed": sorted(chal_a - chal_b),
            },
        }

    @api.get("/scans")
    def list_scans(
        domain: str = "",
        status: Literal["queued", "running", "completed", "partial", "challenged", "blocked", "failed"] | None = None,
        day: date | None = None,
        date_from: date | None = None,
        date_to: date | None = None,
        page: Annotated[int, Query(ge=1, le=100_000)] = 1,
        size: Annotated[int, Query(ge=1, le=100)] = 20,
    ) -> dict[str, Any]:
        return db.list_scans(
            domain=domain,
            status=status,
            day=day.isoformat() if day else None,
            date_from=date_from.isoformat() if date_from else None,
            date_to=date_to.isoformat() if date_to else None,
            page=page,
            size=size,
        )

    @api.get("/scans/{job_id}")
    def get_scan(job_id: UUID) -> dict[str, Any]:
        record = db.get_scan(str(job_id))
        if record is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        return record

    @api.get("/scans/{job_id}/events")
    async def scan_events(job_id: UUID) -> StreamingResponse:
        jid = str(job_id)
        if db.get_scan(jid) is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        return StreamingResponse(
            event_bus.subscribe(jid),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @api.get("/scans/{job_id}/export")
    def export_scan(job_id: UUID, format: Literal["json"] = "json") -> JSONResponse:
        record = db.get_scan(str(job_id))
        if record is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        return JSONResponse(
            content=record,
            headers={"Content-Disposition": f'attachment; filename="techscan-{job_id}.json"'},
        )

    @api.get("/scans/{job_id}/screenshots/{filename}")
    def get_screenshot(job_id: UUID, filename: str) -> FileResponse:
        if "/" in filename or "\\" in filename or ".." in filename or not filename.endswith(".jpg"):
            raise HTTPException(status_code=400, detail="Invalid screenshot filename")
        target = (cfg.screenshot_dir / str(job_id) / filename).resolve()
        allowed_root = (cfg.screenshot_dir / str(job_id)).resolve()
        if target.parent != allowed_root or not target.exists():
            raise HTTPException(status_code=404, detail="Screenshot not found")
        return FileResponse(target, media_type="image/jpeg")

    @api.delete("/scans/{job_id}", status_code=204)
    def delete_scan(job_id: UUID) -> None:
        if not db.delete_scan(str(job_id), cfg.screenshot_dir):
            raise HTTPException(status_code=404, detail="Scan not found")

    app.include_router(api)

    # Serve built React frontend if available
    dist_dir = cfg.frontend_dist_dir
    if cfg.serve_frontend and dist_dir.exists() and (dist_dir / "index.html").exists():
        assets_dir = dist_dir / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/{full_path:path}", include_in_schema=False)
        def serve_spa(full_path: str):
            if full_path.startswith(("api/", "docs", "openapi.json", "redoc")):
                raise HTTPException(status_code=404, detail="Not found")
            candidate = (dist_dir / full_path).resolve()
            if full_path and candidate.is_file() and dist_dir.resolve() in candidate.parents:
                return FileResponse(candidate)
            return FileResponse(dist_dir / "index.html")

    return app
