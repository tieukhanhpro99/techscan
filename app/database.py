from __future__ import annotations

import json
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import (
    Column,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    create_engine,
    delete,
    event,
    func,
    select,
    update,
)
from sqlalchemy.engine import Engine

metadata = MetaData()

scans_table = Table(
    "scans",
    metadata,
    Column("id", String, primary_key=True),
    Column("url", String, nullable=False),
    Column("domain", String, index=True, nullable=False),
    Column("depth", String, nullable=False, default="standard"),
    Column("status", String, index=True, nullable=False, default="queued"),
    Column("technology_count", Integer, nullable=False, default=0),
    Column("challenge_detected", Text, nullable=False, default="[]"),
    Column("cart_probe_status", String, nullable=False, default="not_run"),
    Column("duration_ms", Integer, nullable=False, default=0),
    Column("created_at", String, index=True, nullable=False),
    Column("completed_at", String, nullable=True),
    Column("report", Text, nullable=True),
)


class Database:
    def __init__(self, database_url: str):
        connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
        self.engine: Engine = create_engine(database_url, connect_args=connect_args, future=True)

        if database_url.startswith("sqlite"):
            @event.listens_for(self.engine, "connect")
            def _configure_sqlite(dbapi_conn, _record):
                cursor = dbapi_conn.cursor()
                cursor.execute("PRAGMA busy_timeout=5000")
                cursor.execute("PRAGMA journal_mode=WAL")
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.close()

        self._ensure_schema()

    def _ensure_schema(self) -> None:
        # Handle smooth upgrade from legacy Phase 1 stub schema if present
        with self.engine.begin() as conn:
            if self.engine.dialect.name == "sqlite":
                exists = conn.exec_driver_sql(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='scans'"
                ).scalar()
                if exists:
                    cols = {
                        row[1]
                        for row in conn.exec_driver_sql("PRAGMA table_info(scans)").fetchall()
                    }
                    required = {"id", "url", "domain", "depth", "status", "technology_count",
                                "challenge_detected", "cart_probe_status", "duration_ms",
                                "created_at", "completed_at", "report"}
                    # Non-destructive upgrade: add missing columns, never drop history.
                    _coltype = {
                        "id": "VARCHAR", "url": "VARCHAR", "domain": "VARCHAR",
                        "depth": "VARCHAR", "status": "VARCHAR",
                        "technology_count": "INTEGER", "challenge_detected": "TEXT",
                        "cart_probe_status": "VARCHAR", "duration_ms": "INTEGER",
                        "created_at": "VARCHAR", "completed_at": "VARCHAR", "report": "TEXT",
                    }
                    for col in required - cols:
                        conn.exec_driver_sql(
                            f"ALTER TABLE scans ADD COLUMN {col} {_coltype.get(col, 'TEXT')}"
                        )
            metadata.create_all(conn)

    def journal_mode(self) -> str:
        with self.engine.connect() as conn:
            if self.engine.dialect.name == "sqlite":
                return str(conn.exec_driver_sql("PRAGMA journal_mode").scalar() or "unknown")
            return self.engine.dialect.name

    def create_scan(
        self,
        job_id: str,
        url: str,
        domain: str,
        depth: str,
        created_at: str | None = None,
    ) -> dict[str, Any]:
        ts = created_at or datetime.now(timezone.utc).isoformat()
        with self.engine.begin() as conn:
            conn.execute(
                scans_table.insert().values(
                    id=job_id,
                    url=url,
                    domain=domain.lower(),
                    depth=depth,
                    status="queued",
                    technology_count=0,
                    challenge_detected="[]",
                    cart_probe_status="not_run",
                    duration_ms=0,
                    created_at=ts,
                    completed_at=None,
                    report=None,
                )
            )
        return {
            "id": job_id,
            "url": url,
            "domain": domain.lower(),
            "depth": depth,
            "status": "queued",
            "created_at": ts,
        }

    def set_scan_status(self, job_id: str, status: str) -> None:
        with self.engine.begin() as conn:
            conn.execute(
                update(scans_table).where(scans_table.c.id == job_id).values(status=status)
            )

    def save_report(self, job_id: str, report: dict[str, Any]) -> None:
        summary = report.get("summary") or {}
        with self.engine.begin() as conn:
            conn.execute(
                update(scans_table)
                .where(scans_table.c.id == job_id)
                .values(
                    domain=str(report.get("domain", "")).lower(),
                    status=report.get("scan_status", "completed"),
                    technology_count=int(summary.get("technology_count", len(report.get("technologies", [])))),
                    challenge_detected=json.dumps(report.get("challenge_detected", [])),
                    cart_probe_status=str(
                        (report.get("cart_probe_result") or {}).get("status", "not_run")
                    ),
                    duration_ms=int(report.get("duration_ms", 0)),
                    completed_at=report.get("completed_at"),
                    report=json.dumps(report, ensure_ascii=False),
                )
            )

    def get_scan(self, job_id: str) -> dict[str, Any] | None:
        with self.engine.connect() as conn:
            row = conn.execute(
                select(scans_table).where(scans_table.c.id == job_id)
            ).mappings().first()
        if row is None:
            return None
        if row["report"]:
            return json.loads(row["report"])
        # In-progress skeleton: a complete ScanReport-shaped dict so consumers
        # (UI, /compare, /export) never crash on missing summary/technologies.
        status = row["status"]
        return {
            "id": row["id"],
            "job_id": row["id"],
            "url": row["url"],
            "domain": row["domain"],
            "depth": row["depth"],
            "scan_status": status,
            "status": status,
            "created_at": row["created_at"],
            "completed_at": row["completed_at"],
            "duration_ms": row["duration_ms"] or 0,
            "summary": {
                "domain": row["domain"],
                "url": row["url"],
                "final_url": None,
                "http_status": None,
                "http_version": None,
                "title": None,
                "duration_ms": row["duration_ms"] or 0,
                "technology_count": 0,
                "security_score": 0,
                "security_grade": "F",
                "challenge_detected": json.loads(row["challenge_detected"] or "[]"),
                "bypass_requested": "off",
                "bypass_attempted": False,
                "bypass_succeeded": None,
                "bypass_note": None,
                "cart_probe_status": row["cart_probe_status"],
                "pages_crawled": 0,
                "unmatched_domains_count": 0,
            },
            "technologies": [],
            "technologies_by_group": {},
            "unmatched_signals": {
                "unmatched_third_party_domains": [],
                "interesting_headers": [],
                "interesting_cookies": [],
            },
            "dns": None,
            "tls": None,
            "security_headers": {"headers": {}, "present_count": 0, "total_checked": 6, "score": 0, "grade": "F"},
            "redirect_chain": [],
            "response_headers": {},
            "cookies": [],
            "robots_txt": None,
            "sitemap_xml": None,
            "security_txt": None,
            "favicon": None,
            "probes": [],
            "crawled_pages": [],
            "cart_probe_result": {
                "status": row["cart_probe_status"] or "not_run",
                "reason": "",
                "product_url": None,
                "cart_url": None,
                "checkout_url": None,
                "hard_stop_triggered": False,
                "signals_captured": {},
                "steps": [],
                "screenshots": [],
            },
            "network_requests": [],
            "screenshots": [],
            "challenge_detected": json.loads(row["challenge_detected"] or "[]"),
            "bypass_attempted": False,
            "bypass_succeeded": None,
            "bypass_note": None,
            "tier_errors": {},
            "warnings": [],
            "raw": None,
        }

    def mark_interrupted_scans_failed(self) -> int:
        """At startup, in-memory jobs are gone: queued/running rows are stuck."""
        now = datetime.now(timezone.utc).isoformat()
        with self.engine.begin() as conn:
            result = conn.execute(
                update(scans_table)
                .where(scans_table.c.status.in_(["queued", "running"]))
                .values(status="failed", completed_at=now)
            )
            return int(result.rowcount or 0)

    def list_scans(
        self,
        domain: str = "",
        status: str | None = None,
        day: str | None = None,
        date_from: str | None = None,
        date_to: str | None = None,
        page: int = 1,
        size: int = 20,
    ) -> dict[str, Any]:
        c = scans_table.c
        conditions = []
        if domain.strip():
            conditions.append(c.domain.contains(domain.strip().lower(), autoescape=True))
        if status:
            conditions.append(c.status == status)
        if day:
            conditions.append(c.created_at.startswith(day))
        if date_from:
            conditions.append(c.created_at >= date_from)
        if date_to:
            end_bound = date_to if "T" in date_to else f"{date_to}T23:59:59.999999+00:00"
            conditions.append(c.created_at <= end_bound)

        stmt = select(
            c.id,
            c.url,
            c.domain,
            c.depth,
            c.status,
            c.technology_count,
            c.challenge_detected,
            c.cart_probe_status,
            c.duration_ms,
            c.created_at,
            c.completed_at,
        )
        count_stmt = select(func.count()).select_from(scans_table)
        for cond in conditions:
            stmt = stmt.where(cond)
            count_stmt = count_stmt.where(cond)

        with self.engine.connect() as conn:
            total = int(conn.scalar(count_stmt) or 0)
            rows = (
                conn.execute(
                    stmt.order_by(c.created_at.desc()).offset((page - 1) * size).limit(size)
                )
                .mappings()
                .all()
            )

        items = []
        for row in rows:
            item = dict(row)
            item["challenge_detected"] = json.loads(item.get("challenge_detected") or "[]")
            item["scan_status"] = item.get("status")
            items.append(item)

        return {
            "items": items,
            "total": total,
            "page": page,
            "size": size,
            "has_more": (page * size) < total,
        }

    def delete_scan(self, job_id: str, screenshot_dir: Path | None = None) -> bool:
        with self.engine.begin() as conn:
            result = conn.execute(delete(scans_table).where(scans_table.c.id == job_id))
            deleted = bool(result.rowcount)
        if deleted and screenshot_dir is not None:
            shot_path = (screenshot_dir / job_id).resolve()
            if shot_path.parent == screenshot_dir.resolve() and shot_path.exists():
                shutil.rmtree(shot_path, ignore_errors=True)
        return deleted

    def cleanup_expired(self, retention_days: int, screenshot_dir: Path | None = None) -> int:
        if retention_days <= 0:
            return 0
        cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
        with self.engine.begin() as conn:
            old_ids = [
                row[0]
                for row in conn.execute(
                    select(scans_table.c.id).where(scans_table.c.created_at < cutoff)
                ).fetchall()
            ]
            if not old_ids:
                return 0
            conn.execute(delete(scans_table).where(scans_table.c.id.in_(old_ids)))

        if screenshot_dir is not None and screenshot_dir.exists():
            resolved_root = screenshot_dir.resolve()
            for old_id in old_ids:
                shot_path = (screenshot_dir / old_id).resolve()
                if shot_path.parent == resolved_root and shot_path.exists():
                    shutil.rmtree(shot_path, ignore_errors=True)
        return len(old_ids)

    def dispose(self) -> None:
        self.engine.dispose()
