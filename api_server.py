"""
WatchTower API Server
Lightweight aiohttp REST API feeding the dashboard.
Run alongside monitor_engine.py (separate process or asyncio task).
"""

import asyncio
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import aiosqlite
from aiohttp import web

from monitor_engine import DB_PATH, init_db, seed_demo_data, generate_monthly_report

routes = web.RouteTableDef()


def json_response(data, status: int = 200) -> web.Response:
    return web.Response(
        text=json.dumps(data, default=str),
        status=status,
        content_type="application/json",
        headers={"Access-Control-Allow-Origin": "*"},
    )


# ── Dashboard summary ─────────────────────────────────────────────────────────

@routes.get("/api/summary")
async def summary(request: web.Request) -> web.Response:
    db: aiosqlite.Connection = request.app["db"]
    since_24h = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    since_30d = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()

    cursor = await db.execute("SELECT COUNT(*) FROM sites WHERE active = 1")
    total_sites = (await cursor.fetchone())[0]

    cursor = await db.execute(
        """SELECT COUNT(DISTINCT site_id) FROM checks
           WHERE checked_at >= ? AND status = 'down'""",
        (since_24h,),
    )
    sites_down = (await cursor.fetchone())[0]

    cursor = await db.execute(
        """SELECT COUNT(*) FROM incidents
           WHERE type = 'ssl_expiry' AND resolved_at IS NULL"""
    )
    ssl_warnings = (await cursor.fetchone())[0]

    cursor = await db.execute(
        """SELECT COUNT(*) FROM incidents
           WHERE type = 'content_change' AND started_at >= ?""",
        (since_24h,),
    )
    content_changes_24h = (await cursor.fetchone())[0]

    # Overall uptime last 30d
    cursor = await db.execute(
        "SELECT COUNT(*) FROM checks WHERE checked_at >= ?", (since_30d,)
    )
    total = (await cursor.fetchone())[0]
    cursor = await db.execute(
        "SELECT COUNT(*) FROM checks WHERE checked_at >= ? AND status = 'up'", (since_30d,)
    )
    up = (await cursor.fetchone())[0]
    overall_uptime = round(up / total * 100, 2) if total > 0 else 0.0

    cursor = await db.execute(
        """SELECT AVG(response_ms) FROM checks
           WHERE checked_at >= ? AND response_ms IS NOT NULL""",
        (since_24h,),
    )
    avg_ms = (await cursor.fetchone())[0] or 0

    return json_response({
        "total_sites": total_sites,
        "sites_down_24h": sites_down,
        "ssl_warnings": ssl_warnings,
        "content_changes_24h": content_changes_24h,
        "overall_uptime_30d": overall_uptime,
        "avg_response_ms_24h": round(avg_ms),
    })


# ── Sites ─────────────────────────────────────────────────────────────────────

@routes.get("/api/sites")
async def list_sites(request: web.Request) -> web.Response:
    db: aiosqlite.Connection = request.app["db"]
    since = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    since_30d = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()

    cursor = await db.execute(
        """SELECT s.id, s.url, s.label, s.active, c.name AS client_name
           FROM sites s JOIN clients c ON c.id = s.client_id
           WHERE s.active = 1 ORDER BY c.name, s.label"""
    )
    sites_raw = await cursor.fetchall()

    sites = []
    for row in sites_raw:
        sid = row[0]

        # Last check
        cur2 = await db.execute(
            """SELECT status, http_code, response_ms, ssl_days_left, ssl_valid, checked_at, error_msg
               FROM checks WHERE site_id = ? ORDER BY checked_at DESC LIMIT 1""",
            (sid,),
        )
        last = await cur2.fetchone()

        # 30-day uptime
        cur3 = await db.execute(
            "SELECT COUNT(*) FROM checks WHERE site_id = ? AND checked_at >= ?",
            (sid, since_30d),
        )
        total_checks = (await cur3.fetchone())[0]
        cur4 = await db.execute(
            "SELECT COUNT(*) FROM checks WHERE site_id = ? AND checked_at >= ? AND status = 'up'",
            (sid, since_30d),
        )
        up_checks = (await cur4.fetchone())[0]
        uptime_30d = round(up_checks / total_checks * 100, 2) if total_checks > 0 else None

        # Response time trend (last 24 checks)
        cur5 = await db.execute(
            """SELECT response_ms, checked_at FROM checks
               WHERE site_id = ? AND response_ms IS NOT NULL
               ORDER BY checked_at DESC LIMIT 24""",
            (sid,),
        )
        trend_raw = await cur5.fetchall()
        trend = [{"ms": r[0], "at": r[1]} for r in reversed(trend_raw)]

        # Open incidents
        cur6 = await db.execute(
            "SELECT COUNT(*) FROM incidents WHERE site_id = ? AND resolved_at IS NULL",
            (sid,),
        )
        open_incidents = (await cur6.fetchone())[0]

        sites.append({
            "id": sid,
            "url": row[1],
            "label": row[2],
            "client_name": row[4],
            "status": last[0] if last else "unknown",
            "http_code": last[1] if last else None,
            "response_ms": last[2] if last else None,
            "ssl_days_left": last[3] if last else None,
            "ssl_valid": bool(last[4]) if last and last[4] is not None else None,
            "last_checked": last[5] if last else None,
            "error_msg": last[6] if last else None,
            "uptime_30d": uptime_30d,
            "open_incidents": open_incidents,
            "response_trend": trend,
        })

    return json_response(sites)


@routes.get("/api/sites/{site_id}/history")
async def site_history(request: web.Request) -> web.Response:
    db: aiosqlite.Connection = request.app["db"]
    site_id = int(request.match_info["site_id"])
    limit = int(request.rel_url.query.get("limit", 100))

    cursor = await db.execute(
        """SELECT checked_at, status, http_code, response_ms,
                  ssl_days_left, ssl_valid, content_changed, error_msg
           FROM checks WHERE site_id = ?
           ORDER BY checked_at DESC LIMIT ?""",
        (site_id, limit),
    )
    rows = await cursor.fetchall()
    data = [
        {
            "checked_at": r[0], "status": r[1], "http_code": r[2],
            "response_ms": r[3], "ssl_days_left": r[4],
            "ssl_valid": bool(r[5]) if r[5] is not None else None,
            "content_changed": bool(r[6]), "error_msg": r[7],
        }
        for r in rows
    ]
    return json_response(data)


# ── Incidents ─────────────────────────────────────────────────────────────────

@routes.get("/api/incidents")
async def list_incidents(request: web.Request) -> web.Response:
    db: aiosqlite.Connection = request.app["db"]
    resolved = request.rel_url.query.get("resolved", "false").lower() == "true"
    condition = "" if resolved else "AND i.resolved_at IS NULL"

    cursor = await db.execute(
        f"""SELECT i.id, i.type, i.description, i.started_at, i.resolved_at,
                   i.alerted, s.label, s.url, c.name
            FROM incidents i
            JOIN sites s ON s.id = i.site_id
            JOIN clients c ON c.id = s.client_id
            WHERE 1=1 {condition}
            ORDER BY i.started_at DESC LIMIT 200"""
    )
    rows = await cursor.fetchall()
    data = [
        {
            "id": r[0], "type": r[1], "description": r[2],
            "started_at": r[3], "resolved_at": r[4], "alerted": bool(r[5]),
            "site_label": r[6], "site_url": r[7], "client_name": r[8],
            "open": r[4] is None,
        }
        for r in rows
    ]
    return json_response(data)


# ── Reports ───────────────────────────────────────────────────────────────────

@routes.get("/api/clients")
async def list_clients(request: web.Request) -> web.Response:
    db: aiosqlite.Connection = request.app["db"]
    cursor = await db.execute("SELECT id, name, email, created_at FROM clients ORDER BY name")
    rows = await cursor.fetchall()
    return json_response([{"id": r[0], "name": r[1], "email": r[2], "created_at": r[3]} for r in rows])


@routes.get("/api/clients/{client_id}/report")
async def client_report(request: web.Request) -> web.Response:
    db: aiosqlite.Connection = request.app["db"]
    client_id = int(request.match_info["client_id"])
    report = await generate_monthly_report(db, client_id)
    if not report:
        return json_response({"error": "Client not found"}, status=404)
    return json_response(report)


# ── App lifecycle ─────────────────────────────────────────────────────────────

async def on_startup(app: web.Application) -> None:
    db = await aiosqlite.connect(DB_PATH)
    await init_db(db)
    await seed_demo_data(db)
    app["db"] = db


async def on_cleanup(app: web.Application) -> None:
    await app["db"].close()


def create_app() -> web.Application:
    app = web.Application()
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    app.add_routes(routes)
    return app


if __name__ == "__main__":
    app = create_app()
    web.run_app(app, host="0.0.0.0", port=8080)
