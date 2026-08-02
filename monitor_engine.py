"""
WatchTower Monitoring Engine
Async uptime, SSL, and content-change monitor with alerting pipeline.
"""

import asyncio
import aiohttp
import aiosqlite
import hashlib
import json
import logging
import os
import re
import smtplib
import socket
import ssl
import time
from datetime import datetime, timedelta, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

logger = logging.getLogger("watchtower")

DB_PATH = Path("watchtower.db")
CHECK_INTERVAL_SECONDS = 300  # 5 minutes
REQUEST_TIMEOUT = aiohttp.ClientTimeout(total=15)
SSL_WARN_DAYS = 30
SSL_CRITICAL_DAYS = 7

# ── Database ──────────────────────────────────────────────────────────────────

async def init_db(db: aiosqlite.Connection) -> None:
    await db.executescript("""
        CREATE TABLE IF NOT EXISTS clients (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            name        TEXT NOT NULL,
            email       TEXT NOT NULL,
            created_at  TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS sites (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            client_id       INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
            url             TEXT NOT NULL,
            label           TEXT NOT NULL,
            active          INTEGER NOT NULL DEFAULT 1,
            check_content   INTEGER NOT NULL DEFAULT 1,
            created_at      TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS checks (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            site_id         INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
            checked_at      TEXT NOT NULL,
            status          TEXT NOT NULL,   -- 'up' | 'down' | 'degraded'
            http_code       INTEGER,
            response_ms     INTEGER,
            ssl_days_left   INTEGER,
            ssl_valid       INTEGER,         -- 1 | 0 | NULL
            content_changed INTEGER NOT NULL DEFAULT 0,
            error_msg       TEXT
        );

        CREATE TABLE IF NOT EXISTS content_snapshots (
            site_id     INTEGER PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
            hash        TEXT NOT NULL,
            snapshot_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS incidents (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            site_id         INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
            started_at      TEXT NOT NULL,
            resolved_at     TEXT,
            type            TEXT NOT NULL,   -- 'downtime' | 'ssl_expiry' | 'content_change'
            description     TEXT NOT NULL,
            alerted         INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS alerts (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id INTEGER NOT NULL REFERENCES incidents(id),
            sent_at     TEXT NOT NULL,
            channel     TEXT NOT NULL,   -- 'email' | 'webhook'
            recipient   TEXT NOT NULL,
            success     INTEGER NOT NULL
        );
    """)
    await db.commit()


async def seed_demo_data(db: aiosqlite.Connection) -> None:
    """Insert demo clients and sites if the DB is empty."""
    cursor = await db.execute("SELECT COUNT(*) FROM clients")
    row = await cursor.fetchone()
    if row[0] > 0:
        return

    await db.execute(
        "INSERT INTO clients (name, email) VALUES (?, ?)",
        ("Acme Corp", "ops@acme.example.com"),
    )
    await db.execute(
        "INSERT INTO clients (name, email) VALUES (?, ?)",
        ("Blue River Studio", "tech@blueriver.example.com"),
    )
    await db.commit()

    cursor = await db.execute("SELECT id FROM clients ORDER BY id")
    client_ids = [r[0] for r in await cursor.fetchall()]

    demo_sites = [
        (client_ids[0], "https://httpbin.org/status/200", "API Health"),
        (client_ids[0], "https://httpbin.org/delay/2",   "Slow Endpoint"),
        (client_ids[0], "https://expired.badssl.com/",   "SSL Test (Bad)"),
        (client_ids[1], "https://httpbin.org/get",       "Main Site"),
        (client_ids[1], "https://httpbin.org/status/503","Staging (Failing)"),
    ]
    await db.executemany(
        "INSERT INTO sites (client_id, url, label) VALUES (?, ?, ?)",
        demo_sites,
    )
    await db.commit()


# ── SSL Helpers ───────────────────────────────────────────────────────────────

def _ssl_days_remaining(hostname: str, port: int = 443) -> tuple[bool, Optional[int]]:
    """Returns (is_valid, days_remaining). Blocks briefly — run in executor."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                not_after = datetime.strptime(
                    cert["notAfter"], "%b %d %H:%M:%S %Y %Z"
                ).replace(tzinfo=timezone.utc)
                days_left = (not_after - datetime.now(timezone.utc)).days
                return True, days_left
    except ssl.SSLCertVerificationError:
        return False, None
    except ssl.SSLError:
        return False, None
    except (socket.timeout, OSError):
        return False, None


async def check_ssl(hostname: str, loop: asyncio.AbstractEventLoop) -> tuple[bool, Optional[int]]:
    return await loop.run_in_executor(None, _ssl_days_remaining, hostname)


# ── Content Hash ──────────────────────────────────────────────────────────────

def _body_hash(html: str) -> str:
    """Hash visible text content, ignoring dynamic script/style noise."""
    text = re.sub(r"<(script|style)[^>]*>.*?</\1>", "", html, flags=re.DOTALL | re.IGNORECASE)
    text = re.sub(r"<[^>]+>", "", text)
    text = re.sub(r"\s+", " ", text).strip()
    return hashlib.sha256(text.encode()).hexdigest()


# ── Core Check ────────────────────────────────────────────────────────────────

async def check_site(
    session: aiohttp.ClientSession,
    db: aiosqlite.Connection,
    site: dict,
    loop: asyncio.AbstractEventLoop,
) -> dict:
    site_id = site["id"]
    url = site["url"]
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    is_https = parsed.scheme == "https"

    result = {
        "site_id": site_id,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "status": "down",
        "http_code": None,
        "response_ms": None,
        "ssl_days_left": None,
        "ssl_valid": None,
        "content_changed": 0,
        "error_msg": None,
    }

    t0 = time.perf_counter()
    try:
        async with session.get(url, allow_redirects=True) as resp:
            result["response_ms"] = int((time.perf_counter() - t0) * 1000)
            result["http_code"] = resp.status

            if resp.status < 400:
                result["status"] = "degraded" if result["response_ms"] > 3000 else "up"
            else:
                result["status"] = "down"
                result["error_msg"] = f"HTTP {resp.status}"

            # Content change detection
            if site["check_content"] and result["status"] != "down":
                try:
                    body = await resp.text(errors="replace")
                    current_hash = _body_hash(body)
                    cursor = await db.execute(
                        "SELECT hash FROM content_snapshots WHERE site_id = ?", (site_id,)
                    )
                    row = await cursor.fetchone()
                    if row is None:
                        await db.execute(
                            "INSERT OR REPLACE INTO content_snapshots (site_id, hash, snapshot_at) VALUES (?, ?, ?)",
                            (site_id, current_hash, result["checked_at"]),
                        )
                    elif row[0] != current_hash:
                        result["content_changed"] = 1
                        await db.execute(
                            "UPDATE content_snapshots SET hash = ?, snapshot_at = ? WHERE site_id = ?",
                            (current_hash, result["checked_at"], site_id),
                        )
                except Exception:
                    pass

    except asyncio.TimeoutError:
        result["error_msg"] = "Request timed out (>15s)"
    except aiohttp.ClientConnectorError as e:
        result["error_msg"] = f"Connection failed: {e}"
    except aiohttp.ClientError as e:
        result["error_msg"] = f"Client error: {e}"

    # SSL check (HTTPS only, don't block on connection failure)
    if is_https and hostname:
        ssl_valid, ssl_days = await check_ssl(hostname, loop)
        result["ssl_valid"] = int(ssl_valid)
        result["ssl_days_left"] = ssl_days

    await db.execute(
        """INSERT INTO checks
           (site_id, checked_at, status, http_code, response_ms,
            ssl_days_left, ssl_valid, content_changed, error_msg)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            result["site_id"], result["checked_at"], result["status"],
            result["http_code"], result["response_ms"], result["ssl_days_left"],
            result["ssl_valid"], result["content_changed"], result["error_msg"],
        ),
    )
    await db.commit()
    return result


# ── Incident Management ───────────────────────────────────────────────────────

async def process_incidents(db: aiosqlite.Connection, site: dict, check: dict) -> list[dict]:
    """Open or resolve incidents based on the latest check result."""
    site_id = site["id"]
    new_incidents: list[dict] = []

    # Downtime incident
    if check["status"] == "down":
        cursor = await db.execute(
            "SELECT id FROM incidents WHERE site_id = ? AND type = 'downtime' AND resolved_at IS NULL",
            (site_id,),
        )
        if not await cursor.fetchone():
            desc = f"Site unreachable: {check['error_msg'] or 'unknown error'}"
            cursor2 = await db.execute(
                "INSERT INTO incidents (site_id, started_at, type, description) VALUES (?, ?, 'downtime', ?)",
                (site_id, check["checked_at"], desc),
            )
            await db.commit()
            new_incidents.append({"id": cursor2.lastrowid, "type": "downtime", "description": desc})
    else:
        # Resolve open downtime incident
        await db.execute(
            "UPDATE incidents SET resolved_at = ? WHERE site_id = ? AND type = 'downtime' AND resolved_at IS NULL",
            (check["checked_at"], site_id),
        )
        await db.commit()

    # SSL incidents
    if check["ssl_valid"] == 0:
        cursor = await db.execute(
            "SELECT id FROM incidents WHERE site_id = ? AND type = 'ssl_expiry' AND resolved_at IS NULL",
            (site_id,),
        )
        if not await cursor.fetchone():
            desc = "SSL certificate is invalid or expired"
            cursor2 = await db.execute(
                "INSERT INTO incidents (site_id, started_at, type, description) VALUES (?, ?, 'ssl_expiry', ?)",
                (site_id, check["checked_at"], desc),
            )
            await db.commit()
            new_incidents.append({"id": cursor2.lastrowid, "type": "ssl_expiry", "description": desc})

    elif check["ssl_days_left"] is not None and check["ssl_days_left"] <= SSL_WARN_DAYS:
        severity = "critical" if check["ssl_days_left"] <= SSL_CRITICAL_DAYS else "warning"
        desc = f"SSL certificate expires in {check['ssl_days_left']} days ({severity})"
        cursor = await db.execute(
            "SELECT id FROM incidents WHERE site_id = ? AND type = 'ssl_expiry' AND resolved_at IS NULL",
            (site_id,),
        )
        if not await cursor.fetchone():
            cursor2 = await db.execute(
                "INSERT INTO incidents (site_id, started_at, type, description) VALUES (?, ?, 'ssl_expiry', ?)",
                (site_id, check["checked_at"], desc),
            )
            await db.commit()
            new_incidents.append({"id": cursor2.lastrowid, "type": "ssl_expiry", "description": desc})

    # Content change incident
    if check["content_changed"]:
        desc = "Page content changed since last check"
        cursor2 = await db.execute(
            "INSERT INTO incidents (site_id, started_at, type, description) VALUES (?, ?, 'content_change', ?)",
            (site_id, check["checked_at"], desc),
        )
        await db.commit()
        new_incidents.append({"id": cursor2.lastrowid, "type": "content_change", "description": desc})

    return new_incidents


# ── Alert Dispatcher ──────────────────────────────────────────────────────────

class AlertDispatcher:
    def __init__(self, smtp_host: str = "", smtp_port: int = 587,
                 smtp_user: str = "", smtp_pass: str = "",
                 from_addr: str = "alerts@watchtower.local",
                 webhook_url: str = ""):
        self.smtp_host = smtp_host
        self.smtp_port = smtp_port
        self.smtp_user = smtp_user
        self.smtp_pass = smtp_pass
        self.from_addr = from_addr
        self.webhook_url = webhook_url

    async def dispatch(
        self, db: aiosqlite.Connection, incident: dict,
        site: dict, client_email: str, session: aiohttp.ClientSession
    ) -> None:
        subject = f"[WatchTower] {incident['type'].replace('_', ' ').title()} — {site['label']}"
        body = (
            f"Site: {site['label']} ({site['url']})\n"
            f"Event: {incident['description']}\n"
            f"Time: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}\n\n"
            "— WatchTower Monitoring"
        )

        email_ok = await self._send_email(client_email, subject, body)
        await db.execute(
            "INSERT INTO alerts (incident_id, sent_at, channel, recipient, success) VALUES (?, ?, 'email', ?, ?)",
            (incident["id"], datetime.now(timezone.utc).isoformat(), client_email, int(email_ok)),
        )

        if self.webhook_url:
            payload = {
                "site": site["label"], "url": site["url"],
                "type": incident["type"], "description": incident["description"],
            }
            webhook_ok = await self._send_webhook(session, payload)
            await db.execute(
                "INSERT INTO alerts (incident_id, sent_at, channel, recipient, success) VALUES (?, ?, 'webhook', ?, ?)",
                (incident["id"], datetime.now(timezone.utc).isoformat(), self.webhook_url, int(webhook_ok)),
            )

        await db.execute(
            "UPDATE incidents SET alerted = 1 WHERE id = ?", (incident["id"],)
        )
        await db.commit()

    async def _send_email(self, to: str, subject: str, body: str) -> bool:
        if not self.smtp_host:
            logger.info(f"[ALERT EMAIL] To: {to} | Subject: {subject}")
            logger.info(f"[ALERT BODY]\n{body}")
            return True  # Simulate send in demo mode
        try:
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(None, self._smtp_send, to, subject, body)
            return True
        except Exception as e:
            logger.error(f"Email send failed: {e}")
            return False

    def _smtp_send(self, to: str, subject: str, body: str) -> None:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = self.from_addr
        msg["To"] = to
        msg.attach(MIMEText(body, "plain"))
        with smtplib.SMTP(self.smtp_host, self.smtp_port) as smtp:
            smtp.starttls()
            smtp.login(self.smtp_user, self.smtp_pass)
            smtp.sendmail(self.from_addr, [to], msg.as_string())

    async def _send_webhook(self, session: aiohttp.ClientSession, payload: dict) -> bool:
        try:
            async with session.post(self.webhook_url, json=payload, timeout=aiohttp.ClientTimeout(total=5)) as resp:
                return resp.status < 400
        except Exception as e:
            logger.error(f"Webhook send failed: {e}")
            return False


# ── Report Generator ──────────────────────────────────────────────────────────

async def generate_monthly_report(db: aiosqlite.Connection, client_id: int) -> dict:
    """Returns a structured report dict for the given client covering the last 30 days."""
    since = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()

    cursor = await db.execute("SELECT id, name, email FROM clients WHERE id = ?", (client_id,))
    client = await cursor.fetchone()
    if not client:
        return {}

    cursor = await db.execute(
        "SELECT id, url, label FROM sites WHERE client_id = ? AND active = 1", (client_id,)
    )
    sites = await cursor.fetchall()

    site_reports = []
    for site in sites:
        sid, url, label = site

        cursor = await db.execute(
            "SELECT COUNT(*) FROM checks WHERE site_id = ? AND checked_at >= ?", (sid, since)
        )
        total_checks = (await cursor.fetchone())[0]

        cursor = await db.execute(
            "SELECT COUNT(*) FROM checks WHERE site_id = ? AND checked_at >= ? AND status = 'up'",
            (sid, since),
        )
        up_checks = (await cursor.fetchone())[0]

        uptime_pct = (up_checks / total_checks * 100) if total_checks > 0 else 0.0

        cursor = await db.execute(
            """SELECT AVG(response_ms), MIN(response_ms), MAX(response_ms)
               FROM checks WHERE site_id = ? AND checked_at >= ? AND response_ms IS NOT NULL""",
            (sid, since),
        )
        rt = await cursor.fetchone()
        avg_ms, min_ms, max_ms = (rt[0] or 0, rt[1] or 0, rt[2] or 0)

        cursor = await db.execute(
            "SELECT ssl_days_left, ssl_valid FROM checks WHERE site_id = ? ORDER BY checked_at DESC LIMIT 1",
            (sid,),
        )
        ssl_row = await cursor.fetchone()
        ssl_days = ssl_row[0] if ssl_row else None
        ssl_valid = bool(ssl_row[1]) if ssl_row else None

        cursor = await db.execute(
            """SELECT type, started_at, resolved_at, description
               FROM incidents WHERE site_id = ? AND started_at >= ?""",
            (sid, since),
        )
        incidents = [
            {"type": r[0], "started_at": r[1], "resolved_at": r[2], "description": r[3]}
            for r in await cursor.fetchall()
        ]

        site_reports.append({
            "label": label,
            "url": url,
            "total_checks": total_checks,
            "uptime_pct": round(uptime_pct, 2),
            "avg_response_ms": round(avg_ms),
            "min_response_ms": round(min_ms),
            "max_response_ms": round(max_ms),
            "ssl_days_left": ssl_days,
            "ssl_valid": ssl_valid,
            "incident_count": len(incidents),
            "incidents": incidents,
        })

    return {
        "client_name": client[1],
        "client_email": client[2],
        "period": "Last 30 days",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "sites": site_reports,
    }


# ── Scheduler Loop ────────────────────────────────────────────────────────────

async def run_check_cycle(db: aiosqlite.Connection, dispatcher: AlertDispatcher) -> None:
    loop = asyncio.get_event_loop()
    connector = aiohttp.TCPConnector(ssl=False, limit=20)
    headers = {"User-Agent": "WatchTower/1.0 (+https://watchtower.local)"}

    async with aiohttp.ClientSession(
        connector=connector, timeout=REQUEST_TIMEOUT, headers=headers
    ) as session:
        cursor = await db.execute(
            """SELECT s.id, s.url, s.label, s.check_content, c.email
               FROM sites s
               JOIN clients c ON c.id = s.client_id
               WHERE s.active = 1"""
        )
        sites_raw = await cursor.fetchall()

        tasks = []
        for row in sites_raw:
            site = {
                "id": row[0], "url": row[1], "label": row[2],
                "check_content": row[3], "client_email": row[4],
            }
            tasks.append(_check_and_alert(db, dispatcher, session, site, loop))

        await asyncio.gather(*tasks, return_exceptions=True)


async def _check_and_alert(
    db, dispatcher, session, site, loop
) -> None:
    try:
        check = await check_site(session, db, site, loop)
        logger.info(
            f"[{site['label']}] {check['status'].upper()} | "
            f"{check['response_ms']}ms | HTTP {check['http_code']} | "
            f"SSL {check['ssl_days_left']}d"
        )
        new_incidents = await process_incidents(db, site, check)
        for incident in new_incidents:
            await dispatcher.dispatch(db, incident, site, site["client_email"], session)
    except Exception as e:
        logger.error(f"Check failed for {site['url']}: {e}")


async def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    dispatcher = AlertDispatcher()  # Demo mode — logs to console

    async with aiosqlite.connect(DB_PATH) as db:
        await init_db(db)
        await seed_demo_data(db)
        logger.info("WatchTower engine started. Running first check cycle...")
        await run_check_cycle(db, dispatcher)
        logger.info(f"First cycle complete. Next cycle in {CHECK_INTERVAL_SECONDS}s.")

        while True:
            await asyncio.sleep(CHECK_INTERVAL_SECONDS)
            await run_check_cycle(db, dispatcher)


if __name__ == "__main__":
    asyncio.run(main())
