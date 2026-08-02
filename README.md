# WatchTower — Site Monitoring Service

## Files
- `watchtower_dashboard.html` — Full dashboard UI (open in browser, works in demo mode standalone)
- `monitor_engine.py` — Async monitoring engine (uptime, SSL, content change, alerting)
- `api_server.py` — REST API server feeding the dashboard
- `watchtower.db` — SQLite database (auto-created on first run)

## Install
```bash
pip install aiohttp aiosqlite apscheduler cryptography
```

## Run

**Engine only (checks every 5 min, logs to console):**
```bash
python3 monitor_engine.py
```

**API server (feeds dashboard live data):**
```bash
python3 api_server.py  # Port 8080
```

**Dashboard:** Open `watchtower_dashboard.html` in a browser.
- Works standalone with realistic demo data.
- Connects to `http://localhost:8080` automatically when the API is running.

## Add Clients & Sites (SQL or API)
```python
# Via DB directly
import asyncio, aiosqlite
from monitor_engine import DB_PATH

async def add():
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("INSERT INTO clients (name, email) VALUES ('New Client', 'contact@client.com')")
        await db.execute("INSERT INTO sites (client_id, url, label) VALUES (1, 'https://newclient.com', 'Main Site')")
        await db.commit()
asyncio.run(add())
```

## Email Alerts
Configure in `monitor_engine.py` → `AlertDispatcher`:
```python
dispatcher = AlertDispatcher(
    smtp_host='smtp.gmail.com',
    smtp_port=587,
    smtp_user='alerts@yourdomain.com',
    smtp_pass='app-password',
    from_addr='alerts@yourdomain.com',
)
```

## Selling This
Price as a monthly retainer per client: $49–$149/site/month.
Report tab → Export JSON → deliver as PDF. Upsell on incident response SLA.
