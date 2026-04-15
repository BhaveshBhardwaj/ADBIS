from __future__ import annotations

import asyncio
from datetime import datetime, timezone

import httpx


async def main() -> None:
    payload = {
        "source": "auth-log",
        "user_id": "m.patel@corp.com",
        "ip": "185.72.100.45",
        "user_agent": "Mozilla/5.0",
        "event_type": "file_read",
        "resource": "hr/salary_2026.xlsx",
        "sensitivity": "high",
        "access_count": 120,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "geo": "Moscow, RU",
    }
    async with httpx.AsyncClient(timeout=30) as client:
        response = await client.post("http://localhost:8000/telemetry/ingest", json=payload)
        print(response.status_code, response.text)


if __name__ == "__main__":
    asyncio.run(main())
