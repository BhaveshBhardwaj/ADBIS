from __future__ import annotations

import asyncio
import json

import httpx


async def main() -> None:
    async with httpx.AsyncClient(timeout=30) as client:
        source = await client.get(
            "https://api.github.com/events",
            params={"per_page": 1},
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": "adbis-realdata-oneshot",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        source.raise_for_status()
        events = source.json()
        if not isinstance(events, list) or not events:
            print("No real event available from source")
            return

        item = events[0]
        actor = item.get("actor") or {}
        repo = item.get("repo") or {}
        payload = item.get("payload") or {}
        telemetry = {
            "source": "github-public-events",
            "user_id": actor.get("login") or "unknown",
            "ip": "github-public-api",
            "user_agent": "github-events-v3",
            "event_type": item.get("type") or "unknown",
            "resource": repo.get("name") or "unknown/repo",
            "sensitivity": "medium",
            "access_count": int(payload.get("size") or payload.get("distinct_size") or 1),
            "timestamp": item.get("created_at"),
            "geo": "global",
            "device_fingerprint": str(actor.get("id") or "unknown"),
        }

        response = await client.post("http://localhost:8000/telemetry/ingest", json=telemetry)
        print(response.status_code)
        print(json.dumps(response.json(), indent=2))


if __name__ == "__main__":
    asyncio.run(main())
