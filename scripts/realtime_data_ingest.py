from __future__ import annotations

import argparse
import asyncio
from collections import Counter
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
from typing import Any
from uuid import uuid4

import httpx


SENSITIVE_PORTS = {22, 3389, 445, 5985, 5986, 1433, 3306}
NETSTAT_WINDOWS = re.compile(r"^\s*TCP\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s*$", re.IGNORECASE)


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Ingest real-world telemetry into ADBIS from live sources (no synthetic payloads)."
    )
    parser.add_argument("--api-base", default="http://localhost:8000", help="ADBIS control-plane base URL")
    parser.add_argument(
        "--source",
        choices=["network", "github_events"],
        default="network",
        help="Real data source to use",
    )
    parser.add_argument("--max-events", type=int, default=25, help="Max events to ingest per iteration")
    parser.add_argument("--iterations", type=int, default=1, help="How many collection rounds to run")
    parser.add_argument("--interval-seconds", type=float, default=3.0, help="Delay between iterations")
    parser.add_argument(
        "--correlation-id",
        default=None,
        help="Optional correlation id. If omitted, a new one is generated.",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Optional path to write final summary JSON",
    )
    return parser.parse_args()


def _split_host_port(endpoint: str) -> tuple[str, int]:
    endpoint = endpoint.strip()
    if endpoint in {"*:*", "*", "0.0.0.0:0"}:
        return "unknown", 0

    if endpoint.startswith("[") and "]" in endpoint:
        host, _, port = endpoint[1:].partition("]")
        port = port.lstrip(":")
        return host, int(port) if port.isdigit() else 0

    host, sep, port = endpoint.rpartition(":")
    if not sep:
        return endpoint, 0
    return host, int(port) if port.isdigit() else 0


def _is_private(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return True


def _collect_windows_network_flows(max_events: int) -> list[dict[str, Any]]:
    result = subprocess.run(
        ["netstat", "-ano", "-p", "tcp"],
        check=True,
        capture_output=True,
        text=True,
    )

    flows: list[tuple[str, str, int, str, int, str, str]] = []
    for line in result.stdout.splitlines():
        match = NETSTAT_WINDOWS.match(line)
        if not match:
            continue
        local_ep, remote_ep, state, pid = match.groups()
        remote_host, remote_port = _split_host_port(remote_ep)
        local_host, local_port = _split_host_port(local_ep)
        if remote_host in {"unknown", "0.0.0.0", "::"}:
            continue
        if state.upper() in {"LISTENING"}:
            continue
        flows.append((local_host, remote_host, local_port, remote_port, state.upper(), pid, local_ep))

    if not flows:
        return []

    by_remote = Counter(remote for _, remote, _, _, _, _, _ in flows)
    hostname = socket.gethostname().lower()
    timestamp = datetime.now(timezone.utc).isoformat()

    events: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()
    for local_host, remote_host, local_port, remote_port, state, pid, _ in flows:
        dedupe_key = (remote_host, remote_port, pid)
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)

        is_private = _is_private(remote_host)
        if remote_port in SENSITIVE_PORTS:
            sensitivity = "high"
        elif not is_private:
            sensitivity = "medium"
        else:
            sensitivity = "low"

        events.append(
            {
                "source": "host-netstat",
                "user_id": hostname,
                "ip": remote_host,
                "user_agent": f"pid:{pid}",
                "event_type": "network_connect",
                "resource": (
                    f"tcp/{local_host}:{local_port}->{remote_host}:{remote_port}"
                    f" state:{state} pid:{pid}"
                ),
                "sensitivity": sensitivity,
                "access_count": int(by_remote[remote_host]),
                "timestamp": timestamp,
                "geo": "private-network" if is_private else "public-network",
                "device_fingerprint": f"{hostname}-{pid}",
            }
        )
        if len(events) >= max_events:
            break

    return events


def _github_sensitivity(event_type: str) -> str:
    if event_type in {"RepositoryVulnerabilityAlertEvent", "DeleteEvent", "MemberEvent"}:
        return "high"
    if event_type in {"PushEvent", "PullRequestEvent", "IssuesEvent"}:
        return "medium"
    return "low"


async def _collect_github_events(max_events: int) -> list[dict[str, Any]]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "adbis-realtime-ingest",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.getenv("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"

    async with httpx.AsyncClient(timeout=20) as client:
        response = await client.get(
            "https://api.github.com/events",
            params={"per_page": max_events},
            headers=headers,
        )
        response.raise_for_status()
        payload = response.json()

    events: list[dict[str, Any]] = []
    if not isinstance(payload, list):
        return events

    for item in payload:
        if not isinstance(item, dict):
            continue
        actor = item.get("actor") or {}
        repo = item.get("repo") or {}
        body = item.get("payload") or {}
        event_type = item.get("type") or "unknown"
        access_count = int(body.get("size") or body.get("distinct_size") or 1)

        events.append(
            {
                "source": "github-public-events",
                "user_id": actor.get("login") or "unknown",
                "ip": "github-public-api",
                "user_agent": "github-events-v3",
                "event_type": event_type,
                "resource": repo.get("name") or "unknown/repo",
                "sensitivity": _github_sensitivity(event_type),
                "access_count": max(access_count, 1),
                "timestamp": item.get("created_at") or datetime.now(timezone.utc).isoformat(),
                "geo": "global",
                "device_fingerprint": str(actor.get("id") or "unknown"),
            }
        )
    return events[:max_events]


async def _collect_events(source: str, max_events: int) -> list[dict[str, Any]]:
    if source == "network":
        return _collect_windows_network_flows(max_events)
    if source == "github_events":
        return await _collect_github_events(max_events)
    raise ValueError(f"unsupported source: {source}")


async def _ingest_events(
    client: httpx.AsyncClient,
    api_base: str,
    events: list[dict[str, Any]],
    correlation_id: str,
) -> int:
    accepted = 0
    for event in events:
        response = await client.post(
            f"{api_base}/telemetry/ingest",
            params={"correlation_id": correlation_id},
            json=event,
        )
        if response.status_code == 200:
            accepted += 1
    return accepted


async def _fetch_summary(client: httpx.AsyncClient, api_base: str, correlation_id: str) -> dict[str, Any]:
    for _ in range(12):
        response = await client.get(f"{api_base}/demo/correlation/{correlation_id}")
        if response.status_code == 200:
            summary = response.json()
            counts = summary.get("counts", {})
            if counts.get("alerts", 0) > 0 or counts.get("audit_records", 0) > 0:
                return summary
        await asyncio.sleep(1.0)
    return {"correlation_id": correlation_id, "note": "No processed records yet. Check worker health."}


async def _run() -> int:
    args = _parse_args()
    correlation_id = args.correlation_id or str(uuid4())
    api_base = args.api_base.rstrip("/")

    total_sent = 0
    async with httpx.AsyncClient(timeout=30) as client:
        for index in range(args.iterations):
            events = await _collect_events(args.source, args.max_events)
            if not events:
                print(f"Iteration {index + 1}: no events collected from source={args.source}")
            else:
                accepted = await _ingest_events(client, api_base, events, correlation_id)
                total_sent += accepted
                print(
                    f"Iteration {index + 1}: collected={len(events)} accepted={accepted} correlation_id={correlation_id}"
                )

            if index < args.iterations - 1:
                await asyncio.sleep(max(0.1, args.interval_seconds))

        summary = await _fetch_summary(client, api_base, correlation_id)

    report = {
        "source": args.source,
        "correlation_id": correlation_id,
        "events_accepted": total_sent,
        "summary": summary,
    }
    text = json.dumps(report, indent=2)
    print(text)

    if args.output:
        out_path = Path(args.output)
        out_path.write_text(text, encoding="utf-8")
        print(f"Summary written to {out_path}")

    return 0 if total_sent > 0 else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(_run()))
