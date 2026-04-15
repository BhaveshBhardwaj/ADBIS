from __future__ import annotations

import asyncio
from functools import lru_cache

import redis.asyncio as redis

from shared.lib.adbis_shared.settings import get_settings


@lru_cache(maxsize=1)
def get_redis_client() -> redis.Redis:
    settings = get_settings()
    return redis.from_url(settings.redis_url, decode_responses=True)


async def close_redis() -> None:
    client = get_redis_client()
    await client.close()
    await asyncio.sleep(0)
