"""One more try for a request that never reached its source.

A single-request source (Gravatar, XposedOrNot, InternetDB, RIPE stat) used to fail on one
connection or name-lookup blip, which is common right after a heavy scan. `get_retry` asks once
more after a short pause, and only for that kind of failure: nothing was sent, so asking again
costs the source nothing. An answer of any kind (a status, a rate limit, a slow reply that timed
out while being read) is never retried: the source has spoken, or is busy.
"""

import asyncio

import httpx

PAUSE = 0.8
# The request did not get as far as the source.
NOT_SENT = (httpx.ConnectError, httpx.ConnectTimeout)


async def get_retry(client: httpx.AsyncClient, url: str, *, pause: float = PAUSE, **kwargs) -> httpx.Response:
    try:
        return await client.get(url, **kwargs)
    except NOT_SENT:
        await asyncio.sleep(pause)
        return await client.get(url, **kwargs)
