"""Observable ordinary concurrency; does not implement HTTP/2 single-packet release.

The caller supplies a controlled object, request budget and cleanup. No automatic
warmup to a mutation endpoint; all responses are candidates until final state is read.
"""
import asyncio
import time
import ipaddress
from urllib.parse import urlsplit

import aiohttp


async def race_condition_test(url, headers, data, count=5, timeout_seconds=15):
    parsed = urlsplit(url)
    try:
        loopback = ipaddress.ip_address(parsed.hostname or '').is_loopback
    except ValueError:
        loopback = False
    if parsed.scheme != 'http' or not loopback or parsed.username or parsed.password:
        raise ValueError('this regression example accepts only a literal loopback HTTP fixture')
    if not isinstance(count, int) or isinstance(count, bool) or not 1 <= count <= 16:
        raise ValueError('count must be 1 to 16 for this controlled local fixture')
    if timeout_seconds <= 0:
        raise ValueError('timeout_seconds must be positive')
    gate = asyncio.Event()
    timeout = aiohttp.ClientTimeout(total=timeout_seconds)
    connector = aiohttp.TCPConnector(limit=count, limit_per_host=count)
    async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
        async def send(index):
            await gate.wait()
            started = time.perf_counter()
            try:
                async with session.post(url, headers=headers, json=data, allow_redirects=False) as response:
                    body = await response.text()
                    return {'index': index, 'status': response.status,
                            'started': started, 'finished': time.perf_counter(), 'body': body}
            except (aiohttp.ClientError, asyncio.TimeoutError) as error:
                return {'index': index, 'started': started, 'finished': time.perf_counter(),
                        'error': type(error).__name__ + ': ' + str(error), 'result_known': False}

        tasks = [asyncio.create_task(send(i)) for i in range(count)]
        try:
            gate.set()
            return await asyncio.gather(*tasks)
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
