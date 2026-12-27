# Passes TCP from the containers to FW-CORE's web address only. Used only while a real block is approved.
import asyncio
async def pipe(r, w):
    try:
        while d := await r.read(65536): w.write(d); await w.drain()
    except OSError: pass
    finally: w.close()
async def one(r, w):
    try: r2, w2 = await asyncio.wait_for(asyncio.open_connection("10.10.99.3", 443), 6)
    except (OSError, asyncio.TimeoutError): return w.close()
    await asyncio.gather(pipe(r, w2), pipe(r2, w))
async def main():
    async with await asyncio.start_server(one, "172.25.0.1", 18443) as s: await s.serve_forever()
asyncio.run(main())
