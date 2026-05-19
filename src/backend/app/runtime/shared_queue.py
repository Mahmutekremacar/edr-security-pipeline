import asyncio

QUEUE_SIZE = 10000

event_queue = asyncio.Queue(
    maxsize=QUEUE_SIZE
)