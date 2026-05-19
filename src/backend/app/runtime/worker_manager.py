import asyncio

from app.runtime.worker import (
    worker
)

from app.runtime.shared_queue import (
    event_queue
)

WORKER_COUNT = 4


async def start_workers():

    tasks = []

    for _ in range(WORKER_COUNT):

        tasks.append(

            asyncio.create_task(
                worker(event_queue)
            )
        )

    await asyncio.gather(*tasks)