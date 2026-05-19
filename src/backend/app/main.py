import asyncio

from fastapi import FastAPI

from app.api.router import (
    api_router
)

from app.runtime.worker_manager import (
    start_workers
)


app = FastAPI()

app.include_router(
    api_router
)


@app.on_event("startup")
async def startup_event():

    asyncio.create_task(
        start_workers()
    )