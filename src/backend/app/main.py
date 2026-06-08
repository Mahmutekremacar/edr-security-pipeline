
from contextlib import asynccontextmanager
from fastapi import FastAPI
from api.router import api_router
from db.database import init_db
import logging
import uvicorn

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger("EDR_Central")


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    logger.info("Database initialised (edr.db)")
    yield


app = FastAPI(title="EDR Pipeline", lifespan=lifespan)
app.include_router(api_router)

if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host = "0.0.0.0",
        port = 8000,
        reload = True
    )



# Run with: main.py