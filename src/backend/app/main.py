
from fastapi import FastAPI
from api.router import api_router
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger("EDR_Central")

app = FastAPI(title="EDR `Pipeline`")
app.include_router(api_router)

# Run with: uvicorn backend:app --reload