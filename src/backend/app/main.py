
from fastapi import FastAPI
from api.router import api_router
import logging
import uvicorn

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger("EDR_Central")


app = FastAPI(title="EDR `Pipeline`")
app.include_router(api_router)

if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host = "192.168.100.88",
        port = 8000,
        reload = True
    )



# Run with: main.py