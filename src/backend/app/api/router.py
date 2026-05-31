from fastapi import APIRouter
from app.api import (
    clients,
    logs
)
api_router = APIRouter(prefix="/api")
#api_router.include_router(health.router)
#api_router.include_router(metadata.router)
api_router.include_router(clients.router)
api_router.include_router(logs.router)
