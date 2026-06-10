from fastapi import APIRouter
from api import clients, ingest, alerts, dashboard

api_router = APIRouter(prefix="/api")
#api_router.include_router(health.router)
#api_router.include_router(metadata.router)
api_router.include_router(clients.router)
api_router.include_router(ingest.router)
api_router.include_router(alerts.router)
api_router.include_router(dashboard.router)