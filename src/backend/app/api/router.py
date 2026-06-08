from fastapi import APIRouter
from api import clients, ingest, query

api_router = APIRouter(prefix="/api")
api_router.include_router(clients.router)
api_router.include_router(ingest.router)
api_router.include_router(query.router)