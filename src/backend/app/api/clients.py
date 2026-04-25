from fastapi import APIRouter, HTTPException

from core.services import ingestion
from schemas.logs import ClientRegistration, IngestBatchRequest


router = APIRouter(tags=["clients"])


@router.post("/clients/register")
def register_client(payload: ClientRegistration):
    return ingestion.register_client(payload)


@router.get("/clients")
def list_clients():
    return ingestion.list_clients()


@router.get("/stats")
def stats():
    return ingestion.get_stats()


@router.post("/ingest/{client_id}")
def ingest_logs(client_id: str, payload: IngestBatchRequest):
    return ingestion.ingest(client_id, payload)


@router.get("/ingest/{client_id}/last")
def last_ingest_result(client_id: str):
    result = ingestion.last_result(client_id)
    if result is None:
        raise HTTPException(status_code=404, detail="No ingest result for this client")
    return result
