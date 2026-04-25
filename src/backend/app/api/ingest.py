from fastapi import APIRouter
from core.services import ingestion
from schemas.logs import IngestBatchRequest

router = APIRouter(tags=["ingest"])

@router.post("/ingest/json/{client_id}")
def ingest_json_logs(client_id: str, payload: IngestBatchRequest, hostname: str | None):
    return ingestion.ingest(client_id, payload, hostname)