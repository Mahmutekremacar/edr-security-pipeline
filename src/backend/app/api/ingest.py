from fastapi import APIRouter, Depends

from app.schemas.logs import (
    IngestBatchRequest
)

from app.services.ingestion_service import (
    IngestionService
)

from app.core.dependencies import (
    get_ingestion_service
)

router = APIRouter(
    tags=["ingest"]
)


@router.post("/ingest/json/{client_id}")
async def ingest_json_logs(

        client_id: str,

        payload: IngestBatchRequest,

        hostname: str | None = None,

        ingestion: IngestionService =
        Depends(get_ingestion_service)

):

    return await ingestion.ingest(

        client_id,

        payload,

        hostname
    )