from fastapi import APIRouter

from app.schemas import ClientLogRequest
from app import services


router = APIRouter(
    tags=["logs"]
)


@router.get("/logs")
def all_logs(

):

    return {

        "logs": services.get_logs()
    }


@router.get("/logs/rejected")
def all_rejected_logs(

):

    return {

        "logs": services.get_rejected_logs()
    }


@router.get("/logs/{client_id}/rejected")
def client_rejected_logs(

        client_id: str

):

    return {

        "client_id": client_id,

        "logs": services.get_rejected_logs(
            client_id
        )
    }


@router.get("/logs/{client_id}/last")
def last_log_result(

        client_id: str

):

    result = services.get_last_result(
        client_id
    )

    if result is None:

        return {

            "client_id": client_id,

            "result": None
        }

    return result


@router.get("/logs/{client_id}")
def client_logs(

        client_id: str

):

    return {

        "client_id": client_id,

        "logs": services.get_logs(
            client_id
        )
    }


@router.post("/logs/{client_id}")
async def process_logs(

        client_id: str,

        payload: ClientLogRequest,

        hostname: str | None = None

):

    return await services.process_logs(

        client_id,

        payload,

        hostname
    )


@router.post("/ingest/json/{client_id}")
async def process_client_logs(

        client_id: str,

        payload: ClientLogRequest,

        hostname: str | None = None

):

    return await services.process_logs(

        client_id,

        payload,

        hostname
    )
