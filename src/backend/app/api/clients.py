from fastapi import (
    APIRouter
)

from app.schemas import ClientRegistration
from app import services


router = APIRouter(
    tags=["clients"]
)


@router.post("/clients/register")
def register_client(

        payload: ClientRegistration

):

    return services.register_client(
        payload
    )


@router.get("/clients")
def list_clients():

    return services.list_clients()


@router.get("/stats")
def stats():

    return services.get_stats()
