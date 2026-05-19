from app.services.client_service import (
    ClientService
)

from app.services.ingestion_service import (
    IngestionService
)


_client_service = ClientService()

_ingestion_service = IngestionService(

    client_service=_client_service
)


def get_client_service():

    return _client_service


def get_ingestion_service():

    return _ingestion_service