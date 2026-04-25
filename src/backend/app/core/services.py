from core.ingestion import IngestionService
from core.dummy_pipeline import DummyPipeline

pipeline = DummyPipeline()
ingestion = IngestionService(pipeline=pipeline)
