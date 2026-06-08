from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from db.models import Base

DATABASE_URL = "sqlite:///./edr.db"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},
    # Write-ahead log gives much better concurrent read/write throughput
    echo=False,
)

SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False)


def init_db() -> None:
    """Create all tables if they do not exist yet."""
    Base.metadata.create_all(engine)
