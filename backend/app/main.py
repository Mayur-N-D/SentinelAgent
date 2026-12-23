from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.api.routes import router
from app.api.live_routes import live_router
from app.api.geo_timeline_routes import geo_timeline_router
from app.api.playbook_routes import playbook_router
from app.api.scanner_routes import scanner_router
from app.core.config import settings
from app.core.db import Base, engine
import app.models.entities  # noqa: F401

@asynccontextmanager
async def lifespan(app: FastAPI):
    settings.validate_safety()
    Base.metadata.create_all(bind=engine)
    yield

app = FastAPI(title="SentinelAgent: Cybersecurity Incident Detection, Investigation & Response System", version="1.0.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["http://127.0.0.1:5173","http://localhost:5173"], allow_credentials=True, allow_methods=["*"], allow_headers=["*"])
app.include_router(router, prefix="/api/v1")
app.include_router(live_router, prefix="/api/v1")
app.include_router(geo_timeline_router, prefix="/api/v1")
app.include_router(playbook_router, prefix="/api/v1")
app.include_router(scanner_router, prefix="/api/v1")
