from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool

from app.core.config import settings
from app.core.database import engine
from app.routes import (
    admin,
    auth,
    chat,
    incidents,
    messages,
    profile,
    realtime,
    health,
    supervisor,
    forensic,
)

import os


UPLOAD_DIRECTORY = "uploads"
PROFILE_PHOTO_DIRECTORY = os.path.join(
    UPLOAD_DIRECTORY,
    "profile_photos",
)


os.makedirs(
    PROFILE_PHOTO_DIRECTORY,
    exist_ok=True,
)


@asynccontextmanager
async def lifespan(app):
    yield

    await run_in_threadpool(engine.dispose)


cfg = settings()


app = FastAPI(
    title="SecureChat API",
    version="0.2.0",
    lifespan=lifespan,
    docs_url="/docs" if cfg.enable_docs else None,
    redoc_url=None,
    openapi_url="/openapi.json" if cfg.enable_docs else None,
)


cors_origins = list(cfg.cors_origins)

firebase_origins = [
    "https://agency-5e9b0.web.app",
    "https://agency-5e9b0.firebaseapp.com",
]

for origin in firebase_origins:
    if origin not in cors_origins:
        cors_origins.append(origin)


app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=False,
    allow_methods=[
        "GET",
        "POST",
        "PATCH",
        "PUT",
        "DELETE",
        "OPTIONS",
    ],
    allow_headers=[
        "Authorization",
        "Content-Type",
    ],
)


app.mount(
    "/static",
    StaticFiles(directory=UPLOAD_DIRECTORY),
    name="uploads",
)


for module in (
    admin,
    auth,
    chat,
    incidents,
    messages,
    profile,
    realtime,
    health,
    supervisor,
    forensic,
):
    app.include_router(
        module.router,
        prefix="/api/v1",
    )


@app.get("/")
def root():
    return {
        "service": "SecureChat API",
        "version": "0.2.0",
    }
