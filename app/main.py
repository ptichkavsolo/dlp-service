from fastapi import FastAPI

from app.core.config import settings

app = FastAPI(
    title=settings.APP_NAME,
    description="DLP 2 service skeleton. Sprint 1: локальный запуск и /docs.",
    version="0.1.0",
)


@app.get("/health", tags=["system"])
def health() -> dict:
    return {"status": "ok", "service": settings.APP_NAME}