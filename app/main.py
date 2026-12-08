import hashlib
import os
import sqlite3
from pathlib import Path

from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, Field

from app.core.config import settings

DATABASE_PATH = Path(os.getenv("DLP_DATABASE_PATH", "data/tasks.sqlite3"))


def get_connection() -> sqlite3.Connection:
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DATABASE_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    return connection


def init_database() -> None:
    with get_connection() as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS tasks (
                task_id TEXT PRIMARY KEY,
                text_sha256 TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'done', 'failed'))
            )
            """
        )


init_database()

app = FastAPI(
    title=settings.APP_NAME,
    description="DLP 2 service skeleton. Sprint 1: локальный запуск и /docs.",
    version="0.1.0",
)


class MaskRequest(BaseModel):
    task_id: str = Field(min_length=1)
    text: str


@app.get("/health", tags=["system"])
def health() -> dict:
    return {"status": "ok", "service": settings.APP_NAME}


@app.post("/v1/mask", status_code=status.HTTP_202_ACCEPTED, tags=["mask"])
def create_mask_task(request: MaskRequest) -> dict:
    text_sha256 = hashlib.sha256(request.text.encode("utf-8")).hexdigest()

    with get_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        existing = connection.execute(
            "SELECT text_sha256, status FROM tasks WHERE task_id = ?",
            (request.task_id,),
        ).fetchone()

        if existing is not None:
            if existing["text_sha256"] != text_sha256:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="task_id is already used for a different request",
                )
            task_status = existing["status"]
        else:
            connection.execute(
                "INSERT INTO tasks (task_id, text_sha256, status) VALUES (?, ?, 'pending')",
                (request.task_id, text_sha256),
            )
            task_status = "pending"

    return {"task_id": request.task_id, "status": task_status}


@app.get("/v1/mask/{task_id}", tags=["mask"])
def get_mask_task(task_id: str) -> dict:
    with get_connection() as connection:
        task = connection.execute(
            "SELECT task_id, status FROM tasks WHERE task_id = ?",
            (task_id,),
        ).fetchone()

    if task is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="task not found",
        )

    return {"task_id": task["task_id"], "status": task["status"]}
