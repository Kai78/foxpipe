"""FastAPI application factory and lifecycle orchestration."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from app.config import AppConfig, load_config
from app.database import create_repository
from app.log_stream import ExecutionLogBroker
from app.logging_config import configure_logging, get_logger
from app.routers.dashboard import router as dashboard_router
from app.routers.repositories import router as repositories_router
from app.routers.webhook import router as webhook_router
from app.worker import PipelineWorkerManager

STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_app(config_path: str | Path | None = None) -> FastAPI:
    """Build and configure the FastAPI application."""
    config: AppConfig = load_config(config_path)

    application = FastAPI(
        title=config.server.app_title,
        version="1.0.0",
    )

    configure_logging(config)
    repository = create_repository(config)
    log_broker = ExecutionLogBroker()
    worker = PipelineWorkerManager(config=config, repository=repository, log_broker=log_broker)

    application.state.config = config
    application.state.repository = repository
    application.state.log_broker = log_broker
    application.state.worker = worker

    @application.on_event("startup")
    def on_startup() -> None:
        db_info = repository.get_database_info()
        get_logger().info(
            "Webservice ready on %s:%s (engine=%s, target=%s).",
            config.server.host,
            config.server.port,
            db_info["engine"],
            db_info["path"],
        )

    @application.on_event("shutdown")
    def on_shutdown() -> None:
        get_logger().info("Shutting down background pipeline worker pool...")
        worker.shutdown(wait=True)

    STATIC_DIR.mkdir(parents=True, exist_ok=True)
    application.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    application.include_router(webhook_router)
    application.include_router(dashboard_router)
    application.include_router(repositories_router)

    @application.middleware("http")
    async def no_store_html_responses(request, call_next):
        response = await call_next(request)
        content_type = response.headers.get("content-type", "")
        if "text/html" in content_type and "cache-control" not in response.headers:
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
            response.headers["Pragma"] = "no-cache"
        return response

    return application


app = create_app()
