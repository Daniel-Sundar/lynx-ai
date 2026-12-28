"""API v1 router aggregation."""

from fastapi import APIRouter

from app.api.v1 import (
    ai,
    auth,
    behavior,
    copilot,
    dashboard,
    defense,
    graph,
    incidents,
    intelligence,
    reports,
    settings,
    simulator,
)

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(auth.router)
api_router.include_router(dashboard.router)
api_router.include_router(ai.router)
api_router.include_router(intelligence.router)
api_router.include_router(graph.router)
api_router.include_router(incidents.router)
api_router.include_router(defense.router)
api_router.include_router(behavior.router)
api_router.include_router(copilot.router)
api_router.include_router(simulator.router)
api_router.include_router(reports.router)
api_router.include_router(settings.router)


@api_router.get("/health", tags=["Health"])
def api_health():
    return {"status": "ok", "service": "LYNX AI API v1"}
