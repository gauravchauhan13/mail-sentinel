"""Version 1 REST API router."""

from fastapi import APIRouter

from app.api.v1 import (
    accounts,
    approvals,
    audit,
    auth,
    batch_analysis,
    calendar,
    emails,
    jobs,
    personal_key,
    sync,
    tasks,
)

api_v1_router = APIRouter()
api_v1_router.include_router(auth.router)
api_v1_router.include_router(personal_key.router)
api_v1_router.include_router(accounts.router)
api_v1_router.include_router(sync.router)
api_v1_router.include_router(batch_analysis.router)
api_v1_router.include_router(jobs.router)
api_v1_router.include_router(emails.router)
api_v1_router.include_router(tasks.router)
api_v1_router.include_router(calendar.router)
api_v1_router.include_router(approvals.router)
api_v1_router.include_router(audit.router)

__all__ = ["api_v1_router"]
