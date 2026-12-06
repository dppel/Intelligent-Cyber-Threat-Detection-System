from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import Dict, List, Any

from app.storage.database import SessionLocal
from app.schemas.analytics_schema import AnalyticsSummarySchema
from app.services.analytics_service import AnalyticsService

router = APIRouter(
    tags=["Analytics"]
)

# Dependency to fetch dynamic database session
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@router.get("/", response_model=AnalyticsSummarySchema)
def get_analytics_summary(db: Session = Depends(get_db)):
    """
    Exposes aggregated system-wide threat analytics metrics.
    Includes signature alert totals, ML outliers breakdown, risk distributions, and top prioritized hosts.
    """
    try:
        summary = AnalyticsService.get_summary_metrics(db)
        return summary
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to generate threat summaries: {e}"
        )


@router.get("/correlation-matrix", response_model=Dict[str, Any])
def get_dynamic_relationship_matrix(
    window_minutes: int = 180,
    db: Session = Depends(get_db)
):
    """
    Maps multi-alert relationship matrices to query correlation links dynamically.
    """
    try:
        from app.analytics.correlation_service import CorrelationService
        return CorrelationService.get_relationship_matrix(db, window_minutes)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to build relationship correlation matrix: {e}"
        )


@router.get("/triage", response_model=Dict[str, List[Dict[str, Any]]])
def get_prioritized_triage_backlog(db: Session = Depends(get_db)):
    """
    Sorts active database threat rankings and anomalies into high-priority SOC queues.
    """
    try:
        from app.analytics.event_prioritization import EventPrioritization
        return EventPrioritization.triage_active_backlog(db)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to triage active backlog: {e}"
        )
