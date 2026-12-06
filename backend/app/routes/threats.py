from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import List, Optional

from app.storage.database import SessionLocal
from app.schemas.anomaly_schema import ThreatRankingSchema, HostDetailSchema
from app.services.threat_service import ThreatService

router = APIRouter(
    tags=["Threats"]
)

# Dependency to fetch dynamic database session
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@router.get("/", response_model=List[ThreatRankingSchema])
def get_threats(
    risk_tier: Optional[str] = None, 
    limit: int = 100, 
    db: Session = Depends(get_db)
):
    """Retrieves dynamic prioritised risk rankings of host IPs, ordered highest score first."""
    try:
        return ThreatService.query_threat_rankings(db, risk_tier=risk_tier, limit=limit)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to query threat rankings: {e}"
        )


@router.get("/hosts/{ip}", response_model=HostDetailSchema)
def get_host_details(ip: str, db: Session = Depends(get_db)):
    """Fetches comprehensive host data including threat profile, features, and recent logs."""
    try:
        detail = ThreatService.query_host_detail(db, source_ip=ip)
        if not detail:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"No recorded activity or profiling metrics found for IP: {ip}"
            )
        return detail
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to retrieve host IP detail: {e}"
        )
