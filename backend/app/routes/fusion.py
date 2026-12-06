from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import Dict, Any

from app.storage.database import get_db_context
from app.intelligence.intelligence_fusion import ThreatIntelligenceFusion
from app.intelligence.intelligence_coordinator import IntelligenceCoordinator
from app.utils.logging_config import logger

router = APIRouter(prefix="/intelligence", tags=["Threat Intelligence Fusion V3"])

@router.get("/fusion/{source_ip}", response_model=Dict[str, Any])
def get_intelligence_fusion(
    source_ip: str,
    db: Session = Depends(get_db_context)
):
    """
    Fuses multi-source telemetry data, Isolation Forest confidence, and active
    rule triggers to compute a unified cognitive intelligence risk score.
    """
    try:
        return ThreatIntelligenceFusion.fuse_intelligence(db, source_ip)
    except Exception as e:
        logger.error(f"API Error in GET /intelligence/fusion/{source_ip}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to calculate intelligence fusion metrics")

@router.get("/coordinator/{source_ip}", response_model=Dict[str, Any])
def get_unified_coordinator(
    source_ip: str,
    db: Session = Depends(get_db_context)
):
    """
    Aggregates threat intelligence fusion, adaptive risk scoring, behavioral
    drift tracking, and operational forecasting into a unified host profile.
    """
    try:
        return IntelligenceCoordinator.get_unified_host_intelligence(db, source_ip)
    except Exception as e:
        logger.error(f"API Error in GET /intelligence/coordinator/{source_ip}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to run cognitive intelligence coordinator")
