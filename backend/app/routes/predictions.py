from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from typing import List

from app.storage.database import get_db_context
from app.schemas.predictive_schema import ThreatPredictionResponse
from app.services.intelligence_service import IntelligenceService
from app.utils.logging_config import logger

router = APIRouter(prefix="/predictions", tags=["Predictive Threat Analytics"])

@router.get("", response_model=List[ThreatPredictionResponse])
def get_predictive_threats(
    limit: int = Query(50, ge=1, le=100),
    db: Session = Depends(get_db_context)
):
    """
    Retrieves predictive threat intelligence records across all monitored hosts,
    sorted by their threat escalation probability.
    """
    try:
        return IntelligenceService.get_all_host_intelligence(db, limit)
    except Exception as e:
        logger.error(f"API Error in GET /predictions: {str(e)}")
        raise HTTPException(status_code=500, detail="Internal intelligence database error")

@router.get("/risk-analysis/{source_ip}", response_model=ThreatPredictionResponse)
def run_realtime_risk_analysis(
    source_ip: str,
    force_recompute: bool = Query(False),
    db: Session = Depends(get_db_context)
):
    """
    Performs or retrieves a comprehensive real-time predictive threat assessment
    for a specific host IP, computing SHAP explanations and natural descriptions.
    """
    try:
        intel = IntelligenceService.get_or_compute_host_intelligence(db, source_ip, force_recompute)
        if not intel:
            raise HTTPException(
                status_code=404, 
                detail=f"No behavioral telemetry records found for host IP '{source_ip}'"
            )
        return intel
    except HTTPException as he:
        raise he
    except Exception as e:
        logger.error(f"API Error in GET /predictions/risk-analysis: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Risk analysis execution failed: {str(e)}")
