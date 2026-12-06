from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import Dict, Any, List

from app.storage.database import get_db_context
from app.intelligence.strategic_risk_engine import StrategicRiskEngine
from app.utils.logging_config import logger

router = APIRouter(prefix="/strategic", tags=["Executive Strategic Risk"])

@router.get("/risk-summary", response_model=Dict[str, Any])
def get_strategic_risk_summary(
    db: Session = Depends(get_db_context)
):
    """
    Computes global organizational security risk profiles.
    """
    try:
        return StrategicRiskEngine.get_strategic_risk_profile(db)
    except Exception as e:
        logger.error(f"API Error in GET /strategic/risk-summary: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to calculate strategic risk index")

@router.get("/forecasting", response_model=List[Dict[str, Any]])
def get_risk_trend_forecasting(
    db: Session = Depends(get_db_context)
):
    """
    Retrieves predictive curves modeling organizational threat evolution.
    """
    try:
        profile = StrategicRiskEngine.get_strategic_risk_profile(db)
        return profile["threat_trend_forecasting"]
    except Exception as e:
        logger.error(f"API Error in GET /strategic/forecasting: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to forecast risk trend curves")
