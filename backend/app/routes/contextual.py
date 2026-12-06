from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import Dict, Any, List

from app.storage.database import get_db_context
from app.intelligence.contextual_reasoning import ContextualReasoningEngine
from app.intelligence.operational_recommendations import OperationalRecommendations
from app.utils.logging_config import logger

router = APIRouter(prefix="/contextual", tags=["Contextual & Recommended Operations"])

@router.get("/reasoning/{source_ip}", response_model=Dict[str, Any])
def get_contextual_reasoning(
    source_ip: str,
    db: Session = Depends(get_db_context)
):
    """
    Computes natural-language forensic reasoning explaining target anomalies.
    """
    try:
        return ContextualReasoningEngine.analyze_context(db, source_ip)
    except Exception as e:
        logger.error(f"API Error in GET /contextual/reasoning/{source_ip}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to compute contextual reasoning")

@router.get("/recommendations/{source_ip}", response_model=List[Dict[str, Any]])
def get_operational_recommendations(
    source_ip: str,
    db: Session = Depends(get_db_context)
):
    """
    Exposes explainable risk-based action checklists.
    """
    try:
        return OperationalRecommendations.generate_recommendations(db, source_ip)
    except Exception as e:
        logger.error(f"API Error in GET /contextual/recommendations/{source_ip}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to compile recommendations")
