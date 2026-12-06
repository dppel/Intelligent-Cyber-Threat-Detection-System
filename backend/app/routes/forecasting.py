from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from typing import Dict, Any, List

from app.storage.database import get_db_context
from app.intelligence.operational_forecasting import OperationalForecasting
from app.utils.logging_config import logger

router = APIRouter(prefix="/forecasting", tags=["Operational Threat Forecasting"])

@router.get("/anomaly-growth/{source_ip}", response_model=Dict[str, Any])
def get_anomaly_growth_forecast(
    source_ip: str,
    db: Session = Depends(get_db_context)
):
    """
    Retrieves predictive anomaly velocity growth curves for the next 24 hours.
    """
    try:
        return OperationalForecasting.forecast_trends(db, source_ip)
    except Exception as e:
        logger.error(f"API Error in GET /forecasting/anomaly-growth/{source_ip}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to calculate anomaly growth forecasts")

@router.get("/escalation-trends/{source_ip}", response_model=Dict[str, Any])
def get_escalation_trends_forecast(
    source_ip: str,
    db: Session = Depends(get_db_context)
):
    """
    Extracts time-series risk trends and escalation probabilities projections.
    """
    try:
        trends = OperationalForecasting.forecast_trends(db, source_ip)
        return {
            "source_ip": source_ip,
            "growth_trend_velocity": trends["growth_trend_velocity"],
            "expected_incidents_24h": trends["expected_incidents_24h"],
            "predicted_volume_peak": trends["predicted_volume_peak"],
            "escalation_projections": [
                {
                    "time": pt["time"],
                    "probability": pt["escalation_probability"]
                }
                for pt in trends["hourly_projections"]
            ],
            "forecast_summary": trends["forecast_summary"]
        }
    except Exception as e:
        logger.error(f"API Error in GET /forecasting/escalation-trends/{source_ip}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to calculate escalation trends projections")
