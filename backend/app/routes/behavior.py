from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.storage.database import get_db_context
from app.schemas.predictive_schema import BehavioralAnalyticsResponse
from app.storage.repository import ThreatRepository
from app.services.behavioral_service import BehavioralService
from app.services.intelligence_service import IntelligenceService
from app.utils.logging_config import logger

router = APIRouter(prefix="/behavior", tags=["Behavioral Analytics"])

@router.get("/analytics/{source_ip}", response_model=BehavioralAnalyticsResponse)
def get_behavioral_analysis(
    source_ip: str,
    db: Session = Depends(get_db_context)
):
    """
    Performs deep behavioral cluster analysis on a host IP, providing access timing profiles,
    outbound upload exfiltration warnings, and scanning diagnostics.
    """
    try:
        host_detail = ThreatRepository.fetch_host_detail(db, source_ip)
        if not host_detail:
            raise HTTPException(
                status_code=404, 
                detail=f"No behavioral telemetry records found for host IP '{source_ip}'"
            )
            
        host_metrics = IntelligenceService.map_profiles_to_features(host_detail)
        profile = BehavioralService.analyze_host_behavior(host_metrics)
        
        return {
            "source_ip": source_ip,
            "timing_profile": profile["timing_profile"],
            "volume_profile": profile["volume_profile"],
            "access_pattern": profile["access_pattern"],
            "profile_summary": profile["profile_summary"],
            "anomaly_indicators": profile["anomaly_indicators"],
            "metrics_analyzed": profile["metrics_analyzed"]
        }
    except HTTPException as he:
        raise he
    except Exception as e:
        logger.error(f"API Error in GET /behavior/analytics: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to compile behavioral analytics")
