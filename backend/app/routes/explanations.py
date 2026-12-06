from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import Dict, List, Any

from app.storage.database import get_db_context
from app.schemas.predictive_schema import ExplainableAIResponse, TopDriver
from app.storage.repository import ThreatRepository
from app.services.prediction_service import PredictionService
from app.services.explainability_service import ExplainabilityService
from app.services.intelligence_service import IntelligenceService
from ai.anomaly_reasoning.summary_generator import ThreatSummaryGenerator
from app.utils.logging_config import logger

router = APIRouter(prefix="/explanations", tags=["Explainable AI (XAI)"])


@router.get("/trends", response_model=Dict[str, Any])
def get_historical_explainability_trends(
    limit: int = 50,
    db: Session = Depends(get_db_context)
):
    """
    Exposes historical attribution trends, tracking which features are driving threat scores over time.
    """
    try:
        from app.explainability.feature_impact_service import FeatureImpactService
        return FeatureImpactService.get_historical_trends(db, limit)
    except Exception as e:
        logger.error(f"API Error in GET /explanations/trends: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to retrieve feature impact trends")


@router.get("/history-log", response_model=List[Dict[str, Any]])
def get_global_explanations_history_log(
    limit: int = 50,
    db: Session = Depends(get_db_context)
):
    """
    Retrieves global feature drivers explanation log history across all analyzed threat profiles.
    """
    try:
        from app.explainability.explanation_history import ExplanationHistory
        return ExplanationHistory.get_global_drivers_log(db, limit)
    except Exception as e:
        logger.error(f"API Error in GET /explanations/history-log: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to retrieve explanations history log")


@router.get("/temporal-attributions/{source_ip}", response_model=List[Dict[str, Any]])
def get_temporal_attributions(
    source_ip: str,
    db: Session = Depends(get_db_context)
):
    """
    Computes chronological evolution and progression of SHAP feature impact percentages for an IP.
    """
    try:
        from app.explainability.temporal_explanations import TemporalExplanations
        timeline = TemporalExplanations.get_feature_evolution_timeline(db, source_ip)
        if not timeline:
            raise HTTPException(
                status_code=404,
                detail=f"No behavioral telemetry records found for host IP '{source_ip}'"
            )
        return timeline
    except HTTPException as he:
        raise he
    except Exception as e:
        logger.error(f"API Error in GET /explanations/temporal-attributions/{source_ip}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to retrieve temporal attributions")


@router.get("/contextual-explainers/{source_ip}", response_model=Dict[str, Any])
def get_contextual_explainers(
    source_ip: str,
    db: Session = Depends(get_db_context)
):
    """
    Binds raw SHAP values to high-level environmental contexts yielding natural explanations.
    """
    try:
        from app.explainability.contextual_shap_service import ContextualShapService
        # Check if the host actually exists in db
        from app.storage.database import ThreatIntelligenceModel
        intel = db.query(ThreatIntelligenceModel).filter(ThreatIntelligenceModel.source_ip == source_ip).first()
        if not intel:
            raise HTTPException(
                status_code=404,
                detail=f"No behavioral telemetry records found for host IP '{source_ip}'"
            )
        return ContextualShapService.get_contextual_explanations(db, source_ip)
    except HTTPException as he:
        raise he
    except Exception as e:
        logger.error(f"API Error in GET /explanations/contextual-explainers/{source_ip}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to retrieve contextual explanations")


@router.get("/{source_ip}", response_model=ExplainableAIResponse)
def get_host_explanations(
    source_ip: str,
    db: Session = Depends(get_db_context)
):
    """
    Computes local SHAP explainability feature attributions for a given IP,
    visualizing which exact properties (e.g. out-of-hours timing, failed logins)
    drove the model to assign its specific threat escalation probability.
    """
    try:
        host_detail = ThreatRepository.fetch_host_detail(db, source_ip)
        if not host_detail:
            raise HTTPException(
                status_code=404, 
                detail=f"No behavioral telemetry records found for host IP '{source_ip}'"
            )
            
        host_metrics = IntelligenceService.map_profiles_to_features(host_detail)
        
        # Calculate probability and attributions
        prob = PredictionService.predict_escalation(host_metrics)
        shap_values = ExplainabilityService.explain_host_behavior(host_metrics)
        
        # Compile top drivers
        sorted_attributions = sorted(shap_values.items(), key=lambda item: item[1], reverse=True)
        top_drivers = []
        for feat, val in sorted_attributions:
            if val > 0.0:  # Positively contributed to the risk
                friendly_name = ThreatSummaryGenerator.FEATURE_FRIENDLY_NAMES.get(feat, feat)
                top_drivers.append(
                    TopDriver(
                        feature_name=feat,
                        friendly_name=friendly_name,
                        attribution_weight=float(val)
                    )
                )
                
        return {
            "source_ip": source_ip,
            "escalation_probability": prob,
            "shap_values": shap_values,
            "top_drivers": top_drivers
        }
    except HTTPException as he:
        raise he
    except Exception as e:
        logger.error(f"API Error in GET /explanations: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to calculate explainability attributions")


@router.get("/shap-visualizer/{source_ip}", response_model=List[Dict[str, Any]])
def get_shap_visualizer_percentages(
    source_ip: str,
    db: Session = Depends(get_db_context)
):
    """
    Computes normalized percentage-based impact matrices for top active features.
    """
    try:
        from app.storage.database import ThreatIntelligenceModel
        intel = db.query(ThreatIntelligenceModel).filter(ThreatIntelligenceModel.source_ip == source_ip).first()
        shap_values = intel.get_shap_values() if intel else {}
        from app.explainability.shap_visualizer import ShapVisualizer
        return ShapVisualizer.compute_percentage_impacts(shap_values)
    except Exception as e:
        logger.error(f"API Error in GET /explanations/shap-visualizer/{source_ip}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to calculate SHAP visualizer impact percentages")


@router.get("/format-attributions/{source_ip}", response_model=Dict[str, Any])
def get_formatted_shap_attributions(
    source_ip: str,
    db: Session = Depends(get_db_context)
):
    """
    Formats mathematical attribution scores into clean human-friendly visual strings for dashboard widgets.
    """
    try:
        from app.storage.database import ThreatIntelligenceModel
        intel = db.query(ThreatIntelligenceModel).filter(ThreatIntelligenceModel.source_ip == source_ip).first()
        shap_values = intel.get_shap_values() if intel else {}
        from app.explainability.explanation_formatter import ExplanationFormatter
        return ExplanationFormatter.format_attributions(shap_values)
    except Exception as e:
        logger.error(f"API Error in GET /explanations/format-attributions/{source_ip}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to format explainability attributions")

