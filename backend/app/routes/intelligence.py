from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from typing import List, Dict, Any

from app.storage.database import get_db_context
from app.schemas.predictive_schema import IntelligenceSummaryResponse
from app.services.intelligence_service import IntelligenceService
from app.storage.repository import ThreatRepository
from app.utils.logging_config import logger

router = APIRouter(prefix="/intelligence", tags=["AI Threat Intelligence Summaries"])

@router.get("/summary/{source_ip}", response_model=IntelligenceSummaryResponse)
def get_host_intelligence_summary(
    source_ip: str,
    db: Session = Depends(get_db_context)
):
    """
    Retrieves or generates the latest natural language AI cybersecurity intelligence summary
    explaining anomalous behaviors and prediction drivers for a specific host.
    """
    try:
        intel = IntelligenceService.get_or_compute_host_intelligence(db, source_ip)
        if not intel:
            raise HTTPException(
                status_code=404, 
                detail=f"No behavioral telemetry records found for host IP '{source_ip}'"
            )
            
        prob = intel["escalation_probability"]
        if prob >= 0.8:
            risk_tier = "Critical"
        elif prob >= 0.5:
            risk_tier = "High"
        elif prob >= 0.2:
            risk_tier = "Medium"
        else:
            risk_tier = "Low"
            
        return {
            "source_ip": source_ip,
            "escalation_probability": prob,
            "risk_tier": risk_tier,
            "threat_summary": intel["threat_summary"],
            "behavior_summary": intel["behavior_summary"]
        }
    except HTTPException as he:
        raise he
    except Exception as e:
        logger.error(f"API Error in GET /intelligence/summary/{source_ip}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to fetch threat summary")

@router.get("/summary", response_model=List[IntelligenceSummaryResponse])
def get_all_intelligence_summaries(
    limit: int = Query(50, ge=1, le=100),
    db: Session = Depends(get_db_context)
):
    """
    Retrieves latest natural-language threat summaries across all active hosts.
    """
    try:
        records = IntelligenceService.get_all_host_intelligence(db, limit)
        summaries = []
        for r in records:
            prob = r["escalation_probability"]
            if prob >= 0.8:
                risk_tier = "Critical"
            elif prob >= 0.5:
                risk_tier = "High"
            elif prob >= 0.2:
                risk_tier = "Medium"
            else:
                risk_tier = "Low"
                
            summaries.append({
                "source_ip": r["source_ip"],
                "escalation_probability": prob,
                "risk_tier": risk_tier,
                "threat_summary": r["threat_summary"],
                "behavior_summary": r["behavior_summary"]
            })
        return summaries
    except Exception as e:
        logger.error(f"API Error in GET /intelligence/summary: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to query active summaries")


@router.get("/insights", response_model=List[Dict[str, Any]])
def get_proactive_security_insights(
    db: Session = Depends(get_db_context)
):
    """
    Scans persistent databases to generate proactive cybersecurity highlights, 
    operational KPIs, and unusual behavioral patterns across all active hosts.
    """
    try:
        from app.intelligence.insight_generator import InsightGenerator
        return InsightGenerator.generate_global_insights(db)
    except Exception as e:
        logger.error(f"API Error in GET /intelligence/insights: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to compile global security highlights")


@router.get("/correlations", response_model=List[Dict[str, Any]])
def get_correlated_attack_campaigns(
    db: Session = Depends(get_db_context)
):
    """
    Clusters isolated multi-step security alerts and rule violations 
    into structured cyber attack campaigns.
    """
    try:
        from app.intelligence.anomaly_correlator import AnomalyCorrelator
        return AnomalyCorrelator.correlate_anomalies(db)
    except Exception as e:
        logger.error(f"API Error in GET /intelligence/correlations: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to run multi-step alert correlation")


@router.get("/analyst-report/{source_ip}", response_model=Dict[str, Any])
def get_analyst_executive_report(
    source_ip: str,
    db: Session = Depends(get_db_context)
):
    """
    Synthesizes real-time ML local SHAP attributions, sequence findings, 
    and analyst incidents to generate a complete markdown security report.
    """
    try:
        from app.intelligence.summary_engine import SummaryEngine
        res = SummaryEngine.generate_analyst_report(db, source_ip)
        if res.get("status") == "error":
            raise HTTPException(status_code=500, detail="Failed to synthesize report")
        return res
    except HTTPException as he:
        raise he
    except Exception as e:
        logger.error(f"API Error in GET /intelligence/analyst-report/{source_ip}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to generate analyst markdown report")


@router.get("/baseline/{source_ip}", response_model=Dict[str, Any])
def get_host_behavioral_baseline(
    source_ip: str,
    db: Session = Depends(get_db_context)
):
    """
    Builds adaptive behavioral baselines for IPs, tracking temporal deviations and sequence drifts.
    """
    try:
        from app.intelligence.behavior_profiler import BehaviorProfiler
        return BehaviorProfiler.compute_behavioral_baseline(db, source_ip)
    except Exception as e:
        logger.error(f"API Error in GET /intelligence/baseline/{source_ip}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to compute behavioral baseline")


@router.get("/prioritize/{source_ip}", response_model=Dict[str, Any])
def get_prioritized_risk(
    source_ip: str,
    db: Session = Depends(get_db_context)
):
    """
    Prioritizes active anomalies by combining ML Isolation Forest confidence with rule triggers and drift.
    """
    try:
        from app.intelligence.risk_prioritizer import RiskPrioritizer
        return RiskPrioritizer.prioritize_risk(db, source_ip)
    except Exception as e:
        logger.error(f"API Error in GET /intelligence/prioritize/{source_ip}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to calculate prioritized risk")


@router.get("/hints/{source_ip}", response_model=Dict[str, Any])
def get_investigation_hints(
    source_ip: str,
    db: Session = Depends(get_db_context)
):
    """
    Exposes proactive SOC analyst hints, providing historical anomaly contexts and forensic investigation guidance.
    """
    try:
        from app.intelligence.investigation_assistant import InvestigationAssistant
        return InvestigationAssistant.compile_investigation_hints(db, source_ip)
    except Exception as e:
        logger.error(f"API Error in GET /intelligence/hints/{source_ip}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to compile investigation hints")


@router.get("/narrative/{source_ip}", response_model=Dict[str, Any])
def get_threat_narrative(
    source_ip: str,
    db: Session = Depends(get_db_context)
):
    """
    Generates descriptive, human-readable threat narratives explaining anomalous behaviors.
    """
    try:
        from app.intelligence.summary_generator import SummaryGenerator
        return SummaryGenerator.generate_narrative(db, source_ip)
    except Exception as e:
        logger.error(f"API Error in GET /intelligence/narrative/{source_ip}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to generate threat narrative")
