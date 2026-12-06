from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from typing import Dict, Any, List

from app.storage.database import get_db_context
from app.governance.analytics_governance import AnalyticsGovernance
from app.governance.explanation_registry import ExplanationRegistry
from app.governance.model_traceability import ModelTraceability
from app.explainability.explanation_audit import ExplanationAuditor
from app.explainability.advanced_shap_engine import AdvancedShapEngine
from app.orchestration.workflow_orchestrator import WorkflowOrchestrator
from app.orchestration.event_priority_scheduler import EventPriorityScheduler
from app.utils.logging_config import logger

router = APIRouter(prefix="/governance", tags=["Analytics Governance & Auditing"])

@router.get("/metadata", response_model=Dict[str, Any])
def get_governance_metadata(db: Session = Depends(get_db_context)):
    """
    Exposes high-level prediction provenance summary and SOC compliance telemetry.
    """
    try:
        return AnalyticsGovernance.get_governance_summary(db)
    except Exception as e:
        logger.error(f"API Error in GET /governance/metadata: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to fetch governance metadata summary")

@router.get("/traceability", response_model=List[Dict[str, Any]])
def get_model_traceability(db: Session = Depends(get_db_context)):
    """
    Returns registered machine learning model versions history and metrics lineages.
    """
    try:
        return ModelTraceability.fetch_all_model_versions(db)
    except Exception as e:
        logger.error(f"API Error in GET /governance/traceability: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to fetch model versions traceability logs")

@router.get("/traceability/active", response_model=Dict[str, Any])
def get_active_model_trace(db: Session = Depends(get_db_context)):
    """
    Retrieves hyperparameters and feature configurations for the active threat classifier model.
    """
    try:
        return ModelTraceability.get_active_model_trace(db)
    except Exception as e:
        logger.error(f"API Error in GET /governance/traceability/active: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to fetch active model trace parameters")

@router.get("/audit-trail", response_model=List[Dict[str, Any]])
def get_audit_trail(
    limit: int = Query(50, ge=1, le=100),
    db: Session = Depends(get_db_context)
):
    """
    Exposes archived compliance log entries of historical SHAP feature attributions.
    """
    try:
        return ExplanationRegistry.fetch_explanation_registry_logs(db, limit)
    except Exception as e:
        logger.error(f"API Error in GET /governance/audit-trail: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to retrieve explanation audit trail logs")

@router.get("/audit/{source_ip}", response_model=Dict[str, Any])
def get_explanation_audit(
    source_ip: str,
    db: Session = Depends(get_db_context)
):
    """
    Audits an active host's SHAP attributions against standardized system bounds.
    """
    try:
        return ExplanationAuditor.audit_host_explanation(db, source_ip)
    except Exception as e:
        logger.error(f"API Error in GET /governance/audit/{source_ip}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to execute explanation compliance audit")

@router.get("/shap/{source_ip}", response_model=Dict[str, Any])
def get_shap_attributions(
    source_ip: str,
    db: Session = Depends(get_db_context)
):
    """
    Computes/retrieves local SHAP feature attributions, utilizes caching, and archives results.
    """
    try:
        return AdvancedShapEngine.compute_shap_attributions(db, source_ip)
    except Exception as e:
        logger.error(f"API Error in GET /governance/shap/{source_ip}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to compute or fetch SHAP attributions")

@router.get("/notifications", response_model=List[Dict[str, Any]])
def get_governance_notifications(limit: int = Query(30, ge=1, le=100)):
    """
    Retrieves dispatcher notifications log (e.g. retraining drift notifications).
    """
    try:
        return WorkflowOrchestrator.get_all_notifications(limit)
    except Exception as e:
        logger.error(f"API Error in GET /governance/notifications: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to retrieve orchestrator notifications log")

@router.get("/scheduler-status", response_model=Dict[str, Any])
def get_scheduler_status():
    """
    Returns priority scheduler dynamic workload states and throttling metrics.
    """
    try:
        return EventPriorityScheduler.get_scheduler_status()
    except Exception as e:
        logger.error(f"API Error in GET /governance/scheduler-status: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to fetch event priority scheduler status")
