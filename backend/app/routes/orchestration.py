from fastapi import APIRouter, Depends, HTTPException, Body
from sqlalchemy.orm import Session
from typing import Dict, Any, List

from app.storage.database import get_db_context
from app.orchestration.analytics_pipeline_manager import AnalyticsPipelineManager
from app.orchestration.workflow_scheduler import WorkflowScheduler
from app.orchestration.event_processing_router import EventProcessingRouter
from app.utils.logging_config import logger

router = APIRouter(prefix="/orchestration", tags=["Analytics Ingestion & Pipelines Orchestrator"])

@router.get("/status", response_model=Dict[str, Any])
def get_orchestration_status():
    """
    Retrieves metrics of thread worker pools and baseline workflow schedulers.
    """
    try:
        pipeline = AnalyticsPipelineManager.get_telemetry_status()
        scheduler = WorkflowScheduler.get_scheduler_status()
        return {
            "orchestrator_state": "Online",
            "pipeline_telemetry": pipeline,
            "scheduler_telemetry": scheduler
        }
    except Exception as e:
        logger.error(f"API Error in GET /orchestration/status: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to fetch orchestrator telemetry")

@router.post("/pipeline/trigger", response_model=Dict[str, Any])
def trigger_pipeline_event(
    event: Dict[str, Any] = Body(..., example={"log_type": "auth", "source_ip": "192.168.1.150", "status": "Failed"})
):
    """
    Enqueues a raw security telemetry event dynamically into analytics pipelines.
    """
    try:
        # Start pipeline if it isn't running
        AnalyticsPipelineManager.start_pipeline()
        return EventProcessingRouter.route_security_event(event)
    except Exception as e:
        logger.error(f"API Error in POST /orchestration/pipeline/trigger: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to route event into pipeline")
