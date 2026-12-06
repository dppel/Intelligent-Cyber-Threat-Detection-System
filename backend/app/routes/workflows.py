from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import Dict, Any, List

from app.storage.database import get_db_context, IncidentModel, ThreatRankingModel
from app.investigations.automated_workflows import AutomatedWorkflows
from app.investigations.incident_context_builder import IncidentContextBuilder
from app.investigations.investigation_recommender import InvestigationRecommender
from app.utils.logging_config import logger

router = APIRouter(prefix="/workflows", tags=["Automated Playbooks & Triage Workflows"])

@router.get("/playbook/{incident_id}", response_model=Dict[str, Any])
def get_playbook_workflow(
    incident_id: int,
    db: Session = Depends(get_db_context)
):
    """
    Exposes incident playbook mitigation actions based on active threat patterns.
    """
    try:
        incident = db.query(IncidentModel).filter(IncidentModel.id == incident_id).first()
        if not incident:
            raise HTTPException(status_code=404, detail="Incident case ticket not found")

        # Infer playbook type from ranking rules
        ip = incident.source_ip
        ranking = db.query(ThreatRankingModel).filter(ThreatRankingModel.source_ip == ip).first()
        
        rules = ranking.get_rules() if ranking else []
        
        # Select playbook type
        playbook_type = "default"
        if any("auth" in r.lower() or "brute" in r.lower() for r in rules):
            playbook_type = "compromised_credential"
        elif any("exfil" in r.lower() or "byte" in r.lower() or "outbound" in r.lower() for r in rules):
            playbook_type = "exfiltration_containment"
        elif any("scan" in r.lower() or "port" in r.lower() for r in rules):
            playbook_type = "reconnaissance_audit"

        playbook = AutomatedWorkflows.get_playbook_workflow(playbook_type, ip)
        
        # Enrich context details
        enriched = IncidentContextBuilder.enrich_incident_context(db, incident_id)
        
        return {
            "incident_id": incident_id,
            "playbook_name": playbook["playbook_details"]["name"],
            "playbook_type": playbook["playbook_type"],
            "trigger_reason": playbook["playbook_details"]["trigger_reason"],
            "phases": playbook["playbook_details"]["phases"],
            "enrichment": enriched
        }
    except HTTPException as he:
        raise he
    except Exception as e:
        logger.error(f"API Error in GET /workflows/playbook/{incident_id}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to construct playbook workflow")

@router.get("/triage-recommendations", response_model=List[Dict[str, Any]])
def get_triage_recommendations(
    db: Session = Depends(get_db_context)
):
    """
    Proactively triages backlog queues to recommend the highest urgency case to investigate next.
    """
    try:
        return InvestigationRecommender.recommend_investigations(db)
    except Exception as e:
        logger.error(f"API Error in GET /workflows/triage-recommendations: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to compute triage recommendations")
