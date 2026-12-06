import logging
import json
from typing import Dict, Any, List
from sqlalchemy.orm import Session

from app.storage.database import IncidentModel, ThreatRankingModel
from app.utils.logging_config import logger

class IncidentContextBuilder:
    """
    Enriches incident tickets with deep surrounding forensic telemetry context
    and queries similar historic incident references.
    """

    @staticmethod
    def enrich_incident_context(db: Session, incident_id: int) -> Dict[str, Any]:
        """
        Gathers complete surrounding context and related threat history for an incident ID.
        """
        logger.info(f"[ContextBuilder] Enriching context for Incident ticket: #{incident_id}...")

        incident = db.query(IncidentModel).filter(IncidentModel.id == incident_id).first()
        if not incident:
            return {
                "incident_id": incident_id,
                "status": "Ticket Not Found",
                "forensic_context": {},
                "historical_comparisons": []
            }

        source_ip = incident.source_ip
        severity = incident.severity

        # Query threat ranking for active rules
        ranking = db.query(ThreatRankingModel).filter(
            ThreatRankingModel.source_ip == source_ip
        ).first()

        rules = ranking.get_rules() if ranking else []
        score = ranking.threat_score if ranking else 0.0

        # Query similar historical incidents (excluding the current one)
        similar_cases = db.query(IncidentModel).filter(
            IncidentModel.id != incident_id,
            IncidentModel.severity == severity
        ).limit(3).all()

        historical_references = []
        for case in similar_cases:
            historical_references.append({
                "incident_id": case.id,
                "source_ip": case.source_ip,
                "status": case.status,
                "description": case.description,
                "created_at": case.created_at.isoformat() if case.created_at else None
            })

        forensic_context = {
            "source_ip": source_ip,
            "associated_threat_score": round(score, 2),
            "heuristic_rules_triggered": rules,
            "lifecycle_state": incident.status,
            "created_at": incident.created_at.isoformat() if incident.created_at else None,
            "details": incident.description
        }

        return {
            "incident_id": incident_id,
            "status": "Enriched",
            "forensic_context": forensic_context,
            "historical_comparisons": historical_references
        }
