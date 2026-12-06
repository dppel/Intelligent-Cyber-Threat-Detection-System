import logging
from typing import Dict, Any, List
from sqlalchemy.orm import Session

from app.storage.database import IncidentModel, ThreatRankingModel
from app.analytics.event_prioritization import EventPrioritization
from app.utils.logging_config import logger

class InvestigationRecommender:
    """
    Analyzes the active SOC backlog to compile dynamic, high-urgency investigation
    recommendations for analysts.
    """

    @staticmethod
    def recommend_investigations(db: Session) -> List[Dict[str, Any]]:
        """
        Scans triage queues to identify active, open cases that require immediate SOC action.
        """
        logger.info("[Recommender] Computing priority case investigation recommendations...")

        # 1. Fetch prioritized triage backlog
        backlog = EventPrioritization.triage_active_backlog(db)
        
        recommendations = []
        
        # We walk through Critical then High queues
        priority_hosts = backlog.get("critical", []) + backlog.get("high", [])
        
        for host in priority_hosts:
            ip = host["source_ip"]
            score = host["prioritization_score"]
            rules = host["rules_violated"]
            
            # Check if there is an active incident ticket for this IP that is not Resolved
            incident = db.query(IncidentModel).filter(
                IncidentModel.source_ip == ip,
                IncidentModel.status != "Resolved"
            ).first()
            
            status_desc = "No Active Ticket (Recommended to Generate)"
            incident_id = None
            if incident:
                status_desc = f"Active Case Ticket #{incident.id} [{incident.status}]"
                incident_id = incident.id
                
            # Formulate detailed action advice
            advice = "Trigger immediate network segment quarantine. Monitor egress payloads."
            if any("auth" in r.lower() or "brute" in r.lower() for r in rules):
                advice = "Enforce administrative domain lockout on targeted usernames. Perform MFA audit."
            elif any("scan" in r.lower() or "port" in r.lower() for r in rules):
                advice = "Deploy firewall connection rate limits. Audit listening banners on target ports."

            recommendations.append({
                "source_ip": ip,
                "urgency_score": score,
                "active_rules_count": len(rules),
                "incident_ticket_state": status_desc,
                "incident_id": incident_id,
                "recommended_soc_action": advice
            })

        # Return sorted by urgency score descending
        recommendations.sort(key=lambda x: x["urgency_score"], reverse=True)
        return recommendations
