import logging
from typing import Dict, Any, List
from sqlalchemy.orm import Session
from app.storage.database import ThreatRankingModel
from app.intelligence.risk_prioritizer import RiskPrioritizer

class EventPrioritization:
    """
    Sorts active database threat rankings and anomalies into high-priority SOC queues.
    Optimizes real-time workflow distribution by structuring the active backlog.
    """

    @staticmethod
    def triage_active_backlog(db: Session) -> Dict[str, List[Dict[str, Any]]]:
        """
        Queries all active host threats and triage scores, partitioning them into prioritized queues.
        """
        rankings = db.query(ThreatRankingModel).all()

        queues = {
            "critical": [],
            "high": [],
            "medium": [],
            "low": []
        }

        for r in rankings:
            # Re-prioritize risk using detailed prioritizer
            priority_details = RiskPrioritizer.prioritize_risk(db, r.source_ip)
            score = priority_details["prioritization_score"]
            tier = priority_details["urgency_tier"].lower()

            record = {
                "source_ip": r.source_ip,
                "threat_score": round(r.threat_score, 2),
                "prioritization_score": score,
                "rules_violated": r.get_rules(),
                "last_updated": r.last_updated.isoformat() if r.last_updated else None
            }

            if tier in queues:
                queues[tier].append(record)
            else:
                queues["low"].append(record)

        # Sort each queue by priority score descending
        for tier in queues:
            queues[tier].sort(key=lambda x: x["prioritization_score"], reverse=True)

        return queues
