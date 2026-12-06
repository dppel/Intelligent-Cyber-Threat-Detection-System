import logging
from datetime import datetime, timezone
from typing import Dict, Any
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.storage.database import IncidentModel, ThreatRankingModel, QuarantineModel
from app.utils.logging_config import logger

class ExecutiveReports:
    """Calculates high-level SOC operational KPIs and cyber threat summaries for C-level reporting."""

    @staticmethod
    def calculate_soc_kpis(db: Session) -> Dict[str, Any]:
        """
        Processes databases to output Mean Time to Mitigate (MTTM), recovery success rates, 
        and incident severity ratios.
        """
        try:
            total_incidents = db.query(IncidentModel).count()
            resolved_incidents = db.query(IncidentModel).filter(IncidentModel.status == "Resolved").count()
            investigating_incidents = db.query(IncidentModel).filter(IncidentModel.status == "Investigating").count()
            open_incidents = db.query(IncidentModel).filter(IncidentModel.status == "Open").count()

            # 1. Calculate Mitigation success ratio
            mitigation_ratio = 100.0 if total_incidents == 0 else (resolved_incidents / total_incidents) * 100.0

            # 2. Calculate Mean Time to Mitigate (MTTM)
            # We measure resolved incidents or quarantined firewall items' release windows in minutes
            quarantines = db.query(QuarantineModel).filter(QuarantineModel.released_at.isnot(None)).all()
            total_mitigation_time_mins = 0.0
            mitigation_events_count = 0

            for q in quarantines:
                if q.released_at and q.created_at:
                    delta = q.released_at - q.created_at
                    total_mitigation_time_mins += delta.total_seconds() / 60.0
                    mitigation_events_count += 1

            # Check resolved incidents for mitigation timing
            resolved_tickets = db.query(IncidentModel).filter(IncidentModel.status == "Resolved").all()
            for ticket in resolved_tickets:
                if ticket.updated_at and ticket.created_at:
                    delta = ticket.updated_at - ticket.created_at
                    total_mitigation_time_mins += delta.total_seconds() / 60.0
                    mitigation_events_count += 1

            mttm_mins = 0.0
            if mitigation_events_count > 0:
                mttm_mins = total_mitigation_time_mins / mitigation_events_count

            # 3. Compile Severity Ratios
            severities = ["Critical", "High", "Medium", "Low"]
            severity_breakdown = {}
            for sev in severities:
                count = db.query(IncidentModel).filter(IncidentModel.severity == sev).count()
                severity_breakdown[sev.lower()] = count

            # 4. Count Active Host Threat Rankings by Risk Tier
            active_threats_count = db.query(ThreatRankingModel).count()
            critical_threats = db.query(ThreatRankingModel).filter(ThreatRankingModel.risk_tier == "Critical").count()
            high_threats = db.query(ThreatRankingModel).filter(ThreatRankingModel.risk_tier == "High").count()
            medium_threats = db.query(ThreatRankingModel).filter(ThreatRankingModel.risk_tier == "Medium").count()

            return {
                "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "incidents": {
                    "total": total_incidents,
                    "open": open_incidents,
                    "investigating": investigating_incidents,
                    "resolved": resolved_incidents,
                    "mitigation_ratio_percentage": round(mitigation_ratio, 2)
                },
                "operational_efficiency": {
                    "mean_time_to_mitigate_minutes": round(mttm_mins, 2),
                    "active_mitigations_count": db.query(QuarantineModel).filter(QuarantineModel.status == "Quarantined").count()
                },
                "incident_severity_breakdown": severity_breakdown,
                "host_threat_tiers": {
                    "total_active_threat_profiles": active_threats_count,
                    "critical": critical_threats,
                    "high": high_threats,
                    "medium": medium_threats
                }
            }

        except Exception as e:
            logger.error(f"Error calculating SOC operational metrics: {str(e)}")
            return {
                "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "incidents": {"total": 0, "open": 0, "investigating": 0, "resolved": 0, "mitigation_ratio_percentage": 0.0},
                "operational_efficiency": {"mean_time_to_mitigate_minutes": 0.0, "active_mitigations_count": 0},
                "incident_severity_breakdown": {"critical": 0, "high": 0, "medium": 0, "low": 0},
                "host_threat_tiers": {"total_active_threat_profiles": 0, "critical": 0, "high": 0, "medium": 0}
            }
