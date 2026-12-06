import logging
from datetime import datetime
from typing import List, Dict, Any
from sqlalchemy.orm import Session

from app.storage.database import SecurityLogModel, QuarantineModel, AuditLogModel, ThreatRankingModel
from app.utils.logging_config import logger

class TimelineBuilder:
    """Aggregates multi-table events chronologically to construct a holistic host security history."""

    @staticmethod
    def build_timeline(db: Session, source_ip: str) -> List[Dict[str, Any]]:
        """
        Gathers raw logs, firewall actions, and audit trails to compose a chronological 
        incident investigation history for a specific IP.
        """
        timeline = []

        try:
            # 1. Fetch Security Logs (Auth / Network Flow events)
            sec_logs = db.query(SecurityLogModel).filter(SecurityLogModel.source_ip == source_ip).all()
            for log in sec_logs:
                timestamp_str = log.timestamp.isoformat() if log.timestamp else None
                if log.log_type == "auth":
                    event_title = f"Authentication {log.status}"
                    event_desc = f"User '{log.username}' attempted login. Result: {log.status}."
                    event_category = "authentication"
                    sev = "High" if log.status == "Failed" else "Low"
                else:
                    event_title = f"Network Connection on Port {log.dest_port}"
                    flow_bytes = (log.bytes_sent or 0) + (log.bytes_received or 0)
                    event_desc = f"Sent: {log.bytes_sent or 0} bytes, Received: {log.bytes_received or 0} bytes. Total Volume: {flow_bytes} bytes."
                    event_category = "network_flow"
                    sev = "Low"

                timeline.append({
                    "timestamp": timestamp_str,
                    "event_type": f"log_{log.log_type}",
                    "title": event_title,
                    "description": event_desc,
                    "category": event_category,
                    "severity": sev
                })

            # 2. Fetch Quarantine History
            quarantines = db.query(QuarantineModel).filter(QuarantineModel.source_ip == source_ip).all()
            for q in quarantines:
                # Add quarantined event
                if q.created_at:
                    timeline.append({
                        "timestamp": q.created_at.isoformat(),
                        "event_type": "quarantine_enforced",
                        "title": "Quarantine Firewall Enforced",
                        "description": f"Host was quarantined dynamically. Reason: {q.reason or 'Critical anomaly risk threshold breach'}. Trigger Type: {q.action_type}.",
                        "category": "mitigation",
                        "severity": "Critical"
                    })
                # Add released event if present
                if q.released_at:
                    timeline.append({
                        "timestamp": q.released_at.isoformat(),
                        "event_type": "quarantine_released",
                        "title": "Quarantine Firewall Released",
                        "description": "Host was unblocked and network access restored by operator action.",
                        "category": "mitigation",
                        "severity": "Low"
                    })

            # 3. Fetch SIEM Auditing Records matching the target host
            audits = db.query(AuditLogModel).filter(AuditLogModel.ip_address == source_ip).all()
            for audit in audits:
                timestamp_str = audit.timestamp.isoformat() if audit.timestamp else None
                details = audit.get_details()
                timeline.append({
                    "timestamp": timestamp_str,
                    "event_type": f"audit_{audit.action}",
                    "title": audit.action.replace("_", " ").upper(),
                    "description": f"Operator / System Action logged: {details.get('detail', 'No details provided')}.",
                    "category": "audit_trail",
                    "severity": "High" if audit.status in ["warning", "failure"] else "Medium"
                })

            # 4. Fetch Threat Rankings to log risk evaluation markers
            ranking = db.query(ThreatRankingModel).filter(ThreatRankingModel.source_ip == source_ip).first()
            if ranking and ranking.last_updated:
                rules = ranking.get_rules()
                timeline.append({
                    "timestamp": ranking.last_updated.isoformat(),
                    "event_type": "threat_evaluation",
                    "title": "Hybrid Threat Score Evaluated",
                    "description": f"Overall Threat Score: {ranking.threat_score:.2f} (Tier: {ranking.risk_tier}). Active Rules Violated: {', '.join(rules) if rules else 'None'}.",
                    "category": "threat_intelligence",
                    "severity": ranking.risk_tier
                })

            # Sort chronologically, newest first!
            timeline.sort(key=lambda x: x["timestamp"] or "", reverse=True)

        except Exception as e:
            logger.error(f"Error compiling forensic timeline for IP {source_ip}: {str(e)}")

        return timeline
