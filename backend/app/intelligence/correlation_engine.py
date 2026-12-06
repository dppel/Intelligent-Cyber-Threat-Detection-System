import logging
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta
from sqlalchemy.orm import Session

from app.storage.database import SecurityLogModel, ThreatRankingModel, QuarantineModel
from app.utils.logging_config import logger

class CorrelationEngine:
    """
    Correlates isolated security indicators across auth, network, and firewall logs
    into cohesive, chronological Threat Campaigns to reduce analyst noise.
    """

    @staticmethod
    def correlate_host_activities(db: Session, source_ip: str, window_minutes: int = 120) -> Dict[str, Any]:
        """
        Gathers multi-source indicators for an IP within a rolling time window
        and builds a structured, linked attack campaign chain.
        """
        logger.info(f"[Correlation] Executing multi-source correlation for IP {source_ip}...")
        
        # 1. Fetch raw logs in window
        time_limit = datetime.now() - timedelta(minutes=window_minutes)
        
        logs = db.query(SecurityLogModel).filter(
            SecurityLogModel.source_ip == source_ip,
            SecurityLogModel.timestamp >= time_limit
        ).order_by(SecurityLogModel.timestamp.asc()).all()
        
        # 2. Fetch threat ranking profiles
        threat_profile = db.query(ThreatRankingModel).filter(
            ThreatRankingModel.source_ip == source_ip
        ).first()
        
        # 3. Fetch firewall quarantines
        quarantines = db.query(QuarantineModel).filter(
            QuarantineModel.source_ip == source_ip
        ).all()

        # 4. Chronological aggregation
        event_chain = []
        auth_failures = 0
        ports_scanned = set()
        total_egress_bytes = 0
        
        for log in logs:
            event_type = log.log_type
            timestamp_str = log.timestamp.isoformat()
            
            if event_type == "auth":
                is_failed = log.status == "Failed"
                if is_failed:
                    auth_failures += 1
                event_chain.append({
                    "timestamp": timestamp_str,
                    "source": "auth",
                    "severity": "High" if is_failed and auth_failures >= 3 else "Low",
                    "description": f"Authentication attempt for user '{log.username}' - Status: {log.status}"
                })
            elif event_type == "network":
                dest_port = getattr(log, "dest_port", None)
                bytes_sent = getattr(log, "bytes_sent", 0)
                if dest_port:
                    ports_scanned.add(dest_port)
                if bytes_sent:
                    total_egress_bytes += bytes_sent
                
                event_chain.append({
                    "timestamp": timestamp_str,
                    "source": "network",
                    "severity": "Medium" if len(ports_scanned) >= 10 else "Low",
                    "description": f"Outbound flow to port {dest_port} - Sent: {bytes_sent} Bytes"
                })

        # Add firewall actions to chain
        for q in quarantines:
            event_chain.append({
                "timestamp": q.created_at.isoformat() if q.created_at else datetime.now().isoformat(),
                "source": "firewall",
                "severity": "High" if q.status == "Quarantined" else "Low",
                "description": f"Firewall mitigation trigger - State: {q.status} (Reason: {q.reason})"
            })

        # Sort the final chain chronologically
        event_chain.sort(key=lambda x: x["timestamp"])

        # 5. Extract Threat Signature Relationships
        patterns_detected = []
        if auth_failures >= 3:
            patterns_detected.append("Brute Force Pattern Detected")
        if len(ports_scanned) >= 10:
            patterns_detected.append("Horizontal Port Scan Pattern Detected")
        if total_egress_bytes >= 500 * 1024:
            patterns_detected.append("Volumetric Egress Exfiltration Pattern Detected")

        # Combine into unified Threat Campaign Summary
        campaign_score = 0.0
        if threat_profile:
            campaign_score = threat_profile.threat_score
        
        # Urgency Tiering
        priority = "Low"
        if campaign_score >= 80 or len(patterns_detected) >= 2:
            priority = "Critical"
        elif campaign_score >= 50 or len(patterns_detected) >= 1:
            priority = "High"
        elif campaign_score >= 20:
            priority = "Medium"

        return {
            "source_ip": source_ip,
            "correlation_window_minutes": window_minutes,
            "threat_score": round(campaign_score, 2),
            "priority": priority,
            "indicators": {
                "failed_auth_attempts": auth_failures,
                "unique_ports_contacted": len(ports_scanned),
                "total_egress_kb": round(total_egress_bytes / 1024.0, 2)
            },
            "patterns_matched": patterns_detected,
            "chronological_chain": event_chain,
            "campaign_id": f"CAMP-{hash(source_ip) % 100000:05d}"
        }
