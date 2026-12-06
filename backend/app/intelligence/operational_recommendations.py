import logging
from typing import Dict, Any, List
from sqlalchemy.orm import Session

from app.storage.database import ThreatRankingModel, ThreatIntelligenceModel
from app.utils.logging_config import logger

class OperationalRecommendations:
    """
    Formulates risk-based, explainable, and operationally meaningful action items
    to guide SOC analyst incident mitigations.
    """

    @staticmethod
    def generate_recommendations(db: Session, source_ip: str) -> List[Dict[str, Any]]:
        """
        Synthesizes active host threat metrics to compile a prioritized list of mitigation tasks.
        """
        logger.info(f"[Recommendations] Compiling operational advice for IP: {source_ip}...")

        ranking = db.query(ThreatRankingModel).filter(
            ThreatRankingModel.source_ip == source_ip
        ).first()

        intel = db.query(ThreatIntelligenceModel).filter(
            ThreatIntelligenceModel.source_ip == source_ip
        ).first()

        recommendations = []
        
        prob = intel.escalation_probability if intel else 0.0
        rules = ranking.get_rules() if ranking else []

        # 1. Evaluate brute force risk
        has_auth_abuse = any("auth" in rule.lower() or "brute" in rule.lower() or "login" in rule.lower() for rule in rules)
        if has_auth_abuse or prob >= 0.5:
            recommendations.append({
                "action": "Audit Active Directory Credentials",
                "priority": "High" if prob >= 0.8 else "Medium",
                "rationale": "High volume of authentication failures indicates active brute-force or spraying.",
                "steps": [
                    "Correlate username attempts against domain lockout policies.",
                    "Verify if multi-factor authentication (MFA) is actively enforced on target accounts.",
                    "Temporarily restrict credentials exhibiting high failure rates."
                ]
            })

        # 2. Evaluate port scan risk
        has_scans = any("scan" in rule.lower() or "port" in rule.lower() for rule in rules)
        if has_scans:
            recommendations.append({
                "action": "Deploy Edge Port Block / IP Throttle",
                "priority": "Medium",
                "rationale": "Active network scanning indicates reconnaissance probes targeting corporate listening sockets.",
                "steps": [
                    "Enable connection rate limiting for this host IP on the edge firewall.",
                    "Audit targeted destination ports to map active listening web / SSH listeners.",
                    "Verify if target ports expose unpatched software service banners."
                ]
            })

        # 3. Evaluate exfiltration risk
        has_exfil = any("exfil" in rule.lower() or "byte" in rule.lower() or "outbound" in rule.lower() for rule in rules)
        if has_exfil or prob >= 0.75:
            recommendations.append({
                "action": "Stateful Session Termination & Quarantine",
                "priority": "Critical" if prob >= 0.8 else "High",
                "rationale": "Abnormal volumetric egress spikes suggest targeted document extraction or active command & control exfiltration.",
                "steps": [
                    "Trigger fire-wall block rules to quarantine source IP immediately.",
                    "Terminate all active TCP / UDP session connections originating from the host.",
                    "Verify target destination IPs reputation via external threat feeds."
                ]
            })

        # Default recommendations if no rules are violated
        if not recommendations:
            recommendations.append({
                "action": "Maintain Telemetry Monitoring",
                "priority": "Low",
                "rationale": "Host telemetry operates nominally. No anomaly thresholds breached.",
                "steps": [
                    "Continue baseline polling loop metrics.",
                    "Verify if telemetry logs keep registering normal timing distributions."
                ]
            })

        return recommendations
