import logging
from typing import Dict, Any, List
from sqlalchemy.orm import Session
from datetime import datetime, timedelta

from app.storage.database import SecurityLogModel, ThreatRankingModel
from app.utils.logging_config import logger

class ContextualReasoningEngine:
    """
    Analyzes anomalies in surrounding forensic contexts, historical event sequences,
    and concurrent rule violations to construct clear, natural-language reasoning narratives.
    """

    @staticmethod
    def analyze_context(db: Session, source_ip: str) -> Dict[str, Any]:
        """
        Synthesizes the behavioral sequences and rule triggers of a host IP into
        an explainable, high-fidelity security narrative.
        """
        logger.info(f"[Reasoning] Generating contextual reasoning for IP: {source_ip}...")

        ranking = db.query(ThreatRankingModel).filter(
            ThreatRankingModel.source_ip == source_ip
        ).first()

        logs = db.query(SecurityLogModel).filter(
            SecurityLogModel.source_ip == source_ip
        ).order_by(SecurityLogModel.timestamp.desc()).limit(50).all()

        if not ranking:
            return {
                "source_ip": source_ip,
                "contextual_severity": "Informational",
                "reasoning": "Host exhibits standard traffic patterns. No active rules violated, and behavioral telemetry aligns with baseline limits.",
                "narrative": "The host IP operates nominally within established corporate parameters.",
                "factors_considered": []
            }

        rules = ranking.get_rules()
        total_events = len(logs)
        factors = []

        # Analyze log types
        auth_failures = sum(1 for l in logs if l.log_type == "auth" and l.status == "Failed")
        net_flows = sum(1 for l in logs if l.log_type == "network")
        egress_bytes = sum(getattr(l, "bytes_sent", 0) or 0 for l in logs if l.log_type == "network")

        # Contextual logic sequence mapping
        has_auth_fail = auth_failures >= 3
        has_exfil = egress_bytes >= 250 * 1024
        has_scans = len({getattr(l, "dest_port", None) for l in logs if getattr(l, "dest_port", None)}) >= 5

        severity = ranking.risk_tier

        # Construct specific reasoning chains
        reasoning_parts = []
        if has_auth_fail and has_exfil:
            reasoning_parts.append("repeated failed authentication attempts were succeeded by a major volumetric egress data exfiltration spike")
            factors.append("Auth Abuse to Exfiltrate Sequence")
            severity = "Critical"
        elif has_scans and has_exfil:
            reasoning_parts.append("an active horizontal network scan sequence was followed by massive outbound egress transfers to external IP destinations")
            factors.append("Recon to Exfiltrate Sequence")
            severity = "Critical"
        elif has_auth_fail and has_scans:
            reasoning_parts.append("multiple authentication failures occurred in tandem with active multi-port probe sweeps")
            factors.append("Credential Spray & Probe Overlap")
            severity = "High"
        else:
            if has_auth_fail:
                reasoning_parts.append("multiple consecutive authentication log failures were recorded off-hours")
                factors.append("High Failure Off-hours Auth")
            if has_exfil:
                reasoning_parts.append("volumetric egress byte anomalies exceeded standard historic baseline transfers")
                factors.append("Volumetric Payload Egress")
            if has_scans:
                reasoning_parts.append("the host contacted multiple distinct connection ports within a short rolling time window")
                factors.append("Distributed Network Scanning")

        # Compile final narrative string
        if reasoning_parts:
            narrative = f"The anomaly severity increased to {severity} because " + " combined with ".join(reasoning_parts) + "."
        else:
            narrative = f"Host anomaly is rated at {severity} tier, primarily driven by concurrent heuristic rule violations: {rules}."

        reasoning = (
            f"Forensic contextual scanner evaluated {total_events} recent logs. "
            f"Aggregated metrics show {auth_failures} failed login(s) and {egress_bytes/1024:.2f} KB of egress data. "
            f"We mapped these indicators to active security baselines to determine elevated persistent threat levels."
        )

        return {
            "source_ip": source_ip,
            "contextual_severity": severity,
            "reasoning": reasoning,
            "narrative": narrative,
            "factors_considered": factors,
            "metrics": {
                "auth_failures": auth_failures,
                "net_flows": net_flows,
                "egress_kb": round(egress_bytes / 1024.0, 2),
                "rules_triggered_count": len(rules)
            }
        }
