import logging
from typing import Dict, Any, List
from sqlalchemy.orm import Session

from app.storage.database import SecurityLogModel, ThreatRankingModel, ThreatIntelligenceModel
from app.utils.logging_config import logger

class SummaryGenerator:
    """
    Generates descriptive, human-readable threat narratives explaining anomalous behaviors 
    and feature drivers for SOC analysts.
    """

    @staticmethod
    def generate_narrative(db: Session, source_ip: str) -> Dict[str, Any]:
        """
        Gathers model details, local SHAP attributions, rules violated, and compiles a comprehensive 
        natural-language threat narrative.
        """
        logger.info(f"[SummaryGenerator] Compiling narrative for IP: {source_ip}...")
        
        # Query Threat Ranking
        ranking = db.query(ThreatRankingModel).filter(
            ThreatRankingModel.source_ip == source_ip
        ).first()
        
        # Query Threat Intelligence
        intel = db.query(ThreatIntelligenceModel).filter(
            ThreatIntelligenceModel.source_ip == source_ip
        ).first()
        
        if not ranking:
            return {
                "source_ip": source_ip,
                "narrative": "No threat ranking profile found. Telemetry is currently operating under acceptable thresholds.",
                "status": "nominal"
            }
            
        prob = intel.escalation_probability if intel else 0.0
        rules = ranking.get_rules()
        shap_values = intel.get_shap_values() if intel else {}
        
        # Safe query logs to get counts
        logs = db.query(SecurityLogModel).filter(SecurityLogModel.source_ip == source_ip).all()
        auth_fails = sum(1 for l in logs if l.log_type == "auth" and l.status == "Failed")
        net_flows = sum(1 for l in logs if l.log_type == "network")
        egress_bytes = sum(getattr(l, "bytes_sent", 0) or 0 for l in logs if l.log_type == "network")
        
        # Compile a custom, detailed paragraph describing exactly what occurred
        narrative_parts = []
        if prob >= 0.8:
            narrative_parts.append(f"CRITICAL THREAT: IP {source_ip} has triggered high-priority escalation with {prob*100:.1f}% risk score.")
        elif prob >= 0.5:
            narrative_parts.append(f"HIGH ALERT: IP {source_ip} shows marked behavioral deviation with {prob*100:.1f}% risk score.")
        else:
            narrative_parts.append(f"MONITORING: IP {source_ip} is currently rated at {prob*100:.1f}% escalation probability.")
            
        # Describe actions
        auth_str = f"{auth_fails} failed login attempt(s)" if auth_fails > 0 else "no failed logins"
        egress_str = f"egress network footprint of {egress_bytes/1024:.2f} KB across {net_flows} connections" if net_flows > 0 else "no active egress footprint"
        narrative_parts.append(f"The host has registered {auth_str} combined with an {egress_str}.")
        
        if rules:
            narrative_parts.append(f"This active profile directly breached the following heuristic rules: {rules}.")
            
        # Incorporate SHAP AI features
        if shap_values:
            sorted_shap = sorted(shap_values.items(), key=lambda x: abs(x[1]), reverse=True)[:3]
            drivers = [f"'{k.replace('_', ' ')}' (+{v:.2f})" for k, v in sorted_shap if v > 0]
            if drivers:
                narrative_parts.append(f"AI classification models identified key risk attributions in: {', '.join(drivers)}.")
                
        # Final recommendation
        if prob >= 0.8:
            narrative_parts.append("Immediate isolation, firewall blocking, and forensic backup are strongly advised.")
        elif prob >= 0.5:
            narrative_parts.append("Enhanced stateful inspection and temporary connection throttling are recommended.")
        else:
            narrative_parts.append("Maintain baseline log polling and review during standard cycles.")
            
        narrative = " ".join(narrative_parts)
        
        return {
            "source_ip": source_ip,
            "narrative": narrative,
            "failed_logins": auth_fails,
            "egress_bytes": egress_bytes,
            "rules_violated": len(rules),
            "threat_score": ranking.threat_score
        }
