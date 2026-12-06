import logging
from typing import Dict, Any, List
from sqlalchemy.orm import Session

from app.storage.database import ThreatRankingModel, QuarantineModel, ThreatIntelligenceModel
from app.utils.logging_config import logger

class InvestigationAssistant:
    """
    Exposes proactive SOC analyst hints, providing historical anomaly contexts
    and forensic investigation guidance per host.
    """

    @staticmethod
    def compile_investigation_hints(db: Session, source_ip: str) -> Dict[str, Any]:
        """
        Gathers context across database models and builds actionable, step-by-step
        investigation checklists and advice for a SOC analyst.
        """
        logger.info(f"[Assistant] Compiling investigation hints for IP: {source_ip}...")
        
        # 1. Fetch historical ranking
        ranking = db.query(ThreatRankingModel).filter(
            ThreatRankingModel.source_ip == source_ip
        ).first()
        
        # 2. Fetch quarantine status
        quarantine = db.query(QuarantineModel).filter(
            QuarantineModel.source_ip == source_ip,
            QuarantineModel.status == "Quarantined"
        ).first()
        
        # 3. Fetch threat intelligence probability
        intel = db.query(ThreatIntelligenceModel).filter(
            ThreatIntelligenceModel.source_ip == source_ip
        ).first()
        
        rules = ranking.get_rules() if ranking else []
        prob = intel.escalation_probability if intel else 0.0
        
        # Build hints checklist
        checklist = []
        action_plan = []
        forensic_targets = []
        
        # Evaluate threat patterns
        has_brute_force = any("brute" in rule.lower() or "auth" in rule.lower() or "login" in rule.lower() for rule in rules)
        has_scanning = any("scan" in rule.lower() or "port" in rule.lower() for rule in rules)
        has_exfil = any("exfil" in rule.lower() or "byte" in rule.lower() or "outbound" in rule.lower() for rule in rules)
        
        # Default hints
        checklist.append("Verify the reverse DNS and owner of the source IP address.")
        forensic_targets.append("Source IP geographical registry / ASN reputation.")
        
        if has_brute_force:
            checklist.append("Identify targeted usernames and correlate with Active Directory / LDAP locks.")
            checklist.append("Verify if any authentication attempts succeeded from this source IP.")
            action_plan.append("Suspend accounts showing high failure counts if a success login occurred recently from this IP.")
            forensic_targets.append("Local authentication server log file security events.")
            
        if has_scanning:
            checklist.append("Audit targeted destination ports to map external footprinting objectives.")
            checklist.append("Verify if the scanned ports host active vulnerable application services.")
            action_plan.append("Temporarily block incoming traffic from source IP on active scanners.")
            forensic_targets.append("Network flow stateful inspection tables & firewall logs.")
            
        if has_exfil:
            checklist.append("Analyze payload bytes sent and destination IPs to verify the target repository.")
            checklist.append("Correlate the outbound traffic spikes with critical database access logs.")
            action_plan.append("Enforce immediate stateful session termination and quarantine the host.")
            forensic_targets.append("Egress router NetFlow records & DLP database queries.")
            
        # Add baseline suggestions
        if not quarantine and prob >= 0.5:
            action_plan.insert(0, "RECOMMENDED: Trigger quarantine script to block host IP immediately via Firewall routing.")
        elif quarantine:
            action_plan.append("INFO: IP is currently quarantined. Monitor firewall block rates for continued attempts.")
            
        if not action_plan:
            action_plan.append("No immediate mitigation required. Monitor host telemetry on normal operational cycle.")
            
        return {
            "source_ip": source_ip,
            "checklist": checklist,
            "recommended_actions": action_plan,
            "forensic_targets": forensic_targets,
            "severity_assessment": "Critical Investigation Required" if prob >= 0.8 else ("High Urgency Check" if prob >= 0.5 else "Routine Forensic Review")
        }
