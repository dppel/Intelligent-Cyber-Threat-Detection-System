import logging
from typing import List, Dict, Any
from sqlalchemy.orm import Session

from app.storage.database import ThreatRankingModel, ThreatIntelligenceModel, SecurityLogModel
from app.utils.logging_config import logger

class AnomalyCorrelator:
    """Clusters isolated anomalies and alerts into structured, multi-step cyber campaign records."""

    @staticmethod
    def correlate_anomalies(db: Session) -> List[Dict[str, Any]]:
        """
        Scans persistent database tables to bundle single host alerts into correlated 
        cyber attack scenarios for rapid forensic identification.
        """
        campaigns = []

        try:
            # Fetch all threat rankings violating rules
            rankings = db.query(ThreatRankingModel).filter(ThreatRankingModel.threat_score > 0.0).all()

            for r in rankings:
                ip = r.source_ip
                rules = r.get_rules()
                if not rules:
                    continue

                # Query threat intelligence to fetch escalation probability
                intel = db.query(ThreatIntelligenceModel).filter(ThreatIntelligenceModel.source_ip == ip).first()
                prob = intel.escalation_probability if intel else 0.0

                # Analyze logs to check log event count
                logs_count = db.query(SecurityLogModel).filter(SecurityLogModel.source_ip == ip).count()

                # Determine campaign classifications based on rules
                has_auth_fail = any("auth" in rule.lower() or "brute" in rule.lower() or "login" in rule.lower() for rule in rules)
                has_exfil = any("exfil" in rule.lower() or "ldap" in rule.lower() or "outbound" in rule.lower() for rule in rules)
                has_scan = any("scan" in rule.lower() or "port" in rule.lower() for rule in rules)

                campaign_type = "Isolated Suspicious Incidents"
                severity = r.risk_tier
                
                if has_auth_fail and has_exfil:
                    campaign_type = "Compromise & Exfiltration Cycle"
                    severity = "Critical"
                elif has_scan and has_exfil:
                    campaign_type = "Recon-to-Exfiltrate Attack Sequence"
                    severity = "Critical"
                elif has_auth_fail and has_scan:
                    campaign_type = "Credential Spraying & Port Scan Audit"
                    severity = "High"
                elif has_scan:
                    campaign_type = "Distributed Network Probe Sweep"
                    severity = "High" if len(rules) >= 2 else "Medium"
                elif has_exfil:
                    campaign_type = "Volumetric Data Extraction Attempt"
                    severity = "High"

                description = (
                    f"Correlated multi-step threat signature detected on host IP '{ip}'. "
                    f"Heuristic checks violated: {rules}. AI predictive escalation risk is {prob * 100:.1f}%. "
                )

                if has_scan and has_exfil:
                    description += "The attacker performed port sweeps (Recon) followed by massive outbound data transfer (Exfiltration)."
                elif has_auth_fail and has_exfil:
                    description += "Credential abuse attempts succeeded by data exfiltration indicate target system compromise."
                else:
                    description += "Multiple concurrent anomalous triggers represent elevated persistent risk."

                campaigns.append({
                    "campaign_id": f"CAMP-{ip.replace('.', '-')}",
                    "source_ip": ip,
                    "campaign_type": campaign_type,
                    "severity": severity,
                    "score": round(r.threat_score, 2),
                    "rules_linked": rules,
                    "events_count": logs_count,
                    "escalation_probability": round(prob, 4),
                    "description": description
                })

            # Sort campaigns by score descending (highest risk first)
            campaigns.sort(key=lambda x: x["score"], reverse=True)

        except Exception as e:
            logger.error(f"Error correlating database anomaly alert campaigns: {str(e)}")

        return campaigns
