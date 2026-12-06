import logging
import json
from typing import List, Dict, Any
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.storage.database import ThreatRankingModel, BehavioralProfileModel, IncidentModel, SecurityLogModel
from app.utils.logging_config import logger

class InsightGenerator:
    """Scans the database to extract proactive, system-wide cybersecurity insights and trends."""

    @staticmethod
    def generate_global_insights(db: Session) -> List[Dict[str, Any]]:
        """
        Processes database states to identify global cyber-threat metrics, 
        heuristic distributions, and operational indicators.
        """
        insights = []

        try:
            # 1. Top Attacked Host IP
            top_threat = db.query(ThreatRankingModel).order_by(ThreatRankingModel.threat_score.desc()).first()
            if top_threat and top_threat.threat_score > 0.0:
                insights.append({
                    "id": "top_target_ip",
                    "title": f"Critical Host Target: {top_threat.source_ip}",
                    "description": f"Host '{top_threat.source_ip}' exhibits the highest real-time risk rating of {top_threat.threat_score:.2f} ({top_threat.risk_tier} Tier). Violated rules: {', '.join(top_threat.get_rules())}.",
                    "category": "threat_mitigation",
                    "impact_level": "High" if top_threat.threat_score >= 50.0 else "Medium"
                })

            # 2. Graveyard shift hours check
            top_graveyard = (
                db.query(BehavioralProfileModel)
                .filter(BehavioralProfileModel.profile_type == "auth")
                .order_by(BehavioralProfileModel.out_of_hours_ratio.desc())
                .first()
            )
            if top_graveyard and top_graveyard.out_of_hours_ratio > 0.4:
                insights.append({
                    "id": "graveyard_shift_activity",
                    "title": "Unusual Graveyard Shift Activity",
                    "description": f"Host '{top_graveyard.source_ip}' exhibits extremely high graveyard shift operation ratio of {top_graveyard.out_of_hours_ratio * 100:.1f}%. High probability of credential theft or unauthorized access.",
                    "category": "behavioral",
                    "impact_level": "Medium"
                })

            # 3. Rule Violations Counter
            rankings = db.query(ThreatRankingModel).all()
            rule_counts = {}
            for r in rankings:
                for rule in r.get_rules():
                    rule_counts[rule] = rule_counts.get(rule, 0) + 1

            if rule_counts:
                # Find most violated rule
                top_rule = max(rule_counts, key=rule_counts.get)
                insights.append({
                    "id": "top_heuristic_breach",
                    "title": f"Dominant Attack Signature: {top_rule}",
                    "description": f"Heuristic engine reports '{top_rule}' as the most frequently triggered anomaly signature, impacting {rule_counts[top_rule]} unique host profiles in the database.",
                    "category": "threat_trend",
                    "impact_level": "Medium"
                })

            # 4. Global Outbound Byte Surges
            profiles = db.query(BehavioralProfileModel).filter(BehavioralProfileModel.profile_type == "network").all()
            exfil_ips = []
            for p in profiles:
                metrics = p.get_metrics()
                # If bytes sent ratio is exceptionally high compared to bytes received
                sent = metrics.get("total_bytes_sent", 0)
                recv = metrics.get("total_bytes_received", 0)
                if sent > 1000000 and sent > (recv * 5): # >1 MB and 5x received
                    exfil_ips.append(p.source_ip)

            if exfil_ips:
                insights.append({
                    "id": "exfiltration_risk_surges",
                    "title": "Data Exfiltration Signature Detected",
                    "description": f"Granular network volumetric analysis flagged {len(exfil_ips)} hosts exhibiting symmetric data exfiltration behavior (IPs: {', '.join(exfil_ips[:3])}). High probability of outbound document extraction.",
                    "category": "data_security",
                    "impact_level": "High"
                })

            # 5. Operational Incident Recovery KPI
            incidents_count = db.query(IncidentModel).count()
            resolved_count = db.query(IncidentModel).filter(IncidentModel.status == "Resolved").count()
            if incidents_count > 0:
                recovery_pct = (resolved_count / incidents_count) * 100
                insights.append({
                    "id": "incident_mitigation_rate",
                    "title": f"Incident Closure Performance: {recovery_pct:.1f}%",
                    "description": f"SOC team has resolved {resolved_count} out of {incidents_count} total generated security incident tickets. Maintain active monitoring to optimize mitigation closure loops.",
                    "category": "operational",
                    "impact_level": "Info"
                })

            # Fallback if no data is present
            if not insights:
                insights.append({
                    "id": "system_baseline_stable",
                    "title": "All Threat Probes Operating Nominally",
                    "description": "Historical cybersecurity analytics databases indicate that behavioral profiles, failed login attempts, and exfiltration flows do not exceed standard baseline limits.",
                    "category": "operational",
                    "impact_level": "Info"
                })

        except Exception as e:
            logger.error(f"Error compiling global cybersecurity insights: {str(e)}")

        return insights
