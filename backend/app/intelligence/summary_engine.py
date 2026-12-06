import logging
from typing import Dict, Any, List
from sqlalchemy.orm import Session

from app.storage.database import ThreatIntelligenceModel, IncidentModel, ThreatRankingModel
from app.services.intelligence_service import IntelligenceService
from app.investigation.forensic_analysis import ForensicAnalysis
from app.utils.logging_config import logger

class SummaryEngine:
    """Consolidates explainable AI explanations, behavioral stats, and analyst incident ticket states."""

    @staticmethod
    def generate_analyst_report(db: Session, source_ip: str) -> Dict[str, Any]:
        """
        Synthesizes raw ML features, local SHAP attributions, forensic sequence findings, 
        and ticketing states to yield a portfolio-grade, analyst-oriented cybersecurity executive report.
        """
        try:
            # 1. Fetch or compute the base intelligence summary
            intel = IntelligenceService.get_or_compute_host_intelligence(db, source_ip)
            if not intel:
                return {
                    "source_ip": source_ip,
                    "report_markdown": f"### No telemetry data found for IP '{source_ip}'\nForensic tracking offline.",
                    "status": "unknown"
                }

            # 2. Query active incident ticket states
            open_tickets = db.query(IncidentModel).filter(
                IncidentModel.source_ip == source_ip,
                IncidentModel.status != "Resolved"
            ).all()

            ticket_status = "No Active Incident"
            ticket_details = ""
            if open_tickets:
                ticket = open_tickets[0]
                ticket_status = f"Active Incident Ticket #{ticket.id} [{ticket.status}] - Severity: {ticket.severity}"
                ticket_details = f"- **Current Ticket ID**: #{ticket.id}\n- **Assignee Severity**: {ticket.severity}\n- **Lifecycle State**: {ticket.status}\n- **Description**: {ticket.description}\n"

            # 3. Analyze historical sequence patterns
            forensic = ForensicAnalysis.analyze_host(db, source_ip)
            patterns = forensic.get("patterns_detected", [])
            pattern_markdown = ""
            if patterns:
                pattern_markdown += "#### 🔍 Chronological Sequence Violations Detected:\n"
                for p in patterns:
                    pattern_markdown += f"- **[{p['severity']}] {p['pattern_name']}**: {p['details']} (Timestamp: {p['timestamp']})\n"
            else:
                pattern_markdown += "- No complex multi-step forensic attack sequences detected.\n"

            # 4. Read XAI features attributions
            shap_values = {}
            intel_record = db.query(ThreatIntelligenceModel).filter(ThreatIntelligenceModel.source_ip == source_ip).first()
            if intel_record:
                shap_values = intel_record.get_shap_values()

            shap_markdown = ""
            if shap_values:
                # Sort shap values by impact
                sorted_shap = sorted(shap_values.items(), key=lambda x: abs(x[1]), reverse=True)[:4]
                shap_markdown += "#### 🧠 Top SHAP AI Attribution Drivers:\n"
                for feature, attribution in sorted_shap:
                    direction = "Increased risk" if attribution > 0 else "Decreased risk"
                    icon = "🔺" if attribution > 0 else "🔻"
                    shap_markdown += f"- {icon} **{feature.replace('_', ' ').title()}**: {attribution:+.4f} ({direction})\n"

            # 5. Build consolidated markdown report
            prob = intel["escalation_probability"]
            risk_tier = "Low"
            if prob >= 0.8:
                risk_tier = "Critical"
            elif prob >= 0.5:
                risk_tier = "High"
            elif prob >= 0.2:
                risk_tier = "Medium"

            md = (
                f"### AI Cybersecurity Executive Summary: Host IP {source_ip}\n"
                f"**Risk Profile Level**: `{risk_tier}` (Model Probability: `{prob * 100:.1f}%`)\n"
                f"**Operational Ticket State**: `{ticket_status}`\n\n"
                f"#### 🗒️ Natural Language Analysis:\n"
                f"> {intel['threat_summary']}\n\n"
                f"#### 📊 Behavioral Profiling Findings:\n"
                f"> {intel['behavior_summary']}\n\n"
                f"{ticket_details}\n"
                f"{shap_markdown}\n"
                f"{pattern_markdown}\n"
                f"**Recommendation Action**: "
            )

            # Recommendations based on probability
            if prob >= 0.8:
                md += "Enforce immediate network quarantine block, revoke all user credentials, and dispatch incident response team."
            elif prob >= 0.5:
                md += "Flag for active SOC monitoring, audit outbound network flows, and restrict graveyard shift actions."
            else:
                md += "Maintain standard telemetry polling checks. Behavior conforms to acceptable operational baseline."

            return {
                "source_ip": source_ip,
                "escalation_probability": prob,
                "risk_tier": risk_tier,
                "ticket_status": ticket_status,
                "forensic_summary": forensic["forensic_summary"],
                "report_markdown": md,
                "status": "success"
            }

        except Exception as e:
            logger.error(f"Error compiling analyst report for IP {source_ip}: {str(e)}")
            return {
                "source_ip": source_ip,
                "report_markdown": "### Report compilation failed.\nAn error occurred in the SummaryEngine.",
                "status": "error"
            }
