import logging
from typing import Dict, Any, List
from sqlalchemy.orm import Session
from datetime import datetime, timedelta

from app.storage.database import ThreatRankingModel, QuarantineModel
from app.utils.logging_config import logger

class StrategicRiskEngine:
    """
    Computes organization-level cybersecurity risk summaries, evaluates threat indicators,
    and constructs executive predictive risk forecasting.
    """

    @staticmethod
    def get_strategic_risk_profile(db: Session) -> Dict[str, Any]:
        """
        Synthesizes database states to formulate strategic metrics, long-term trends,
        and threat trends for executive leadership dashboard panels.
        """
        logger.info("[StrategicRisk] Compiling organization-wide strategic risk summary...")

        rankings = db.query(ThreatRankingModel).all()
        quarantines = db.query(QuarantineModel).filter(QuarantineModel.status == "Quarantined").all()

        total_hosts = len(rankings)
        active_quarantines = len(quarantines)

        # 1. Triage breakdown
        critical_count = 0
        high_count = 0
        medium_count = 0
        low_count = 0
        total_score_sum = 0.0

        for r in rankings:
            tier = r.risk_tier.lower()
            total_score_sum += r.threat_score
            if "crit" in tier:
                critical_count += 1
            elif "high" in tier:
                high_count += 1
            elif "med" in tier:
                medium_count += 1
            else:
                low_count += 1

        avg_threat_score = (total_score_sum / total_hosts) if total_hosts > 0 else 0.0

        # Calculate organizational risk index (0 - 100)
        # Formulated based on risk distribution ratios and quarantine rates
        quarantine_ratio = (active_quarantines / total_hosts) if total_hosts > 0 else 0.0
        org_risk_index = (
            (critical_count * 25.0) +
            (high_count * 15.0) +
            (medium_count * 5.0) +
            (avg_threat_score * 0.3)
        )
        org_risk_index = min(100.0, max(5.0, org_risk_index + (quarantine_ratio * 10.0)))

        # Determine overall threat status
        status = "Operational Baseline Stable"
        if org_risk_index >= 75.0:
            status = "Immediate Tactical Containment Triggered"
        elif org_risk_index >= 45.0:
            status = "Elevated Defensive Alert State"
        elif org_risk_index >= 20.0:
            status = "Standard Operational Vigilance Advised"

        # 2. Threat Trend Forecasting (simple linear or seasonal mock projections for portfolio presentation)
        # Projections are for next 7 days
        forecast_timeline = []
        base_date = datetime.now()
        for i in range(1, 8):
            projected_date = base_date + timedelta(days=i)
            # Extrapolate slightly based on current index and critical ratio
            random_drift = (i * 0.45) if critical_count > 0 else -(i * 0.15)
            projected_index = min(100.0, max(0.0, org_risk_index + random_drift))
            forecast_timeline.append({
                "date": projected_date.strftime("%Y-%m-%d"),
                "projected_risk_index": round(projected_index, 2)
            })

        # 3. Strategic threat indicators
        indicators = []
        if critical_count > 0:
            indicators.append({
                "indicator": "Active Host Compromise Campaign",
                "impact": "High Priority",
                "remediation": "Deploy endpoint agents and isolate critical hosts immediately."
            })
        if active_quarantines > 0:
            indicators.append({
                "indicator": "Network Segment Perimeter Lockdown",
                "impact": "Medium Priority",
                "remediation": "Audit automated firewall block loops and verify IP blocklists."
            })
        if avg_threat_score >= 50.0:
            indicators.append({
                "indicator": "Heuristic Rule Aggressor Ingress",
                "impact": "High Priority",
                "remediation": "Update local rules and enable stateful deep flow inspects."
            })

        if not indicators:
            indicators.append({
                "indicator": "No Outliers Detected",
                "impact": "Low Priority",
                "remediation": "Maintain baseline security log collection rules."
            })

        executive_summary = (
            f"The organizational security risk index is currently evaluated at {org_risk_index:.1f}% ({status}). "
            f"Active triage counts show {critical_count} critical and {high_count} high-risk hosts needing remediation. "
            f"Active automated quarantines cover {active_quarantines} host segments."
        )

        return {
            "organization_risk_index": round(org_risk_index, 2),
            "threat_status_level": status,
            "executive_summary": executive_summary,
            "metrics": {
                "total_hosts_monitored": total_hosts,
                "critical_urgency_hosts": critical_count,
                "high_urgency_hosts": high_count,
                "medium_urgency_hosts": medium_count,
                "low_urgency_hosts": low_count,
                "active_quarantines": active_quarantines,
                "average_host_threat_score": round(avg_threat_score, 2)
            },
            "strategic_threat_indicators": indicators,
            "threat_trend_forecasting": forecast_timeline
        }
