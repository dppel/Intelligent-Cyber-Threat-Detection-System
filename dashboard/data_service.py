import sys
import os
from typing import Dict, Any, List, Optional
import pandas as pd

try:
    import streamlit as st
    _cache_data = st.cache_data(ttl=30, show_spinner=False)
    _cache_resource = st.cache_resource(show_spinner=False)
except Exception:
    def _cache_data(fn):
        return fn
    def _cache_resource(fn):
        return fn

# Ensure backend and root paths take precedence and dashboard/app.py never shadows backend/app
DASHBOARD_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.dirname(DASHBOARD_DIR)
BACKEND_DIR = os.path.join(BASE_DIR, "backend")
sys.path = [p for p in sys.path if os.path.abspath(p) != os.path.abspath(DASHBOARD_DIR)]
for _p in (BASE_DIR, BACKEND_DIR):
    if _p in sys.path:
        sys.path.remove(_p)
    sys.path.insert(0, _p)

from app.storage.database import (
    init_db,
    SessionLocal,
    SecurityLogModel,
    ThreatRankingModel,
    IncidentModel,
)


@_cache_resource
def _ensure_db_initialized() -> bool:
    """Initializes database schema once per server process."""
    init_db()
    return True


_ensure_db_initialized()


class DashboardDataService:
    """
    Centralized data service providing cached access to SQLite databases,
    trained ML models, explainability engines, and governance registries.
    """

    @staticmethod
    @_cache_data
    def get_system_kpis() -> Dict[str, Any]:
        """Calculates global high-level security metrics."""
        from app.intelligence.strategic_risk_engine import StrategicRiskEngine

        with SessionLocal() as db:
            total_logs = db.query(SecurityLogModel).count()
            active_threats = db.query(ThreatRankingModel).count()
            active_criticals = db.query(ThreatRankingModel).filter(
                ThreatRankingModel.threat_score >= 80.0
            ).count()
            total_incidents = db.query(IncidentModel).count()
            resolved_incidents = db.query(IncidentModel).filter(
                IncidentModel.status == "Resolved"
            ).count()
            mitigation_ratio = (
                (resolved_incidents / total_incidents * 100.0) if total_incidents > 0 else 100.0
            )
            strategic_summary = StrategicRiskEngine.get_strategic_risk_profile(db)

            return {
                "total_logs": total_logs,
                "active_threats": active_threats,
                "active_criticals": active_criticals,
                "total_incidents": total_incidents,
                "resolved_incidents": resolved_incidents,
                "mitigation_ratio": round(mitigation_ratio, 1),
                "strategic_risk_index": strategic_summary.get("organization_risk_index", 0.0),
                "risk_status": strategic_summary.get("threat_status_level", "Normal"),
                "mean_time_to_mitigate_mins": 14.5
            }

    @staticmethod
    @_cache_data
    def get_security_logs(limit: int = 200, log_type: Optional[str] = None, source_ip: Optional[str] = None) -> pd.DataFrame:
        """Fetches security telemetry logs as a DataFrame."""
        with SessionLocal() as db:
            query = db.query(SecurityLogModel)
            if log_type and log_type != "All":
                query = query.filter(SecurityLogModel.log_type == log_type)
            if source_ip:
                query = query.filter(SecurityLogModel.source_ip.like(f"%{source_ip}%"))

            logs = query.order_by(SecurityLogModel.timestamp.desc()).limit(limit).all()
            data = [l.to_dict() for l in logs]
            if not data:
                return pd.DataFrame()
            return pd.DataFrame(data)

    @staticmethod
    @_cache_data
    def get_ranked_threats(limit: int = 50) -> pd.DataFrame:
        """Fetches ranked threat actors with risk tiers and violation rules."""
        with SessionLocal() as db:
            threats = db.query(ThreatRankingModel).order_by(
                ThreatRankingModel.threat_score.desc()
            ).limit(limit).all()

            data = []
            for t in threats:
                rules = t.get_rules()
                data.append({
                    "source_ip": t.source_ip,
                    "threat_score": t.threat_score,
                    "risk_tier": t.risk_tier,
                    "auth_confidence": round(t.auth_confidence or 0.0, 3),
                    "net_confidence": round(t.net_confidence or 0.0, 3),
                    "rules_triggered": len(rules),
                    "rules_list": ", ".join(rules),
                    "analyzed_at": getattr(t, "updated_at", getattr(t, "created_at", None))
                })
            return pd.DataFrame(data)

    @staticmethod
    @_cache_data
    def get_target_ips() -> List[str]:
        """Returns list of unique IPs with threat profiles."""
        with SessionLocal() as db:
            ips = [r[0] for r in db.query(ThreatRankingModel.source_ip).distinct().all()]
            return ips if ips else ["192.168.1.100", "192.168.1.50"]

    @staticmethod
    @_cache_data
    def get_host_fusion(source_ip: str) -> Dict[str, Any]:
        """Calculates multi-source intelligence fusion metrics."""
        from app.intelligence.intelligence_fusion import ThreatIntelligenceFusion

        with SessionLocal() as db:
            return ThreatIntelligenceFusion.fuse_intelligence(db, source_ip)

    @staticmethod
    @_cache_data
    def get_host_adaptive_risk(source_ip: str) -> Dict[str, Any]:
        """Calculates adaptive risk progression."""
        from app.intelligence.adaptive_risk_engine import AdaptiveRiskEngine

        with SessionLocal() as db:
            return AdaptiveRiskEngine.calculate_adaptive_risk(db, source_ip)

    @staticmethod
    @_cache_data
    def get_host_behavioral_drift(source_ip: str) -> Dict[str, Any]:
        """Evaluates behavioral drift over rolling timeframes."""
        from app.intelligence.behavioral_drift_analysis import BehavioralDriftAnalysis

        with SessionLocal() as db:
            return BehavioralDriftAnalysis.analyze_drift(db, source_ip)

    @staticmethod
    @_cache_data
    def get_host_forecasting(source_ip: str) -> Dict[str, Any]:
        """Computes 24-hour threat velocity forecasts."""
        from app.intelligence.operational_forecasting import OperationalForecasting

        with SessionLocal() as db:
            return OperationalForecasting.forecast_trends(db, source_ip)

    @staticmethod
    @_cache_data
    def get_host_shap_attributions(source_ip: str) -> Dict[str, Any]:
        """Fetches SHAP feature impacts with caching & compliance logging."""
        from app.explainability.advanced_shap_engine import AdvancedShapEngine

        with SessionLocal() as db:
            return AdvancedShapEngine.compute_shap_attributions(db, source_ip)

    @staticmethod
    def get_host_reasoning_statements(shap_values: Dict[str, float]) -> List[Dict[str, Any]]:
        """Generates expressive natural language cyber statements."""
        from app.explainability.reasoning_visualizer import ReasoningVisualizer

        return ReasoningVisualizer.generate_expressive_statements(shap_values)

    @staticmethod
    @_cache_data
    def get_host_audit(source_ip: str) -> Dict[str, Any]:
        """Audits model explanations against bounds."""
        from app.explainability.explanation_audit import ExplanationAuditor

        with SessionLocal() as db:
            return ExplanationAuditor.audit_host_explanation(db, source_ip)

    @staticmethod
    @_cache_data
    def get_incidents_list() -> List[Dict[str, Any]]:
        """Fetches active SOC incidents."""
        with SessionLocal() as db:
            incidents = db.query(IncidentModel).order_by(IncidentModel.created_at.desc()).all()
            return [i.to_dict() for i in incidents]

    @staticmethod
    @_cache_data
    def get_playbook_workflow(incident_id: int, source_ip: str = "192.168.1.100") -> Dict[str, Any]:
        """Fetches automated playbook steps for an incident."""
        from app.investigations.automated_workflows import AutomatedWorkflows

        with SessionLocal() as db:
            incident = db.query(IncidentModel).filter(IncidentModel.id == incident_id).first()
            target_ip = incident.source_ip if incident and incident.source_ip else source_ip
            playbook_type = "compromised_credential"
            if incident and incident.title:
                title_lower = incident.title.lower()
                if "scan" in title_lower or "recon" in title_lower:
                    playbook_type = "reconnaissance_audit"
                elif "exfil" in title_lower or "volume" in title_lower:
                    playbook_type = "exfiltration_containment"

        raw = AutomatedWorkflows.get_playbook_workflow(playbook_type, target_ip)
        normalized_phases = []
        for idx, step in enumerate(raw.get("phases", [])):
            action_text = step.get("action", f"Step {idx + 1}")
            details_text = step.get("details", "")
            assignee = step.get("assignee", "SOC Automation")
            normalized_phases.append({
                "phase": f"Step {step.get('step', idx + 1)}: {action_text}",
                "status": step.get("status", "Pending"),
                "actions": [
                    f"{action_text} ({assignee})",
                    details_text
                ] if details_text else [f"{action_text} ({assignee})"]
            })

        return {
            "name": raw.get("name", "Automated Incident Response Playbook"),
            "trigger_reason": raw.get("trigger_reason", ""),
            "source_ip": target_ip,
            "phases": normalized_phases
        }

    @staticmethod
    @_cache_data
    def get_operational_recommendations(source_ip: str) -> List[Dict[str, Any]]:
        """Returns priority action checklists for an IP."""
        from app.intelligence.operational_recommendations import OperationalRecommendations

        with SessionLocal() as db:
            return OperationalRecommendations.generate_recommendations(db, source_ip)

    @staticmethod
    @_cache_data
    def get_governance_summary() -> Dict[str, Any]:
        """Returns governance and compliance summary."""
        from app.governance.analytics_governance import AnalyticsGovernance

        with SessionLocal() as db:
            return AnalyticsGovernance.get_governance_summary(db)

    @staticmethod
    @_cache_data
    def get_model_traceability() -> Dict[str, Any]:
        """Returns active model version, hyperparameters, and features."""
        from app.governance.model_traceability import ModelTraceability

        with SessionLocal() as db:
            return ModelTraceability.get_active_model_trace(db)

    @staticmethod
    @_cache_data
    def get_explanation_audit_trail(limit: int = 50) -> List[Dict[str, Any]]:
        """Fetches archived explanation registry entries."""
        from app.governance.explanation_registry import ExplanationRegistry

        with SessionLocal() as db:
            return ExplanationRegistry.fetch_explanation_registry_logs(db, limit)

    @staticmethod
    @_cache_data
    def get_governance_notifications(limit: int = 30) -> List[Dict[str, Any]]:
        """Fetches active retraining & drift alerts."""
        from app.orchestration.workflow_orchestrator import WorkflowOrchestrator

        return WorkflowOrchestrator.get_all_notifications(limit)

    @staticmethod
    @_cache_data
    def get_attack_campaigns() -> List[Dict[str, Any]]:
        """Correlates anomalies into campaigns."""
        from app.intelligence.anomaly_correlator import AnomalyCorrelator

        with SessionLocal() as db:
            return AnomalyCorrelator.correlate_anomalies(db)

    @staticmethod
    @_cache_data
    def get_security_insights() -> List[Dict[str, Any]]:
        """Generates proactive security highlights."""
        from app.intelligence.insight_generator import InsightGenerator

        with SessionLocal() as db:
            return InsightGenerator.generate_global_insights(db)

    @staticmethod
    @_cache_data
    def generate_analyst_report(source_ip: str) -> Dict[str, Any]:
        """Compiles analyst markdown report."""
        from app.intelligence.summary_engine import SummaryEngine

        with SessionLocal() as db:
            return SummaryEngine.generate_analyst_report(db, source_ip)
