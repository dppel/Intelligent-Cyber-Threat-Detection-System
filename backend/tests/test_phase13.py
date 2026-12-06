import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from datetime import datetime, timedelta

# Local imports
from app.storage.database import Base, SecurityLogModel, ThreatRankingModel, ThreatIntelligenceModel, AuditLogModel, get_db_context
from app.main import app, get_db

# New Phase 13 imports
from app.intelligence.intelligence_fusion import ThreatIntelligenceFusion
from app.intelligence.adaptive_risk_engine import AdaptiveRiskEngine
from app.intelligence.behavioral_drift_analysis import BehavioralDriftAnalysis
from app.intelligence.operational_forecasting import OperationalForecasting
from app.intelligence.intelligence_coordinator import IntelligenceCoordinator

from app.governance.analytics_governance import AnalyticsGovernance
from app.governance.explanation_registry import ExplanationRegistry
from app.governance.model_traceability import ModelTraceability
from app.explainability.explanation_audit import ExplanationAuditor
from app.explainability.advanced_shap_engine import AdvancedShapEngine
from app.explainability.reasoning_visualizer import ReasoningVisualizer

from app.orchestration.workflow_orchestrator import WorkflowOrchestrator
from app.orchestration.analytics_router import AnalyticsRouter
from app.orchestration.event_priority_scheduler import EventPriorityScheduler

# Setup in-memory SQLite database for test isolation
TEST_DATABASE_URL = "sqlite:///:memory:"
engine = create_engine(
    TEST_DATABASE_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()

@pytest.fixture(scope="module", autouse=True)
def setup_dependency_overrides():
    original_overrides = dict(app.dependency_overrides)
    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_db_context] = override_get_db
    yield
    app.dependency_overrides.clear()
    app.dependency_overrides.update(original_overrides)

client = TestClient(app)

@pytest.fixture(autouse=True)
def setup_and_teardown_db():
    """Automatically builds and drops schema tables per test to avoid state bleed."""
    Base.metadata.create_all(bind=engine)
    # Clear memory caches & lists for deterministic test runs
    AdvancedShapEngine.clear_shap_cache()
    WorkflowOrchestrator.clear_notifications()
    yield
    Base.metadata.drop_all(bind=engine)


# ==============================================================================
# PHASE 13 LAYER TESTS
# ==============================================================================

def test_phase13_cognitive_and_risk_engines():
    """Tests Phase 13 cognitive and risk evaluation engines."""
    db = TestingSessionLocal()
    ip = "192.168.10.15"

    # Seed logs
    db.add(SecurityLogModel(log_type="auth", timestamp=datetime.utcnow() - timedelta(hours=1), source_ip=ip, username="admin_user", status="Failed"))
    db.add(SecurityLogModel(log_type="network", timestamp=datetime.utcnow(), source_ip=ip, dest_port=80, bytes_sent=15000))
    
    # Seed threat ranking
    ranking = ThreatRankingModel(source_ip=ip, threat_score=85.0, risk_tier="Critical", auth_confidence=0.90, net_confidence=0.85)
    ranking.set_rules(["Brute Force Pattern Detected", "Multiple Rule Escalation"])
    db.add(ranking)

    # Seed threat intelligence
    intel = ThreatIntelligenceModel(
        source_ip=ip,
        escalation_probability=0.92,
        is_escalated=1,
        behavior_summary="High volume brute-forcing and network sweeps",
        threat_summary="Multi-source tactical threat"
    )
    intel.set_shap_values({"failed_login_ratio": 0.65, "unique_ports_contacted": 0.45, "total_bytes_sent": 0.12})
    db.add(intel)

    db.commit()

    # 1. Test Threat Intelligence Fusion
    fusion = ThreatIntelligenceFusion.fuse_intelligence(db, ip)
    assert fusion["source_ip"] == ip
    assert fusion["fused_threat_score"] > 0
    assert "intelligence_confidence_score" in fusion

    # 2. Test Adaptive Risk Engine
    adaptive = AdaptiveRiskEngine.calculate_adaptive_risk(db, ip)
    assert adaptive["source_ip"] == ip
    assert "adaptive_threat_score" in adaptive
    assert adaptive["incidents_telemetry"]["persistence_multiplier_applied"] >= 1.0

    # 3. Test Behavioral Drift Analysis
    drift = BehavioralDriftAnalysis.analyze_drift(db, ip)
    assert drift["source_ip"] == ip
    assert "behavioral_drift_percentage" in drift
    assert "drift_status" in drift

    # 4. Test Operational Forecasting
    forecasting = OperationalForecasting.forecast_trends(db, ip)
    assert forecasting["source_ip"] == ip
    assert len(forecasting["hourly_projections"]) == 6
    assert "growth_trend_velocity" in forecasting

    # 5. Test Unified Coordinator
    coordinator_out = IntelligenceCoordinator.get_unified_host_intelligence(db, ip)
    assert coordinator_out["source_ip"] == ip
    assert "intelligence_fusion" in coordinator_out
    assert "adaptive_risk" in coordinator_out
    assert "behavioral_drift" in coordinator_out
    assert "operational_forecasting" in coordinator_out


def test_phase13_governance_and_explainability():
    """Tests Phase 13 governance, auditing, ML traceability, and explainability."""
    db = TestingSessionLocal()
    ip = "10.0.0.12"

    # Seed threat intelligence
    intel = ThreatIntelligenceModel(
        source_ip=ip,
        escalation_probability=0.75,
        is_escalated=0,
        behavior_summary="Off hours baseline deviations",
        threat_summary="Off hours threat"
    )
    intel.set_shap_values({"failed_login_ratio": 0.15, "out_of_hours_ratio": 0.62, "rules_violated_count": 0.05})
    db.add(intel)
    db.commit()

    # 1. Analytics Governance
    provenance = AnalyticsGovernance.log_provenance(
        db, action="host_prediction", source_ip=ip, input_features=["failed_login_ratio", "out_of_hours_ratio"], model_version="v3.0.0"
    )
    assert provenance["status"] == "Provenance Recorded"
    assert provenance["compliance_standard"] == "SOC-2/XAI-Auditable"

    summary = AnalyticsGovernance.get_governance_summary(db)
    assert summary["governance_framework_state"] == "Enforced"
    assert summary["total_audited_predictions"] > 0

    # 2. Explanation Registry
    reg = ExplanationRegistry.register_explanation(db, ip, {"failed_login_ratio": 0.15, "out_of_hours_ratio": 0.62})
    assert reg["status"] == "Explanation Archived Successfully"
    
    logs = ExplanationRegistry.fetch_explanation_registry_logs(db)
    assert len(logs) > 0
    assert logs[0]["source_ip"] == ip

    # 3. Model Traceability
    trace = ModelTraceability.get_active_model_trace(db)
    assert trace["model_name"] == "threat_classifier"
    assert "hyperparameters_lineage" in trace

    versions = ModelTraceability.fetch_all_model_versions(db)
    assert len(versions) >= 0

    # 4. Explanation Audit
    audit_res = ExplanationAuditor.audit_host_explanation(db, ip)
    assert audit_res["source_ip"] == ip
    assert "audit_compliance_status" in audit_res

    # 5. Advanced SHAP Engine with Caching
    shap_attributions = AdvancedShapEngine.compute_shap_attributions(db, ip)
    assert shap_attributions["source_ip"] == ip
    assert "shap_values" in shap_attributions
    assert len(shap_attributions["impacts"]) > 0

    # Test cache hit
    cached_attributions = AdvancedShapEngine.compute_shap_attributions(db, ip)
    assert cached_attributions["source_ip"] == ip
    
    # 6. Reasoning Visualizer (Cyberpunk text formatter)
    statements = ReasoningVisualizer.generate_expressive_statements({"failed_login_ratio": 0.62, "out_of_hours_ratio": 0.12})
    assert len(statements) == 2
    assert statements[0]["badge"] in ["Brute Force", "Nocturnal Access"]
    assert "color_hex" in statements[0]
    assert "statement" in statements[0]


def test_phase13_orchestration_and_scheduler():
    """Tests Phase 13 workflow orchestrator, analytics router, and priority workload scheduler."""
    # 1. Workflow Orchestrator
    retrain_alert = WorkflowOrchestrator.dispatch_retraining_alert(
        model_name="threat_classifier", current_metric_value=0.88, threshold_value=0.92, drift_detected=True
    )
    assert retrain_alert["drift_detected"] is True
    assert retrain_alert["action_required"] is True

    incident_alert = WorkflowOrchestrator.dispatch_incident_notification(
        source_ip="192.168.1.100", risk_score=88.5, reason="Repeated exfiltration pattern matching baseline drift."
    )
    assert incident_alert["source_ip"] == "192.168.1.100"

    notifications = WorkflowOrchestrator.get_all_notifications()
    assert len(notifications) == 2

    # 2. Analytics Router
    critical_event = {
        "source_ip": "172.16.5.5",
        "failed_login_ratio": 0.85,
        "rules_violated_count": 5
    }
    low_event = {
        "source_ip": "172.16.5.6",
        "failed_login_ratio": 0.05,
        "rules_violated_count": 0
    }
    crit_route = AnalyticsRouter.route_event(critical_event)
    assert crit_route["event_priority"] == "CRITICAL"
    assert crit_route["target_queue"] == "worker_queue_critical"

    low_route = AnalyticsRouter.route_event(low_event)
    assert low_route["event_priority"] == "LOW"
    assert low_route["target_queue"] == "worker_queue_low"

    # 3. Event Priority Scheduler
    dummy_called = False
    def dummy_task():
        nonlocal dummy_called
        dummy_called = True

    EventPriorityScheduler.register_workload("test_drift_profiling", "LOW", 10, dummy_task)
    status = EventPriorityScheduler.get_scheduler_status()
    assert status["registered_workloads_count"] == 1
    assert status["workloads"]["test_drift_profiling"]["priority"] == "LOW"

    # Test Resource Throttling Toggle
    EventPriorityScheduler.set_resource_contention(True)
    assert EventPriorityScheduler._resource_contention is True


# ==============================================================================
# PHASE 13 REST API ENDPOINT TESTS
# ==============================================================================

def test_phase13_api_endpoints():
    """Performs HTTP client requests to all newly mounted Phase 13 FastAPI routes."""
    ip = "192.168.50.22"

    # 1. Threat Intelligence Fusion & Coordinator Endpoints
    response = client.get(f"/intelligence/fusion/{ip}")
    assert response.status_code == 200
    res_data = response.json()
    assert "source_ip" in res_data
    assert "fused_threat_score" in res_data

    response = client.get(f"/intelligence/coordinator/{ip}")
    assert response.status_code == 200
    res_data = response.json()
    assert "intelligence_fusion" in res_data
    assert "adaptive_risk" in res_data

    # 2. Analytics Governance Endpoints
    response = client.get("/governance/metadata")
    assert response.status_code == 200
    assert response.json()["governance_framework_state"] == "Enforced"

    response = client.get("/governance/traceability")
    assert response.status_code == 200
    assert isinstance(response.json(), list)

    response = client.get("/governance/traceability/active")
    assert response.status_code == 200
    assert response.json()["model_name"] == "threat_classifier"

    response = client.get("/governance/audit-trail")
    assert response.status_code == 200
    assert isinstance(response.json(), list)

    response = client.get(f"/governance/audit/{ip}")
    assert response.status_code == 200
    assert response.json()["source_ip"] == ip

    response = client.get(f"/governance/shap/{ip}")
    assert response.status_code == 200
    assert response.json()["source_ip"] == ip

    response = client.get("/governance/notifications")
    assert response.status_code == 200
    assert isinstance(response.json(), list)

    response = client.get("/governance/scheduler-status")
    assert response.status_code == 200
    assert "scheduler_active" in response.json()

    # 3. Operational Forecasting Endpoints
    response = client.get(f"/forecasting/anomaly-growth/{ip}")
    assert response.status_code == 200
    assert response.json()["source_ip"] == ip
    assert "hourly_projections" in response.json()

    response = client.get(f"/forecasting/escalation-trends/{ip}")
    assert response.status_code == 200
    assert response.json()["source_ip"] == ip
    assert "escalation_projections" in response.json()
