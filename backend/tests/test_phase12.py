import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from datetime import datetime, timedelta

# Local imports
from app.storage.database import Base, SecurityLogModel, ThreatRankingModel, ThreatIntelligenceModel, IncidentModel, get_db_context
from app.main import app, get_db

# New Phase 12 imports
from app.intelligence.contextual_reasoning import ContextualReasoningEngine
from app.intelligence.temporal_analysis import TemporalBehaviorAnalytics
from app.intelligence.operational_recommendations import OperationalRecommendations
from app.intelligence.strategic_risk_engine import StrategicRiskEngine
from app.intelligence.intelligence_orchestrator import IntelligenceOrchestrator

from app.investigations.automated_workflows import AutomatedWorkflows
from app.investigations.incident_context_builder import IncidentContextBuilder
from app.investigations.investigation_recommender import InvestigationRecommender

from app.explainability.temporal_explanations import TemporalExplanations
from app.explainability.contextual_shap_service import ContextualShapService
from app.explainability.explanation_history import ExplanationHistory

from app.orchestration.analytics_pipeline_manager import AnalyticsPipelineManager
from app.orchestration.workflow_scheduler import WorkflowScheduler
from app.orchestration.event_processing_router import EventProcessingRouter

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
    yield
    Base.metadata.drop_all(bind=engine)


# ==============================================================================
# PHASE 12 COGNITIVE & ORCHESTRATION LAYER TESTS
# ==============================================================================

def test_cognitive_and_strategic_services():
    """Tests the Stage 1 contextual reasoning, temporal analysis, strategic risk, and orchestration."""
    db = TestingSessionLocal()
    ip = "192.168.5.55"
    
    # Seed logs
    db.add(SecurityLogModel(log_type="auth", timestamp=datetime.utcnow() - timedelta(hours=1), source_ip=ip, username="sec_admin", status="Failed"))
    db.add(SecurityLogModel(log_type="network", timestamp=datetime.utcnow(), source_ip=ip, dest_port=443, bytes_sent=99999))
    
    # Seed ranking
    ranking = ThreatRankingModel(source_ip=ip, threat_score=92.5, risk_tier="Critical", auth_confidence=0.95, net_confidence=0.88)
    ranking.set_rules(["Brute Force Pattern Detected", "Data Exfiltration Signature"])
    db.add(ranking)
    
    # Seed threat intelligence
    intel = ThreatIntelligenceModel(
        source_ip=ip, 
        escalation_probability=0.96, 
        is_escalated=1, 
        behavior_summary="High volume data exfiltration and credential abuse", 
        threat_summary="Multi-stage exfil threat"
    )
    intel.set_shap_values({"failed_login_ratio": 0.55, "total_bytes_sent": 0.75, "rules_violated_count": 0.40})
    db.add(intel)
    
    db.commit()

    # 1. ContextualReasoningEngine
    reasoning = ContextualReasoningEngine.analyze_context(db, ip)
    assert reasoning["source_ip"] == ip
    assert "narrative" in reasoning
    assert "reasoning" in reasoning

    # 2. TemporalBehaviorAnalytics
    temporal = TemporalBehaviorAnalytics.analyze_temporal_patterns(db, ip)
    assert temporal["source_ip"] == ip
    assert len(temporal["risk_evolution_timeline"]) > 0

    # 3. OperationalRecommendations
    recs = OperationalRecommendations.generate_recommendations(db, ip)
    assert len(recs) > 0
    assert any(r["priority"] == "Critical" for r in recs)

    # 4. StrategicRiskEngine
    strategic = StrategicRiskEngine.get_strategic_risk_profile(db)
    assert strategic["organization_risk_index"] > 50.0
    assert len(strategic["threat_trend_forecasting"]) > 0

    # 5. IntelligenceOrchestrator
    orchestrated = IntelligenceOrchestrator.get_host_intelligence_v2(db, ip)
    assert orchestrated["source_ip"] == ip
    assert orchestrated["contextual_reasoning"] is not None
    assert orchestrated["temporal_behavior"] is not None

    db.close()


def test_investigation_automation_services():
    """Tests the Stage 2 playbook sequence generation, context builder, and triage recommender."""
    db = TestingSessionLocal()
    ip = "192.168.10.10"
    
    # Seed incident
    incident = IncidentModel(source_ip=ip, status="Open", severity="High", description="Potential exfiltration on internal host")
    db.add(incident)
    
    # Seed ranking
    ranking = ThreatRankingModel(source_ip=ip, threat_score=81.0, risk_tier="High", auth_confidence=0.10, net_confidence=0.90)
    ranking.set_rules(["Data Exfiltration Signature"])
    db.add(ranking)

    # Seed log
    db.add(SecurityLogModel(log_type="network", timestamp=datetime.utcnow(), source_ip=ip, dest_port=80, bytes_sent=100))

    # Seed threat intelligence
    intel = ThreatIntelligenceModel(
        source_ip=ip, 
        escalation_probability=0.88, 
        is_escalated=1, 
        behavior_summary="Exfil indicators", 
        threat_summary="Exfil threat"
    )
    intel.set_shap_values({"total_bytes_sent": 0.65})
    db.add(intel)
    
    db.commit()

    # 1. AutomatedWorkflows
    playbook = AutomatedWorkflows.get_playbook_workflow("exfiltration_containment", ip)
    assert playbook["playbook_type"] == "exfiltration_containment"
    assert len(playbook["playbook_details"]["phases"]) > 0

    # 2. IncidentContextBuilder
    context = IncidentContextBuilder.enrich_incident_context(db, incident.id)
    assert context["incident_id"] == incident.id
    assert context["forensic_context"]["source_ip"] == ip

    # 3. InvestigationRecommender
    recs = InvestigationRecommender.recommend_investigations(db)
    assert len(recs) > 0
    assert recs[0]["source_ip"] == ip

    db.close()


def test_explainability_stack_stage3():
    """Tests the Stage 3 temporal SHAP explanations, contextual SHAP service, and log history."""
    db = TestingSessionLocal()
    ip = "172.16.50.4"
    
    # Seed ranking & intelligence
    ranking = ThreatRankingModel(source_ip=ip, threat_score=70.0, risk_tier="High", auth_confidence=0.5, net_confidence=0.5)
    ranking.set_rules(["failed_login_ratio"])
    db.add(ranking)

    intel = ThreatIntelligenceModel(
        source_ip=ip, 
        escalation_probability=0.72, 
        is_escalated=1, 
        behavior_summary="High volume data exfiltration", 
        threat_summary="Exfiltration"
    )
    intel.set_shap_values({"failed_login_ratio": 0.40, "total_bytes_sent": 0.35})
    db.add(intel)
    db.commit()

    # 1. TemporalExplanations
    timeline = TemporalExplanations.get_feature_evolution_timeline(db, ip)
    assert len(timeline) > 0
    assert timeline[-1]["escalation_probability"] == 0.72

    # 2. ContextualShapService
    context = ContextualShapService.get_contextual_explanations(db, ip)
    assert context["source_ip"] == ip
    assert len(context["explainers"]) > 0

    # 3. ExplanationHistory
    history = ExplanationHistory.get_global_drivers_log(db)
    assert len(history) > 0
    assert history[0]["source_ip"] == ip

    db.close()


def test_pipeline_ingestion_orchestration():
    """Tests Stage 4 manager states, worker startup/shutdown, routing baseline logs."""
    # 1. AnalyticsPipelineManager
    status = AnalyticsPipelineManager.get_telemetry_status()
    assert "active_worker_threads" in status
    
    # Start and stop manager worker pools
    AnalyticsPipelineManager.start_pipeline()
    assert AnalyticsPipelineManager._running is True
    AnalyticsPipelineManager.stop_pipeline()
    assert AnalyticsPipelineManager._running is False

    # 2. WorkflowScheduler
    sched = WorkflowScheduler.get_scheduler_status()
    assert "scheduler_active" in sched
    assert isinstance(sched["scheduler_active"], bool)

    # 3. EventProcessingRouter
    event = {"log_type": "network", "source_ip": "192.168.12.12", "bytes_sent": 5000}
    res = EventProcessingRouter.route_security_event(event)
    assert res["routing_status"] == "Success"
    assert res["source_ip"] == "192.168.12.12"


# ==============================================================================
# HTTP ROUTER INTEGRATION UNIT TESTS (FASTAPI CLIENT)
# ==============================================================================

def test_api_endpoints_phase12():
    """Performs HTTP client queries against all new/updated Phase 12 endpoints."""
    db = TestingSessionLocal()
    ip = "192.168.99.99"

    # Seed entities
    db.add(SecurityLogModel(log_type="auth", timestamp=datetime.utcnow(), source_ip=ip, username="root", status="Failed"))
    
    ranking = ThreatRankingModel(source_ip=ip, threat_score=88.0, risk_tier="High", auth_confidence=0.8, net_confidence=0.2)
    ranking.set_rules(["Brute Force Pattern Detected"])
    db.add(ranking)

    intel = ThreatIntelligenceModel(
        source_ip=ip, 
        escalation_probability=0.85, 
        is_escalated=1, 
        behavior_summary="Aggressive network scans and credential abuse", 
        threat_summary="Aggressive scan"
    )
    intel.set_shap_values({"failed_login_ratio": 0.60, "unique_ports_contacted": 0.40})
    db.add(intel)

    incident = IncidentModel(source_ip=ip, status="Open", severity="High", description="High threat rating on internal host")
    db.add(incident)

    db.commit()
    db.close()

    # 1. GET /contextual/reasoning/{source_ip}
    res = client.get(f"/contextual/reasoning/{ip}")
    assert res.status_code == 200
    assert "source_ip" in res.json()

    # 2. GET /contextual/recommendations/{source_ip}
    res = client.get(f"/contextual/recommendations/{ip}")
    assert res.status_code == 200
    assert isinstance(res.json(), list)

    # 3. GET /strategic/risk-summary
    res = client.get("/strategic/risk-summary")
    assert res.status_code == 200
    assert "organization_risk_index" in res.json()

    # 4. GET /strategic/forecasting
    res = client.get("/strategic/forecasting")
    assert res.status_code == 200
    assert isinstance(res.json(), list)

    # 5. GET /workflows/playbook/{incident_id}
    res = client.get(f"/workflows/playbook/1")
    assert res.status_code == 200
    assert "playbook_name" in res.json()

    # 6. GET /workflows/triage-recommendations
    res = client.get("/workflows/triage-recommendations")
    assert res.status_code == 200
    assert isinstance(res.json(), list)

    # 7. GET /orchestration/status
    res = client.get("/orchestration/status")
    assert res.status_code == 200
    assert "orchestrator_state" in res.json()

    # 8. POST /orchestration/pipeline/trigger
    res = client.post("/orchestration/pipeline/trigger", json={"log_type": "auth", "source_ip": ip, "status": "Failed"})
    assert res.status_code == 200
    assert res.json()["routing_status"] == "Success"

    # 9. GET /explanations/history-log
    res = client.get("/explanations/history-log")
    assert res.status_code == 200
    assert isinstance(res.json(), list)
    assert len(res.json()) > 0

    # 10. GET /explanations/temporal-attributions/{source_ip}
    res = client.get(f"/explanations/temporal-attributions/{ip}")
    assert res.status_code == 200
    assert isinstance(res.json(), list)

    # 11. GET /explanations/contextual-explainers/{source_ip}
    res = client.get(f"/explanations/contextual-explainers/{ip}")
    assert res.status_code == 200
    assert "explainers" in res.json()
