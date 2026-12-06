import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from datetime import datetime

# Local imports
from app.storage.database import Base, SecurityLogModel, ThreatRankingModel, ThreatIntelligenceModel, QuarantineModel, get_db_context
from app.main import app, get_db

# New Phase 11 imports
from app.intelligence.behavior_profiler import BehaviorProfiler
from app.intelligence.risk_prioritizer import RiskPrioritizer
from app.intelligence.investigation_assistant import InvestigationAssistant
from app.intelligence.summary_generator import SummaryGenerator
from app.explainability.shap_visualizer import ShapVisualizer
from app.explainability.explanation_formatter import ExplanationFormatter
from app.explainability.feature_impact_service import FeatureImpactService
from app.analytics.analytics_workers import AnalyticsWorkers
from app.analytics.correlation_service import CorrelationService
from app.analytics.event_prioritization import EventPrioritization

# 1. Setup in-memory SQLite database for test isolation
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
# PHASE 11 INTEGRATION TESTS FOR NEW SERVICES
# ==============================================================================

def test_cognitive_intelligence_services():
    """Tests BehaviorProfiler, RiskPrioritizer, InvestigationAssistant, and SummaryGenerator."""
    db = TestingSessionLocal()
    ip = "192.168.1.50"
    
    # 1. Seed logs
    db.add(SecurityLogModel(log_type="auth", timestamp=datetime(2026, 5, 24, 23, 10, 0), source_ip=ip, username="admin", status="Failed"))
    db.add(SecurityLogModel(log_type="auth", timestamp=datetime(2026, 5, 24, 23, 11, 0), source_ip=ip, username="admin", status="Failed"))
    db.add(SecurityLogModel(log_type="auth", timestamp=datetime(2026, 5, 24, 23, 12, 0), source_ip=ip, username="admin", status="Failed"))
    db.add(SecurityLogModel(log_type="network", timestamp=datetime(2026, 5, 24, 23, 15, 0), source_ip=ip, dest_port=80, bytes_sent=102400))
    
    # Seed ranking
    ranking = ThreatRankingModel(source_ip=ip, threat_score=85.0, risk_tier="Critical", auth_confidence=0.88, net_confidence=0.12)
    ranking.set_rules(["Brute Force Pattern Detected"])
    db.add(ranking)
    
    # Seed threat intelligence
    intel = ThreatIntelligenceModel(source_ip=ip, escalation_probability=0.89, is_escalated=1, behavior_summary="Auth brute force", threat_summary="Brute force alert")
    intel.set_shap_values({"failed_login_ratio": 0.45, "out_of_hours_ratio": 0.25})
    db.add(intel)
    
    db.commit()

    # A. Test BehaviorProfiler
    profile = BehaviorProfiler.compute_behavioral_baseline(db, ip)
    assert profile["source_ip"] == ip
    assert profile["total_events_observed"] == 4
    assert profile["temporal_deviation_ratio"] == 1.0  # all events are night (23:xx)
    assert profile["sequence_drift_detected"] is True
    assert profile["sequence_drift_score"] > 0.0

    # B. Test RiskPrioritizer
    priority = RiskPrioritizer.prioritize_risk(db, ip)
    assert priority["source_ip"] == ip
    assert priority["prioritization_score"] > 50.0
    assert priority["urgency_tier"] == "Critical"

    # C. Test InvestigationAssistant
    hints = InvestigationAssistant.compile_investigation_hints(db, ip)
    assert hints["source_ip"] == ip
    assert len(hints["checklist"]) > 0
    assert len(hints["recommended_actions"]) > 0
    assert hints["severity_assessment"] == "Critical Investigation Required"

    # D. Test SummaryGenerator
    narrative = SummaryGenerator.generate_narrative(db, ip)
    assert narrative["source_ip"] == ip
    assert "CRITICAL THREAT" in narrative["narrative"]
    assert narrative["failed_logins"] == 3
    db.close()


def test_explainability_stack_services():
    """Tests ShapVisualizer, ExplanationFormatter, and FeatureImpactService."""
    db = TestingSessionLocal()
    ip = "10.0.0.99"
    
    # Seed threat intelligence
    intel = ThreatIntelligenceModel(source_ip=ip, escalation_probability=0.75, is_escalated=1, behavior_summary="Outlier timing", threat_summary="Timing warning")
    intel.set_shap_values({"out_of_hours_ratio": 0.60, "failed_login_ratio": 0.20, "scanned_ports_ratio": -0.10})
    db.add(intel)
    db.commit()

    shap_vals = intel.get_shap_values()
    
    # A. Test ShapVisualizer
    percentages = ShapVisualizer.compute_percentage_impacts(shap_vals)
    assert len(percentages) == 3
    assert percentages[0]["feature"] == "out_of_hours_ratio"
    assert percentages[0]["impact_percentage"] > 60.0
    assert percentages[0]["direction"] == "increase"

    # B. Test ExplanationFormatter
    formatted = ExplanationFormatter.format_attributions(shap_vals)
    assert len(formatted["formatted_attributions"]) == 3
    assert "Primary driver is Out Of Hours Ratio" in formatted["summary_sentence"]
    assert "🔺" in formatted["formatted_attributions"][0]["visual_string"]

    # C. Test FeatureImpactService
    trends = FeatureImpactService.get_historical_trends(db)
    assert trends["total_records_analyzed"] == 1
    assert len(trends["average_historical_impacts"]) > 0
    db.close()


def test_scalable_analytics_services():
    """Tests AnalyticsWorkers pool simulation, CorrelationService relationship matrix, and EventPrioritization backlog triage."""
    db = TestingSessionLocal()
    ip_a = "192.168.1.100"
    ip_b = "192.168.1.101"

    # Seed rankings
    rank_a = ThreatRankingModel(source_ip=ip_a, threat_score=90.0, risk_tier="Critical", auth_confidence=0.9, net_confidence=0.1)
    rank_a.set_rules(["Brute Force Pattern Detected", "Horizontal Port Scan Pattern Detected"])
    db.add(rank_a)

    rank_b = ThreatRankingModel(source_ip=ip_b, threat_score=75.0, risk_tier="High", auth_confidence=0.1, net_confidence=0.8)
    rank_b.set_rules(["Horizontal Port Scan Pattern Detected"])
    db.add(rank_b)

    # Seed logs with overlapping destination port 80
    db.add(SecurityLogModel(log_type="network", timestamp=datetime.utcnow(), source_ip=ip_a, dest_port=80))
    db.add(SecurityLogModel(log_type="network", timestamp=datetime.utcnow(), source_ip=ip_b, dest_port=80))

    db.commit()

    # A. Test AnalyticsWorkers submitting job
    AnalyticsWorkers.start_worker_pool(num_workers=2)
    AnalyticsWorkers.submit_job({"source_ip": ip_a, "log_type": "network"})
    AnalyticsWorkers.stop_worker_pool()

    # B. Test CorrelationService
    matrix = CorrelationService.get_relationship_matrix(db)
    assert len(matrix["nodes"]) == 2
    assert len(matrix["links"]) == 1
    assert matrix["links"][0]["source"] == ip_a
    assert matrix["links"][0]["target"] == ip_b
    assert "Shared rule violations" in matrix["links"][0]["reasons"][0]

    # C. Test EventPrioritization triage backlog
    triage = EventPrioritization.triage_active_backlog(db)
    assert "critical" in triage
    assert "high" in triage
    db.close()


# ==============================================================================
# API ENDPOINT UNIT TESTS
# ==============================================================================

def test_api_endpoints_phase11():
    """Performs HTTP client requests validating all nine newly mounted Phase 11 API endpoints."""
    db = TestingSessionLocal()
    ip = "192.168.2.200"

    # Seed database entities so endpoints can respond successfully
    db.add(SecurityLogModel(log_type="auth", timestamp=datetime.utcnow(), source_ip=ip, username="root", status="Failed"))
    ranking = ThreatRankingModel(source_ip=ip, threat_score=55.0, risk_tier="High", auth_confidence=0.6, net_confidence=0.0)
    ranking.set_rules(["Brute Force Pattern Detected"])
    db.add(ranking)

    intel = ThreatIntelligenceModel(source_ip=ip, escalation_probability=0.65, is_escalated=1, behavior_summary="Midnight login attempts", threat_summary="Midnight logins detected")
    intel.set_shap_values({"failed_login_ratio": 0.50, "out_of_hours_ratio": 0.30})
    db.add(intel)

    db.commit()
    db.close()

    # 1. GET /intelligence/baseline/{source_ip}
    res = client.get(f"/intelligence/baseline/{ip}")
    assert res.status_code == 200
    data = res.json()
    assert data["source_ip"] == ip
    assert "baseline_status" in data

    # 2. GET /intelligence/prioritize/{source_ip}
    res = client.get(f"/intelligence/prioritize/{ip}")
    assert res.status_code == 200
    data = res.json()
    assert data["source_ip"] == ip
    assert "prioritization_score" in data

    # 3. GET /intelligence/hints/{source_ip}
    res = client.get(f"/intelligence/hints/{ip}")
    assert res.status_code == 200
    data = res.json()
    assert data["source_ip"] == ip
    assert "recommended_actions" in data

    # 4. GET /intelligence/narrative/{source_ip}
    res = client.get(f"/intelligence/narrative/{ip}")
    assert res.status_code == 200
    data = res.json()
    assert data["source_ip"] == ip
    assert "narrative" in data

    # 5. GET /explanations/shap-visualizer/{source_ip}
    res = client.get(f"/explanations/shap-visualizer/{ip}")
    assert res.status_code == 200
    data = res.json()
    assert len(data) > 0
    assert "impact_percentage" in data[0]

    # 6. GET /explanations/format-attributions/{source_ip}
    res = client.get(f"/explanations/format-attributions/{ip}")
    assert res.status_code == 200
    data = res.json()
    assert "formatted_attributions" in data
    assert "summary_sentence" in data

    # 7. GET /explanations/trends
    res = client.get("/explanations/trends")
    assert res.status_code == 200
    data = res.json()
    assert "timeline" in data
    assert "average_historical_impacts" in data

    # 8. GET /analytics/correlation-matrix
    res = client.get("/analytics/correlation-matrix")
    assert res.status_code == 200
    data = res.json()
    assert "nodes" in data
    assert "links" in data

    # 9. GET /analytics/triage
    res = client.get("/analytics/triage")
    assert res.status_code == 200
    data = res.json()
    assert "high" in data
