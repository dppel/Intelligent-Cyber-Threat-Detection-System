import pytest
import pandas as pd
import numpy as np
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

# Local imports
from app.storage.database import Base, SecurityLogModel, BehavioralProfileModel, ThreatRankingModel, ThreatIntelligenceModel, get_db_context
from app.main import app, get_db
from app.storage.repository import ThreatRepository
from ai.prediction.threat_predictor import CyberThreatPredictor
from ai.explainability.xai_engine import CyberThreatExplainer
from ai.behavioral_analysis.behavioral_engine import BehavioralAnalyticsEngine
from ai.anomaly_reasoning.summary_generator import ThreatSummaryGenerator
from app.services.intelligence_service import IntelligenceService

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
# ML CORE PIPELINE UNIT TESTS
# ==============================================================================

def test_threat_predictor_pipeline():
    """Tests training and predicting with the CyberThreatPredictor pipeline."""
    # Generate tiny mock training dataset
    cols = CyberThreatPredictor.FEATURE_COLS
    normal_data = []
    threat_data = []
    
    # 20 normal samples
    for _ in range(20):
        row = {c: 0.0 for c in cols}
        row["threat_escalated"] = 0
        normal_data.append(row)
        
    # 10 threat samples
    for _ in range(10):
        row = {c: 1.0 for c in cols}
        row["threat_escalated"] = 1
        threat_data.append(row)
        
    df = pd.DataFrame(normal_data + threat_data)
    
    # Train using fallback-only model for speed and compatibility in unit tests
    predictor = CyberThreatPredictor(use_fallback_only=True)
    predictor.train(df)
    
    assert predictor.model is not None
    assert predictor.model_type == "sklearn_gb"
    
    # Test probability inference
    normal_host = {c: 0.0 for c in cols}
    threat_host = {c: 1.0 for c in cols}
    
    prob_normal = predictor.predict_probability(normal_host)
    prob_threat = predictor.predict_probability(threat_host)
    
    assert isinstance(prob_normal, float)
    assert isinstance(prob_threat, float)
    assert prob_threat > prob_normal
    assert 0.0 <= prob_normal <= 1.0
    assert 0.0 <= prob_threat <= 1.0


def test_explainability_xai_engine():
    """Tests computing SHAP local attributions and fallback weights."""
    cols = CyberThreatPredictor.FEATURE_COLS
    
    # Setup tiny mock background data
    bg_rows = [{c: 0.05 for c in cols} for _ in range(10)]
    bg_df = pd.DataFrame(bg_rows)
    
    # Init untrained predictor to trigger fallback Z-score explainer
    predictor = CyberThreatPredictor()
    explainer = CyberThreatExplainer(predictor, bg_df)
    
    # Verify explainer falls back to Z-score when model is untrained/shap is unavailable
    assert not explainer.shap_available or explainer.explainer is None
    
    host_metrics = {c: 0.05 for c in cols}
    host_metrics["failed_login_ratio"] = 1.0 # extreme positive outlier
    
    attributions = explainer.explain_host(host_metrics)
    
    assert isinstance(attributions, dict)
    assert len(attributions) == len(cols)
    assert attributions["failed_login_ratio"] > attributions["total_logins"]


def test_behavioral_engine():
    """Tests behavioral profiling categorizations and indicators."""
    host_metrics = {
        "total_logins": 10,
        "failed_logins": 9,
        "failed_login_ratio": 0.9,
        "unique_users_targeted": 4,
        "total_flows": 100,
        "total_bytes_sent": 5 * 1024 * 1024,  # 5MB
        "total_bytes_received": 1 * 1024 * 1024,
        "bytes_sent_per_flow_avg": 50 * 1024,
        "unique_ports_contacted": 85,
        "scanned_ports_ratio": 0.85,
        "out_of_hours_ratio": 0.88,
        "isolation_forest_confidence": 0.85
    }
    
    profile = BehavioralAnalyticsEngine.analyze_profile(host_metrics)
    
    assert profile["timing_profile"] == "Extreme Midnight Excursion"
    assert "scanning" in profile["access_pattern"].lower()
    assert len(profile["anomaly_indicators"]) >= 3
    assert any("brute-force" in ind for ind in profile["anomaly_indicators"])
    assert any("ports" in ind for ind in profile["anomaly_indicators"])
    assert any("outlier" in ind for ind in profile["anomaly_indicators"])


def test_summary_generator():
    """Tests parsing predictions and attributions to write natural summaries."""
    behavior_profile = {
        "timing_profile": "Graveyard Shift Operations",
        "volume_profile": "Elevated Upload WARNING (15.5 MB)",
        "access_pattern": "Standard Endpoint Connect",
        "profile_summary": "Timing: Graveyard | Volume: Elevated | Access: Standard"
    }
    
    attributions = {
        "failed_login_ratio": 0.38,
        "out_of_hours_ratio": 0.22,
        "total_flows": 0.0
    }
    
    summary = ThreatSummaryGenerator.generate_summary(
        source_ip="192.168.1.185",
        probability=0.865,
        shap_attributions=attributions,
        behavior_profile=behavior_profile,
        rule_violations=["Brute Force Attempt"]
    )
    
    assert "threat_summary" in summary
    assert "behavior_summary" in summary
    assert "Critical" in summary["threat_summary"]
    assert "86.5%" in summary["threat_summary"]
    assert "Failed login ratio" in summary["threat_summary"]
    assert "Graveyard Shift" in summary["threat_summary"]
    assert "Action Required: Immediate firewall quarantine" in summary["threat_summary"]


# ==============================================================================
# REST API ENDPOINTS INTEGRATION TESTS
# ==============================================================================

def test_predictions_and_intelligence_routes():
    """Tests all FastAPI endpoints for predictive modeling and explainability."""
    db = TestingSessionLocal()
    
    # Pre-populate database with behavioral profiles and risk scores for mock IP
    ip = "192.168.1.80"
    
    # Save auth profile
    auth_prof = {
        "source_ip": ip,
        "profile_type": "auth",
        "total_events": 20,
        "out_of_hours_ratio": 0.9,
        "failed_logins": 18,
        "failed_login_ratio": 0.9,
        "unique_users_targeted": 5,
        "anomaly_confidence": 0.85
    }
    ThreatRepository.save_behavioral_profiles_bulk(db, [auth_prof], "auth")
    
    # Save net profile
    net_prof = {
        "source_ip": ip,
        "profile_type": "network",
        "total_events": 50,
        "out_of_hours_ratio": 0.9,
        "total_bytes_sent": 100 * 1024,
        "total_bytes_received": 50 * 1024,
        "bytes_sent_per_flow_avg": 2 * 1024,
        "unique_ports_contacted": 30,
        "scanned_ports_ratio": 0.6,
        "anomaly_confidence": 0.8
    }
    ThreatRepository.save_behavioral_profiles_bulk(db, [net_prof], "network")
    
    # Save hybrid ranking
    ranking = {
        "source_ip": ip,
        "threat_score": 92.5,
        "risk_tier": "Critical",
        "rule_violations": ["Brute Force Attempt", "Credential Spraying"],
        "auth_confidence": 0.85,
        "net_confidence": 0.8
    }
    ThreatRepository.save_threat_rankings_bulk(db, [ranking])
    
    # 1. Run real-time risk assessment API
    res_analyze = client.get(f"/predictions/risk-analysis/{ip}?force_recompute=true")
    assert res_analyze.status_code == 200
    data_analyze = res_analyze.json()
    assert data_analyze["source_ip"] == ip
    assert data_analyze["escalation_probability"] > 0.4
    assert data_analyze["is_escalated"] is True
    assert len(data_analyze["shap_values"]) > 0
    assert "brute" in data_analyze["threat_summary"].lower() or "login" in data_analyze["threat_summary"].lower()
    
    # 2. Get predictions list API
    res_list = client.get("/predictions")
    assert res_list.status_code == 200
    data_list = res_list.json()
    assert len(data_list) == 1
    assert data_list[0]["source_ip"] == ip
    
    # 3. Get behavioral profiling API
    res_behavior = client.get(f"/behavior/analytics/{ip}")
    assert res_behavior.status_code == 200
    data_behavior = res_behavior.json()
    assert data_behavior["source_ip"] == ip
    assert "Midnight" in data_behavior["profile_summary"] or "Graveyard" in data_behavior["profile_summary"]
    
    # 4. Get explanations API
    res_explain = client.get(f"/explanations/{ip}")
    assert res_explain.status_code == 200
    data_explain = res_explain.json()
    assert data_explain["source_ip"] == ip
    assert len(data_explain["top_drivers"]) > 0
    
    # 5. Get intelligence summary IP API
    res_summary_ip = client.get(f"/intelligence/summary/{ip}")
    assert res_summary_ip.status_code == 200
    data_summary_ip = res_summary_ip.json()
    assert data_summary_ip["source_ip"] == ip
    assert "Critical" in data_summary_ip["risk_tier"]
    assert len(data_summary_ip["threat_summary"]) > 0
    
    # 6. Get intelligence summary list API
    res_summary_list = client.get("/intelligence/summary")
    assert res_summary_list.status_code == 200
    data_summary_list = res_summary_list.json()
    assert len(data_summary_list) == 1
    assert data_summary_list[0]["source_ip"] == ip
    
    # 7. Check 404 for non-existent IP
    res_error = client.get("/predictions/risk-analysis/10.9.9.9")
    assert res_error.status_code == 404
