import pytest
import io
import pandas as pd
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# Local imports
from app.storage.database import Base, SecurityLogModel, BehavioralProfileModel, ThreatRankingModel
from app.main import app, get_db


from sqlalchemy.pool import StaticPool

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


from app.routes.analytics import get_db as get_db_analytics
from app.routes.anomalies import get_db as get_db_anomalies
from app.routes.threats import get_db as get_db_threats

@pytest.fixture(scope="module", autouse=True)
def setup_dependency_overrides():
    original_overrides = dict(app.dependency_overrides)
    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_db_analytics] = override_get_db
    app.dependency_overrides[get_db_anomalies] = override_get_db
    app.dependency_overrides[get_db_threats] = override_get_db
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


# 2. Endpoints Unit Tests

def test_api_health_endpoint():
    """Checks that the root endpoint returns correct system metrics and status."""
    response = client.get("/")
    assert response.status_code == 200
    json_data = response.json()
    assert json_data["status"] == "healthy"
    assert "database_records" in json_data
    assert "active_criticals" in json_data
    assert "models_loaded" in json_data


def test_logs_upload_bad_type():
    """Verifies that uploading with an invalid log type parameter returns 400 Bad Request."""
    csv_data = "timestamp,event_id,user_id,source_ip,login_status,device_id,failure_reason,location\n"
    response = client.post(
        "/logs/upload",
        data={"log_type": "invalid_type"},
        files={"file": ("logs.csv", csv_data, "text/csv")}
    )
    assert response.status_code == 400
    assert "Invalid log_type" in response.json()["detail"]


def test_logs_upload_and_pipeline_execution():
    """
    Ingests mock login records via log upload, ensuring they parse and execute
    feature engineering, signature scanning, and ML scoring.
    """
    # Formulate mock CSV data with at least 5 failed logins to trigger brute force signature rules
    csv_rows = [
        "timestamp,event_id,user_id,source_ip,login_status,device_id,failure_reason,location",
        "2026-05-21 00:01:00,LGN-101,admin,198.51.100.99,Failed,DEV-1,Password,US",
        "2026-05-21 00:02:00,LGN-102,admin,198.51.100.99,Failed,DEV-1,Password,US",
        "2026-05-21 00:03:00,LGN-103,admin,198.51.100.99,Failed,DEV-1,Password,US",
        "2026-05-21 00:04:00,LGN-104,admin,198.51.100.99,Failed,DEV-1,Password,US",
        "2026-05-21 00:05:00,LGN-105,admin,198.51.100.99,Failed,DEV-1,Password,US"
    ]
    csv_data = "\n".join(csv_rows)
    
    response = client.post(
        "/logs/upload",
        data={"log_type": "auth"},
        files={"file": ("login_logs.csv", csv_data, "text/csv")}
    )
    
    assert response.status_code == 200
    assert "Successfully ingested" in response.json()["message"]

    # Verify that records were saved to testing DB
    db = TestingSessionLocal()
    saved_logs = db.query(SecurityLogModel).all()
    assert len(saved_logs) == 5
    db.close()

    # Verify that threat ranking was calculated and populated in DB
    threats_res = client.get("/threats")
    assert threats_res.status_code == 200
    threats_json = threats_res.json()
    assert len(threats_json) == 1
    assert threats_json[0]["source_ip"] == "198.51.100.99"
    assert threats_json[0]["risk_tier"] in ["High", "Critical"]  # Due to Brute-Force rule trigger


def test_get_threats_filtering():
    """Tests that querying rankings supports limit constraints and risk tier filtering."""
    # Seed fake threat rankings directly into the test database
    db = TestingSessionLocal()
    from app.storage.database import ThreatRankingModel
    
    host1 = ThreatRankingModel(
        source_ip="192.168.1.10", threat_score=15.0, risk_tier="Critical",
        rule_violations="[]", auth_confidence=0.9, net_confidence=0.0
    )
    host2 = ThreatRankingModel(
        source_ip="192.168.1.20", threat_score=6.5, risk_tier="Medium",
        rule_violations="[]", auth_confidence=0.0, net_confidence=0.4
    )
    db.add_all([host1, host2])
    db.commit()
    db.close()

    # Query all
    response = client.get("/threats")
    assert response.status_code == 200
    assert len(response.json()) == 2

    # Query only Critical
    response_crit = client.get("/threats?risk_tier=Critical")
    assert response_crit.status_code == 200
    data = response_crit.json()
    assert len(data) == 1
    assert data[0]["source_ip"] == "192.168.1.10"


def test_get_host_details_not_found():
    """Checks that querying an unregistered host IP address correctly triggers a 404 response."""
    response = client.get("/hosts/10.0.0.99")
    assert response.status_code == 404
    assert "No recorded activity" in response.json()["detail"]


def test_get_host_details_success():
    """Checks that querying a recorded host returns full ranking, profile, and historical details."""
    db = TestingSessionLocal()
    from app.storage.database import ThreatRankingModel, BehavioralProfileModel
    
    # Seed ranking
    rank = ThreatRankingModel(
        source_ip="192.168.1.30", threat_score=5.0, risk_tier="Medium",
        rule_violations='["Brute-Force Attack"]', auth_confidence=0.1, net_confidence=0.0
    )
    # Seed profile
    profile = BehavioralProfileModel(
        source_ip="192.168.1.30", profile_type="auth", total_events=10, out_of_hours_ratio=0.1,
        metrics_json='{"failed_logins": 5, "failed_login_ratio": 0.5, "unique_users_targeted": 2}'
    )
    db.add_all([rank, profile])
    db.commit()
    db.close()

    response = client.get("/hosts/192.168.1.30")
    assert response.status_code == 200
    data = response.json()
    assert data["source_ip"] == "192.168.1.30"
    assert data["ranking"]["risk_tier"] == "Medium"
    assert "auth" in data["profiles"]
    assert data["profiles"]["auth"]["total_events"] == 10
    assert data["profiles"]["auth"]["metrics"]["failed_logins"] == 5


def test_model_retraining_no_profiles():
    """Checks that attempting to retrain with an empty database triggers 400 Bad Request."""
    response = client.post("/models/retrain")
    assert response.status_code == 400
    assert "No behavioral profiles exist" in response.json()["detail"]


def test_model_retraining_success():
    """Checks that retraining executes cleanly if profiles are present."""
    db = TestingSessionLocal()
    from app.storage.database import BehavioralProfileModel
    # Seed behavioral profiles so scikit-learn has points to train on
    for i in range(10):
        prof = BehavioralProfileModel(
            source_ip=f"192.168.1.{10+i}", profile_type="auth", total_events=5, out_of_hours_ratio=0.0,
            metrics_json='{"failed_logins": 0, "failed_login_ratio": 0.0, "unique_users_targeted": 1}'
        )
        db.add(prof)
    db.commit()
    db.close()

    response = client.post("/models/retrain")
    assert response.status_code == 200
    json_data = response.json()
    assert "Successfully retrained models" in json_data["message"]
    assert "auth_isolation_forest" in json_data["message"]


def test_modular_analytics_endpoint():
    """Verifies that the modular /analytics endpoint returns summary threat statistics."""
    db = TestingSessionLocal()
    from app.storage.database import ThreatRankingModel
    
    # Seed high threat ranking directly
    rank = ThreatRankingModel(
        source_ip="192.168.1.100", threat_score=18.5, risk_tier="Critical",
        rule_violations='["Brute-Force Attack"]', auth_confidence=0.8, net_confidence=0.0
    )
    db.add(rank)
    db.commit()
    db.close()
    
    response = client.get("/analytics/")
    assert response.status_code == 200
    json_data = response.json()
    assert "total_suspicious_events" in json_data
    assert json_data["threat_distribution"]["Critical"] == 1
    assert "analytics_summaries" in json_data
    assert json_data["analytics_summaries"][0]["source_ip"] == "192.168.1.100"


def test_modular_anomalies_endpoint():
    """Verifies the modular /anomalies GET endpoint returns flagged anomalies correctly."""
    db = TestingSessionLocal()
    from app.storage.database import BehavioralProfileModel
    
    # Seed flagged anomaly behavioral profile
    prof = BehavioralProfileModel(
        source_ip="192.168.1.55", profile_type="auth", total_events=12, out_of_hours_ratio=0.8,
        metrics_json='{"failed_logins": 10, "failed_login_ratio": 0.83, "unique_users_targeted": 1, "is_anomaly": -1, "anomaly_confidence": 0.88}'
    )
    db.add(prof)
    db.commit()
    db.close()
    
    response = client.get("/anomalies/")
    assert response.status_code == 200
    json_data = response.json()
    assert len(json_data) == 1
    assert json_data[0]["source_ip"] == "192.168.1.55"
    assert json_data[0]["profile_type"] == "auth"


def test_modular_threats_endpoint():
    """Verifies modular /threats and /threats/hosts/{ip} endpoints behave as expected."""
    db = TestingSessionLocal()
    from app.storage.database import ThreatRankingModel, BehavioralProfileModel
    
    rank = ThreatRankingModel(
        source_ip="192.168.1.66", threat_score=9.5, risk_tier="High",
        rule_violations='["Brute-Force Attack"]', auth_confidence=0.5, net_confidence=0.0
    )
    prof = BehavioralProfileModel(
        source_ip="192.168.1.66", profile_type="auth", total_events=15, out_of_hours_ratio=0.5,
        metrics_json='{"failed_logins": 8, "failed_login_ratio": 0.53, "unique_users_targeted": 2}'
    )
    db.add_all([rank, prof])
    db.commit()
    db.close()
    
    # 1. Test GET /threats/
    response_list = client.get("/threats/")
    assert response_list.status_code == 200
    data_list = response_list.json()
    assert len(data_list) == 1
    assert data_list[0]["source_ip"] == "192.168.1.66"
    assert data_list[0]["risk_tier"] == "High"
    
    # 2. Test GET /threats/hosts/{ip}
    response_detail = client.get("/threats/hosts/192.168.1.66")
    assert response_detail.status_code == 200
    data_detail = response_detail.json()
    assert data_detail["source_ip"] == "192.168.1.66"
    assert data_detail["ranking"]["risk_tier"] == "High"
    assert "auth" in data_detail["profiles"]
    assert data_detail["profiles"]["auth"]["metrics"]["failed_logins"] == 8


def test_modular_reports_endpoint():
    """Verifies that the modular /reports catalog endpoint is reachable."""
    response = client.get("/reports/")
    assert response.status_code == 200
    assert isinstance(response.json(), list)
