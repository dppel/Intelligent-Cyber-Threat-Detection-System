import pytest
import os
import json
import time
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

# Local imports
from app.storage.database import Base, get_db_context
from app.main import app, get_db
from app.audit.audit_service import AuditService
from app.mlops.model_registry import ModelRegistry
from app.mlops.model_metadata import ModelRegistrationRequest
from app.mlops.prediction_tracker import PredictionTracker
from app.monitoring.metrics import SystemMetricsCollector
from app.monitoring.health_checks import HealthChecker
from app.optimization.cache_service import TTLCache, analytics_cache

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
    from app.routes.monitoring import get_db as monitoring_get_db
    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[monitoring_get_db] = override_get_db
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
# AUDIT PERSISTENCE & FILE LOGGING TESTS
# ==============================================================================

def test_audit_persistence_and_file_logs():
    db = TestingSessionLocal()
    
    # Clean prior file log if exists
    from app.audit.audit_logger import LOG_FILEPATH
    if os.path.exists(LOG_FILEPATH):
        try:
            os.remove(LOG_FILEPATH)
        except Exception:
            pass

    # 1. Log events using AuditService
    AuditService.log_system_startup(db, {"detail": "Test Startup"})
    AuditService.log_anomaly_discovered(db, "192.168.2.10", {"rule": "Brute Force"})
    AuditService.log_quarantine_action(db, "192.168.2.10", "operator", "Quarantined", "Admin Block")

    # 2. Verify persistence in DB
    logs = AuditService.fetch_audit_logs(db, limit=10)
    assert len(logs) == 3
    
    # Verify order from newest to oldest
    assert logs[0]["action"] == "quarantine_action"
    assert logs[0]["actor"] == "operator"
    assert logs[0]["ip_address"] == "192.168.2.10"
    
    assert logs[1]["action"] == "anomaly_discovery"
    assert logs[1]["status"] == "warning"
    
    assert logs[2]["action"] == "system_startup"
    assert logs[2]["actor"] == "system"

    # 3. Verify logging to logs/audit.json
    assert os.path.exists(LOG_FILEPATH)
    with open(LOG_FILEPATH, "r", encoding="utf-8") as f:
        lines = f.readlines()
        assert len(lines) >= 3
        
        # Verify JSON line structure
        first_line = json.loads(lines[0])
        assert "timestamp" in first_line
        assert first_line["action"] == "system_startup"
        assert first_line["details"]["detail"] == "Test Startup"


# ==============================================================================
# MLOPS MODEL REGISTRY TESTS
# ==============================================================================

def test_model_registry():
    db = TestingSessionLocal()

    # 1. Register a model version
    req1 = ModelRegistrationRequest(
        model_name="threat_classifier",
        version="v1.0.0",
        features=["f1", "f2"],
        metrics={"f1_score": 0.94},
        active=True
    )
    ModelRegistry.register_model(db, req1)

    # Verify model registered and active
    active_model = ModelRegistry.get_active_model(db, "threat_classifier")
    assert active_model is not None
    assert active_model["version"] == "v1.0.0"
    assert active_model["active"] is True
    assert active_model["features"] == ["f1", "f2"]

    # 2. Register newer version as active
    req2 = ModelRegistrationRequest(
        model_name="threat_classifier",
        version="v2.0.0",
        features=["f1", "f2", "f3"],
        metrics={"f1_score": 0.98},
        active=True
    )
    ModelRegistry.register_model(db, req2)

    # Verify version 2 is now active and version 1 is deactivated
    active_model = ModelRegistry.get_active_model(db, "threat_classifier")
    assert active_model["version"] == "v2.0.0"
    
    models = ModelRegistry.list_models(db)
    assert len(models) == 2
    # Ensure active flags updated correctly
    v1_record = [m for m in models if m["version"] == "v1.0.0"][0]
    assert v1_record["active"] is False


# ==============================================================================
# PREDICTION TRACKER & DRIFT MONITORING TESTS
# ==============================================================================

def test_prediction_tracker():
    db = TestingSessionLocal()
    
    # 1. Track inferences
    PredictionTracker.track_inference(
        db=db,
        source_ip="192.168.1.100",
        model_version="v2.0.0",
        predicted_probability=0.88,
        features={"f1": 0.5, "f2": 0.9},
        inference_time_ms=12.5
    )
    
    PredictionTracker.track_inference(
        db=db,
        source_ip="192.168.1.101",
        model_version="v2.0.0",
        predicted_probability=0.12,
        features={"f1": 0.1, "f2": 0.2},
        inference_time_ms=8.5
    )

    # 2. Get prediction metrics
    stats = PredictionTracker.get_prediction_statistics(db, model_version="v2.0.0")
    assert stats["total_predictions"] == 2
    assert stats["avg_probability"] == 0.5
    assert stats["avg_latency_ms"] == 10.5


# ==============================================================================
# HEALTH PROBE & SYSTEM DIAGNOSTICS TESTS
# ==============================================================================

def test_health_checker_diagnostics():
    db = TestingSessionLocal()
    
    # Run full system diagnostics
    report = HealthChecker.run_full_diagnostics(db)
    assert "status" in report
    assert "components" in report
    
    # Verify database is healthy
    assert report["components"]["database"]["status"] == "healthy"
    
    # Verify storage permission checks are working
    assert report["components"]["storage"]["status"] == "healthy"


# ==============================================================================
# CACHE SERVICE TTL TESTS
# ==============================================================================

def test_ttl_cache_service():
    cache = TTLCache(default_ttl=1.0) # 1 second TTL
    
    # Write entries
    cache.set("key1", "val1")
    cache.set("key2", "val2", ttl=0.1) # extremely short TTL

    # Verify hits
    assert cache.get("key1") == "val1"
    assert cache.get("key2") == "val2"

    # Sleep and let key2 expire
    time.sleep(0.2)
    assert cache.get("key2") is None # expired
    assert cache.get("key1") == "val1" # still alive

    # Verify deletion
    cache.delete("key1")
    assert cache.get("key1") is None


# ==============================================================================
# FASTAPI ENDPOINTS INTEGRATION TESTS
# ==============================================================================

def test_monitoring_and_mlops_rest_endpoints():
    db = TestingSessionLocal()
    
    # Seed a prediction track
    PredictionTracker.track_inference(
        db=db,
        source_ip="10.0.0.1",
        model_version="v1.0.0-baseline",
        predicted_probability=0.75,
        features={"scanned_ports_ratio": 0.9},
        inference_time_ms=15.0
    )

    # 1. Test /metrics API endpoint
    res = client.get("/metrics")
    assert res.status_code == 200
    metrics = res.json()
    assert "active_websockets" in metrics
    assert "database_counts" in metrics
    assert "api_latencies_ms" in metrics

    # 2. Test /system/performance API endpoint
    res = client.get("/system/performance")
    assert res.status_code == 200
    perf = res.json()
    assert "diagnostics" in perf
    assert "system_resources" in perf
    assert perf["status"] in ["healthy", "warning"]

    # 3. Test /mlops/register POST API
    model_data = {
        "model_name": "threat_classifier",
        "version": "v3.0.0",
        "features": ["feat1", "feat2"],
        "metrics": {"precision": 0.99},
        "active": True
    }
    res = client.post("/mlops/register", json=model_data)
    assert res.status_code == 201
    assert res.json()["version"] == "v3.0.0"

    # 4. Test /mlops/models GET API
    res = client.get("/mlops/models")
    assert res.status_code == 200
    models = res.json()
    assert len(models) >= 1
    assert any(m["version"] == "v3.0.0" for m in models)

    # 5. Test /audit/logs GET API
    res = client.get("/audit/logs")
    assert res.status_code == 200
    audit_logs = res.json()
    assert len(audit_logs) >= 1 # model registration is logged automatically
    assert any(l["action"] == "model_registration" for l in audit_logs)
