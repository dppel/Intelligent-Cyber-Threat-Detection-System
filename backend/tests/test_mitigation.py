import pytest
import asyncio
from unittest.mock import patch, AsyncMock
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

# Local imports
from app.storage.database import Base, QuarantineModel, SecurityLogModel
from app.main import app, get_db
from app.storage.repository import ThreatRepository
from app.services.event_processing_service import EventProcessingService
from app.services.threat_stream_service import ThreatStreamService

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

from app.routes.mitigation import get_db as get_db_mitigation

@pytest.fixture(scope="module", autouse=True)
def setup_dependency_overrides():
    original_overrides = dict(app.dependency_overrides)
    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_db_mitigation] = override_get_db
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


# 2. Mitigation API Endpoints Tests

def test_manual_quarantine_and_release():
    """Tests manual isolation and release APIs, checking state changes and error responses."""
    # Step A: Ensure active quarantines list is empty initially
    res_active = client.get("/mitigation/active")
    assert res_active.status_code == 200
    assert len(res_active.json()) == 0

    # Step B: Request quarantine on a mock host IP
    payload = {"source_ip": "192.168.1.170", "reason": "Operator observed suspicious beacons."}
    res_block = client.post("/mitigation/quarantine", json=payload)
    assert res_block.status_code == 200
    data_block = res_block.json()
    assert data_block["source_ip"] == "192.168.1.170"
    assert data_block["status"] == "Quarantined"
    assert data_block["action_type"] == "Manual"
    assert data_block["reason"] == "Operator observed suspicious beacons."

    # Step C: Verify host is in active quarantines list
    res_active_2 = client.get("/mitigation/active")
    assert len(res_active_2.json()) == 1
    assert res_active_2.json()[0]["source_ip"] == "192.168.1.170"

    # Step D: Verify host is in logs
    res_logs = client.get("/mitigation/logs")
    assert len(res_logs.json()) >= 1
    assert res_logs.json()[0]["source_ip"] == "192.168.1.170"

    # Step E: Release host from quarantine
    res_release = client.post("/mitigation/release", json={"source_ip": "192.168.1.170"})
    assert res_release.status_code == 200
    data_release = res_release.json()
    assert data_release["source_ip"] == "192.168.1.170"
    assert data_release["status"] == "Released"

    # Step F: Ensure host is no longer in active quarantines
    res_active_3 = client.get("/mitigation/active")
    assert len(res_active_3.json()) == 0

    # Step G: Attempting to release a non-quarantined host must raise 404 Not Found
    res_release_error = client.post("/mitigation/release", json={"source_ip": "192.168.1.170"})
    assert res_release_error.status_code == 404
    assert "not currently quarantined" in res_release_error.json()["detail"]


# 3. Pipeline Ingestion Short-Circuiting Test

def test_pipeline_short_circuiting():
    """Verifies that quarantined host telemetry is immediately dropped and stored as 'Blocked'."""
    async def _run():
        db = TestingSessionLocal()
        try:
            # Pre-populate quarantine table to block an IP
            ThreatRepository.quarantine_ip(
                db=db,
                ip="10.0.0.99",
                status="Quarantined",
                reason="Blocked IP test.",
                action_type="Manual"
            )
            
            # Verify quarantine state exists in DB
            assert ThreatRepository.is_ip_quarantined(db, "10.0.0.99") is True

            # Ingest dynamic event from blocked IP
            test_event = {
                "timestamp": "2026-05-22T08:00:00Z",
                "source_ip": "10.0.0.99",
                "destination_ip": "8.8.8.8",
                "bytes_sent": 5000,
                "bytes_received": 12000,
                "dest_port": 443
            }

            # Mock the websocket manager broadcast method to prevent actual socket calls
            with patch("app.websocket.websocket_manager.ws_manager.broadcast", new_callable=AsyncMock) as mock_broadcast:
                result = await EventProcessingService.process_incoming_event(db, test_event, "network")
                
                # Assert short-circuit block status returned
                assert result["status"] == "blocked"
                assert result["risk_tier"] == "Quarantined"
                assert mock_broadcast.called

            # Confirm the security logs stored the entry marked as "Blocked"
            logs = db.query(SecurityLogModel).filter(SecurityLogModel.source_ip == "10.0.0.99").all()
            assert len(logs) == 1
            assert logs[0].status == "Blocked"

        finally:
            db.close()

    asyncio.run(_run())


# 4. Automated Quarantine Trigger Test

def test_automated_quarantine_on_critical_threat():
    """Verifies that an IP reaching the 'Critical' threat score automatically triggers firewall quarantine."""
    async def _run():
        db = TestingSessionLocal()
        try:
            # We mock the calculate_hybrid_scores_async to return a Critical ranking record for this host IP
            mock_critical_rankings = [
                {
                    "source_ip": "192.168.1.200",
                    "threat_score": 98.5,
                    "risk_tier": "Critical",
                    "rule_violations": ["Log4Shell Exploit Scanning"],
                    "auth_confidence": 0.0,
                    "net_confidence": 0.95
                }
            ]

            test_event = {
                "timestamp": "2026-05-22T10:00:00Z",
                "source_ip": "192.168.1.200",
                "destination_ip": "192.168.1.10",
                "bytes_sent": 300,
                "bytes_received": 5000,
                "dest_port": 8080
            }

            import os
            with patch.dict(os.environ, {"SIEM_WEBHOOK_URL": "http://mock-siem.local"}), \
                 patch("app.services.threat_stream_service.ThreatStreamService.calculate_hybrid_scores_async", new_callable=AsyncMock) as mock_scorer, \
                 patch("app.websocket.websocket_manager.ws_manager.broadcast", new_callable=AsyncMock) as mock_broadcast, \
                 patch("app.services.event_processing_service.EventProcessingService._dispatch_siem_webhook", new_callable=AsyncMock) as mock_siem:
                
                mock_scorer.return_value = mock_critical_rankings

                # Run the ingestion pipeline
                res = await EventProcessingService.process_incoming_event(db, test_event, "network")
                
                # Assert result contains Critical threat ranking
                assert res["risk_tier"] == "Critical"
                
                # Verify the IP was automatically quarantined in DB
                assert ThreatRepository.is_ip_quarantined(db, "192.168.1.200") is True
                
                # Verify database entry has "Automated" status
                q_record = db.query(QuarantineModel).filter(QuarantineModel.source_ip == "192.168.1.200").first()
                assert q_record is not None
                assert q_record.status == "Quarantined"
                assert q_record.action_type == "Automated"
                assert "hit Critical threshold" in q_record.reason

                # Verify SIEM webhook trigger was dispatched
                assert mock_siem.called
                assert mock_broadcast.called

        finally:
            db.close()

    asyncio.run(_run())
