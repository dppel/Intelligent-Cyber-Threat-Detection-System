import pytest
import os
import json
import time
from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

# Local imports
from app.storage.database import Base, get_db_context, SecurityLogModel, QuarantineModel, ThreatRankingModel, ThreatIntelligenceModel, BehavioralProfileModel
from app.main import app, get_db
from app.investigation.timeline_builder import TimelineBuilder
from app.investigation.forensic_analysis import ForensicAnalysis
from app.investigation.incident_service import IncidentService
from app.intelligence.insight_generator import InsightGenerator
from app.intelligence.anomaly_correlator import AnomalyCorrelator
from app.intelligence.summary_engine import SummaryEngine
from app.reporting.executive_reports import ExecutiveReports
from app.reporting.analytics_exports import AnalyticsExports
from app.reporting.pdf_generator import PDFGenerator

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
    
    # Override across monitoring routes as well
    from app.routes.monitoring import get_db as monitoring_get_db
    from app.routes.investigation import get_db_context as investigation_get_db
    from app.routes.intelligence import get_db_context as intelligence_get_db
    from app.routes.reports import get_db_context as reports_get_db

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[monitoring_get_db] = override_get_db
    app.dependency_overrides[get_db_context] = override_get_db
    app.dependency_overrides[investigation_get_db] = override_get_db
    app.dependency_overrides[intelligence_get_db] = override_get_db
    app.dependency_overrides[reports_get_db] = override_get_db
    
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
# INCIDENT LIFECYCLE & NOTE TESTS
# ==============================================================================

def test_incident_lifecycle_and_notes():
    db = TestingSessionLocal()
    
    # 1. Create a manual incident
    inc = IncidentService.create_manual_incident(
        db=db,
        source_ip="192.168.10.5",
        severity="High",
        description="Analyst flagged failed login pattern"
    )
    assert inc.id is not None
    assert inc.source_ip == "192.168.10.5"
    assert inc.status == "Open"
    assert inc.severity == "High"

    # 2. Add analyst note
    IncidentService.add_analyst_note(
        db=db,
        incident_id=inc.id,
        author="john_analyst",
        note="Investigated logs: failed login stems from expired token."
    )
    
    # 3. Verify notes in detailed payload
    details = IncidentService.get_incident_details(db, inc.id)
    assert details is not None
    assert len(details["analyst_notes"]) == 1
    assert details["analyst_notes"][0]["author"] == "john_analyst"
    assert "john_analyst" in details["analyst_notes"][0]["author"]

    # 4. Update status
    IncidentService.update_incident_status(db, inc.id, "Investigating")
    details = IncidentService.get_incident_details(db, inc.id)
    assert details["status"] == "Investigating"

    # 5. Auto incident triggering triggers correctly
    auto_inc = IncidentService.auto_create_incident_on_threat(
        db=db,
        source_ip="192.168.10.5",
        probability=0.92,
        rules_violated=["Failed Auth Limit", "Outbound Port Scan"]
    )
    # Should append note to existing ticket rather than creating new
    assert auto_inc.id == inc.id
    details = IncidentService.get_incident_details(db, inc.id)
    assert len(details["analyst_notes"]) == 2 # John's note + system auto note


# ==============================================================================
# FORENSIC SEQUENCES & TIMELINES TESTS
# ==============================================================================

def test_timeline_builder_and_forensics():
    db = TestingSessionLocal()
    ip = "10.0.0.80"

    # Seed events chronologically (oldest to newest)
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    # 3 failed logins (Brute force rule trigger)
    for i in range(3):
        log = SecurityLogModel(
            log_type="auth",
            timestamp=now - timedelta(minutes=10 - i),
            source_ip=ip,
            username="admin",
            status="Failed"
        )
        db.add(log)
    
    # Successful login
    succ_log = SecurityLogModel(
        log_type="auth",
        timestamp=now - timedelta(minutes=5),
        source_ip=ip,
        username="admin",
        status="Success"
    )
    db.add(succ_log)
    
    # A quarantine event
    q = QuarantineModel(
        source_ip=ip,
        status="Quarantined",
        reason="Test Anomaly",
        action_type="Automated",
        created_at=now - timedelta(minutes=2)
    )
    db.add(q)

    # A threat ranking model
    rank = ThreatRankingModel(
        source_ip=ip,
        threat_score=75.5,
        risk_tier="High",
        auth_confidence=0.9,
        net_confidence=0.8,
        last_updated=now - timedelta(minutes=1)
    )
    rank.set_rules(["Brute Force Attempt"])
    db.add(rank)
    db.commit()

    # 1. Build and verify timeline
    timeline = TimelineBuilder.build_timeline(db, ip)
    assert len(timeline) >= 6 # 4 logs + 1 quarantine + 1 threat rank
    # Verify chronological sort newest first
    assert timeline[0]["event_type"] == "threat_evaluation"

    # 2. Run Forensic Analysis Sequence detector
    forensic = ForensicAnalysis.analyze_host(db, ip)
    assert forensic["risk_score"] > 0.0
    # Brute force success cycle should have triggered!
    patterns = [p["pattern_name"] for p in forensic["patterns_detected"]]
    assert "Brute-Force & Entry Success Sequence" in patterns


# ==============================================================================
# INTEGRATION INTELLIGENCE INSIGHTS & ANOMALY CORRELATORS
# ==============================================================================

def test_intelligence_insights_and_correlations():
    db = TestingSessionLocal()
    ip1 = "192.168.1.10"
    ip2 = "192.168.1.20"

    # Seed threat ranking
    r1 = ThreatRankingModel(
        source_ip=ip1,
        threat_score=85.0,
        risk_tier="Critical",
        auth_confidence=0.9,
        net_confidence=0.9,
        last_updated=datetime.now(timezone.utc).replace(tzinfo=None)
    )
    r1.set_rules(["Brute Force Attempt", "Exfiltration Anomaly"])
    db.add(r1)

    r2 = ThreatRankingModel(
        source_ip=ip2,
        threat_score=40.0,
        risk_tier="Medium",
        auth_confidence=0.5,
        net_confidence=0.5,
        last_updated=datetime.now(timezone.utc).replace(tzinfo=None)
    )
    r2.set_rules(["Web Exploit Scanning"])
    db.add(r2)

    # Seed behavioral profile
    p1 = BehavioralProfileModel(
        source_ip=ip1,
        profile_type="auth",
        total_events=100,
        out_of_hours_ratio=0.85, # Extreme midnight ratio
        metrics_json=json.dumps({"failed_logins": 50})
    )
    db.add(p1)

    # Seed threat intelligence (escalation probability)
    i1 = ThreatIntelligenceModel(
        source_ip=ip1,
        escalation_probability=0.95,
        is_escalated=1,
        shap_values_json=json.dumps({"out_of_hours_ratio": 0.44}),
        behavior_summary="Unusual evening access timings.",
        threat_summary="Repeated brute force sweeps."
    )
    db.add(i1)
    db.commit()

    # 1. Verify global Insights
    insights = InsightGenerator.generate_global_insights(db)
    assert len(insights) >= 2
    ids = [ins["id"] for ins in insights]
    assert "top_target_ip" in ids
    assert "graveyard_shift_activity" in ids

    # 2. Verify Anomaly correlations campaigns
    campaigns = AnomalyCorrelator.correlate_anomalies(db)
    assert len(campaigns) >= 1
    assert campaigns[0]["source_ip"] == ip1
    # Auth and exfiltration rule combinations should trigger Compromise type campaign classification
    assert campaigns[0]["campaign_type"] == "Compromise & Exfiltration Cycle"

    # 3. Verify SummaryEngine executive markdown writeups
    report = SummaryEngine.generate_analyst_report(db, ip1)
    assert report["risk_tier"] == "Critical"
    assert "AI Cybersecurity Executive Summary" in report["report_markdown"]


# ==============================================================================
# REPORT LAB & DUAL-TIER DOC BUILDERS
# ==============================================================================

def test_reporting_exports_and_doc_builders():
    db = TestingSessionLocal()
    
    # Build a mock incident ticket catalog
    IncidentService.create_manual_incident(db, "192.168.1.10", "High", "Critical brute force.")
    IncidentService.create_manual_incident(db, "192.168.1.20", "Medium", "Failed network probe.")
    
    # 1. Calculate operational KPIs
    kpis = ExecutiveReports.calculate_soc_kpis(db)
    assert kpis["incidents"]["total"] == 2
    assert kpis["incidents"]["mitigation_ratio_percentage"] == 0.0 # none resolved yet

    # 2. Export timelines to CSV and JSON
    timeline = [
        {"timestamp": "2026-05-22T12:00:00", "category": "auth", "event_type": "log_auth", "title": "Auth Attempts", "description": "Failed", "severity": "High"}
    ]
    csv_str = AnalyticsExports.export_timeline_to_csv(timeline)
    assert "Category" in csv_str
    assert "auth" in csv_str

    json_str = AnalyticsExports.export_timeline_to_json(timeline)
    assert "log_auth" in json_str

    # 3. Verify Executive Report Dual-Tier creation
    reports_dir = "./test_reports"
    if os.path.exists(reports_dir):
        try:
            import shutil
            shutil.rmtree(reports_dir)
        except Exception:
            pass
    
    incidents_list = IncidentService.list_incidents(db)
    filepath = PDFGenerator.generate_executive_report(kpis, incidents_list, reports_dir)
    assert os.path.exists(filepath)
    # File generated could end in .pdf (if reportlab installed) or .html (fallback)
    assert filepath.endswith(".pdf") or filepath.endswith(".html") or filepath.endswith(".txt")
    
    # Clean up test directories
    if os.path.exists(reports_dir):
        try:
            import shutil
            shutil.rmtree(reports_dir)
        except Exception:
            pass


# ==============================================================================
# REST API INTEGRATION ROUTES
# ==============================================================================

def test_api_routes_integration():
    db = TestingSessionLocal()
    
    # Manual Quarantine a host to seed logs
    log_data = {
        "source_ip": "10.0.0.22",
        "severity": "Critical",
        "description": "Host exhibiting reconnaissance and port scanning triggers."
    }

    # 1. POST /investigation/incidents
    res = client.post("/investigation/incidents", json=log_data)
    assert res.status_code == 201
    inc = res.json()
    assert inc["source_ip"] == "10.0.0.22"
    assert inc["status"] == "Open"
    
    # 2. GET /investigation/incidents
    res = client.get("/investigation/incidents")
    assert res.status_code == 200
    assert len(res.json()) >= 1

    # 3. PUT /investigation/incidents/{id}/status
    status_data = {"status": "Investigating"}
    res = client.put(f"/investigation/incidents/{inc['id']}/status", json=status_data)
    assert res.status_code == 200
    assert res.json()["status"] == "Investigating"

    # 4. POST /investigation/incidents/{id}/notes
    note_data = {"author": "admin_test", "note": "Forensic log sweeps active."}
    res = client.post(f"/investigation/incidents/{inc['id']}/notes", json=note_data)
    assert res.status_code == 200
    assert len(res.json()["analyst_notes"]) == 1

    # 5. GET /investigation/timeline/{ip}
    res = client.get("/investigation/timeline/10.0.0.22")
    assert res.status_code == 200
    # Dynamic list output
    assert isinstance(res.json(), list)

    # 6. GET /intelligence/insights
    res = client.get("/intelligence/insights")
    assert res.status_code == 200
    assert len(res.json()) >= 1

    # 7. GET /intelligence/correlations
    res = client.get("/intelligence/correlations")
    assert res.status_code == 200
    assert isinstance(res.json(), list)

    # 8. POST /reports/generate/executive
    res = client.post("/reports/generate/executive")
    assert res.status_code == 200
    assert res.json()["status"] == "success"
