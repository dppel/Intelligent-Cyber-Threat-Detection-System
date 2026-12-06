import os
import json
from datetime import datetime
from typing import List, Dict, Any, Optional
from sqlalchemy import create_engine, Column, Integer, String, Float, DateTime, Text
from sqlalchemy.orm import declarative_base, sessionmaker
from dotenv import load_dotenv

# Load environment configuration
load_dotenv()

BACKEND_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DATABASE_URL = os.getenv("DATABASE_URL")

# Resolve database URL and ensure parent directories exist
if not DATABASE_URL:
    DB_DIR = os.path.join(BACKEND_ROOT, "data")
    os.makedirs(DB_DIR, exist_ok=True)
    DB_PATH = os.path.join(DB_DIR, "threat_system.db")
    DATABASE_URL = f"sqlite:///{DB_PATH}"
else:
    # If SQLite path is specified, resolve relative paths against backend root
    if DATABASE_URL.startswith("sqlite:///"):
        raw_path = DATABASE_URL.replace("sqlite:///", "", 1)
        if raw_path != ":memory:":
            if not os.path.isabs(raw_path):
                raw_path = os.path.abspath(os.path.join(BACKEND_ROOT, raw_path))
                DATABASE_URL = f"sqlite:///{raw_path}"
            parent_dir = os.path.dirname(raw_path)
            if parent_dir:
                os.makedirs(parent_dir, exist_ok=True)


# SQLAlchemy engine & session factory
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class SecurityLogModel(Base):
    """Stores individual login or network flow security events."""
    __tablename__ = "security_logs"

    id = Column(Integer, primary_key=True, index=True)
    log_type = Column(String(50), nullable=False)  # 'auth' or 'network'
    timestamp = Column(DateTime, nullable=False, index=True)
    source_ip = Column(String(50), nullable=False, index=True)
    destination_ip = Column(String(50), nullable=True)
    username = Column(String(100), nullable=True)
    status = Column(String(50), nullable=True)  # 'Success' or 'Failed' for auth
    bytes_sent = Column(Integer, nullable=True)
    bytes_received = Column(Integer, nullable=True)
    dest_port = Column(Integer, nullable=True)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "log_type": self.log_type,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "username": self.username,
            "status": self.status,
            "bytes_sent": self.bytes_sent,
            "bytes_received": self.bytes_received,
            "dest_port": self.dest_port
        }


class BehavioralProfileModel(Base):
    """Caches aggregated behavioral profile features calculated for an IP."""
    __tablename__ = "behavioral_profiles"

    id = Column(Integer, primary_key=True, index=True)
    source_ip = Column(String(50), nullable=False, index=True)
    profile_type = Column(String(50), nullable=False)  # 'auth' or 'network'
    total_events = Column(Integer, nullable=False)
    out_of_hours_ratio = Column(Float, nullable=False)
    metrics_json = Column(Text, nullable=False)  # JSON serialized dictionary of engineered metrics

    def get_metrics(self) -> Dict[str, Any]:
        try:
            return json.loads(self.metrics_json)
        except Exception:
            return {}

    def set_metrics(self, metrics: Dict[str, Any]):
        self.metrics_json = json.dumps(metrics)

    def to_dict(self) -> Dict[str, Any]:
        res = {
            "source_ip": self.source_ip,
            "profile_type": self.profile_type,
            "total_events": self.total_events,
            "out_of_hours_ratio": self.out_of_hours_ratio,
        }
        res.update(self.get_metrics())
        return res


class ThreatRankingModel(Base):
    """Persists computed risk prioritization parameters and risk tiers."""
    __tablename__ = "threat_rankings"

    source_ip = Column(String(50), primary_key=True, index=True)
    threat_score = Column(Float, nullable=False, index=True)
    risk_tier = Column(String(50), nullable=False, index=True)
    rule_violations = Column(Text, nullable=False)  # JSON-serialized list of rule names
    auth_confidence = Column(Float, nullable=False)
    net_confidence = Column(Float, nullable=False)
    last_updated = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def get_rules(self) -> List[str]:
        try:
            return json.loads(self.rule_violations)
        except Exception:
            return []

    def set_rules(self, rules: List[str]):
        self.rule_violations = json.dumps(rules)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_ip": self.source_ip,
            "threat_score": round(self.threat_score, 2),
            "risk_tier": self.risk_tier,
            "rule_violations": self.get_rules(),
            "auth_confidence": round(self.auth_confidence, 4),
            "net_confidence": round(self.net_confidence, 4),
            "last_updated": self.last_updated.isoformat() if self.last_updated else None
        }


class QuarantineModel(Base):
    """Stores active and historical IP quarantine / dynamic firewall blocking status."""
    __tablename__ = "quarantine_rules"

    id = Column(Integer, primary_key=True, index=True)
    source_ip = Column(String(50), nullable=False, unique=True, index=True)
    status = Column(String(50), nullable=False, default="Quarantined", index=True)  # 'Quarantined' or 'Released'
    reason = Column(String(255), nullable=True)
    action_type = Column(String(50), nullable=False, default="Automated")  # 'Automated' or 'Manual'
    created_at = Column(DateTime, default=datetime.utcnow)
    released_at = Column(DateTime, nullable=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "source_ip": self.source_ip,
            "status": self.status,
            "reason": self.reason,
            "action_type": self.action_type,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "released_at": self.released_at.isoformat() if self.released_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None
        }


class ThreatIntelligenceModel(Base):
    """Stores persistent predictive threat modeling output, explainability attributions, and AI summaries."""
    __tablename__ = "threat_intelligence"

    source_ip = Column(String(50), primary_key=True, index=True)
    escalation_probability = Column(Float, nullable=False)
    is_escalated = Column(Integer, nullable=False, default=0)
    shap_values_json = Column(Text, nullable=False)  # JSON-serialized dictionary of feature attributions
    behavior_summary = Column(Text, nullable=False)
    threat_summary = Column(Text, nullable=False)
    last_updated = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def get_shap_values(self) -> Dict[str, float]:
        try:
            return json.loads(self.shap_values_json)
        except Exception:
            return {}

    def set_shap_values(self, attributions: Dict[str, float]):
        self.shap_values_json = json.dumps(attributions)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_ip": self.source_ip,
            "escalation_probability": round(self.escalation_probability, 4),
            "is_escalated": bool(self.is_escalated),
            "shap_values": self.get_shap_values(),
            "behavior_summary": self.behavior_summary,
            "threat_summary": self.threat_summary,
            "last_updated": self.last_updated.isoformat() if self.last_updated else None
        }


class AuditLogModel(Base):
    """Stores a detailed history of operational, administrative, and AI platform events."""
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    action = Column(String(100), nullable=False, index=True)  # e.g., 'anomaly_detection', 'prediction', 'mitigation'
    actor = Column(String(100), nullable=False, default="system")  # e.g., 'system', 'operator'
    ip_address = Column(String(50), nullable=True, index=True)
    details_json = Column(Text, nullable=False)  # JSON-serialized key-value arguments
    status = Column(String(50), nullable=False, default="success", index=True)  # 'success', 'warning', 'failure'

    def get_details(self) -> Dict[str, Any]:
        try:
            return json.loads(self.details_json)
        except Exception:
            return {}

    def set_details(self, details: Dict[str, Any]):
        self.details_json = json.dumps(details)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "action": self.action,
            "actor": self.actor,
            "ip_address": self.ip_address,
            "details": self.get_details(),
            "status": self.status
        }


class ModelMetadataModel(Base):
    """Tracks registered machine learning model versions, training timestamps, and validation metrics."""
    __tablename__ = "model_registry"

    model_name = Column(String(100), primary_key=True, index=True)
    version = Column(String(50), primary_key=True, index=True)
    trained_at = Column(DateTime, default=datetime.utcnow)
    features_json = Column(Text, nullable=False)  # JSON-serialized list of features
    metrics_json = Column(Text, nullable=False)  # JSON-serialized validation metrics (Accuracy, F1, etc.)
    active = Column(Integer, nullable=False, default=1, index=True)  # 1 = active, 0 = inactive

    def get_features(self) -> List[str]:
        try:
            return json.loads(self.features_json)
        except Exception:
            return []

    def set_features(self, features: List[str]):
        self.features_json = json.dumps(features)

    def get_metrics(self) -> Dict[str, Any]:
        try:
            return json.loads(self.metrics_json)
        except Exception:
            return {}

    def set_metrics(self, metrics: Dict[str, Any]):
        self.metrics_json = json.dumps(metrics)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "model_name": self.model_name,
            "version": self.version,
            "trained_at": self.trained_at.isoformat() if self.trained_at else None,
            "features": self.get_features(),
            "metrics": self.get_metrics(),
            "active": bool(self.active)
        }


class PredictionTrackModel(Base):
    """Tracks individual threat prediction events for auditing, accuracy drift, and latency logging."""
    __tablename__ = "prediction_tracker"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    source_ip = Column(String(50), nullable=False, index=True)
    model_version = Column(String(50), nullable=False, index=True)
    predicted_probability = Column(Float, nullable=False)
    features_json = Column(Text, nullable=False)  # JSON-serialized input features used at prediction time
    inference_time_ms = Column(Float, nullable=False)

    def get_features(self) -> Dict[str, float]:
        try:
            return json.loads(self.features_json)
        except Exception:
            return {}

    def set_features(self, features: Dict[str, float]):
        self.features_json = json.dumps(features)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "source_ip": self.source_ip,
            "model_version": self.model_version,
            "predicted_probability": round(self.predicted_probability, 4),
            "features": self.get_features(),
            "inference_time_ms": round(self.inference_time_ms, 2)
        }


class IncidentModel(Base):
    """Stores analyst incidents, timeline records, and resolution states."""
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    source_ip = Column(String(50), nullable=False, index=True)
    status = Column(String(50), nullable=False, default="Open", index=True)  # 'Open', 'Investigating', 'Resolved'
    severity = Column(String(50), nullable=False, default="Medium", index=True)  # 'Low', 'Medium', 'High', 'Critical'
    description = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    analyst_notes_json = Column(Text, nullable=True)  # JSON-serialized list of comments: author, note, timestamp

    def get_notes(self) -> List[Dict[str, Any]]:
        try:
            return json.loads(self.analyst_notes_json) if self.analyst_notes_json else []
        except Exception:
            return []

    def set_notes(self, notes: List[Dict[str, Any]]):
        self.analyst_notes_json = json.dumps(notes)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "source_ip": self.source_ip,
            "status": self.status,
            "severity": self.severity,
            "description": self.description,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "analyst_notes": self.get_notes()
        }


from contextlib import contextmanager


@contextmanager
def get_db_context():
    """Context manager for safe, scoped database sessions."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    """Initializes the database schema."""
    Base.metadata.create_all(bind=engine)
