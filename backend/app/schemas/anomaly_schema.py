from pydantic import BaseModel, Field
from typing import List, Dict, Any, Optional

class ThreatRankingSchema(BaseModel):
    """Pydantic schema representing host threat score parameters."""
    source_ip: str = Field(..., json_schema_extra={"example": "192.168.1.100"})
    threat_score: float = Field(..., json_schema_extra={"example": 15.4})
    risk_tier: str = Field(..., json_schema_extra={"example": "Critical"})
    rule_violations: List[str] = Field(..., json_schema_extra={"example": ["Brute-Force Attack", "Port Scan"]})
    auth_confidence: float = Field(..., json_schema_extra={"example": 0.8875})
    net_confidence: float = Field(..., json_schema_extra={"example": 0.0})
    last_updated: Optional[str] = Field(None, json_schema_extra={"example": "2026-05-21T10:00:00"})


class ProfileDetailSchema(BaseModel):
    """Pydantic schema representing aggregated behavioral features for an IP."""
    source_ip: str
    profile_type: str
    total_events: int
    out_of_hours_ratio: float
    metrics: Dict[str, Any]


class HostDetailSchema(BaseModel):
    """Pydantic schema representing a comprehensive, detailed profile review of a host IP."""
    source_ip: str
    ranking: Optional[ThreatRankingSchema]
    profiles: Dict[str, Any]
    recent_logs: List[Dict[str, Any]]


class AnomalyEventSchema(BaseModel):
    """Pydantic schema representing specific flagged outliers and their scikit-learn anomaly scores."""
    source_ip: str = Field(..., json_schema_extra={"example": "192.168.1.80"})
    profile_type: str = Field(..., json_schema_extra={"example": "auth"})
    total_events: int = Field(..., json_schema_extra={"example": 12})
    out_of_hours_ratio: float = Field(..., json_schema_extra={"example": 0.8})
    is_anomaly: int = Field(..., json_schema_extra={"example": -1})
    anomaly_score: float = Field(..., json_schema_extra={"example": -0.15})
    anomaly_confidence: float = Field(..., json_schema_extra={"example": 0.72})
