from pydantic import BaseModel
from typing import Dict, Any, List, Optional

class ThreatPredictionResponse(BaseModel):
    """Structured response for threat escalation probability analysis."""
    source_ip: str
    escalation_probability: float
    is_escalated: bool
    shap_values: Dict[str, float]
    behavior_summary: str
    threat_summary: str
    last_updated: Optional[str]

class BehavioralAnalyticsResponse(BaseModel):
    """Structured response for deep host behavioral profiling."""
    source_ip: str
    timing_profile: str
    volume_profile: str
    access_pattern: str
    profile_summary: str
    anomaly_indicators: List[str]
    metrics_analyzed: Dict[str, Any]

class IntelligenceSummaryResponse(BaseModel):
    """Structured response for natural language threat intelligence summaries."""
    source_ip: str
    escalation_probability: float
    risk_tier: str
    threat_summary: str
    behavior_summary: str

class TopDriver(BaseModel):
    feature_name: str
    friendly_name: str
    attribution_weight: float

class ExplainableAIResponse(BaseModel):
    """Structured response for Explainable AI (XAI) feature contributions."""
    source_ip: str
    escalation_probability: float
    shap_values: Dict[str, float]
    top_drivers: List[TopDriver]
