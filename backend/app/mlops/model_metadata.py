from pydantic import BaseModel, Field, ConfigDict
from typing import List, Dict, Any, Optional

class ModelRegistrationRequest(BaseModel):
    model_name: str = Field(..., json_schema_extra={"example": "threat_classifier"})
    version: str = Field(..., json_schema_extra={"example": "v1.0.0"})
    features: List[str] = Field(..., json_schema_extra={"example": ["total_events", "out_of_hours_ratio", "failed_logins"]})
    metrics: Dict[str, Any] = Field(..., json_schema_extra={"example": {"accuracy": 0.985, "f1_score": 0.978}})
    active: bool = Field(default=True)

class ModelRegistryResponse(BaseModel):
    model_name: str
    version: str
    trained_at: str
    features: List[str]
    metrics: Dict[str, Any]
    active: bool

    model_config = ConfigDict(from_attributes=True)

class PredictionHistoryResponse(BaseModel):
    id: int
    timestamp: str
    source_ip: str
    model_version: str
    predicted_probability: float
    features: Dict[str, float]
    inference_time_ms: float

    model_config = ConfigDict(from_attributes=True)
