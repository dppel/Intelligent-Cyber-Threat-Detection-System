from pydantic import BaseModel, Field
from typing import Dict, List, Any

class SystemStatusSchema(BaseModel):
    """Pydantic model representing live server status and loaded ML flags."""
    status: str = Field(..., json_schema_extra={"example": "healthy"})
    database_records: Dict[str, int] = Field(..., description="Counts of logs in database tables")
    active_criticals: int = Field(..., description="Count of active critical threat hosts")
    models_loaded: Dict[str, bool] = Field(..., description="Flags denoting whether ML Isolation Forests are active in memory")


class AnalyticsSummarySchema(BaseModel):
    """Pydantic model containing consolidated high-level dashboard analytical metrics."""
    total_suspicious_events: int = Field(..., description="Total count of security log violations or alerts")
    anomaly_statistics: Dict[str, Any] = Field(..., description="Details regarding total auth and network outliers")
    threat_distribution: Dict[str, int] = Field(..., description="Counts of hosts grouped by risk tier (Low, Medium, High, Critical)")
    analytics_summaries: List[Dict[str, Any]] = Field(..., description="Brief breakdown statistics by host IP")
