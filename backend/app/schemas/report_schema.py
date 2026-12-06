from pydantic import BaseModel, Field
from typing import List

class ReportMetadataSchema(BaseModel):
    """Pydantic model representing metadata for a generated cybersecurity report."""
    filename: str = Field(..., json_schema_extra={"example": "hybrid_threat_report_20260521_111041.txt"})
    timestamp: str = Field(..., json_schema_extra={"example": "2026-05-21 11:10:41"})
    size_bytes: int = Field(..., json_schema_extra={"example": 4096})
    format: str = Field(..., json_schema_extra={"example": "text/plain"})


class ReportListSchema(BaseModel):
    """Pydantic model representing list catalog responses of generated reports."""
    reports: List[ReportMetadataSchema]
