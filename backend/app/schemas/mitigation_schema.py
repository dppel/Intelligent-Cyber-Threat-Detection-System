from pydantic import BaseModel, Field, ConfigDict
from typing import Optional

class QuarantineRequest(BaseModel):
    """Payload to request quarantining an IP address."""
    source_ip: str = Field(..., json_schema_extra={"example": "192.168.1.170"})
    reason: Optional[str] = Field(None, json_schema_extra={"example": "Manual SOC operator block."})

class ReleaseRequest(BaseModel):
    """Payload to release an IP address from quarantine."""
    source_ip: str = Field(..., json_schema_extra={"example": "192.168.1.170"})

class QuarantineResponse(BaseModel):
    """Status details of a quarantined IP address."""
    id: int
    source_ip: str
    status: str
    reason: Optional[str]
    action_type: str
    created_at: Optional[str]
    released_at: Optional[str]
    updated_at: Optional[str]

    model_config = ConfigDict(from_attributes=True)
