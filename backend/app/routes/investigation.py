from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field

from app.storage.database import get_db_context
from app.investigation.incident_service import IncidentService
from app.investigation.timeline_builder import TimelineBuilder
from app.investigation.forensic_analysis import ForensicAnalysis
from app.utils.logging_config import logger

router = APIRouter(prefix="/investigation", tags=["SOC Incident Investigation & Timelines"])

# ==============================================================================
# Pydantic Schemas for Request / Response Validation
# ==============================================================================

class ManualIncidentRequest(BaseModel):
    source_ip: str = Field(..., description="Target host IP address showing anomalies")
    severity: str = Field("Medium", description="Severity level: Low, Medium, High, Critical")
    description: str = Field(..., description="Analyst investigation ticket summary")

class UpdateStatusRequest(BaseModel):
    status: str = Field(..., description="Incident lifecycle state: Open, Investigating, Resolved")

class AddNoteRequest(BaseModel):
    author: str = Field(..., description="Name of the SOC analyst writing the comment")
    note: str = Field(..., description="Chronological analyst observation or investigation finding")


# ==============================================================================
# Route Endpoints
# ==============================================================================

@router.post("/incidents", response_model=Dict[str, Any], status_code=status.HTTP_201_CREATED)
def create_manual_incident_ticket(
    req: ManualIncidentRequest,
    db: Session = Depends(get_db_context)
):
    """Creates a new incident ticket manually, tracking it in the SIEM audit log."""
    try:
        incident = IncidentService.create_manual_incident(
            db=db,
            source_ip=req.source_ip,
            severity=req.severity,
            description=req.description
        )
        return incident.to_dict()
    except Exception as e:
        logger.error(f"Error creating incident ticket: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to create incident ticket")


@router.get("/incidents", response_model=List[Dict[str, Any]])
def list_incident_tickets(
    status: Optional[str] = Query(None, description="Filter: Open, Investigating, Resolved"),
    severity: Optional[str] = Query(None, description="Filter: Low, Medium, High, Critical"),
    source_ip: Optional[str] = Query(None, description="Filter: Specific host IP address"),
    db: Session = Depends(get_db_context)
):
    """Queries and returns the incidents ticket catalog with optional status/severity filters."""
    try:
        return IncidentService.list_incidents(
            db=db,
            status=status,
            severity=severity,
            source_ip=source_ip
        )
    except Exception as e:
        logger.error(f"Error listing incident tickets: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to query incident tickets")


@router.get("/incidents/{incident_id}", response_model=Dict[str, Any])
def get_incident_ticket_details(
    incident_id: int,
    db: Session = Depends(get_db_context)
):
    """Retrieves full incident details, injecting the aggregated timeline and historical forensic analysis."""
    try:
        payload = IncidentService.get_incident_details(db, incident_id)
        if not payload:
            raise HTTPException(status_code=404, detail=f"Incident ticket #{incident_id} not found")
        return payload
    except HTTPException as he:
        raise he
    except Exception as e:
        logger.error(f"Error fetching details for incident #{incident_id}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to fetch incident details")


@router.put("/incidents/{incident_id}/status", response_model=Dict[str, Any])
def update_incident_lifecycle_status(
    incident_id: int,
    req: UpdateStatusRequest,
    db: Session = Depends(get_db_context)
):
    """Updates the investigative lifecycle status of an active ticket."""
    try:
        incident = IncidentService.update_incident_status(
            db=db,
            incident_id=incident_id,
            status=req.status
        )
        if not incident:
            raise HTTPException(status_code=404, detail=f"Incident ticket #{incident_id} not found")
        return incident.to_dict()
    except HTTPException as he:
        raise he
    except Exception as e:
        logger.error(f"Error updating status for incident #{incident_id}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to update incident status")


@router.post("/incidents/{incident_id}/notes", response_model=Dict[str, Any])
def append_analyst_investigation_note(
    incident_id: int,
    req: AddNoteRequest,
    db: Session = Depends(get_db_context)
):
    """Appends an operational finding or forensic observation comments list to an incident ticket."""
    try:
        incident = IncidentService.add_analyst_note(
            db=db,
            incident_id=incident_id,
            author=req.author,
            note=req.note
        )
        if not incident:
            raise HTTPException(status_code=404, detail=f"Incident ticket #{incident_id} not found")
        return incident.to_dict()
    except HTTPException as he:
        raise he
    except Exception as e:
        logger.error(f"Error appending notes to incident #{incident_id}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to write incident comments")


@router.get("/timeline/{source_ip}", response_model=List[Dict[str, Any]])
def get_host_forensic_timeline(
    source_ip: str,
    db: Session = Depends(get_db_context)
):
    """Aggregates all logs, firewall quarantines, and audit trails into a chronological host history."""
    try:
        return TimelineBuilder.build_timeline(db, source_ip)
    except Exception as e:
        logger.error(f"Error assembling timeline for IP {source_ip}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to assemble chronological host history")


@router.get("/forensic/{source_ip}", response_model=Dict[str, Any])
def get_host_forensic_patterns(
    source_ip: str,
    db: Session = Depends(get_db_context)
):
    """Evaluates host trends to run multi-step sequence pattern detections and compute risk values."""
    try:
        return ForensicAnalysis.analyze_host(db, source_ip)
    except Exception as e:
        logger.error(f"Error analyzing patterns for IP {source_ip}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to scan forensic sequence patterns")
