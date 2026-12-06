import logging
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session

from app.storage.repository import IncidentRepository, ThreatRepository
from app.storage.database import IncidentModel
from app.investigation.timeline_builder import TimelineBuilder
from app.investigation.forensic_analysis import ForensicAnalysis
from app.audit.audit_service import AuditService
from app.utils.logging_config import logger

class IncidentService:
    """Orchestrates security incident tickets, timeline exploration, and automated incident generation."""

    @staticmethod
    def create_manual_incident(db: Session, source_ip: str, severity: str, description: str, operator: str = "operator") -> IncidentModel:
        """Creates a security incident ticket manually and logs the action to the SIEM audit trail."""
        incident = IncidentRepository.create_incident(db, source_ip, severity, description)
        
        # Log to audit trail
        AuditService.log_event(
            db=db,
            action="incident_created",
            actor=operator,
            ip_address=source_ip,
            details={"incident_id": incident.id, "reason": description[:50]},
            status="success"
        )
        return incident

    @staticmethod
    def get_incident_details(db: Session, incident_id: int) -> Optional[Dict[str, Any]]:
        """Retrieves comprehensive incident ticket details, including host history and forensic logs."""
        incident = IncidentRepository.get_incident(db, incident_id)
        if not incident:
            return None

        # Build timeline and forensic report for the associated host IP
        timeline = TimelineBuilder.build_timeline(db, incident.source_ip)
        forensic = ForensicAnalysis.analyze_host(db, incident.source_ip)

        payload = incident.to_dict()
        payload["timeline"] = timeline
        payload["forensic_analysis"] = forensic
        return payload

    @staticmethod
    def update_incident_status(db: Session, incident_id: int, status: str, operator: str = "operator") -> Optional[IncidentModel]:
        """Updates the status of an incident and tracks the change in the SIEM logs."""
        incident = IncidentRepository.update_incident_status(db, incident_id, status)
        if incident:
            # Audit log
            AuditService.log_event(
                db=db,
                action="incident_status_updated",
                actor=operator,
                ip_address=incident.source_ip,
                details={"incident_id": incident.id, "status": status},
                status="success"
            )
        return incident

    @staticmethod
    def add_analyst_note(db: Session, incident_id: int, author: str, note: str) -> Optional[IncidentModel]:
        """Appends a comment / investigative finding to an active ticket."""
        incident = IncidentRepository.add_analyst_note(db, incident_id, author, note)
        if incident:
            # Audit log
            AuditService.log_event(
                db=db,
                action="incident_note_added",
                actor=author,
                ip_address=incident.source_ip,
                details={"incident_id": incident.id, "note": note[:50]},
                status="success"
            )
        return incident

    @staticmethod
    def list_incidents(
        db: Session,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        source_ip: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Lists incidents matching filters."""
        incidents = IncidentRepository.list_incidents(db, status, severity, source_ip)
        return [i.to_dict() for i in incidents]

    @staticmethod
    def auto_create_incident_on_threat(db: Session, source_ip: str, probability: float, rules_violated: List[str]) -> Optional[IncidentModel]:
        """
        Automated Incident Generation: Creates a ticket if a host breaches the critical risk threshold
        and has no active open/investigating incidents.
        """
        try:
            # Check for existing open incidents on this host IP to avoid ticketing spam
            open_incidents = IncidentRepository.list_incidents(db, status="Open", source_ip=source_ip)
            investigating_incidents = IncidentRepository.list_incidents(db, status="Investigating", source_ip=source_ip)
            
            if open_incidents or investigating_incidents:
                # Active ticket exists, append rules violation details in the notes of the first one
                active_ticket = open_incidents[0] if open_incidents else investigating_incidents[0]
                IncidentRepository.add_analyst_note(
                    db=db,
                    incident_id=active_ticket.id,
                    author="system_mlops",
                    note=f"Drift trigger update: Escalation risk is now {probability:.1f}%. Rules violated: {rules_violated}."
                )
                return active_ticket

            # Create new high/critical incident ticket
            severity = "Critical" if probability >= 0.85 else "High"
            desc = (
                f"Automated threat alert generated for host IP '{source_ip}'. "
                f"Escalation probability model scored {probability * 100:.1f}% risk tier. "
                f"Active rule breaches: {rules_violated}."
            )
            
            incident = IncidentRepository.create_incident(db, source_ip, severity, desc)
            
            # Append initial forensic comments
            IncidentRepository.add_analyst_note(
                db=db,
                incident_id=incident.id,
                author="system_mlops",
                note="Baseline forensic incident created by intelligence correlation engines."
            )

            # Audit trace
            AuditService.log_event(
                db=db,
                action="auto_incident_triggered",
                actor="system",
                ip_address=source_ip,
                details={"incident_id": incident.id, "probability": probability},
                status="warning"
            )
            return incident

        except Exception as e:
            logger.error(f"Failed to auto-generate incident for IP {source_ip}: {str(e)}")
            return None
