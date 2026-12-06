from typing import Dict, Any, Optional, List
from sqlalchemy.orm import Session
from app.storage.repository import AuditRepository
from app.audit.audit_logger import audit_file_logger

class AuditService:
    """Orchestrates writing audit logs to both SQLite database and logs/audit.json."""

    @staticmethod
    def log_event(
        db: Session,
        action: str,
        actor: str = "system",
        ip_address: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        status: str = "success"
    ):
        """Records an audit event in both SQLite and JSON file log."""
        if details is None:
            details = {}
            
        # 1. Save to SQLite database
        try:
            AuditRepository.save_audit_log(
                db=db,
                action=action,
                actor=actor,
                ip_address=ip_address,
                details=details,
                status=status
            )
        except Exception as e:
            # Continue logging to file even if database write fails
            import logging
            logging.error(f"Failed to save audit log to DB: {e}")

        # 2. Save to logs/audit.json file
        try:
            audit_file_logger.log(
                action=action,
                actor=actor,
                ip_address=ip_address,
                status=status,
                details=details
            )
        except Exception as e:
            import logging
            logging.error(f"Failed to log audit event to file: {e}")

    @staticmethod
    def log_system_startup(db: Session, details: Dict[str, Any]):
        """Specialized helper for system startup events."""
        AuditService.log_event(
            db=db,
            action="system_startup",
            actor="system",
            details=details,
            status="success"
        )

    @staticmethod
    def log_anomaly_discovered(db: Session, ip_address: str, details: Dict[str, Any]):
        """Specialized helper for real-time anomaly discovery events."""
        AuditService.log_event(
            db=db,
            action="anomaly_discovery",
            actor="anomaly_detector",
            ip_address=ip_address,
            details=details,
            status="warning"
        )

    @staticmethod
    def log_prediction_triggered(db: Session, ip_address: str, details: Dict[str, Any]):
        """Specialized helper for predictive threat engine triggers."""
        AuditService.log_event(
            db=db,
            action="prediction_trigger",
            actor="predictive_engine",
            ip_address=ip_address,
            details=details,
            status="success"
        )

    @staticmethod
    def log_quarantine_action(db: Session, ip_address: str, actor: str, status: str, reason: str):
        """Specialized helper for IP block or release rules actions."""
        AuditService.log_event(
            db=db,
            action="quarantine_action",
            actor=actor,
            ip_address=ip_address,
            details={"status": status, "reason": reason},
            status="success" if status == "Released" else "warning"
        )

    @staticmethod
    def fetch_audit_logs(
        db: Session,
        limit: int = 100,
        action: Optional[str] = None,
        actor: Optional[str] = None,
        ip_address: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Retrieves and formats audit trail records."""
        return AuditRepository.fetch_audit_logs(
            db=db,
            limit=limit,
            action=action,
            actor=actor,
            ip_address=ip_address
        )
