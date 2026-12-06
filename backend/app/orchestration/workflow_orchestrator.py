import logging
from typing import Dict, Any, List
from datetime import datetime
from app.utils.logging_config import logger

class WorkflowOrchestrator:
    """
    Connects pipeline events, tracks system alert dispatches, coordinates
    proactive ML retraining alerts, and maintains operational notifications.
    """
    _notifications: List[Dict[str, Any]] = []

    @classmethod
    def dispatch_retraining_alert(
        cls, model_name: str, current_metric_value: float, threshold_value: float, drift_detected: bool
    ) -> Dict[str, Any]:
        """
        Dispatches and logs a model retraining recommendation alert if performance drift is detected.
        """
        alert_type = "MODEL_RETRAINING_RECOMMENDED" if drift_detected else "MODEL_METRIC_AUDIT"
        message = (
            f"Retraining recommended for model '{model_name}' due to behavioral drift. "
            f"Current metric: {current_metric_value:.4f} (Threshold: {threshold_value:.4f})"
            if drift_detected
            else f"Model audit completed successfully. Current metric: {current_metric_value:.4f} is stable."
        )

        notification = {
            "id": len(cls._notifications) + 1,
            "alert_type": alert_type,
            "model_name": model_name,
            "metric_value": round(current_metric_value, 4),
            "threshold_value": round(threshold_value, 4),
            "drift_detected": drift_detected,
            "message": message,
            "timestamp": datetime.now().isoformat(),
            "action_required": drift_detected
        }

        cls._notifications.append(notification)
        logger.warning(f"[Orchestrator] {message}")
        return notification

    @classmethod
    def dispatch_incident_notification(
        cls, source_ip: str, risk_score: float, reason: str
    ) -> Dict[str, Any]:
        """
        Dispatches an incident notification for high-risk IPs to alert security analysts.
        """
        notification = {
            "id": len(cls._notifications) + 1,
            "alert_type": "SECURITY_INCIDENT_ESCALATION",
            "source_ip": source_ip,
            "risk_score": round(risk_score, 2),
            "message": f"High risk event for IP {source_ip}: {reason} (Score: {risk_score:.2f})",
            "timestamp": datetime.now().isoformat(),
            "action_required": True
        }

        cls._notifications.append(notification)
        logger.info(f"[Orchestrator] Incident escalation notification dispatched for IP {source_ip}")
        return notification

    @classmethod
    def get_all_notifications(cls, limit: int = 50) -> List[Dict[str, Any]]:
        """
        Fetches the complete active notification history log.
        """
        return cls._notifications[-limit:]

    @classmethod
    def clear_notifications(cls) -> None:
        """
        Clears the stored notification log list.
        """
        cls._notifications.clear()
        logger.info("[Orchestrator] Notifications audit trail cleared.")
