import logging
from typing import Dict, Any
from datetime import datetime

from app.orchestration.analytics_pipeline_manager import AnalyticsPipelineManager
from app.utils.logging_config import logger

class AnalyticsRouter:
    """
    Intelligent event router separating log events by operational priority
    (CRITICAL, HIGH, MEDIUM, LOW) and dispatching them into high-priority worker threads.
    """

    @classmethod
    def evaluate_priority(cls, event: Dict[str, Any]) -> str:
        """
        Determines the priority level of a security event based on metric values.
        """
        failed_login_ratio = event.get("failed_login_ratio", 0.0)
        rules_violated = event.get("rules_violated_count", 0)
        ports = event.get("unique_ports_contacted", 0)
        bytes_sent = event.get("total_bytes_sent", 0)
        out_of_hours = event.get("out_of_hours_ratio", 0.0)

        if failed_login_ratio >= 0.7 or rules_violated >= 4:
            return "CRITICAL"
        elif ports >= 50 or bytes_sent >= 5000000 or failed_login_ratio >= 0.4:
            return "HIGH"
        elif out_of_hours >= 0.6 or rules_violated >= 2:
            return "MEDIUM"
        else:
            return "LOW"

    @classmethod
    def route_event(cls, event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Evaluates and routes an event into priority channels.
        Submits the payload to the pipeline manager for thread worker processing.
        """
        priority = cls.evaluate_priority(event)
        source_ip = event.get("source_ip", "0.0.0.0")

        # Submit task asynchronously
        AnalyticsPipelineManager.submit_event(event)

        logger.info(
            f"[AnalyticsRouter] IP: {source_ip} | Event Priority: {priority} "
            f"-> Dispatched to worker_queue_{priority.lower()}"
        )

        return {
            "source_ip": source_ip,
            "event_priority": priority,
            "target_queue": f"worker_queue_{priority.lower()}",
            "routed_at": datetime.now().isoformat(),
            "routing_status": "Queued Successfully"
        }
