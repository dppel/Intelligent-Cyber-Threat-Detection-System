import logging
from typing import Dict, Any
from datetime import datetime

from app.orchestration.analytics_pipeline_manager import AnalyticsPipelineManager
from app.utils.logging_config import logger

class EventProcessingRouter:
    """
    Evaluates incoming event schemas and dynamically routes them 
    to target preprocessing, scoring, and alerting pipelines.
    """

    @staticmethod
    def route_security_event(event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Dynamically analyzes schemas to route logs into active pipelines.
        """
        event_type = event.get("log_type", "unknown")
        ip = event.get("source_ip", "0.0.0.0")

        # Telemetry metrics
        destination = "Monitoring Audit Sink"
        
        if event_type == "auth":
            destination = "Authentication Anomaly & Brute-Force Pipeline"
            # Submit to async pipeline thread pool
            AnalyticsPipelineManager.submit_event(event)
        elif event_type == "network":
            destination = "Outbound Flow NetFlow Analyzer Pipeline"
            # Submit to async pipeline thread pool
            AnalyticsPipelineManager.submit_event(event)
        else:
            logger.warning(f"[IngressRouter] Received event with unknown schema type: '{event_type}'")

        logger.debug(f"[IngressRouter] Routed log for IP {ip} to '{destination}'")

        return {
            "source_ip": ip,
            "log_type": event_type,
            "pipeline_destination": destination,
            "routing_status": "Success",
            "timestamp": event.get("timestamp", datetime.now().isoformat())
        }
