import logging
from typing import Dict, Any, List

from ai.anomaly_reasoning.summary_generator import ThreatSummaryGenerator
from app.utils.logging_config import logger

class AnomalyReasoningService:
    """
    Coordinates explaining and reasoning about complex security anomalies.
    """
    
    @classmethod
    def generate_threat_intelligence_summary(
        cls,
        source_ip: str,
        probability: float,
        shap_attributions: Dict[str, float],
        behavior_profile: Dict[str, Any],
        rule_violations: List[str]
    ) -> Dict[str, str]:
        """
        Invokes reasoning algorithms to generate natural language threat descriptions.
        """
        try:
            return ThreatSummaryGenerator.generate_summary(
                source_ip=source_ip,
                probability=probability,
                shap_attributions=shap_attributions,
                behavior_profile=behavior_profile,
                rule_violations=rule_violations
            )
        except Exception as e:
            logger.error(f"Failed to generate threat intelligence summaries: {str(e)}")
            return {
                "threat_summary": "Warning: High-risk anomaly detected. Deep reasoning analysis failed due to an internal system error.",
                "behavior_summary": "Unknown | Timing: Off-hours investigation advised | Volume: Elevated warning"
            }
