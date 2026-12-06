import logging
from typing import Dict, Any

from ai.behavioral_analysis.behavioral_engine import BehavioralAnalyticsEngine
from app.utils.logging_config import logger

class BehavioralService:
    """
    Service wrapper for deep host behavioral profiling and anomaly indicators.
    """
    
    @classmethod
    def analyze_host_behavior(cls, host_metrics: Dict[str, Any]) -> Dict[str, Any]:
        """
        Runs the analytical rules to categorize host behaviors.
        """
        try:
            return BehavioralAnalyticsEngine.analyze_profile(host_metrics)
        except Exception as e:
            logger.error(f"Failed to perform behavioral analysis: {str(e)}")
            return {
                "timing_profile": "UnknownTiming",
                "volume_profile": "UnknownVolume",
                "access_pattern": "UnknownAccess",
                "profile_summary": "Failed to analyze behavioral attributes.",
                "anomaly_indicators": ["Internal analysis failure"],
                "metrics_analyzed": {
                    "total_events": 0,
                    "megabytes_exfiltrated": 0.0,
                    "is_out_of_hours_risk": False,
                    "has_brute_force_risk": False,
                    "has_scanning_risk": False
                }
            }
