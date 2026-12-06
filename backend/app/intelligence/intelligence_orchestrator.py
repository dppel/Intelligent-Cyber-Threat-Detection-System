import logging
from typing import Dict, Any, List
from sqlalchemy.orm import Session
from datetime import datetime

from app.intelligence.contextual_reasoning import ContextualReasoningEngine
from app.intelligence.temporal_analysis import TemporalBehaviorAnalytics
from app.intelligence.operational_recommendations import OperationalRecommendations
from app.utils.logging_config import logger

class IntelligenceOrchestrator:
    """
    Serves as the unified cognitive operations coordinator.
    Aggregates contextual reasoning narratives, timing velocity trends,
    and action recommendations into single cohesive responses.
    """

    @staticmethod
    def get_host_intelligence_v2(db: Session, source_ip: str) -> Dict[str, Any]:
        """
        Coordinates full next-generation behavioral analysis for a specific IP.
        """
        logger.info(f"[Orchestrator] Orchestrating cognitive intelligence V2 suite for IP: {source_ip}...")

        context = ContextualReasoningEngine.analyze_context(db, source_ip)
        temporal = TemporalBehaviorAnalytics.analyze_temporal_patterns(db, source_ip)
        recommendations = OperationalRecommendations.generate_recommendations(db, source_ip)

        return {
            "source_ip": source_ip,
            "contextual_reasoning": context,
            "temporal_behavior": temporal,
            "operational_recommendations": recommendations,
            "last_orchestration_timestamp": datetime.now().isoformat()
        }
