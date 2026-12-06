# ==============================================================================
# AnalyticsStreamService: Real-Time Aggregate Broadcast Payload Streamer
# ==============================================================================

import asyncio
from sqlalchemy.orm import Session
from app.services.analytics_service import AnalyticsService
from app.utils.logging_config import logger

class AnalyticsStreamService:
    """
    Aggregates real-time system performance summaries, risk distribution timelines,
    and model analytics to populate WebSocket-based dashboard feeds.
    """

    @staticmethod
    async def get_summary_metrics_async(db: Session) -> dict:
        """
        Asynchronously computes dynamic telemetry statistics using worker threads
        to minimize event-loop latency.
        """
        try:
            return await asyncio.to_thread(AnalyticsService.get_summary_metrics, db)
        except Exception as e:
            logger.error(f"[Analytics] Dynamic metrics generation error: {str(e)}")
            return {}
