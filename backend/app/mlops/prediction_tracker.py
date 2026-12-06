from typing import Dict, Any, Optional
from sqlalchemy.orm import Session
from app.storage.repository import MLOpsRepository

class PredictionTracker:
    """Monitors real-time ML inference latencies, features, and model drift statistics."""

    @staticmethod
    def track_inference(
        db: Session,
        source_ip: str,
        model_version: str,
        predicted_probability: float,
        features: Dict[str, float],
        inference_time_ms: float
    ):
        """Records an individual prediction trace to SQLite and logs operational latencies."""
        # 1. Persist to database for historical audit & analysis
        try:
            MLOpsRepository.save_prediction_track(
                db=db,
                source_ip=source_ip,
                model_version=model_version,
                predicted_probability=predicted_probability,
                features=features,
                inference_time_ms=inference_time_ms
            )
        except Exception as e:
            import logging
            logging.error(f"Failed to save prediction track in db: {e}")

        # 2. Update rolling latency metrics in SystemMetricsCollector
        try:
            from app.monitoring.metrics import SystemMetricsCollector
            collector = SystemMetricsCollector.get_instance()
            collector.record_inference_latency(inference_time_ms)
        except Exception as e:
            pass

    @staticmethod
    def get_prediction_statistics(db: Session, model_version: Optional[str] = None) -> Dict[str, Any]:
        """Calculates drift & performance telemetry."""
        return MLOpsRepository.fetch_prediction_statistics(db=db, model_version=model_version)
