import logging
from typing import Dict, Any, List
from sqlalchemy.orm import Session
from datetime import datetime

from app.storage.database import ThreatIntelligenceModel
from app.explainability.shap_visualizer import ShapVisualizer
from app.utils.logging_config import logger

class ExplanationHistory:
    """
    Tracks and retrieves logs of feature impact drivers across active hosts,
    letting analysts lookup how explanation distributions shift globally.
    """

    @staticmethod
    def get_global_drivers_log(db: Session, limit: int = 50) -> List[Dict[str, Any]]:
        """
        Scans all persisted threat intelligence records to compile a history log of major drivers.
        """
        logger.info("[HistoryXAI] Querying global feature explanation history log...")

        records = db.query(ThreatIntelligenceModel).order_by(
            ThreatIntelligenceModel.last_updated.desc()
        ).limit(limit).all()

        history_log = []
        for rec in records:
            shap_vals = rec.get_shap_values()
            impacts = ShapVisualizer.compute_percentage_impacts(shap_vals)
            
            top_driver = "None"
            top_impact = 0.0
            if impacts:
                top_driver = impacts[0]["friendly_name"]
                top_impact = impacts[0]["impact_percentage"]

            history_log.append({
                "source_ip": rec.source_ip,
                "escalation_probability": round(rec.escalation_probability, 4),
                "last_updated": rec.last_updated.isoformat() if rec.last_updated else datetime.now().isoformat(),
                "top_feature_driver": top_driver,
                "driver_impact_percentage": round(top_impact, 2),
                "all_features_count": len(shap_vals)
            })

        return history_log
