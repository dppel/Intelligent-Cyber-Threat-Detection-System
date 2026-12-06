import logging
from typing import Dict, Any, List
from sqlalchemy.orm import Session
from datetime import datetime, timedelta
from app.storage.database import ThreatIntelligenceModel
from app.explainability.shap_visualizer import ShapVisualizer

class FeatureImpactService:
    """
    Exposes historical attribution trends, tracking which features are driving threat scores over time.
    """

    @staticmethod
    def get_historical_trends(db: Session, limit: int = 50) -> Dict[str, Any]:
        """
        Retrieves all historical threat intelligence logs, parses the SHAP values,
        and aggregates feature impacts chronologically to expose trend timelines.
        """
        records = db.query(ThreatIntelligenceModel).order_by(
            ThreatIntelligenceModel.last_updated.asc()
        ).limit(limit).all()

        timeline = []
        feature_trends = {}

        for rec in records:
            timestamp_str = rec.last_updated.isoformat() if rec.last_updated else datetime.now().isoformat()
            shap_values = rec.get_shap_values()
            impacts = ShapVisualizer.compute_percentage_impacts(shap_values)

            event_data = {
                "source_ip": rec.source_ip,
                "timestamp": timestamp_str,
                "escalation_probability": round(rec.escalation_probability, 4),
                "impacts": {imp["feature"]: imp["impact_percentage"] for imp in impacts}
            }
            timeline.append(event_data)

            # Aggregate feature averages
            for imp in impacts:
                feat = imp["feature"]
                if feat not in feature_trends:
                    feature_trends[feat] = []
                feature_trends[feat].append(imp["impact_percentage"])

        # Calculate average historical impact per feature
        average_impacts = []
        for feat, val_list in feature_trends.items():
            avg_val = sum(val_list) / len(val_list) if val_list else 0.0
            average_impacts.append({
                "feature": feat,
                "friendly_name": feat.replace("_", " ").title(),
                "average_impact_percentage": round(avg_val, 2)
            })

        average_impacts.sort(key=lambda x: x["average_impact_percentage"], reverse=True)

        return {
            "timeline": timeline,
            "average_historical_impacts": average_impacts,
            "total_records_analyzed": len(records)
        }
