import logging
from typing import Dict, Any, List
from sqlalchemy.orm import Session

from app.storage.database import ThreatIntelligenceModel, ThreatRankingModel
from app.explainability.shap_visualizer import ShapVisualizer
from app.utils.logging_config import logger

class ContextualShapService:
    """
    Decouples raw feature attributions and binds them directly to environmental contexts 
    (timing deviations, heuristic triggers) to yield high-fidelity explainable AI indicators.
    """

    @staticmethod
    def get_contextual_explanations(db: Session, source_ip: str) -> Dict[str, Any]:
        """
        Interprets mathematical SHAP outputs into clear, contextual reasoning statements.
        """
        logger.info(f"[ContextualXAI] Computing contextual explanations for IP: {source_ip}...")

        intel = db.query(ThreatIntelligenceModel).filter(
            ThreatIntelligenceModel.source_ip == source_ip
        ).first()

        ranking = db.query(ThreatRankingModel).filter(
            ThreatRankingModel.source_ip == source_ip
        ).first()

        if not intel:
            return {
                "source_ip": source_ip,
                "primary_driver": "Unknown",
                "explainers": []
            }

        shap_vals = intel.get_shap_values()
        impacts = ShapVisualizer.compute_percentage_impacts(shap_vals)
        rules = ranking.get_rules() if ranking else []

        explainers = []
        primary_driver = "None"
        if impacts:
            primary_driver = impacts[0]["friendly_name"]

        for imp in impacts:
            feat = imp["feature"]
            pct = imp["impact_percentage"]
            direction = imp["direction"]
            
            explanation_string = ""
            if feat == "failed_login_ratio" and direction == "increase":
                explanation_string = f"High ratio of failed logins ({pct:.1f}% impact) indicated credential abuse attempts."
            elif feat == "out_of_hours_ratio" and direction == "increase":
                explanation_string = f"Off-hours access timing ({pct:.1f}% impact) suggested unauthorized operations outside corporate hours."
            elif feat == "unique_ports_contacted" and direction == "increase":
                explanation_string = f"Outbound port sweeps ({pct:.1f}% impact) indicated a horizontal reconnaissance scan audit."
            elif feat == "total_bytes_sent" and direction == "increase":
                explanation_string = f"Massive outbound payloads ({pct:.1f}% impact) signaled volumetric data exfiltration."
            elif feat == "rules_violated_count" and direction == "increase":
                explanation_string = f"Simultaneous rules violations ({pct:.1f}% impact) triggered multiple security alert signatures."
            else:
                action_word = "elevated" if direction == "increase" else "suppressed"
                explanation_string = f"Telemetry parameter '{feat.replace('_', ' ')}' ({pct:.1f}% impact) {action_word} host security urgency."

            explainers.append({
                "feature": feat,
                "impact_percentage": pct,
                "direction": direction,
                "natural_explanation": explanation_string
            })

        return {
            "source_ip": source_ip,
            "primary_driver": primary_driver,
            "explainers": explainers,
            "heuristics_matched": rules
        }
