import logging
from typing import Dict, Any, List
from app.utils.logging_config import logger

class ShapVisualizer:
    """
    Computes normalized percentage-based impact matrices for top active features 
    to make machine learning attributions easily understandable.
    """

    @staticmethod
    def compute_percentage_impacts(shap_values: Dict[str, float]) -> List[Dict[str, Any]]:
        """
        Normalizes SHAP attributions into percentage values based on absolute contributions.
        Returns a sorted list of features with their relative impact percentage and direction.
        """
        if not shap_values:
            return []

        # Remove features with zero impact to reduce clutter
        active_shap = {k: v for k, v in shap_values.items() if abs(v) > 0.0001}
        
        if not active_shap:
            return []

        total_abs_impact = sum(abs(v) for v in active_shap.values())
        if total_abs_impact == 0.0:
            return []

        impacts = []
        for feature, val in active_shap.items():
            percentage = (abs(val) / total_abs_impact) * 100.0
            direction = "increase" if val > 0 else "decrease"
            impacts.append({
                "feature": feature,
                "friendly_name": feature.replace("_", " ").title(),
                "shap_value": round(val, 4),
                "impact_percentage": round(percentage, 2),
                "direction": direction
            })

        # Sort by impact percentage descending
        impacts.sort(key=lambda x: x["impact_percentage"], reverse=True)
        return impacts
