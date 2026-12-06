import logging
from typing import Dict, Any, List
from app.explainability.shap_visualizer import ShapVisualizer

class ExplanationFormatter:
    """
    Formats mathematical attribution scores into clean human-friendly visual strings
    for dashboard widgets and SOC alerts.
    """

    @staticmethod
    def format_attributions(shap_values: Dict[str, float]) -> Dict[str, Any]:
        """
        Translates raw SHAP values into visual dashboard-friendly attributions.
        """
        impacts = ShapVisualizer.compute_percentage_impacts(shap_values)
        
        formatted_impacts = []
        for imp in impacts:
            indicator = "🔺" if imp["direction"] == "increase" else "🔻"
            prefix = "Elevates threat risk" if imp["direction"] == "increase" else "Reduces threat risk"
            formatted_string = f"{indicator} {imp['friendly_name']}: {prefix} by {imp['impact_percentage']}%"
            
            formatted_impacts.append({
                "feature": imp["feature"],
                "friendly_name": imp["friendly_name"],
                "impact_percentage": imp["impact_percentage"],
                "direction": imp["direction"],
                "icon": indicator,
                "visual_string": formatted_string
            })

        summary_sentence = "No significant features contributed to this decision."
        if formatted_impacts:
            top_feature = formatted_impacts[0]
            summary_sentence = f"Primary driver is {top_feature['friendly_name']}, which contributed to {top_feature['impact_percentage']}% of the relative risk assessment."

        return {
            "formatted_attributions": formatted_impacts,
            "summary_sentence": summary_sentence
        }
