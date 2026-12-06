import logging
from typing import Dict, Any, List

logger = logging.getLogger("SummaryGenerator")

class ThreatSummaryGenerator:
    """
    Combines machine learning prediction probabilities, local SHAP attributions,
    behavioral profiles, and heuristic rules to generate high-fidelity,
    explainable natural language threat summaries for SOC analysts.
    """
    
    FEATURE_FRIENDLY_NAMES = {
        "failed_login_ratio": "Failed login ratio",
        "out_of_hours_ratio": "Out-of-hours activity ratio",
        "unique_users_targeted": "Unique users targeted",
        "total_logins": "Login frequency",
        "failed_logins": "Failed login frequency",
        "total_flows": "Network flow frequency",
        "total_bytes_sent": "Total upload size",
        "total_bytes_received": "Total download size",
        "bytes_sent_per_flow_avg": "Average upload payload density",
        "unique_ports_contacted": "Distinct ports contacted",
        "scanned_ports_ratio": "Port scanning ratio",
        "rules_violated_count": "Active rule violations",
        "isolation_forest_confidence": "ML structural anomaly score"
    }

    @classmethod
    def generate_summary(
        cls, 
        source_ip: str, 
        probability: float, 
        shap_attributions: Dict[str, float], 
        behavior_profile: Dict[str, Any],
        rule_violations: List[str]
    ) -> Dict[str, str]:
        """
        Synthesizes raw predictions and explanations into a natural language report.
        """
        # Determine overall threat severity
        if probability >= 0.8:
            risk_tier = "Critical"
        elif probability >= 0.5:
            risk_tier = "High"
        elif probability >= 0.2:
            risk_tier = "Medium"
        else:
            risk_tier = "Low"
            
        # Get behavioral profile details
        ooh_desc = behavior_profile.get("timing_profile", "Standard Business Hours")
        vol_desc = behavior_profile.get("volume_profile", "Low Volume")
        access_desc = behavior_profile.get("access_pattern", "Targeted Connection")
        
        # Sort SHAP attributions to find top drivers
        # Positive values drive risk higher, negative lower
        sorted_attributions = sorted(shap_attributions.items(), key=lambda item: item[1], reverse=True)
        top_drivers = [feat for feat, val in sorted_attributions if val > 0.01][:3]
        
        # Format SHAP drivers
        drivers_strings = []
        for feat in top_drivers:
            friendly_name = cls.FEATURE_FRIENDLY_NAMES.get(feat, feat)
            weight = shap_attributions[feat]
            drivers_strings.append(f"{friendly_name} (+{weight:.2f} impact)")
            
        drivers_clause = ", ".join(drivers_strings) if drivers_strings else "no single prominent feature"
        
        # Generate the threat summary
        probability_pct = probability * 100
        summary_lines = [
            f"{risk_tier} threat escalation probability ({probability_pct:.1f}%) detected for host IP {source_ip}.",
            f"This predictive risk assessment is primarily driven by: {drivers_clause}."
        ]
        
        # Incorporate behavioral profiling descriptors
        summary_lines.append(f"Behavioral profiling indicates: {ooh_desc} timing, {vol_desc} volume, and {access_desc} patterns.")
        
        # Add rule violations if applicable
        if rule_violations:
            violation_str = ", ".join(rule_violations)
            summary_lines.append(f"Heuristic rules triggered: [{violation_str}].")
            
        # Actionable security recommendations
        recommendations = []
        if risk_tier == "Critical":
            recommendations.append("Action Required: Immediate firewall quarantine and credential revocation.")
        elif risk_tier == "High":
            recommendations.append("Action Required: Quarantine host IP, terminate active sessions, and verify outbound data destination.")
        elif risk_tier == "Medium":
            recommendations.append("Action Required: Throttle host connection bandwidth and enable deeper inspection logging.")
        else:
            recommendations.append("Action Required: Monitor timing patterns; no immediate isolation needed.")
            
        summary_lines.append(" ".join(recommendations))
        
        threat_summary = " ".join(summary_lines)
        
        # Generate a concise one-line behavior summary for fast SOC views
        behavior_summary = f"{ooh_desc} | {vol_desc} | {access_desc}"
        
        return {
            "threat_summary": threat_summary,
            "behavior_summary": behavior_summary
        }
