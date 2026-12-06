import logging
from typing import Dict, Any, List
from app.utils.logging_config import logger

class ReasoningVisualizer:
    """
    Translates raw mathematical feature impact vectors (SHAP attributions)
    into highly expressive, context-aware textual descriptions and color-coded
    severity badges suitable for cyberpunk SOC intelligence panels.
    """

    @staticmethod
    def generate_expressive_statements(shap_values: Dict[str, float]) -> List[Dict[str, Any]]:
        """
        Translates raw SHAP values into detailed security analytics statements
        enriched with severity, badges, and cyberpunk hex color schemes.
        """
        logger.info("[ReasoningVisualizer] Formatting math attributions into expressive text statements...")

        if not shap_values:
            return []

        statements = []

        for feature, val in shap_values.items():
            abs_val = abs(val)
            direction = "positive" if val >= 0 else "negative"

            # Determine severity and colors (Cyberpunk Neo-Theme)
            if abs_val >= 0.5:
                importance = "CRITICAL"
                color_hex = "#FF2A6D"  # Neon Crimson
            elif abs_val >= 0.25:
                importance = "HIGH"
                color_hex = "#FF6C00"  # Neon Orange
            elif abs_val >= 0.10:
                importance = "MEDIUM"
                color_hex = "#05D9E8"  # Neon Cyan
            else:
                importance = "LOW"
                color_hex = "#01012B"  # Deep Space Blue

            badge = "Generic"
            statement = ""

            # Feature-specific expressive translation engine
            if feature == "failed_login_ratio":
                badge = "Brute Force"
                if direction == "positive":
                    if abs_val >= 0.5:
                        statement = f"CRITICAL: Aggressive brute-force password spraying detected, with failed login ratio contributing {abs_val*100:.1f}% to anomaly threat elevation."
                    else:
                        statement = f"HIGH: Suspicious cluster of failed login attempts ({abs_val*100:.1f}% impact) indicating potential credential stuffing or host access profiling."
                else:
                    statement = f"Nominal authentication profile: Login failure rates are well within expected baseline limits."

            elif feature == "out_of_hours_ratio":
                badge = "Nocturnal Access"
                if direction == "positive":
                    if abs_val >= 0.5:
                        statement = f"CRITICAL: Extreme off-hours access timing ({abs_val*100:.1f}% impact) suggesting automated exfiltration or unauthorized system access during dark hours."
                    else:
                        statement = f"MEDIUM: Elevated out-of-hours activity ratio ({abs_val*100:.1f}% impact) deviating from the typical corporate daylight working profile."
                else:
                    statement = f"Standard business-hour alignment: Network activity remains strictly within established baseline working hours."

            elif feature == "unique_ports_contacted":
                badge = "Port Sweep"
                if direction == "positive":
                    if abs_val >= 0.5:
                        statement = f"CRITICAL: Intense multi-port scanning signature ({abs_val*100:.1f}% impact) signaling active horizontal host reconnaissance across subnet boundaries."
                    else:
                        statement = f"HIGH: Broad port-probing sequence ({abs_val*100:.1f}% impact) indicating target cataloging and network-mapping probes."
                else:
                    statement = f"Targeted single-endpoint traffic: No anomalous port scanning or broad reconnaissance signatures observed."

            elif feature == "total_bytes_sent":
                badge = "Exfiltration"
                if direction == "positive":
                    if abs_val >= 0.5:
                        statement = f"CRITICAL: High-volume, rapid outbound payload exfiltration detected ({abs_val*100:.1f}% impact) matching database dump or backup leak telemetry."
                    else:
                        statement = f"HIGH: Increased outbound data transfer volume ({abs_val*100:.1f}% impact) indicating anomalous network payloads relative to baseline."
                else:
                    statement = f"Nominal egress bandwidth: Data transmission volumes match expected local network egress benchmarks."

            elif feature == "rules_violated_count":
                badge = "Rule Compounding"
                if direction == "positive":
                    if abs_val >= 0.5:
                        statement = f"CRITICAL: Massive multi-rule escalation anomaly ({abs_val*100:.1f}% impact) triggering high-priority correlation signatures across multiple IDS zones."
                    else:
                        statement = f"HIGH: compounding policy violations ({abs_val*100:.1f}% impact) indicating non-compliant behavioral patterns or secondary threat escalations."
                else:
                    statement = f"Strict policy compliance: Internal safety thresholds and threat correlation rules remain unviolated."

            else:
                # Fallback for dynamic feature names
                badge = feature.replace("_", " ").title()
                action_word = "elevating" if direction == "positive" else "damping"
                statement = f"Telemetry parameter '{feature}' is actively {action_word} host security urgency, contributing {abs_val*100:.1f}% weight to overall threat calculations."

            statements.append({
                "feature": feature,
                "weight": val,
                "importance": importance,
                "color_hex": color_hex,
                "badge": badge,
                "statement": statement
            })

        # Sort statements by absolute importance weight descending
        statements.sort(key=lambda x: abs(x["weight"]), reverse=True)
        return statements

    @classmethod
    def visualize_reasoning(cls, shap_values: Dict[str, float]) -> List[Dict[str, Any]]:
        """
        Alias for generate_expressive_statements to support both integration patterns.
        """
        return cls.generate_expressive_statements(shap_values)
