import logging
import pandas as pd
import numpy as np

logger = logging.getLogger("ThreatDetector")

class HybridThreatScorer:
    """
    Blends heuristic rule violations and machine learning anomaly predictions
    to calculate a unified, prioritized Threat Score for each Source IP.
    """
    
    def __init__(self, rule_weights=None, ml_influence=8.0):
        # Default weights for traditional rule violations
        self.rule_weights = rule_weights or {
            "Brute-Force Attack": 10.0,
            "Port Scan": 8.0,
            "Data Exfiltration": 12.0,
            "Web Exploit Scanning": 10.0,
            "Suspicious Outbound Connection": 12.0
        }
        self.ml_influence = ml_influence # Maximum threat score contribution from ML anomalies

    def calculate_scores(self, df_auth_profiles, df_net_profiles, consolidated_alerts):
        """
        Combines rules violations, ML anomaly flags, and raw statistics to compute threat scores.
        
        Formula:
            Threat Score = Rule-Based Alert Weights
                           + ML Auth Anomaly Impact (anomaly_confidence * ml_influence)
                           + ML Network Anomaly Impact (anomaly_confidence * ml_influence)
                           + Failed Login Frequency Impact (failed_logins * 0.15)
                           + Flow Volume Footprint (min(total_flows * 0.05, 2.0))
        """
        # Collect all unique IPs seen in authentication or network logs
        all_ips = set()
        if not df_auth_profiles.empty:
            all_ips.update(df_auth_profiles["source_ip"].tolist())
        if not df_net_profiles.empty:
            all_ips.update(df_net_profiles["source_ip"].tolist())
            
        ip_scores = []
        
        for ip in all_ips:
            rule_contribution = 0.0
            ml_auth_contribution = 0.0
            ml_net_contribution = 0.0
            auth_freq_contribution = 0.0
            net_freq_contribution = 0.0
            
            # 1. Traditional Rules Contribution
            if not consolidated_alerts.empty:
                ip_alerts = consolidated_alerts[consolidated_alerts["source_ip"] == ip]
                for idx, alert in ip_alerts.iterrows():
                    weight = self.rule_weights.get(alert["alert_type"], 5.0)
                    rule_contribution += weight

            # 2. ML Anomaly Model Contributions
            # Authentication ML Anomaly
            if not df_auth_profiles.empty:
                auth_row = df_auth_profiles[df_auth_profiles["source_ip"] == ip]
                if not auth_row.empty:
                    row = auth_row.iloc[0]
                    # If model classified as anomaly (-1)
                    if "is_anomaly" in row and row["is_anomaly"] == -1:
                        confidence = row.get("anomaly_confidence", 0.5)
                        ml_auth_contribution = confidence * self.ml_influence
                    # Add failed login frequency weight
                    failed_logins = row.get("failed_logins", 0)
                    auth_freq_contribution = failed_logins * 0.15

            # Network ML Anomaly
            if not df_net_profiles.empty:
                net_row = df_net_profiles[df_net_profiles["source_ip"] == ip]
                if not net_row.empty:
                    row = net_row.iloc[0]
                    if "is_anomaly" in row and row["is_anomaly"] == -1:
                        confidence = row.get("anomaly_confidence", 0.5)
                        ml_net_contribution = confidence * self.ml_influence
                    # Add flow count connection footprint weight
                    total_flows = row.get("total_flows", 0)
                    net_freq_contribution = min(total_flows * 0.05, 2.0)

            # Combined Threat Score calculation
            total_score = (
                rule_contribution +
                ml_auth_contribution +
                ml_net_contribution +
                auth_freq_contribution +
                net_freq_contribution
            )
            
            ip_scores.append({
                "source_ip": ip,
                "rule_score": round(rule_contribution, 2),
                "ml_auth_score": round(ml_auth_contribution, 2),
                "ml_net_score": round(ml_net_contribution, 2),
                "auth_frequency_score": round(auth_freq_contribution, 2),
                "net_volume_score": round(net_freq_contribution, 2),
                "threat_score": round(total_score, 2)
            })
            
        score_df = pd.DataFrame(ip_scores)
        if score_df.empty:
            return pd.DataFrame(columns=["source_ip", "threat_score", "risk_tier"])
            
        # Determine Risk Tiers
        def classify_risk(score):
            if score >= 12.0:
                return "Critical"
            elif score >= 8.0:
                return "High"
            elif score >= 4.0:
                return "Medium"
            return "Low"
            
        score_df["risk_tier"] = score_df["threat_score"].apply(classify_risk)
        score_df = score_df.sort_values(by="threat_score", ascending=False).reset_index(drop=True)
        
        logger.info(f"Calculated dynamic hybrid threat scores for {len(score_df)} unique source IPs.")
        return score_df
