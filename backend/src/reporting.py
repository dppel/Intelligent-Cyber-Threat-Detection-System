import os
import logging
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt

logger = logging.getLogger("ThreatDetector")

class CyberAnalyticsReporter:
    """
    Automates compiling and saving structured reports, CSV tables,
    and plotting matplotlib charts visualizing cybersecurity anomalies.
    """
    
    def __init__(self, output_dir="reports", analytics_dir="data/analytics"):
        self.output_dir = output_dir
        self.analytics_dir = analytics_dir
        os.makedirs(self.output_dir, exist_ok=True)
        os.makedirs(self.analytics_dir, exist_ok=True)

    def save_csv_reports(self, df_auth_profiles, df_net_profiles, df_threat_ranks):
        """
        Saves structured profiles and threat ranks to the analytics data directory.
        """
        auth_path = os.path.join(self.analytics_dir, "auth_behavioral_profiles.csv")
        net_path = os.path.join(self.analytics_dir, "net_behavioral_profiles.csv")
        ranks_path = os.path.join(self.analytics_dir, "threat_priority_rankings.csv")
        
        df_auth_profiles.to_csv(auth_path, index=False)
        df_net_profiles.to_csv(net_path, index=False)
        df_threat_ranks.to_csv(ranks_path, index=False)
        
        logger.info(f"Saved structured analytics CSV files to '{self.analytics_dir}/'.")

    def generate_anomaly_visuals(self, df_auth_profiles, df_net_profiles):
        """
        Generates scatter plot charts highlighting Isolation Forest anomaly outliers
        and saves them as PNG images in the reports/ folder.
        """
        # --- CHART 1: AUTH BEHAVIOR ANOMALIES ---
        if not df_auth_profiles.empty and "is_anomaly" in df_auth_profiles.columns:
            plt.figure(figsize=(9, 5))
            
            # Split data
            normal = df_auth_profiles[df_auth_profiles["is_anomaly"] == 1]
            anomaly = df_auth_profiles[df_auth_profiles["is_anomaly"] == -1]
            
            plt.scatter(normal["total_logins"], normal["failed_login_ratio"], 
                        color="#2ecc71", alpha=0.7, edgecolors="none", s=45, label="Normal Behavior")
            plt.scatter(anomaly["total_logins"], anomaly["failed_login_ratio"], 
                        color="#e74c3c", alpha=0.9, edgecolors="black", s=90, marker="D", label="ML Flagged Anomaly")
            
            plt.title("Authentication Anomaly Detection (Isolation Forest)", fontsize=13, fontweight="bold", pad=12)
            plt.xlabel("Total Login Connections per IP")
            plt.ylabel("Failed Login Ratio (Failures / Total)")
            plt.grid(True, linestyle="--", alpha=0.4)
            plt.legend(loc="upper right")
            
            auth_plot_path = os.path.join(self.output_dir, "auth_anomaly_distribution.png")
            plt.savefig(auth_plot_path, dpi=180, bbox_inches="tight")
            plt.close()
            logger.info(f"Saved auth anomaly plot to '{auth_plot_path}'")

        # --- CHART 2: NETWORK FLOW ANOMALIES ---
        if not df_net_profiles.empty and "is_anomaly" in df_net_profiles.columns:
            plt.figure(figsize=(9, 5))
            
            normal = df_net_profiles[df_net_profiles["is_anomaly"] == 1]
            anomaly = df_net_profiles[df_net_profiles["is_anomaly"] == -1]
            
            # Convert bytes to MB for readable axis
            norm_sent_mb = normal["total_bytes_sent"] / (1024 * 1024)
            anom_sent_mb = anomaly["total_bytes_sent"] / (1024 * 1024)
            
            plt.scatter(normal["total_flows"], norm_sent_mb, 
                        color="#3498db", alpha=0.7, edgecolors="none", s=45, label="Normal Behavior")
            plt.scatter(anomaly["total_flows"], anom_sent_mb, 
                        color="#e74c3c", alpha=0.9, edgecolors="black", s=90, marker="X", label="ML Flagged Anomaly")
            
            plt.title("Network Traffic Anomaly Detection (Isolation Forest)", fontsize=13, fontweight="bold", pad=12)
            plt.xlabel("Total Traffic Flows per IP")
            plt.ylabel("Total Megabytes Sent (MB)")
            plt.yscale("log") # Using log scale due to exfiltration payload magnitude
            plt.grid(True, which="both", linestyle="--", alpha=0.4)
            plt.legend(loc="upper left")
            
            net_plot_path = os.path.join(self.output_dir, "network_anomaly_distribution.png")
            plt.savefig(net_plot_path, dpi=180, bbox_inches="tight")
            plt.close()
            logger.info(f"Saved network anomaly plot to '{net_plot_path}'")

    def compile_cyber_threat_report(self, df_logins, df_net, consolidated_alerts, df_threat_ranks, df_auth_profiles, df_net_profiles):
        """
        Compiles the final hybrid analytics report blending rule audits and ML analytics.
        """
        # Summary counts
        total_auth_ips = len(df_auth_profiles) if not df_auth_profiles.empty else 0
        auth_anom_ips = len(df_auth_profiles[df_auth_profiles["is_anomaly"] == -1]) if not df_auth_profiles.empty else 0
        
        total_net_ips = len(df_net_profiles) if not df_net_profiles.empty else 0
        net_anom_ips = len(df_net_profiles[df_net_profiles["is_anomaly"] == -1]) if not df_net_profiles.empty else 0
        
        total_rule_alerts = len(consolidated_alerts) if not consolidated_alerts.empty else 0

        report_lines = []
        report_lines.append("==================================================================")
        report_lines.append("       INTELLIGENT CYBER THREAT DETECTOR - HYBRID ML REPORT       ")
        report_lines.append(f"       Generated on: {pd.Timestamp.now().strftime('%Y-%m-%d %H:%M:%S')}   ")
        report_lines.append("==================================================================")
        report_lines.append("")
        
        report_lines.append("1. THREAT ENGINE AUDIT METRICS")
        report_lines.append("------------------------------------------------------------------")
        report_lines.append(f"[*] Rule-Based Signature Violations Triggered : {total_rule_alerts}")
        
        if total_rule_alerts > 0:
            alert_types = consolidated_alerts["alert_type"].value_counts()
            for name, count in alert_types.items():
                report_lines.append(f"    - Alert: {name:<26} | Triggered: {count} times")
        report_lines.append("")
        
        report_lines.append(f"[*] ML Authentication Behavior Outliers: {auth_anom_ips} / {total_auth_ips} Host IPs flagged")
        report_lines.append(f"[*] ML Network Behavior Outliers       : {net_anom_ips} / {total_net_ips} Host IPs flagged")
        report_lines.append("")
        
        # 2. Key Flagged Incidents
        report_lines.append("2. CORRELATED SECURITY INCIDENT EVENTS")
        report_lines.append("------------------------------------------------------------------")
        
        # Pull high priority anomalies
        crit_incidents = df_threat_ranks[df_threat_ranks["risk_tier"] == "Critical"]
        high_incidents = df_threat_ranks[df_threat_ranks["risk_tier"] == "High"]
        
        report_lines.append(f"[*] Critical Severity Host Detections : {len(crit_incidents)}")
        report_lines.append(f"[*] High Severity Host Detections     : {len(high_incidents)}")
        report_lines.append("")
        
        if not crit_incidents.empty or not high_incidents.empty:
            priority_ips = pd.concat([crit_incidents, high_incidents])
            for idx, row in priority_ips.iterrows():
                ip = row["source_ip"]
                risk = row["risk_tier"]
                score = row["threat_score"]
                
                details = []
                # Check rules
                if not consolidated_alerts.empty:
                    ip_al = consolidated_alerts[consolidated_alerts["source_ip"] == ip]
                    if not ip_al.empty:
                        details.append(f"Rule Violations: {list(ip_al['alert_type'].unique())}")
                
                # Check ML Auth
                if not df_auth_profiles.empty:
                    ip_au = df_auth_profiles[df_auth_profiles["source_ip"] == ip]
                    if not ip_au.empty and ip_au["is_anomaly"].iloc[0] == -1:
                        details.append(f"ML Auth Anomaly (Confidence: {ip_au['anomaly_confidence'].iloc[0]*100:.1f}%)")
                
                # Check ML Net
                if not df_net_profiles.empty:
                    ip_ne = df_net_profiles[df_net_profiles["source_ip"] == ip]
                    if not ip_ne.empty and ip_ne["is_anomaly"].iloc[0] == -1:
                        details.append(f"ML Net Anomaly (Confidence: {ip_ne['anomaly_confidence'].iloc[0]*100:.1f}%)")
                        
                detail_str = " | ".join(details)
                report_lines.append(f"  [!] HOST IP: {ip:<16} | Threat Level: {risk:<8} (Score: {score})")
                report_lines.append(f"      Signatures: {detail_str}")
                report_lines.append("")
        else:
            report_lines.append("[+] All security baselines remain clean.")
            report_lines.append("")

        # 3. Priority Host IP Rankings
        report_lines.append("3. COMPREHENSIVE RISK SCORE RANKINGS")
        report_lines.append("------------------------------------------------------------------")
        if not df_threat_ranks.empty:
            report_lines.append(f"  {'Rank':<5} | {'Source Host IP':<18} | {'Rules':<6} | {'ML Auth':<8} | {'ML Net':<7} | {'Total Score':<12} | {'Risk Tier':<10}")
            report_lines.append("  " + "-" * 88)
            for i, row in df_threat_ranks.head(12).iterrows():
                report_lines.append(
                    f"  {i+1:<5} | {row['source_ip']:<18} | {row['rule_score']:<6} | {row['ml_auth_score']:<8} | "
                    f"{row['ml_net_score']:<7} | {row['threat_score']:<12} | {row['risk_tier']:<10}"
                )
        else:
            report_lines.append("[+] No registered source host IPs found.")
        report_lines.append("")
        
        report_lines.append("==================================================================")
        report_lines.append("                 END OF HYBRID ANOMALY DETECTOR REPORT            ")
        report_lines.append("==================================================================")
        
        return "\n".join(report_lines)
