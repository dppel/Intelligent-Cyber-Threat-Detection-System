import logging
import pandas as pd
import numpy as np

logger = logging.getLogger("ThreatDetector")

class CybersecurityAnalytics:
    """
    Consolidates alerts, calculates IP-based threat scores, and compiles
    comprehensive descriptive cybersecurity reports.
    """

    def __init__(self, alert_weights=None):
        # Default severity weights for threat scoring
        self.alert_weights = alert_weights or {
            "Brute-Force Attack": 7.0,
            "Port Scan": 5.0,
            "Data Exfiltration": 10.0
        }

    def consolidate_alerts(self, brute_alerts, scan_alerts, exfil_alerts):
        """
        Combines different alert sources into a single unified alerts DataFrame.
        """
        all_dfs = []
        for df in [brute_alerts, scan_alerts, exfil_alerts]:
            if df is not None and not df.empty:
                all_dfs.append(df)
                
        if not all_dfs:
            return pd.DataFrame(columns=["alert_type", "source_ip", "start_time", "end_time", "event_count", "details", "severity"])
            
        consolidated = pd.concat(all_dfs, ignore_index=True)
        logger.info(f"Consolidated a total of {len(consolidated)} security alerts.")
        return consolidated

    def calculate_ip_threat_scores(self, consolidated_alerts, df_logins, df_net):
        """
        Computes a dynamic threat priority score for each unique Source IP.
        Formula:
            Threat Score = Sum(Alert Weights) + (0.1 * total_failed_logins) + (0.05 * total_flows)
        
        Returns:
            DataFrame containing ranked IPs with their respective threat scores and risk tiers.
        """
        threat_scores = {}

        # 1. Base Score from Triggered Alerts
        if not consolidated_alerts.empty:
            for idx, row in consolidated_alerts.iterrows():
                ip = row["source_ip"]
                weight = self.alert_weights.get(row["alert_type"], 1.0)
                threat_scores[ip] = threat_scores.get(ip, 0.0) + weight

        # 2. Factor in raw failed logins for this IP (even if it didn't trigger brute force rule)
        if not df_logins.empty:
            failed_counts = df_logins[df_logins["login_status"] == "Failed"].groupby("source_ip").size()
            for ip, count in failed_counts.items():
                threat_scores[ip] = threat_scores.get(ip, 0.0) + (0.1 * count)

        # 3. Factor in network flow volume (high connection count adds minor risk weight)
        if not df_net.empty:
            flow_counts = df_net.groupby("source_ip").size()
            for ip, count in flow_counts.items():
                threat_scores[ip] = threat_scores.get(ip, 0.0) + min(0.05 * count, 2.0) # Cap raw flow contribution at 2.0

        if not threat_scores:
            return pd.DataFrame(columns=["source_ip", "threat_score", "risk_tier"])

        # Convert to DataFrame
        score_df = pd.DataFrame([
            {"source_ip": ip, "threat_score": round(score, 2)}
            for ip, score in threat_scores.items()
        ])

        # Define Risk Tiers based on score
        def get_risk_tier(score):
            if score >= 10.0:
                return "Critical"
            elif score >= 6.0:
                return "High"
            elif score >= 3.0:
                return "Medium"
            return "Low"

        score_df["risk_tier"] = score_df["threat_score"].apply(get_risk_tier)
        score_df = score_df.sort_values(by="threat_score", ascending=False).reset_index(drop=True)
        
        logger.info(f"Ranked {len(score_df)} unique source IPs by threat level.")
        return score_df

    def compile_threat_report(self, df_logins, df_net, consolidated_alerts, threat_ranks):
        """
        Generates a beautifully structured human-readable text report.
        """
        # Summary statistics
        total_logins = len(df_logins) if not df_logins.empty else 0
        success_logins = len(df_logins[df_logins["login_status"] == "Success"]) if not df_logins.empty else 0
        failed_logins = total_logins - success_logins
        failure_rate = (failed_logins / total_logins * 100) if total_logins > 0 else 0.0

        total_flows = len(df_net) if not df_net.empty else 0
        total_bytes_sent = df_net["bytes_sent"].sum() if not df_net.empty else 0
        total_bytes_recv = df_net["bytes_received"].sum() if not df_net.empty else 0
        
        top_receivers = []
        if not df_net.empty:
            top_receivers = df_net.groupby("dest_ip")["bytes_sent"].sum().sort_values(ascending=False).head(3).reset_index().to_dict("records")

        # Top Targeted Users
        top_targeted = []
        if not df_logins.empty and failed_logins > 0:
            top_targeted = df_logins[df_logins["login_status"] == "Failed"].groupby("user_id").size().sort_values(ascending=False).head(3).reset_index().to_dict("records")

        report_lines = []
        report_lines.append("==================================================================")
        report_lines.append("        INTELLIGENT CYBER THREAT DETECTOR - ANALYTICS REPORT      ")
        report_lines.append(f"        Generated on: {pd.Timestamp.now().strftime('%Y-%m-%d %H:%M:%S')}   ")
        report_lines.append("==================================================================")
        report_lines.append("")
        
        report_lines.append("1. CORE SECURITY METRICS")
        report_lines.append("------------------------------------------------------------------")
        report_lines.append(f"[*] Total Authentication Logs Processed : {total_logins}")
        report_lines.append(f"    - Successful Logins                : {success_logins}")
        report_lines.append(f"    - Failed Logins                    : {failed_logins} ({failure_rate:.2f}% failure rate)")
        report_lines.append("")
        
        if top_targeted:
            report_lines.append("    [!] Top Targeted User Accounts:")
            for rank, item in enumerate(top_targeted, 1):
                report_lines.append(f"        {rank}. {item['user_id']} ({item[0]} failed attempts)")
            report_lines.append("")

        report_lines.append(f"[*] Total Network Flows Loged          : {total_flows}")
        report_lines.append(f"    - Total Bytes Transmitted (Sent)   : {total_bytes_sent / (1024*1024):.2f} MB")
        report_lines.append(f"    - Total Bytes Received             : {total_bytes_recv / (1024*1024):.2f} MB")
        report_lines.append("")
        
        if top_receivers:
            report_lines.append("    [!] Top Data Destinations (External / Internal Receivers):")
            for rank, item in enumerate(top_receivers, 1):
                report_lines.append(f"        {rank}. Destination: {item['dest_ip']} (Received {item['bytes_sent'] / (1024*1024):.2f} MB)")
            report_lines.append("")

        report_lines.append("2. DETECTED THREAT ALERTS SUMMARY")
        report_lines.append("------------------------------------------------------------------")
        if consolidated_alerts.empty:
            report_lines.append("[+] System Status: CLEAN. No rule-based anomalies detected.")
        else:
            alert_summary = consolidated_alerts["alert_type"].value_counts()
            for alert_type, count in alert_summary.items():
                report_lines.append(f"[!] Alert: {alert_type:<25} | Triggered: {count} times")
            report_lines.append("")
            
            report_lines.append("Detailed Incident Log:")
            for idx, row in consolidated_alerts.iterrows():
                report_lines.append(f"  - [{row['severity']}] {row['alert_type']}: {row['details']}")
                report_lines.append(f"    Active Window: {row['start_time']} to {row['end_time']}")
        report_lines.append("")

        report_lines.append("3. HOST RISK PRIORITY RANKING (THREAT SCORES)")
        report_lines.append("------------------------------------------------------------------")
        critical_ips = threat_ranks[threat_ranks["risk_tier"] == "Critical"]
        high_ips = threat_ranks[threat_ranks["risk_tier"] == "High"]
        
        report_lines.append(f"[*] Total Monitored Hosts With Non-Zero Risk: {len(threat_ranks)}")
        report_lines.append(f"    - Critical Risk Hosts : {len(critical_ips)}")
        report_lines.append(f"    - High Risk Hosts     : {len(high_ips)}")
        report_lines.append("")
        
        if not threat_ranks.empty:
            report_lines.append("Top Flagged Source Host IPs:")
            report_lines.append(f"  {'Rank':<5} | {'Source Host IP':<18} | {'Score':<8} | {'Risk Tier':<10}")
            report_lines.append("  " + "-" * 48)
            for idx, row in threat_ranks.head(10).iterrows():
                report_lines.append(f"  {idx+1:<5} | {row['source_ip']:<18} | {row['threat_score']:<8} | {row['risk_tier']:<10}")
        else:
            report_lines.append("[+] All host threat levels are within baseline limits.")
        report_lines.append("")
        
        report_lines.append("==================================================================")
        report_lines.append("                    END OF CYBER SECURITY REPORT                  ")
        report_lines.append("==================================================================")
        
        return "\n".join(report_lines)
