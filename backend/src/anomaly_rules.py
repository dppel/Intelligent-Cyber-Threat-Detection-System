import logging
import pandas as pd
import numpy as np

logger = logging.getLogger("ThreatDetector")

class CyberThreatRulesEngine:
    """
    Applies rule-based threat heuristics to detect malicious activity
    within preprocessed login and network traffic logs.
    """
    
    @staticmethod
    def detect_brute_force(df_logins, max_attempts=5, window_minutes=5):
        """
        Detects Brute-Force Attacks.
        Rule: A single source IP has >= max_attempts failed logins within a window_minutes period.
        
        Returns:
            DataFrame of flagged events with columns [source_ip, first_attempt, last_attempt, failed_count, users_targeted]
        """
        if df_logins.empty:
            return pd.DataFrame()
            
        df = df_logins.copy()
        df["timestamp"] = pd.to_datetime(df["timestamp"])
        df = df.sort_values("timestamp")
        
        # Filter for failed login attempts
        failed_logins = df[df["login_status"] == "Failed"].copy()
        if failed_logins.empty:
            logger.info("No failed logins found, brute force check skipped.")
            return pd.DataFrame()
            
        alerts = []
        
        # Analyze each source IP individually
        for ip, group in failed_logins.groupby("source_ip"):
            group = group.reset_index(drop=True)
            n_rows = len(group)
            
            i = 0
            while i < n_rows:
                start_time = group.loc[i, "timestamp"]
                end_time = start_time + pd.Timedelta(minutes=window_minutes)
                
                # Find all failures within this window
                window_mask = (group["timestamp"] >= start_time) & (group["timestamp"] <= end_time)
                window_df = group[window_mask]
                
                count = len(window_df)
                if count >= max_attempts:
                    target_users = list(window_df["user_id"].unique())
                    alerts.append({
                        "alert_type": "Brute-Force Attack",
                        "source_ip": ip,
                        "start_time": start_time.isoformat(),
                        "end_time": window_df["timestamp"].max().isoformat(),
                        "event_count": count,
                        "details": f"IP {ip} had {count} failed attempts on users {target_users} in a {window_minutes}-min window.",
                        "severity": "High"
                    })
                    # Skip ahead past the current window to avoid redundant overlapping alerts
                    i += count
                else:
                    i += 1
                    
        alert_df = pd.DataFrame(alerts)
        if not alert_df.empty:
            logger.warning(f"Detected {len(alert_df)} Brute-Force alerts.")
        else:
            logger.info("No Brute-Force anomalies detected.")
        return alert_df

    @staticmethod
    def detect_port_scanning(df_net, max_ports=15, window_seconds=60):
        """
        Detects Port Scanning Activity.
        Rule: A single source IP contacts >= max_ports unique destination ports within a window_seconds period.
        
        Returns:
            DataFrame of flagged events.
        """
        if df_net.empty:
            return pd.DataFrame()
            
        df = df_net.copy()
        df["timestamp"] = pd.to_datetime(df["timestamp"])
        df = df.sort_values("timestamp")
        
        alerts = []
        
        # Analyze each source IP
        for ip, group in df.groupby("source_ip"):
            group = group.reset_index(drop=True)
            n_rows = len(group)
            
            i = 0
            while i < n_rows:
                start_time = group.loc[i, "timestamp"]
                end_time = start_time + pd.Timedelta(seconds=window_seconds)
                
                # Get all traffic within the time window
                window_mask = (group["timestamp"] >= start_time) & (group["timestamp"] <= end_time)
                window_df = group[window_mask]
                
                # Check number of unique destination ports
                unique_ports = window_df["dest_port"].nunique()
                if unique_ports >= max_ports:
                    target_ips = list(window_df["dest_ip"].unique())
                    alerts.append({
                        "alert_type": "Port Scan",
                        "source_ip": ip,
                        "start_time": start_time.isoformat(),
                        "end_time": window_df["timestamp"].max().isoformat(),
                        "event_count": len(window_df),
                        "details": f"IP {ip} scanned {unique_ports} unique ports on hosts {target_ips[:3]} in a {window_seconds}s window.",
                        "severity": "Medium"
                    })
                    # Skip ahead past this window
                    i += len(window_df)
                else:
                    i += 1
                    
        alert_df = pd.DataFrame(alerts)
        if not alert_df.empty:
            logger.warning(f"Detected {len(alert_df)} Port Scanning alerts.")
        else:
            logger.info("No Port Scanning anomalies detected.")
        return alert_df

    @staticmethod
    def detect_data_exfiltration(df_net, static_threshold_mb=500.0, statistical_std_threshold=3.0):
        """
        Detects Data Exfiltration.
        Rule 1 (Static Threshold): Connections transferring > static_threshold_mb of data.
        Rule 2 (Statistical Anomaly): Connections with bytes_sent above mean + N * standard deviation of all flows.
        
        Returns:
            DataFrame of flagged events.
        """
        if df_net.empty:
            return pd.DataFrame()
            
        df = df_net.copy()
        alerts = []
        
        # Convert threshold from MB to Bytes
        bytes_threshold = static_threshold_mb * 1024 * 1024
        
        # Calculate statistical metrics for bytes_sent
        mean_bytes = df["bytes_sent"].mean()
        std_bytes = df["bytes_sent"].std()
        stat_threshold = mean_bytes + (statistical_std_threshold * std_bytes)
        
        logger.info(f"Exfiltration Stats: Mean={mean_bytes:.2f} bytes, Std={std_bytes:.2f} bytes. Stat Threshold={stat_threshold:.2f} bytes.")

        for idx, row in df.iterrows():
            b_sent = row["bytes_sent"]
            is_static_violation = b_sent > bytes_threshold
            is_stat_violation = std_bytes > 0 and b_sent > stat_threshold
            
            if is_static_violation or is_stat_violation:
                violation_type = "Exfil (Threshold)" if is_static_violation else "Exfil (Statistical)"
                if is_static_violation and is_stat_violation:
                    violation_type = "Exfil (Combined)"
                    
                alerts.append({
                    "alert_type": "Data Exfiltration",
                    "source_ip": row["source_ip"],
                    "start_time": row["timestamp"],
                    "end_time": row["timestamp"],
                    "event_count": 1,
                    "details": f"IP {row['source_ip']} uploaded {b_sent / (1024*1024):.2f} MB to {row['dest_ip']} over port {row['dest_port']}. ({violation_type})",
                    "severity": "Critical"
                })
                
        alert_df = pd.DataFrame(alerts)
        if not alert_df.empty:
            logger.warning(f"Detected {len(alert_df)} Data Exfiltration alerts.")
        else:
            logger.info("No Data Exfiltration anomalies detected.")
        return alert_df

    @staticmethod
    def detect_web_exploit_scanning(df_net, max_web_flows=10, window_seconds=60):
        """
        Detects Web Exploit Scanning (MITRE T1190 - Exploit Public-Facing Application).
        Rule: A single source IP has >= max_web_flows traffic events targeting web ports (80, 443, 8080)
        within a window_seconds period.
        
        Returns:
            DataFrame of flagged events.
        """
        if df_net.empty:
            return pd.DataFrame()
            
        df = df_net.copy()
        df["timestamp"] = pd.to_datetime(df["timestamp"])
        df = df.sort_values("timestamp")
        
        # Filter for web ports
        web_traffic = df[df["dest_port"].isin([80, 443, 8080])].copy()
        if web_traffic.empty:
            return pd.DataFrame()
            
        alerts = []
        
        for ip, group in web_traffic.groupby("source_ip"):
            group = group.reset_index(drop=True)
            n_rows = len(group)
            
            i = 0
            while i < n_rows:
                start_time = group.loc[i, "timestamp"]
                end_time = start_time + pd.Timedelta(seconds=window_seconds)
                
                window_mask = (group["timestamp"] >= start_time) & (group["timestamp"] <= end_time)
                window_df = group[window_mask]
                
                count = len(window_df)
                if count >= max_web_flows:
                    target_ips = list(window_df["dest_ip"].unique())
                    alerts.append({
                        "alert_type": "Web Exploit Scanning",
                        "source_ip": ip,
                        "start_time": start_time.isoformat(),
                        "end_time": window_df["timestamp"].max().isoformat(),
                        "event_count": count,
                        "details": f"IP {ip} targeted web ports {list(window_df['dest_port'].unique())} on hosts {target_ips[:3]} {count} times in a {window_seconds}s window (MITRE T1190).",
                        "severity": "High"
                    })
                    i += count
                else:
                    i += 1
                    
        alert_df = pd.DataFrame(alerts)
        if not alert_df.empty:
            logger.warning(f"Detected {len(alert_df)} Web Exploit Scanning alerts.")
        return alert_df

    @staticmethod
    def detect_suspicious_outbound_ldap(df_net):
        """
        Detects Log4Shell Remote JNDI/LDAP/RMI connections (MITRE T1190 / T1571 - Non-Standard Port).
        Rule: Outbound connections to ports in [389, 1099, 1389] from an internal source IP.
        
        Returns:
            DataFrame of flagged events.
        """
        if df_net.empty:
            return pd.DataFrame()
            
        df = df_net.copy()
        
        # Filter for LDAP/RMI ports
        ldap_traffic = df[df["dest_port"].isin([389, 1099, 1389])].copy()
        if ldap_traffic.empty:
            return pd.DataFrame()
            
        alerts = []
        for idx, row in ldap_traffic.iterrows():
            ts = row["timestamp"]
            ts_str = ts.isoformat() if hasattr(ts, "isoformat") else str(ts)
            alerts.append({
                "alert_type": "Suspicious Outbound Connection",
                "source_ip": row["source_ip"],
                "start_time": ts_str,
                "end_time": ts_str,
                "event_count": 1,
                "details": f"Internal host {row['source_ip']} initiated highly suspicious outbound flow to {row['dest_ip']} on port {row['dest_port']} (Potential Log4Shell T1190/T1571 payload fetch).",
                "severity": "Critical"
            })
            
        alert_df = pd.DataFrame(alerts)
        if not alert_df.empty:
            logger.warning(f"Detected {len(alert_df)} Suspicious Outbound Connection alerts.")
        return alert_df
