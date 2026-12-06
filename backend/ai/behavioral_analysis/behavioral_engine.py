import logging
from typing import Dict, Any, List

logger = logging.getLogger("BehavioralEngine")

class BehavioralAnalyticsEngine:
    """
    Analyzes aggregated host features to derive rich cybersecurity behavioral profiles.
    Translates raw numbers into security descriptors such as Reconnaissance Fingerprint,
    Massive Exfiltration Footprint, or Midnight authentication anomalies.
    """
    
    @staticmethod
    def analyze_profile(host_metrics: Dict[str, Any]) -> Dict[str, Any]:
        """
        Parses host feature metrics and produces categorized behavioral profiles,
        flags, and summaries.
        """
        # Parse metrics safely
        total_logins = int(host_metrics.get("total_logins", 0))
        failed_logins = int(host_metrics.get("failed_logins", 0))
        failed_ratio = float(host_metrics.get("failed_login_ratio", 0.0))
        unique_users = int(host_metrics.get("unique_users_targeted", 0))
        
        total_flows = int(host_metrics.get("total_flows", 0))
        bytes_sent = float(host_metrics.get("total_bytes_sent", 0.0))
        bytes_recv = float(host_metrics.get("total_bytes_received", 0.0))
        avg_sent = float(host_metrics.get("bytes_sent_per_flow_avg", 0.0))
        unique_ports = int(host_metrics.get("unique_ports_contacted", 0))
        scan_ratio = float(host_metrics.get("scanned_ports_ratio", 0.0))
        
        ooh_ratio = float(host_metrics.get("out_of_hours_ratio", 0.0))
        
        indicators = []
        timing_profile = "Standard Business Hours"
        volume_profile = "Low Ingress/Egress"
        access_pattern = "Targeted Endpoint Connection"
        
        # 1. Timing Analysis
        if ooh_ratio > 0.8:
            timing_profile = "Extreme Midnight Excursion"
            indicators.append("Activity concentrated entirely off-hours (10pm-6am)")
        elif ooh_ratio > 0.4:
            timing_profile = "Graveyard Shift Operations"
            indicators.append("Significant portion of activity during off-hours")
        elif ooh_ratio > 0.15:
            timing_profile = "Hybrid Timing Profile"
            
        # 2. Volume & Data Exfiltration Analysis
        megabytes_sent = bytes_sent / (1024 * 1024)
        if megabytes_sent > 50.0:
            volume_profile = f"Severe Outbound Exfiltration Signature ({megabytes_sent:.1f} MB)"
            indicators.append(f"Data exfiltration warning: {megabytes_sent:.1f} MB uploaded")
        elif megabytes_sent > 10.0:
            volume_profile = f"Elevated Outbound Volume ({megabytes_sent:.1f} MB)"
            indicators.append(f"Elevated upload volume: {megabytes_sent:.1f} MB uploaded")
        elif avg_sent > 500 * 1024: # > 500KB average per flow
            volume_profile = "High Density Payload Transfers"
            indicators.append(f"High density upload average: {avg_sent / 1024:.1f} KB/flow")
        elif bytes_sent > 100000 or bytes_recv > 100000:
            volume_profile = "Active Symmetric Data Streams"
            
        # 3. Scanning and Reconnaissance Analysis
        if scan_ratio > 0.7 and total_flows > 15:
            access_pattern = "Aggressive Network Scanning & Reconnaissance"
            indicators.append(f"Reconnaissance footprint: contacted {unique_ports} unique ports across {total_flows} flows")
        elif unique_ports > 10:
            access_pattern = "Distributed Network Probe Profile"
            indicators.append(f"Distributed network scanning: probed {unique_ports} distinct target ports")
            
        # 4. Authentication Spraying and Brute Force Analysis
        if failed_ratio > 0.8 and total_logins > 8:
            indicators.append(f"Active brute-force attempt: {failed_ratio*100:.1f}% failed login ratio ({failed_logins}/{total_logins})")
            if unique_users > 3:
                indicators.append(f"Credential spraying vector: targeted {unique_users} username accounts")
                
        # 5. Isolation Forest integration
        if float(host_metrics.get("isolation_forest_confidence", 0.0)) > 0.7:
            indicators.append("Unsupervised ML outlier: marked anomalous by Isolation Forest")
            
        profile_summary = f"Timing: {timing_profile} | Volume: {volume_profile} | Access: {access_pattern}"
        
        return {
            "timing_profile": timing_profile,
            "volume_profile": volume_profile,
            "access_pattern": access_pattern,
            "profile_summary": profile_summary,
            "anomaly_indicators": indicators,
            "metrics_analyzed": {
                "total_events": total_logins + total_flows,
                "megabytes_exfiltrated": round(megabytes_sent, 4),
                "is_out_of_hours_risk": ooh_ratio > 0.35,
                "has_brute_force_risk": failed_ratio > 0.6 and total_logins > 3,
                "has_scanning_risk": scan_ratio > 0.5 and total_flows > 10
            }
        }
