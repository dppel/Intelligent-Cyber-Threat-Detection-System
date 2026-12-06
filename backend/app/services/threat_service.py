import pandas as pd
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session

from src.threat_scoring import HybridThreatScorer
from app.storage.repository import ThreatRepository


class ThreatService:
    """Coordinates threat prioritisation rankings, dynamic score blends, and detail queries."""

    @staticmethod
    def query_threat_rankings(db: Session, risk_tier: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        """Retrieves priority ranking outputs, optionally filtered by risk tier."""
        return ThreatRepository.fetch_all_threat_rankings(db, risk_tier=risk_tier, limit=limit)

    @staticmethod
    def query_host_detail(db: Session, source_ip: str) -> Optional[Dict[str, Any]]:
        """Retrieves comprehensive information mapped to a host IP address."""
        detail = ThreatRepository.fetch_host_detail(db, source_ip=source_ip)
        if not detail:
            return None
            
        # Parse profiles metrics_json for details schema
        profiles_parsed = {}
        for p_type, p_dict in detail["profiles"].items():
            # Grab all keys except base ones
            base_keys = {"source_ip", "profile_type", "total_events", "out_of_hours_ratio"}
            metrics = {k: v for k, v in p_dict.items() if k not in base_keys}
            
            profiles_parsed[p_type] = {
                "source_ip": p_dict["source_ip"],
                "profile_type": p_dict["profile_type"],
                "total_events": p_dict["total_events"],
                "out_of_hours_ratio": p_dict["out_of_hours_ratio"],
                "metrics": metrics
            }
            
        return {
            "source_ip": source_ip,
            "ranking": detail["ranking"],
            "profiles": profiles_parsed,
            "recent_logs": detail["recent_logs"]
        }

    @classmethod
    def calculate_hybrid_scores(
        cls, 
        db: Session,
        df_auth_profiles: pd.DataFrame, 
        df_net_profiles: pd.DataFrame, 
        consolidated_alerts: pd.DataFrame
    ):
        """Blends signatures and Isolation Forest confidences into standard threat score entries and saves them."""
        scorer = HybridThreatScorer(ml_influence=8.0)
        df_threat_ranks = scorer.calculate_scores(df_auth_profiles, df_net_profiles, consolidated_alerts)
        
        # Format rankings list to persist
        rankings_to_save = []
        for idx, row in df_threat_ranks.iterrows():
            ip = row["source_ip"]
            auth_conf = 0.0
            net_conf = 0.0
            
            rules_triggered = []
            if not consolidated_alerts.empty:
                rules_triggered = list(consolidated_alerts[consolidated_alerts["source_ip"] == ip]["alert_type"].unique())
                
            if not df_auth_profiles.empty:
                ip_auth = df_auth_profiles[df_auth_profiles["source_ip"] == ip]
                if not ip_auth.empty and "anomaly_confidence" in ip_auth.columns:
                    auth_conf = float(ip_auth["anomaly_confidence"].iloc[0]) if ip_auth["is_anomaly"].iloc[0] == -1 else 0.0
                    
            if not df_net_profiles.empty:
                ip_net = df_net_profiles[df_net_profiles["source_ip"] == ip]
                if not ip_net.empty and "anomaly_confidence" in ip_net.columns:
                    net_conf = float(ip_net["anomaly_confidence"].iloc[0]) if ip_net["is_anomaly"].iloc[0] == -1 else 0.0
                    
            rankings_to_save.append({
                "source_ip": ip,
                "threat_score": float(row["threat_score"]),
                "risk_tier": row["risk_tier"],
                "rule_violations": rules_triggered,
                "auth_confidence": auth_conf,
                "net_confidence": net_conf
            })
            
        ThreatRepository.save_threat_rankings_bulk(db, rankings_to_save)
