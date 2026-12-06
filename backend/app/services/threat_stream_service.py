# ==============================================================================
# ThreatStreamService: Dynamic Cyber Risk Scorer & Ranking Optimizer
# ==============================================================================

import asyncio
import pandas as pd
from sqlalchemy.orm import Session
from src.threat_scoring import HybridThreatScorer
from app.storage.repository import ThreatRepository
from app.utils.logging_config import logger

class ThreatStreamService:
    """
    Coordinates dynamic threat score calculation and persistence
    for security telemetry streams in near real-time.
    """

    @staticmethod
    async def calculate_hybrid_scores_async(
        db: Session,
        df_auth_profiles: pd.DataFrame,
        df_net_profiles: pd.DataFrame,
        consolidated_alerts: pd.DataFrame
    ) -> list:
        """
        Blends rules engine alerts and Isolation Forest ML predictions asynchronously,
        persists the ranking results to the database, and returns the threat data.
        """
        def _compute():
            scorer = HybridThreatScorer(ml_influence=8.0)
            df_threat_ranks = scorer.calculate_scores(df_auth_profiles, df_net_profiles, consolidated_alerts)
            
            rankings_to_save = []
            for _, row in df_threat_ranks.iterrows():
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
            return rankings_to_save

        return await asyncio.to_thread(_compute)
