from sqlalchemy.orm import Session
from typing import Dict, Any, List

from app.storage.database import ThreatRankingModel, BehavioralProfileModel, SecurityLogModel
from app.storage.repository import ThreatRepository


class AnalyticsService:
    """Computes comprehensive security metrics and system summaries from SQLite records."""

    @staticmethod
    def get_summary_metrics(db: Session) -> Dict[str, Any]:
        """Aggregates all threat rankings, profiles, and alert counts into a unified analytics summary."""
        # 1. Total suspicious events (count rule violations)
        rankings_all = db.query(ThreatRankingModel).all()
        total_suspicious = 0
        for r in rankings_all:
            rules = r.get_rules()
            total_suspicious += len(rules)

        # 2. Anomaly statistics (ML outliers in profiles)
        profiles_all = db.query(BehavioralProfileModel).all()
        auth_anomalies = 0
        auth_total = 0
        net_anomalies = 0
        net_total = 0
        
        for p in profiles_all:
            metrics = p.get_metrics()
            is_anomaly = metrics.get("is_anomaly")
            
            if p.profile_type == "auth":
                auth_total += 1
                if is_anomaly == -1:
                    auth_anomalies += 1
            elif p.profile_type == "network":
                net_total += 1
                if is_anomaly == -1:
                    net_anomalies += 1

        # 3. Threat distribution by risk tier
        distribution = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        for r in rankings_all:
            tier = r.risk_tier
            if tier in distribution:
                distribution[tier] += 1

        # 4. Brief analytics summaries (top ranked threat details)
        top_ranks = ThreatRepository.fetch_all_threat_rankings(db, limit=10)
        summaries = []
        for tr in top_ranks:
            summaries.append({
                "source_ip": tr["source_ip"],
                "threat_score": tr["threat_score"],
                "risk_tier": tr["risk_tier"],
                "rule_violations": tr["rule_violations"],
                "auth_confidence": tr["auth_confidence"],
                "net_confidence": tr["net_confidence"]
            })

        return {
            "total_suspicious_events": total_suspicious,
            "anomaly_statistics": {
                "auth_profiles_scanned": auth_total,
                "auth_anomalies_detected": auth_anomalies,
                "network_profiles_scanned": net_total,
                "network_anomalies_detected": net_anomalies,
            },
            "threat_distribution": distribution,
            "analytics_summaries": summaries
        }

    @staticmethod
    def get_anomaly_events(db: Session) -> List[Dict[str, Any]]:
        """Pulls and structures a detailed list of all recorded behavioral profiles flagged by ML."""
        profiles = db.query(BehavioralProfileModel).all()
        anomalies = []
        for p in profiles:
            metrics = p.get_metrics()
            is_anomaly = metrics.get("is_anomaly")
            
            if is_anomaly == -1:
                anomalies.append({
                    "source_ip": p.source_ip,
                    "profile_type": p.profile_type,
                    "total_events": p.total_events,
                    "out_of_hours_ratio": p.out_of_hours_ratio,
                    "is_anomaly": -1,
                    "anomaly_score": float(metrics.get("anomaly_score", 0.0)),
                    "anomaly_confidence": float(metrics.get("anomaly_confidence", 0.0))
                })
        return anomalies
