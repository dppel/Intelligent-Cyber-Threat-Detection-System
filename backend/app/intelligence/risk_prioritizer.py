import logging
from typing import Dict, Any
from sqlalchemy.orm import Session

from app.storage.database import ThreatRankingModel, ThreatIntelligenceModel
from app.intelligence.behavior_profiler import BehaviorProfiler
from app.utils.logging_config import logger

class RiskPrioritizer:
    """
    Prioritizes active anomalies by combining ML Isolation Forest confidence, rule triggers,
    and historical behavioral drift scores to output a normalized priority metric and urgency tier.
    """

    @staticmethod
    def prioritize_risk(db: Session, source_ip: str) -> Dict[str, Any]:
        """
        Calculates a prioritized risk score and urgency tier for a given IP.
        """
        logger.info(f"[Prioritizer] Calculating prioritized risk for IP: {source_ip}...")
        
        # 1. Fetch threat ranking profile
        ranking = db.query(ThreatRankingModel).filter(
            ThreatRankingModel.source_ip == source_ip
        ).first()
        
        # 2. Fetch machine learning model predictions (threat intelligence)
        intel = db.query(ThreatIntelligenceModel).filter(
            ThreatIntelligenceModel.source_ip == source_ip
        ).first()
        
        # 3. Compute behavior profile and sequence drift
        profile = BehaviorProfiler.compute_behavioral_baseline(db, source_ip)
        
        # Pull parameters safely
        threat_score = ranking.threat_score if ranking else 0.0
        ml_probability = intel.escalation_probability if intel else 0.0
        
        # Maximum isolation forest confidence from threat ranking (auth or network)
        auth_conf = ranking.auth_confidence if ranking else 0.0
        net_conf = ranking.net_confidence if ranking else 0.0
        ml_outlier_confidence = max(auth_conf, net_conf)
        
        # Rule violations count weight
        rules = ranking.get_rules() if ranking else []
        rules_weight = min(1.0, len(rules) * 0.15)
        
        # Behavioral drift score
        drift_score = profile.get("sequence_drift_score", 0.0)
        temporal_deviation = profile.get("temporal_deviation_ratio", 0.0)
        
        # Prioritization algorithm (normalized 0 - 100)
        # Component weights:
        # - ML Classifier Probability: 35%
        # - Unsupervised ML Outlier Confidence: 25%
        # - Rules/Heuristic Breaches: 20%
        # - Behavioral/Sequence Drift: 20%
        prioritization_score = (
            (ml_probability * 35.0) +
            (ml_outlier_confidence * 25.0) +
            (rules_weight * 20.0) +
            (((drift_score + temporal_deviation) / 2.0) * 20.0)
        )
        
        # Normalize to max 100
        prioritization_score = min(100.0, max(0.0, prioritization_score * 1.25))
        
        # Determine Urgency Tier
        urgency_tier = "Low"
        if prioritization_score >= 80.0 or (ml_probability >= 0.85 and len(rules) >= 2):
            urgency_tier = "Critical"
        elif prioritization_score >= 50.0 or ml_probability >= 0.5:
            urgency_tier = "High"
        elif prioritization_score >= 20.0:
            urgency_tier = "Medium"
            
        return {
            "source_ip": source_ip,
            "prioritization_score": round(prioritization_score, 2),
            "urgency_tier": urgency_tier,
            "components": {
                "ml_threat_escalation_probability": round(ml_probability, 4),
                "ml_outlier_confidence": round(ml_outlier_confidence, 4),
                "heuristic_rules_count": len(rules),
                "sequence_drift_score": round(drift_score, 4),
                "temporal_deviation_ratio": round(temporal_deviation, 4)
            }
        }
