import logging
from typing import Dict, Any, List
from sqlalchemy.orm import Session

from app.storage.database import ThreatRankingModel, ThreatIntelligenceModel, SecurityLogModel
from app.utils.logging_config import logger

class ThreatIntelligenceFusion:
  """
  Fuses multiple cognitive security layers including ML predictive probabilities,
  unsupervised outlier confidence factors, security rule violations, and historical telemetry density
  to compute unified threat scores and intelligence confidence scores.
  """

  @staticmethod
  def fuse_intelligence(db: Session, source_ip: str) -> Dict[str, Any]:
    """
    Blends real-time heuristic alarms with ML models and telemetries to yield high-fidelity,
    consolidated intelligence profiles for SOC analysis.
    """
    logger.info(f"[Fusion] Fusing multi-source intelligence vectors for IP: {source_ip}...")

    ranking = db.query(ThreatRankingModel).filter(
      ThreatRankingModel.source_ip == source_ip
    ).first()

    intel = db.query(ThreatIntelligenceModel).filter(
      ThreatIntelligenceModel.source_ip == source_ip
    ).first()

    logs = db.query(SecurityLogModel).filter(
      SecurityLogModel.source_ip == source_ip
    ).all()

    # Base values falling back gracefully if databases are empty
    threat_score = ranking.threat_score if ranking else 0.0
    ml_probability = intel.escalation_probability if intel else 0.0
    rules = ranking.get_rules() if ranking else []
    rules_count = len(rules)

    # 1. Calculate Unified Threat Intelligence Score (0.0 to 100.0)
    # Weights:
    # - ML predictive model probability: 40%
    # - Classical deterministic threat score: 30%
    # - Rules density weight (max 5 alerts): 15%
    # - Telemetry counts weight (max 50 logs): 15%
    rules_weight = min(1.0, rules_count / 5.0)
    telemetry_weight = min(1.0, len(logs) / 50.0)

    fused_score = (
      (ml_probability * 100.0 * 0.40) +
      (threat_score * 0.30) +
      (rules_weight * 100.0 * 0.15) +
      (telemetry_weight * 100.0 * 0.15)
    )
    fused_score = min(100.0, max(0.0, fused_score))

    # 2. Compute Intelligence Confidence Score (0.0 to 1.0)
    # Confidence metrics depend on:
    # - Telemetry volume density (more logs = higher confidence, 40%)
    # - Source diversity (both auth and network logs present, 30%)
    # - Analytics consistency (ML probability aligns with rules triggers, 30%)
    log_types = {l.log_type for l in logs}
    diversity_weight = 0.5 if len(log_types) == 1 else (1.0 if len(log_types) >= 2 else 0.0)

    # Analytics consistency check:
    # ML probability and heuristic counts both high (>0.7 and >=2) or both low (<0.3 and ==0)
    consistency = 0.5
    if (ml_probability >= 0.70 and rules_count >= 2) or (ml_probability <= 0.30 and rules_count == 0):
      consistency = 1.0
    elif (ml_probability >= 0.70 and rules_count == 0) or (ml_probability <= 0.30 and rules_count >= 2):
      consistency = 0.1 # Diverging models indicate low confidence

    confidence_score = (
      (telemetry_weight * 0.40) +
      (diversity_weight * 0.30) +
      (consistency * 0.30)
    )
    confidence_score = min(1.0, max(0.1, confidence_score))

    # 3. Categorize final warning classifications
    risk_level = "Informational"
    if fused_score >= 80.0 and confidence_score >= 0.70:
      risk_level = "Critical Threat Campaign"
    elif fused_score >= 80.0:
      risk_level = "High-Severity Anomaly Group"
    elif fused_score >= 50.0:
      risk_level = "Elevated Defensive Alert State"
    elif fused_score >= 20.0:
      risk_level = "Standard Operational Vigilance Advised"

    return {
      "source_ip": source_ip,
      "fused_threat_score": round(fused_score, 2),
      "intelligence_confidence_score": round(confidence_score, 4),
      "risk_classification": risk_level,
      "fusion_metrics": {
        "telemetry_source_count": len(logs),
        "active_rules_triggered": rules_count,
        "ml_escalation_probability": round(ml_probability, 4),
        "source_diversity": list(log_types),
        "analytics_consistency_ratio": consistency
      }
    }
