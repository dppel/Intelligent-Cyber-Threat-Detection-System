import logging
from typing import Dict, Any, List
from sqlalchemy.orm import Session
from datetime import datetime, timedelta

from app.storage.database import ThreatRankingModel, ThreatIntelligenceModel, IncidentModel
from app.utils.logging_config import logger

class AdaptiveRiskEngine:
  """
  Calculates time-evolving risk profiles by evaluating rolling incident occurrences,
  repeated alert histories, and persistent threat states to prevent score stale-out.
  """

  @staticmethod
  def calculate_adaptive_risk(db: Session, source_ip: str) -> Dict[str, Any]:
    """
    Computes an adaptive threat score and builds a long-term risk progression timeline for an IP.
    """
    logger.info(f"[AdaptiveRisk] Calculating adaptive risk index for IP: {source_ip}...")

    # Fetch baseline threat ranking & intelligence models
    ranking = db.query(ThreatRankingModel).filter(
      ThreatRankingModel.source_ip == source_ip
    ).first()

    intel = db.query(ThreatIntelligenceModel).filter(
      ThreatIntelligenceModel.source_ip == source_ip
    ).first()

    # Fetch all open/investigating historical incident cases for this IP
    incidents = db.query(IncidentModel).filter(
      IncidentModel.source_ip == source_ip
    ).all()

    base_score = ranking.threat_score if ranking else 0.0
    ml_prob = intel.escalation_probability if intel else 0.0

    # 1. Calculate persistence / repetition multipliers
    active_incidents = [i for i in incidents if i.status != "Resolved"]
    resolved_incidents = [i for i in incidents if i.status == "Resolved"]

    # Multipliers:
    # - Each active incident increases risk score by 15% (cap 45%)
    # - High recurrence penalty: if user has >= 3 past resolved incidents, add a 10% penalty
    persistence_multiplier = 1.0 + (min(3, len(active_incidents)) * 0.15)
    recurrence_penalty = 10.0 if len(resolved_incidents) >= 3 else 0.0

    # Calculate adaptive threat score
    adaptive_score = (base_score * persistence_multiplier) + recurrence_penalty
    adaptive_score = min(100.0, max(0.0, adaptive_score))

    # 2. Determine risk volatility and score velocity
    # Volatility indicates score variance; velocity describes the trend direction
    recent_incidents = [i for i in active_incidents if i.created_at and i.created_at >= datetime.now() - timedelta(hours=12)]
    
    velocity = "Stable State"
    if len(recent_incidents) >= 2:
      velocity = "Surging Upward Evolution"
    elif len(active_incidents) == 0:
      velocity = "Cooling Downward Recess"

    # 3. Compile simulated long-term risk progression curve points (e.g. over 4 points in past 24 hours)
    progression = []
    base_time = datetime.now()
    
    # We can model history points using incremental escalations of the base score
    for i in range(4):
      hours_ago = (3 - i) * 6
      time_point = base_time - timedelta(hours=hours_ago)
      
      # Historical simulation points
      sim_factor = 0.3 + (i * 0.22) # rises towards current
      sim_score = min(100.0, max(0.0, adaptive_score * sim_factor))
      
      progression.append({
        "timestamp": time_point.isoformat(),
        "simulated_threat_score": round(sim_score, 2),
        "active_cases_count": min(len(active_incidents), i)
      })

    # Urgency assignment
    tier = "Low"
    if adaptive_score >= 80.0:
      tier = "Critical Evolved State"
    elif adaptive_score >= 50.0:
      tier = "High Evolved State"
    elif adaptive_score >= 20.0:
      tier = "Medium Evolved State"

    return {
      "source_ip": source_ip,
      "adaptive_threat_score": round(adaptive_score, 2),
      "risk_tier": tier,
      "score_evolution_velocity": velocity,
      "incidents_telemetry": {
        "active_tickets_pending": len(active_incidents),
        "resolved_historical_tickets": len(resolved_incidents),
        "persistence_multiplier_applied": round(persistence_multiplier, 2),
        "recurrence_penalty_applied": recurrence_penalty > 0
      },
      "risk_progression_curve": progression
    }
