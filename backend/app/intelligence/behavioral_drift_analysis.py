import logging
from typing import Dict, Any, List
from sqlalchemy.orm import Session
from datetime import datetime, timedelta

from app.storage.database import SecurityLogModel, BehavioralProfileModel
from app.utils.logging_config import logger

class BehavioralDriftAnalysis:
  """
  Analyzes gradual shifts in host behavior by comparing recent telemetry profiles
  against established historical baselines.
  """

  @staticmethod
  def analyze_drift(db: Session, source_ip: str) -> Dict[str, Any]:
    """
    Compares recent 6-hour security logs against cached historical profiles to calculate drift metrics.
    """
    logger.info(f"[Drift] Evaluating long-term behavioral drift for IP: {source_ip}...")

    # 1. Fetch historical behavioral baseline profile caches
    baselines = db.query(BehavioralProfileModel).filter(
      BehavioralProfileModel.source_ip == source_ip
    ).all()

    # 2. Fetch recent logs (past 6 hours)
    six_hours_ago = datetime.now() - timedelta(hours=6)
    recent_logs = db.query(SecurityLogModel).filter(
      SecurityLogModel.source_ip == source_ip,
      SecurityLogModel.timestamp >= six_hours_ago
    ).all()

    if not baselines or not recent_logs:
      return {
        "source_ip": source_ip,
        "behavioral_drift_percentage": 0.0,
        "drift_detected": False,
        "drift_status": "Insufficient historical context to evaluate drift",
        "shifts_by_feature": {}
      }

    # Aggregate recent parameters
    recent_auths = [l for l in recent_logs if l.log_type == "auth"]
    recent_nets = [l for l in recent_logs if l.log_type == "network"]

    recent_failed_ratio = 0.0
    if recent_auths:
      fails = sum(1 for l in recent_auths if l.status == "Failed")
      recent_failed_ratio = fails / len(recent_auths)

    recent_out_hours_ratio = 0.0
    all_recent_count = len(recent_logs)
    if all_recent_count > 0:
      out_hours = sum(1 for l in recent_logs if l.timestamp.hour >= 22 or l.timestamp.hour < 6)
      recent_out_hours_ratio = out_hours / all_recent_count

    recent_ports_count = len({getattr(l, "dest_port", None) for l in recent_nets if getattr(l, "dest_port", None)})

    # Calculate differences against baseline values
    drift_factors = []
    shifts = {}

    for bp in baselines:
      ptype = bp.profile_type
      hist_out_hours = bp.out_of_hours_ratio
      metrics = bp.get_metrics()

      if ptype == "auth":
        hist_failed_ratio = metrics.get("failed_login_ratio", 0.0)
        # Login ratio shift
        failed_diff = abs(recent_failed_ratio - hist_failed_ratio)
        drift_factors.append(failed_diff * 100.0)
        shifts["failed_login_ratio"] = {
          "baseline": round(hist_failed_ratio, 4),
          "recent": round(recent_failed_ratio, 4),
          "shift_deviation": round(failed_diff * 100.0, 2)
        }

      # Access timing drift
      timing_diff = abs(recent_out_hours_ratio - hist_out_hours)
      drift_factors.append(timing_diff * 100.0)
      shifts[f"{ptype}_out_of_hours_ratio"] = {
        "baseline": round(hist_out_hours, 4),
        "recent": round(recent_out_hours_ratio, 4),
        "shift_deviation": round(timing_diff * 100.0, 2)
      }

    # Calculate overall average drift percentage (0 - 100)
    overall_drift = (sum(drift_factors) / len(drift_factors)) if drift_factors else 0.0
    overall_drift = min(100.0, max(0.0, overall_drift))

    # Threshold checks
    drift_detected = overall_drift >= 35.0
    status = "Stable Historical Profile"
    if overall_drift >= 65.0:
      status = "Severe Behavioral Deviation Flagged"
    elif overall_drift >= 35.0:
      status = "Moderate Profile Drift Logged"

    return {
      "source_ip": source_ip,
      "behavioral_drift_percentage": round(overall_drift, 2),
      "drift_detected": drift_detected,
      "drift_status": status,
      "shifts_by_feature": shifts,
      "evaluation_timestamp": datetime.now().isoformat()
    }
