import logging
from typing import Dict, Any, List
from sqlalchemy.orm import Session
from datetime import datetime, timedelta

from app.storage.database import SecurityLogModel, ThreatRankingModel
from app.utils.logging_config import logger

class OperationalForecasting:
  """
  Provides operational security forecasts, modeling expected anomaly escalation rates,
  volume projections, and growth patterns for strategic dashboards.
  """

  @staticmethod
  def forecast_trends(db: Session, source_ip: str) -> Dict[str, Any]:
    """
    Computes anomaly frequency and velocity forecasts over the next 24 hours.
    """
    logger.info(f"[Forecasting] Computing predictive operational charts for IP: {source_ip}...")

    logs = db.query(SecurityLogModel).filter(
      SecurityLogModel.source_ip == source_ip
    ).all()

    ranking = db.query(ThreatRankingModel).filter(
      ThreatRankingModel.source_ip == source_ip
    ).first()

    base_score = ranking.threat_score if ranking else 0.0
    total_logs = len(logs)

    # 1. Forecast future 24-hour anomaly frequency growth (in 4-hour intervals)
    # Extrapolates standard base logs volume by threat score parameters
    forecast_points = []
    base_time = datetime.now()

    # Growth factor depends on the threat score level
    growth_multiplier = 1.0 + (base_score / 100.0)

    for i in range(1, 7):
      hours_ahead = i * 4
      future_time = base_time + timedelta(hours=hours_ahead)
      
      # Model simulated progression of logs/anomalies expected
      projected_volume = total_logs + (hours_ahead * 0.45 * growth_multiplier)
      
      forecast_points.append({
        "time": future_time.isoformat(),
        "projected_cumulative_anomalies": round(projected_volume, 1),
        "escalation_probability": round(min(0.99, (base_score / 100.0) + (i * 0.02)), 4)
      })

    # Summary analysis text
    summary = "No anomalous growth forecasted. Indicators align with low-severity baseline operations."
    if base_score >= 80.0:
      summary = f"CRITICAL: Accelerating threat growth curves predicted for IP '{source_ip}'. Current rate suggests potential breach escalation."
    elif base_score >= 50.0:
      summary = f"WARNING: Elevated anomaly velocities expected. Projections show log volumes increasing in upcoming segments."

    return {
      "source_ip": source_ip,
      "growth_trend_velocity": "Accelerating" if base_score >= 50.0 else "Stable Baseline",
      "expected_incidents_24h": round(base_score / 20.0, 1),
      "predicted_volume_peak": round(total_logs * growth_multiplier, 1),
      "forecast_summary": summary,
      "hourly_projections": forecast_points
    }
