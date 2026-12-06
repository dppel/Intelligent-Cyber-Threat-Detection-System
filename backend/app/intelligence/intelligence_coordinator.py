import logging
from typing import Dict, Any
from sqlalchemy.orm import Session
from datetime import datetime

from app.intelligence.intelligence_fusion import ThreatIntelligenceFusion
from app.intelligence.adaptive_risk_engine import AdaptiveRiskEngine
from app.intelligence.behavioral_drift_analysis import BehavioralDriftAnalysis
from app.intelligence.operational_forecasting import OperationalForecasting
from app.utils.logging_config import logger

class IntelligenceCoordinator:
  """
  Serves as the unified coordinator for Phase 13 cognitive v3 intelligence operations.
  Aggregates fused multi-source scores, adaptive risk profiles, behavioral drift analysis,
  and time-series growth forecasts into single cohesive outputs.
  """

  @staticmethod
  def get_unified_host_intelligence(db: Session, source_ip: str) -> Dict[str, Any]:
    """
    Coordinates and aggregates all next-generation intelligence engines for a given host IP.
    """
    logger.info(f"[Coordinator] Orchestrating unified intelligence suite for IP: {source_ip}...")

    # 1. Run Threat Intelligence Fusion
    fusion = ThreatIntelligenceFusion.fuse_intelligence(db, source_ip)

    # 2. Run Adaptive Risk Assessment
    adaptive = AdaptiveRiskEngine.calculate_adaptive_risk(db, source_ip)

    # 3. Run Behavioral Drift Detection
    drift = BehavioralDriftAnalysis.analyze_drift(db, source_ip)

    # 4. Run Operational Forecasting Projections
    forecasting = OperationalForecasting.forecast_trends(db, source_ip)

    return {
      "source_ip": source_ip,
      "intelligence_fusion": fusion,
      "adaptive_risk": adaptive,
      "behavioral_drift": drift,
      "operational_forecasting": forecasting,
      "generated_at": datetime.now().isoformat()
    }
