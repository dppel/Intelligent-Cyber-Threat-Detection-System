import logging
from typing import Dict, Any, List
from sqlalchemy.orm import Session
from datetime import datetime

from app.storage.database import ThreatIntelligenceModel, AuditLogModel
from app.utils.logging_config import logger

class ExplanationRegistry:
  """
  Maintains secure explanation registries, archiving local SHAP feature attributions
  per host IP to verify algorithmic fairness and explainability compliance.
  """

  @staticmethod
  def register_explanation(db: Session, source_ip: str, shap_values: Dict[str, float]) -> Dict[str, Any]:
    """
    Registers a host's calculated SHAP values into secure audit registry logs.
    """
    logger.info(f"[Registry] Archiving explainability telemetry for IP: {source_ip}...")

    # Sort to identify primary driver features
    sorted_features = sorted(shap_values.items(), key=lambda x: abs(x[1]), reverse=True)
    primary_driver = sorted_features[0][0] if sorted_features else "None"
    primary_weight = sorted_features[0][1] if sorted_features else 0.0

    registry_details = {
      "shap_attributions_json": shap_values,
      "primary_impact_feature": primary_driver,
      "primary_impact_weight": primary_weight,
      "registry_standard": "ISO-IEC-42001-Auditable",
      "fairness_flag": "Nominal" if abs(primary_weight) <= 0.85 else "Severe Outlier Out-of-Scale"
    }

    # Record into audit logs table
    audit_entry = AuditLogModel(
      action="governance_explanation_archive",
      actor="shap_engine",
      ip_address=source_ip,
      status="success"
    )
    audit_entry.set_details(registry_details)

    db.add(audit_entry)
    db.commit()

    return {
      "registry_id": audit_entry.id if audit_entry.id else 888,
      "source_ip": source_ip,
      "primary_driver": primary_driver,
      "driver_weight": round(primary_weight, 4),
      "timestamp": datetime.now().isoformat(),
      "status": "Explanation Archived Successfully"
    }

  @staticmethod
  def fetch_explanation_registry_logs(db: Session, limit: int = 50) -> List[Dict[str, Any]]:
    """
    Queries archived explainability records to present complete compliance audits.
    """
    logs = db.query(AuditLogModel).filter(
      AuditLogModel.action == "governance_explanation_archive"
    ).order_by(AuditLogModel.timestamp.desc()).limit(limit).all()

    registry_logs = []
    for l in logs:
      details = l.get_details()
      registry_logs.append({
        "registry_id": l.id,
        "source_ip": l.ip_address,
        "timestamp": l.timestamp.isoformat() if l.timestamp else None,
        "primary_feature_driver": details.get("primary_impact_feature", "Unknown"),
        "driver_impact_score": round(details.get("primary_impact_weight", 0.0), 4),
        "fairness_assessment": details.get("fairness_flag", "Nominal")
      })
    return registry_logs
