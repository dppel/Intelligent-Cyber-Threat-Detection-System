import logging
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session

from app.storage.repository import ThreatRepository
from app.services.prediction_service import PredictionService
from app.services.explainability_service import ExplainabilityService
from app.services.behavioral_service import BehavioralService
from app.services.anomaly_reasoning_service import AnomalyReasoningService
from app.utils.logging_config import logger

class IntelligenceService:
    """
    Coordinates the end-to-end AI analytics flow.
    Gathers host details, extracts ML features, generates predictions & explanations,
    composes natural summaries, and persists results inside SQLite threat_intelligence.
    """
    
    @classmethod
    def get_or_compute_host_intelligence(cls, db: Session, source_ip: str, force_recompute: bool = False) -> Optional[Dict[str, Any]]:
        """
        Retrieves already persisted threat intelligence for a host, or computes it in real-time
        from their raw behavioral profiles.
        """
        # 1. Try to read from db first if not forcing recompute
        if not force_recompute:
            intel = ThreatRepository.fetch_threat_intelligence(db, source_ip)
            if intel:
                logger.debug(f"[Intel] Fetched cached threat intelligence for {source_ip}")
                return intel
                
        # 2. Recompute intelligence from raw profiles
        logger.info(f"[Intel] Computing fresh AI threat intelligence and XAI explanations for host {source_ip}...")
        host_detail = ThreatRepository.fetch_host_detail(db, source_ip)
        if not host_detail:
            logger.warning(f"[Intel] No telemetry logs or profiles exist for host {source_ip}. Cannot generate intelligence.")
            return None
            
        # Extract features
        host_metrics = cls.map_profiles_to_features(host_detail)
        
        # Calculate threat escalation probability
        import time
        t0 = time.time()
        prob = PredictionService.predict_escalation(host_metrics)
        inference_time_ms = (time.time() - t0) * 1000
        is_escalated = prob >= 0.5
        
        # Track inference in MLOps prediction tracker
        from app.mlops.prediction_tracker import PredictionTracker
        from app.mlops.model_registry import ModelRegistry
        active_model = ModelRegistry.get_active_model(db, "threat_classifier")
        model_version = active_model["version"] if active_model else "v1.0.0-baseline"
        
        PredictionTracker.track_inference(
            db=db,
            source_ip=source_ip,
            model_version=model_version,
            predicted_probability=prob,
            features=host_metrics,
            inference_time_ms=inference_time_ms
        )
        
        # Log event to audit service
        from app.audit.audit_service import AuditService
        AuditService.log_prediction_triggered(
            db=db,
            ip_address=source_ip,
            details={
                "probability": prob,
                "is_escalated": is_escalated,
                "model_version": model_version,
                "inference_time_ms": inference_time_ms
            }
        )
        
        # Calculate SHAP explanations
        shap_values = ExplainabilityService.explain_host_behavior(host_metrics)
        
        # Calculate behavioral clusters
        behavior_profile = BehavioralService.analyze_host_behavior(host_metrics)
        
        # Get rule violations list
        ranking = host_detail.get("ranking")
        rule_violations = ranking.get("rule_violations", []) if ranking else []
        
        # Generate natural summaries
        summaries = AnomalyReasoningService.generate_threat_intelligence_summary(
            source_ip=source_ip,
            probability=prob,
            shap_attributions=shap_values,
            behavior_profile=behavior_profile,
            rule_violations=rule_violations
        )
        
        # Save to database
        saved_model = ThreatRepository.save_threat_intelligence(
            db=db,
            source_ip=source_ip,
            probability=prob,
            is_escalated=is_escalated,
            shap_values=shap_values,
            behavior_summary=summaries["behavior_summary"],
            threat_summary=summaries["threat_summary"]
        )
        
        logger.info(f"[Intel] Persisted predictive threat intelligence for host {source_ip} (Score: {prob:.4f})")
        return saved_model.to_dict()

    @classmethod
    def get_all_host_intelligence(cls, db: Session, limit: int = 100) -> List[Dict[str, Any]]:
        """
        Fetches predictive intelligence across all hosts.
        """
        return ThreatRepository.fetch_all_threat_intelligence(db, limit)

    @classmethod
    def map_profiles_to_features(cls, host_detail: Dict[str, Any]) -> Dict[str, Any]:
        """
        Normalizes auth and network profiles from fetch_host_detail into our 13 features.
        """
        profiles = host_detail.get("profiles") or {}
        ranking = host_detail.get("ranking") or {}
        
        auth_prof = profiles.get("auth") or {}
        net_prof = profiles.get("network") or {}
        
        # Pull direct features with safe defaults
        failed_login_ratio = float(auth_prof.get("failed_login_ratio", 0.0))
        unique_users_targeted = int(auth_prof.get("unique_users_targeted", 0))
        total_logins = int(auth_prof.get("total_events", auth_prof.get("total_logins", 0)))
        failed_logins = int(auth_prof.get("failed_logins", 0))
        
        total_flows = int(net_prof.get("total_events", net_prof.get("total_flows", 0)))
        total_bytes_sent = float(net_prof.get("total_bytes_sent", 0.0))
        total_bytes_received = float(net_prof.get("total_bytes_received", 0.0))
        bytes_sent_per_flow_avg = float(net_prof.get("bytes_sent_per_flow_avg", 0.0))
        unique_ports_contacted = int(net_prof.get("unique_ports_contacted", 0))
        scanned_ports_ratio = float(net_prof.get("scanned_ports_ratio", 0.0))
        
        # Timing features: take the maximum ratio between auth and net
        auth_ooh = float(auth_prof.get("out_of_hours_ratio", 0.0))
        net_ooh = float(net_prof.get("out_of_hours_ratio", 0.0))
        out_of_hours_ratio = max(auth_ooh, net_ooh)
        
        # Rule violations count
        rule_violations = ranking.get("rule_violations", [])
        rules_violated_count = len(rule_violations)
        
        # Isolation Forest outlier confidences: take maximum
        auth_conf = float(auth_prof.get("anomaly_confidence", 0.0))
        net_conf = float(net_prof.get("anomaly_confidence", 0.0))
        isolation_forest_confidence = max(auth_conf, net_conf)
        
        return {
            "failed_login_ratio": failed_login_ratio,
            "out_of_hours_ratio": out_of_hours_ratio,
            "unique_users_targeted": unique_users_targeted,
            "total_logins": total_logins,
            "failed_logins": failed_logins,
            "total_flows": total_flows,
            "total_bytes_sent": total_bytes_sent,
            "total_bytes_received": total_bytes_received,
            "bytes_sent_per_flow_avg": bytes_sent_per_flow_avg,
            "unique_ports_contacted": unique_ports_contacted,
            "scanned_ports_ratio": scanned_ports_ratio,
            "rules_violated_count": rules_violated_count,
            "isolation_forest_confidence": isolation_forest_confidence
        }
