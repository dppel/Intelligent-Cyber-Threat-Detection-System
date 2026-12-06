import logging
from typing import Dict, Any, List
from sqlalchemy.orm import Session
from datetime import datetime, timedelta

from app.storage.database import SecurityLogModel, BehavioralProfileModel
from app.utils.logging_config import logger

class BehaviorProfiler:
    """
    Builds adaptive behavioral baselines for IPs, tracking temporal deviations 
    (such as out-of-hours ratio peaks) and abnormal access sequences.
    """

    @staticmethod
    def compute_behavioral_baseline(db: Session, source_ip: str) -> Dict[str, Any]:
        """
        Analyzes historical logs for a given IP to construct baseline patterns.
        Computes rolling averages, out-of-hours behaviors, and identifies sequence drift.
        """
        logger.info(f"[Profiler] Profiling host behavioral baseline for IP: {source_ip}...")
        
        # Query all logs for this IP
        logs = db.query(SecurityLogModel).filter(
            SecurityLogModel.source_ip == source_ip
        ).order_by(SecurityLogModel.timestamp.asc()).all()
        
        if not logs:
            return {
                "source_ip": source_ip,
                "total_events_observed": 0,
                "temporal_deviation_ratio": 0.0,
                "out_of_hours_percentage": 0.0,
                "sequence_drift_detected": False,
                "sequence_drift_score": 0.0,
                "baseline_status": "No Data"
            }
            
        total_events = len(logs)
        out_of_hours_count = 0
        sequence_pattern = []
        
        # Analyze temporal distribution
        for log in logs:
            hour = log.timestamp.hour
            # Out of hours defined as 10 PM (22:00) to 6 AM (06:00) or weekends
            is_weekend = log.timestamp.weekday() >= 5
            is_night = hour >= 22 or hour < 6
            if is_night or is_weekend:
                out_of_hours_count += 1
            
            # Record sequence of event types
            sequence_pattern.append(log.log_type)
            
        ooh_ratio = out_of_hours_count / total_events if total_events > 0 else 0.0
        
        # Analyze sequence drift (abnormal transitions, e.g. auth direct to massive net flow without intermediate auth success,
        # or recurring auth failure sequences)
        sequence_drift = False
        drift_score = 0.0
        
        # Simple sequence analysis: check if we have multiple consecutive failures followed by network flows
        auth_failures = 0
        pattern_violations = 0
        for i, log in enumerate(logs):
            if log.log_type == "auth" and log.status == "Failed":
                auth_failures += 1
            elif log.log_type == "auth" and log.status == "Success":
                auth_failures = 0
            elif log.log_type == "network":
                # If network flow occurs after 3+ consecutive auth failures, it's a sequence violation
                if auth_failures >= 3:
                    pattern_violations += 1
                    
        if pattern_violations > 0:
            sequence_drift = True
            drift_score = min(1.0, pattern_violations * 0.25)
            
        # Determine baseline stability
        status = "Stable"
        if ooh_ratio > 0.5 or sequence_drift:
            status = "Anomalous Drift"
        elif ooh_ratio > 0.25:
            status = "Mild Deviation"
            
        return {
            "source_ip": source_ip,
            "total_events_observed": total_events,
            "temporal_deviation_ratio": round(ooh_ratio, 4),
            "out_of_hours_percentage": round(ooh_ratio * 100, 2),
            "sequence_drift_detected": sequence_drift,
            "sequence_drift_score": round(drift_score, 4),
            "baseline_status": status
        }
