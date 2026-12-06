import logging
from typing import Dict, Any, List
from sqlalchemy.orm import Session
from datetime import datetime, timedelta

from app.storage.database import SecurityLogModel, ThreatRankingModel
from app.utils.logging_config import logger

class TemporalBehaviorAnalytics:
    """
    Performs rich timeseries security telemetry analyses to chart timing distributions,
    detect behavioral drifts, and compile historical risk evolution timelines.
    """

    @staticmethod
    def analyze_temporal_patterns(db: Session, source_ip: str) -> Dict[str, Any]:
        """
        Processes historical logs chronologically to extract temporal shifts, timing peaks,
        and risk trends over time.
        """
        logger.info(f"[Temporal] Performing behavior analytics for IP: {source_ip}...")

        logs = db.query(SecurityLogModel).filter(
            SecurityLogModel.source_ip == source_ip
        ).order_by(SecurityLogModel.timestamp.asc()).all()

        if not logs:
            return {
                "source_ip": source_ip,
                "temporal_drift_detected": False,
                "velocity_trend": "Flat",
                "risk_evolution_timeline": [],
                "time_bucket_distribution": {}
            }

        total_events = len(logs)
        first_event = logs[0].timestamp
        last_event = logs[-1].timestamp
        span_hours = max(1.0, (last_event - first_event).total_seconds() / 3600.0)

        # 1. Access frequency and velocity
        overall_velocity = total_events / span_hours
        
        # Calculate recent velocity (last 2 hours vs total average)
        two_hours_ago = datetime.now() - timedelta(hours=2)
        recent_events = sum(1 for l in logs if l.timestamp >= two_hours_ago)
        recent_velocity = recent_events / 2.0

        velocity_trend = "Flat"
        if recent_velocity > overall_velocity * 1.5 and recent_events >= 3:
            velocity_trend = "Accelerating Threat Activity"
        elif recent_velocity < overall_velocity * 0.5:
            velocity_trend = "Decelerating / Dormant State"

        # 2. Timing distributions (Hourly buckets)
        hourly_buckets = {i: 0 for i in range(24)}
        for log in logs:
            hour = log.timestamp.hour
            hourly_buckets[hour] += 1

        # 3. Compile Risk Evolution Timeline
        risk_timeline = []
        auth_fails_accumulated = 0
        ports_contacted = set()
        
        for i, log in enumerate(logs):
            timestamp_str = log.timestamp.isoformat()
            
            if log.log_type == "auth" and log.status == "Failed":
                auth_fails_accumulated += 1
                if auth_fails_accumulated == 1:
                    risk_timeline.append({
                        "timestamp": timestamp_str,
                        "event": "First Authentication Failure",
                        "severity": "Low",
                        "description": "Initial failed authentication attempt logged."
                    })
                elif auth_fails_accumulated == 3:
                    risk_timeline.append({
                        "timestamp": timestamp_str,
                        "event": "Repeated Authentication Failures",
                        "severity": "Medium",
                        "description": "Multiple sequential login failures indicate brute-force pattern."
                    })
            elif log.log_type == "network":
                dest_port = getattr(log, "dest_port", None)
                if dest_port and dest_port not in ports_contacted:
                    ports_contacted.add(dest_port)
                    if len(ports_contacted) == 1:
                        risk_timeline.append({
                            "timestamp": timestamp_str,
                            "event": "Network Port Exploration Inception",
                            "severity": "Low",
                            "description": f"First outbound flow established to port {dest_port}."
                        })
                    elif len(ports_contacted) == 10:
                        risk_timeline.append({
                            "timestamp": timestamp_str,
                            "event": "Aggressive Horizontal Scanning Flag",
                            "severity": "High",
                            "description": "Scanned port range exceeded standard local limit threshold."
                        })
                
                # Volumetric check
                bytes_sent = getattr(log, "bytes_sent", 0) or 0
                if bytes_sent >= 100 * 1024:
                    risk_timeline.append({
                        "timestamp": timestamp_str,
                        "event": "Volumetric Egress Spike",
                        "severity": "High",
                        "description": f"Single network transaction transferred anomalous payload of {bytes_sent/1024:.1f} KB."
                    })

        # Sort the final timeline chronologically
        risk_timeline.sort(key=lambda x: x["timestamp"])

        # Determine behavioral drift percentage
        # Drift calculated as ratio of out-of-hours events vs standard events
        out_of_hours = sum(1 for l in logs if l.timestamp.hour >= 22 or l.timestamp.hour < 6 or l.timestamp.weekday() >= 5)
        drift_ratio = out_of_hours / total_events if total_events > 0 else 0.0

        return {
            "source_ip": source_ip,
            "temporal_drift_detected": drift_ratio > 0.4 or velocity_trend == "Accelerating Threat Activity",
            "drift_percentage": round(drift_ratio * 100, 2),
            "velocity_trend": velocity_trend,
            "overall_velocity_events_per_hour": round(overall_velocity, 2),
            "recent_velocity_events_per_hour": round(recent_velocity, 2),
            "hourly_distribution": hourly_buckets,
            "risk_evolution_timeline": risk_timeline[:6]  # limit to top 6 milestones
        }
