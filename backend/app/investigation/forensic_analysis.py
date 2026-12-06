import logging
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session

from app.storage.database import SecurityLogModel, ThreatRankingModel
from app.utils.logging_config import logger

class ForensicAnalysis:
    """Historical security analysis and advanced behavioral correlation sequence detector."""

    @staticmethod
    def analyze_host(db: Session, source_ip: str) -> Dict[str, Any]:
        """
        Scans historical host event sequences to identify complex multi-step cyber-attack patterns 
        and calculates custom risk metrics for SOC analyst reviews.
        """
        findings = []
        overall_severity = "Low"
        risk_score = 0.0

        # Query all security logs sorted chronologically (oldest to newest)
        logs = (
            db.query(SecurityLogModel)
            .filter(SecurityLogModel.source_ip == source_ip)
            .order_by(SecurityLogModel.timestamp.asc())
            .all()
        )

        if not logs:
            return {
                "source_ip": source_ip,
                "risk_score": 0.0,
                "overall_severity": "Low",
                "patterns_detected": [],
                "forensic_summary": "No security log logs found for this host. System behavioral state clean."
            }

        # Rule 1: Brute-Force and Entry Access Cycle Check
        # Rule definition: 3+ failed logins followed by a successful login within a 30-minute window.
        failed_logins = []
        brute_force_detected = False
        
        for log in logs:
            if log.log_type == "auth":
                if log.status == "Failed":
                    failed_logins.append(log.timestamp)
                elif log.status == "Success" and failed_logins:
                    # Clean out-of-date failures
                    failed_logins = [t for t in failed_logins if log.timestamp - t <= timedelta(minutes=30)]
                    if len(failed_logins) >= 3:
                        brute_force_detected = True
                        findings.append({
                            "pattern_name": "Brute-Force & Entry Success Sequence",
                            "severity": "High",
                            "timestamp": log.timestamp.isoformat(),
                            "details": f"Detected {len(failed_logins)} failed logins followed by a successful login by '{log.username}' within 30 minutes. High probability of account compromise."
                        })
                        risk_score += 35.0
                        failed_logins = [] # reset
                    else:
                        failed_logins = [] # reset

        # Rule 2: Reconnaissance to Exfiltration Sequence
        # Rule definition: Scanning multiple ports followed by a high volumetric outbound exfiltration.
        unique_ports = set()
        recon_start_time = None
        recon_detected = False
        bytes_outbound = 0
        
        for log in logs:
            if log.log_type == "network":
                if not recon_start_time:
                    recon_start_time = log.timestamp
                
                # If window expired, reset ports
                if log.timestamp - recon_start_time > timedelta(hours=1):
                    unique_ports = {log.dest_port}
                    recon_start_time = log.timestamp
                else:
                    unique_ports.add(log.dest_port)

                if len(unique_ports) >= 10:
                    recon_detected = True
                
                # Check for volumetric byte exfiltration if recon was detected within the hour
                if recon_detected and log.bytes_sent and log.bytes_sent > 500000: # >500 KB in a single flow
                    findings.append({
                        "pattern_name": "Reconnaissance followed by Exfiltration",
                        "severity": "Critical",
                        "timestamp": log.timestamp.isoformat(),
                        "details": f"Host contacted {len(unique_ports)} unique ports (Recon) followed by a high volumetric network transfer of {log.bytes_sent} bytes (Exfiltration) to {log.destination_ip or 'external destination'}."
                    })
                    risk_score += 55.0
                    recon_detected = False # reset
                    unique_ports = set()
                    recon_start_time = None

        # Rule 3: Persistent Active Threats Check
        # Query rules violated in threat rankings
        ranking = db.query(ThreatRankingModel).filter(ThreatRankingModel.source_ip == source_ip).first()
        if ranking:
            rules = ranking.get_rules()
            if len(rules) >= 2:
                findings.append({
                    "pattern_name": "Multi-Rule Attack Signature",
                    "severity": "High",
                    "timestamp": datetime.utcnow().isoformat(),
                    "details": f"Host is currently violating multiple real-time security rules: {', '.join(rules)}."
                })
                risk_score += 25.0 + (ranking.threat_score * 0.5)

        # Cap risk score at 100.0
        risk_score = min(risk_score, 100.0)

        # Categorize overall severity based on capped score
        if risk_score >= 80.0:
            overall_severity = "Critical"
        elif risk_score >= 50.0:
            overall_severity = "High"
        elif risk_score >= 20.0:
            overall_severity = "Medium"
        else:
            overall_severity = "Low"

        # Generate a descriptive natural language forensic summary
        if findings:
            detected_names = [f["pattern_name"] for f in findings]
            summary = (
                f"Forensic sequence correlation identified {len(findings)} multi-step threat patterns: "
                f"{', '.join(detected_names)}. Capped forensic risk index is {risk_score:.1f}% ({overall_severity} threat level)."
            )
        else:
            summary = "No sequential attack patterns detected. Behavioral patterns conform to typical operational baselines."

        return {
            "source_ip": source_ip,
            "risk_score": round(risk_score, 2),
            "overall_severity": overall_severity,
            "patterns_detected": findings,
            "forensic_summary": summary
        }
