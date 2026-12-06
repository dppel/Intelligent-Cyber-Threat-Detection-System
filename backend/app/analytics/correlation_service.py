import logging
from typing import Dict, Any, List
from sqlalchemy.orm import Session
from datetime import datetime, timedelta

from app.storage.database import ThreatRankingModel, SecurityLogModel
from app.utils.logging_config import logger

class CorrelationService:
    """
    Maps multi-alert relationship matrices to query correlation links dynamically.
    Exposes collaborative attacker operations, shared target footprints, and scanning overlaps.
    """

    @staticmethod
    def get_relationship_matrix(db: Session, window_minutes: int = 180) -> Dict[str, Any]:
        """
        Builds a stateful graph of IP relationships based on shared destination ports,
        overlapping rule violations, and concurrent time buckets.
        """
        logger.info("[CorrelationService] Building dynamic multi-alert relationship matrix...")
        
        # 1. Fetch active threat rankings
        rankings = db.query(ThreatRankingModel).all()
        
        nodes = []
        links = []
        ip_groups = {}
        
        # Create Node elements
        for r in rankings:
            rules = r.get_rules()
            group = 1
            if any("auth" in rule.lower() or "brute" in rule.lower() for rule in rules):
                group = 2
            if any("scan" in rule.lower() or "port" in rule.lower() for rule in rules):
                group = 3
            if any("exfil" in rule.lower() or "byte" in rule.lower() or "outbound" in rule.lower() for rule in rules):
                group = 4
                
            ip_groups[r.source_ip] = group
            nodes.append({
                "id": r.source_ip,
                "label": r.source_ip,
                "threat_score": round(r.threat_score, 2),
                "risk_tier": r.risk_tier,
                "group": group
            })

        # Find dynamic overlaps to form correlation links
        # We define a link if two IPs share a targeted destination port or trigger the exact same rule violations
        for i in range(len(rankings)):
            for j in range(i + 1, len(rankings)):
                ip_a = rankings[i].source_ip
                ip_b = rankings[j].source_ip
                
                rules_a = set(rankings[i].get_rules())
                rules_b = set(rankings[j].get_rules())
                
                shared_rules = rules_a.intersection(rules_b)
                
                # Check for port scan destination overlap
                logs_a = db.query(SecurityLogModel).filter(
                    SecurityLogModel.source_ip == ip_a,
                    SecurityLogModel.log_type == "network"
                ).all()
                logs_b = db.query(SecurityLogModel).filter(
                    SecurityLogModel.source_ip == ip_b,
                    SecurityLogModel.log_type == "network"
                ).all()
                
                ports_a = {getattr(log, "dest_port", None) for log in logs_a if getattr(log, "dest_port", None)}
                ports_b = {getattr(log, "dest_port", None) for log in logs_b if getattr(log, "dest_port", None)}
                
                shared_ports = ports_a.intersection(ports_b)
                
                weight = 0.0
                reasons = []
                
                if shared_rules:
                    weight += len(shared_rules) * 2.0
                    reasons.append(f"Shared rule violations: {list(shared_rules)}")
                    
                if shared_ports:
                    weight += len(shared_ports) * 1.5
                    reasons.append(f"Overlapping target ports: {list(shared_ports)[:5]}")
                    
                if weight > 0:
                    links.append({
                        "source": ip_a,
                        "target": ip_b,
                        "value": round(weight, 2),
                        "reasons": reasons
                    })

        return {
            "nodes": nodes,
            "links": links,
            "meta": {
                "active_host_nodes": len(nodes),
                "correlated_edges": len(links),
                "generation_timestamp": datetime.now().isoformat()
            }
        }
