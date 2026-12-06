import json
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.storage.database import (
    SecurityLogModel, BehavioralProfileModel, ThreatRankingModel,
    QuarantineModel, ThreatIntelligenceModel, AuditLogModel,
    ModelMetadataModel, PredictionTrackModel, IncidentModel
)


class ThreatRepository:
    """Encapsulates all database operations for logs, profiles, and threat rankings."""

    @staticmethod
    def save_security_logs_bulk(db: Session, logs: List[Dict[str, Any]], log_type: str):
        """Inserts a list of raw log dictionaries to the security_logs table in bulk."""
        db_objects = []
        for log in logs:
            timestamp_val = log.get("timestamp")
            if isinstance(timestamp_val, str):
                try:
                    timestamp_val = datetime.fromisoformat(timestamp_val.replace("Z", "+00:00"))
                except ValueError:
                    try:
                        timestamp_val = datetime.strptime(timestamp_val, "%Y-%m-%d %H:%M:%S")
                    except ValueError:
                        timestamp_val = datetime.utcnow()
            elif not isinstance(timestamp_val, datetime):
                timestamp_val = datetime.utcnow()

            db_obj = SecurityLogModel(
                log_type=log_type,
                timestamp=timestamp_val,
                source_ip=log.get("source_ip"),
                destination_ip=log.get("destination_ip"),
                username=log.get("username"),
                status=log.get("status"),
                bytes_sent=log.get("bytes_sent"),
                bytes_received=log.get("bytes_received"),
                dest_port=log.get("dest_port")
            )
            db_objects.append(db_obj)
        
        db.add_all(db_objects)
        db.commit()

    @staticmethod
    def save_behavioral_profiles_bulk(db: Session, profiles: List[Dict[str, Any]], profile_type: str):
        """Saves or updates behavioral profiles in bulk, resetting prior records of the type."""
        db.query(BehavioralProfileModel).filter(BehavioralProfileModel.profile_type == profile_type).delete()
        
        db_objects = []
        for prof in profiles:
            ip = prof.get("source_ip")
            total = prof.get("total_events") or prof.get("total_logins") or prof.get("total_flows") or 0
            ooh = prof.get("out_of_hours_ratio") or 0.0
            
            # Gather rest of the metrics to serialize into metrics_json
            core_keys = {"source_ip", "profile_type", "total_events", "total_logins", "total_flows", "out_of_hours_ratio"}
            extra_metrics = {k: v for k, v in prof.items() if k not in core_keys}

            db_obj = BehavioralProfileModel(
                source_ip=ip,
                profile_type=profile_type,
                total_events=int(total),
                out_of_hours_ratio=float(ooh),
                metrics_json=json.dumps(extra_metrics)
            )
            db_objects.append(db_obj)
            
        db.add_all(db_objects)
        db.commit()

    @staticmethod
    def save_threat_rankings_bulk(db: Session, rankings: List[Dict[str, Any]]):
        """Saves or updates threat rankings in bulk."""
        for rank in rankings:
            ip = rank.get("source_ip")
            existing = db.query(ThreatRankingModel).filter(ThreatRankingModel.source_ip == ip).first()
            rules = rank.get("rule_violations", [])
            if not isinstance(rules, list):
                rules = [rules] if rules else []

            if existing:
                existing.threat_score = rank.get("threat_score")
                existing.risk_tier = rank.get("risk_tier")
                existing.set_rules(rules)
                existing.auth_confidence = rank.get("auth_confidence", 0.0)
                existing.net_confidence = rank.get("net_confidence", 0.0)
                existing.last_updated = datetime.utcnow()
            else:
                db_obj = ThreatRankingModel(
                    source_ip=ip,
                    threat_score=rank.get("threat_score"),
                    risk_tier=rank.get("risk_tier"),
                    auth_confidence=rank.get("auth_confidence", 0.0),
                    net_confidence=rank.get("net_confidence", 0.0),
                )
                db_obj.set_rules(rules)
                db.add(db_obj)
                
        db.commit()

    @staticmethod
    def fetch_all_threat_rankings(db: Session, risk_tier: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        """Retrieves computed priority scores, sorted highest score first."""
        query = db.query(ThreatRankingModel)
        if risk_tier:
            query = query.filter(ThreatRankingModel.risk_tier.ilike(risk_tier))
        
        rankings = query.order_by(ThreatRankingModel.threat_score.desc()).limit(limit).all()
        return [r.to_dict() for r in rankings]

    @staticmethod
    def fetch_host_detail(db: Session, source_ip: str) -> Optional[Dict[str, Any]]:
        """Retrieves everything known about a host IP: rankings, profiles, and historical logs."""
        ranking_obj = db.query(ThreatRankingModel).filter(ThreatRankingModel.source_ip == source_ip).first()
        profile_objs = db.query(BehavioralProfileModel).filter(BehavioralProfileModel.source_ip == source_ip).all()
        log_objs = db.query(SecurityLogModel).filter(SecurityLogModel.source_ip == source_ip).order_by(SecurityLogModel.timestamp.desc()).limit(50).all()

        if not ranking_obj and not profile_objs and not log_objs:
            return None

        profiles = {}
        for p in profile_objs:
            profiles[p.profile_type] = p.to_dict()

        return {
            "source_ip": source_ip,
            "ranking": ranking_obj.to_dict() if ranking_obj else None,
            "profiles": profiles,
            "recent_logs": [log.to_dict() for log in log_objs]
        }

    @staticmethod
    def get_counts(db: Session) -> Dict[str, int]:
        """Returns standard record counts for system health status queries."""
        log_count = db.query(SecurityLogModel).count()
        auth_log_count = db.query(SecurityLogModel).filter(SecurityLogModel.log_type == "auth").count()
        net_log_count = db.query(SecurityLogModel).filter(SecurityLogModel.log_type == "network").count()
        profile_count = db.query(BehavioralProfileModel).count()
        
        return {
            "total_security_logs": log_count,
            "auth_logs": auth_log_count,
            "network_logs": net_log_count,
            "behavioral_profiles": profile_count
        }

    @staticmethod
    def get_active_criticals_count(db: Session) -> int:
        """Returns active critical risk level count."""
        return db.query(ThreatRankingModel).filter(ThreatRankingModel.risk_tier == "Critical").count()

    @staticmethod
    def quarantine_ip(db: Session, ip: str, status: str = "Quarantined", reason: Optional[str] = None, action_type: str = "Automated") -> QuarantineModel:
        """Upserts a quarantine status record for a given IP."""
        existing = db.query(QuarantineModel).filter(QuarantineModel.source_ip == ip).first()
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        if existing:
            existing.status = status
            existing.reason = reason
            existing.action_type = action_type
            if status == "Released":
                existing.released_at = now
            else:
                existing.released_at = None
            existing.updated_at = now
            db.commit()
            return existing
        else:
            db_obj = QuarantineModel(
                source_ip=ip,
                status=status,
                reason=reason,
                action_type=action_type,
                created_at=now,
                updated_at=now
            )
            if status == "Released":
                db_obj.released_at = now
            db.add(db_obj)
            db.commit()
            return db_obj

    @staticmethod
    def is_ip_quarantined(db: Session, ip: str) -> bool:
        """Checks if an IP address is currently quarantined in the database."""
        obj = db.query(QuarantineModel).filter(
            QuarantineModel.source_ip == ip,
            QuarantineModel.status == "Quarantined"
        ).first()
        return obj is not None

    @staticmethod
    def get_active_quarantine_ips(db: Session) -> List[Dict[str, Any]]:
        """Returns all currently active quarantined IP addresses."""
        records = db.query(QuarantineModel).filter(QuarantineModel.status == "Quarantined").all()
        return [r.to_dict() for r in records]

    @staticmethod
    def fetch_quarantine_logs(db: Session, limit: int = 100) -> List[Dict[str, Any]]:
        """Returns historical list of quarantine status transitions."""
        records = db.query(QuarantineModel).order_by(QuarantineModel.updated_at.desc()).limit(limit).all()
        return [r.to_dict() for r in records]

    @staticmethod
    def save_threat_intelligence(
        db: Session, 
        source_ip: str, 
        probability: float, 
        is_escalated: bool, 
        shap_values: Dict[str, float], 
        behavior_summary: str, 
        threat_summary: str
    ) -> ThreatIntelligenceModel:
        """Saves or updates predictive threat intelligence and explanations for a given IP."""
        existing = db.query(ThreatIntelligenceModel).filter(ThreatIntelligenceModel.source_ip == source_ip).first()
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        if existing:
            existing.escalation_probability = probability
            existing.is_escalated = 1 if is_escalated else 0
            existing.set_shap_values(shap_values)
            existing.behavior_summary = behavior_summary
            existing.threat_summary = threat_summary
            existing.last_updated = now
            db.commit()
            return existing
        else:
            db_obj = ThreatIntelligenceModel(
                source_ip=source_ip,
                escalation_probability=probability,
                is_escalated=1 if is_escalated else 0,
                behavior_summary=behavior_summary,
                threat_summary=threat_summary,
                last_updated=now
            )
            db_obj.set_shap_values(shap_values)
            db.add(db_obj)
            db.commit()
            return db_obj

    @staticmethod
    def fetch_threat_intelligence(db: Session, source_ip: str) -> Optional[Dict[str, Any]]:
        """Retrieves predictive threat intelligence details for a specific host IP."""
        record = db.query(ThreatIntelligenceModel).filter(ThreatIntelligenceModel.source_ip == source_ip).first()
        return record.to_dict() if record else None

    @staticmethod
    def fetch_all_threat_intelligence(db: Session, limit: int = 100) -> List[Dict[str, Any]]:
        """Retrieves threat intelligence records across all hosts, sorted by escalation probability."""
        records = db.query(ThreatIntelligenceModel).order_by(ThreatIntelligenceModel.escalation_probability.desc()).limit(limit).all()
        return [r.to_dict() for r in records]


class AuditRepository:
    """Encapsulates all database operations for system and operator audit trails."""

    @staticmethod
    def save_audit_log(
        db: Session,
        action: str,
        actor: str,
        ip_address: Optional[str],
        details: Dict[str, Any],
        status: str = "success"
    ) -> AuditLogModel:
        """Saves a new audit log to the database."""
        db_obj = AuditLogModel(
            action=action,
            actor=actor,
            ip_address=ip_address,
            status=status
        )
        db_obj.set_details(details)
        db.add(db_obj)
        db.commit()
        db.refresh(db_obj)
        return db_obj

    @staticmethod
    def fetch_audit_logs(
        db: Session,
        limit: int = 100,
        action: Optional[str] = None,
        actor: Optional[str] = None,
        ip_address: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Retrieves past audit logs, sorted from newest to oldest."""
        query = db.query(AuditLogModel)
        if action:
            query = query.filter(AuditLogModel.action == action)
        if actor:
            query = query.filter(AuditLogModel.actor == actor)
        if ip_address:
            query = query.filter(AuditLogModel.ip_address == ip_address)
        
        records = query.order_by(AuditLogModel.timestamp.desc()).limit(limit).all()
        return [r.to_dict() for r in records]


class MLOpsRepository:
    """Encapsulates database operations for model versions, tracking, and latency metrics."""

    @staticmethod
    def save_model_metadata(
        db: Session,
        model_name: str,
        version: str,
        features: List[str],
        metrics: Dict[str, Any],
        active: bool = True
    ) -> ModelMetadataModel:
        """Registers a model version in the registry. If active, deactivates other versions of the same model."""
        if active:
            # Deactivate all existing versions of this specific model
            db.query(ModelMetadataModel).filter(
                ModelMetadataModel.model_name == model_name
            ).update({ModelMetadataModel.active: 0})
        
        # Check if version exists for this model
        existing = db.query(ModelMetadataModel).filter(
            ModelMetadataModel.model_name == model_name,
            ModelMetadataModel.version == version
        ).first()
        
        if existing:
            existing.set_features(features)
            existing.set_metrics(metrics)
            existing.active = 1 if active else 0
            existing.trained_at = datetime.utcnow()
            db.commit()
            db.refresh(existing)
            return existing
        else:
            db_obj = ModelMetadataModel(
                model_name=model_name,
                version=version,
                active=1 if active else 0
            )
            db_obj.set_features(features)
            db_obj.set_metrics(metrics)
            db.add(db_obj)
            db.commit()
            db.refresh(db_obj)
            return db_obj

    @staticmethod
    def fetch_active_model_metadata(db: Session, model_name: str) -> Optional[Dict[str, Any]]:
        """Retrieves the active model version metadata."""
        record = db.query(ModelMetadataModel).filter(
            ModelMetadataModel.model_name == model_name,
            ModelMetadataModel.active == 1
        ).first()
        return record.to_dict() if record else None

    @staticmethod
    def fetch_all_models(db: Session) -> List[Dict[str, Any]]:
        """Retrieves all registered models and their versions."""
        records = db.query(ModelMetadataModel).order_by(
            ModelMetadataModel.model_name,
            ModelMetadataModel.trained_at.desc()
        ).all()
        return [r.to_dict() for r in records]

    @staticmethod
    def save_prediction_track(
        db: Session,
        source_ip: str,
        model_version: str,
        predicted_probability: float,
        features: Dict[str, float],
        inference_time_ms: float
    ) -> PredictionTrackModel:
        """Saves prediction features, probability, and inference latency for monitoring."""
        db_obj = PredictionTrackModel(
            source_ip=source_ip,
            model_version=model_version,
            predicted_probability=predicted_probability,
            inference_time_ms=inference_time_ms
        )
        db_obj.set_features(features)
        db.add(db_obj)
        db.commit()
        db.refresh(db_obj)
        return db_obj

    @staticmethod
    def fetch_prediction_statistics(db: Session, model_version: Optional[str] = None) -> Dict[str, Any]:
        """Calculates prediction statistics: total predictions, average probability, and average latency."""
        query = db.query(PredictionTrackModel)
        if model_version:
            query = query.filter(PredictionTrackModel.model_version == model_version)
            
        stats = db.query(
            func.count(PredictionTrackModel.id).label("total_predictions"),
            func.avg(PredictionTrackModel.predicted_probability).label("avg_probability"),
            func.avg(PredictionTrackModel.inference_time_ms).label("avg_latency_ms")
        )
        if model_version:
            stats = stats.filter(PredictionTrackModel.model_version == model_version)
            
        result = stats.first()
        
        return {
            "total_predictions": result.total_predictions or 0,
            "avg_probability": round(result.avg_probability or 0.0, 4),
            "avg_latency_ms": round(result.avg_latency_ms or 0.0, 2)
        }


class IncidentRepository:
    """Encapsulates all database operations for incident tracking and forensic investigation."""

    @staticmethod
    def create_incident(db: Session, source_ip: str, severity: str, description: str) -> IncidentModel:
        """Creates and persists a new security incident ticket."""
        db_obj = IncidentModel(
            source_ip=source_ip,
            status="Open",
            severity=severity,
            description=description,
            analyst_notes_json=json.dumps([])
        )
        db.add(db_obj)
        db.commit()
        db.refresh(db_obj)
        return db_obj

    @staticmethod
    def get_incident(db: Session, incident_id: int) -> Optional[IncidentModel]:
        """Fetches an incident by its unique ID."""
        return db.query(IncidentModel).filter(IncidentModel.id == incident_id).first()

    @staticmethod
    def update_incident_status(db: Session, incident_id: int, status: str) -> Optional[IncidentModel]:
        """Updates the investigative lifecycle status of an incident."""
        db_obj = db.query(IncidentModel).filter(IncidentModel.id == incident_id).first()
        if db_obj:
            db_obj.status = status
            db_obj.updated_at = datetime.now(timezone.utc).replace(tzinfo=None)
            db.commit()
            db.refresh(db_obj)
        return db_obj

    @staticmethod
    def add_analyst_note(db: Session, incident_id: int, author: str, note: str) -> Optional[IncidentModel]:
        """Appends a new chronological comment to the incident notes."""
        db_obj = db.query(IncidentModel).filter(IncidentModel.id == incident_id).first()
        if db_obj:
            current_notes = db_obj.get_notes()
            new_comment = {
                "author": author,
                "note": note,
                "timestamp": datetime.now(timezone.utc).replace(tzinfo=None).isoformat()
            }
            current_notes.append(new_comment)
            db_obj.set_notes(current_notes)
            db_obj.updated_at = datetime.now(timezone.utc).replace(tzinfo=None)
            db.commit()
            db.refresh(db_obj)
        return db_obj

    @staticmethod
    def list_incidents(
        db: Session,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        source_ip: Optional[str] = None
    ) -> List[IncidentModel]:
        """Lists incidents filtered by status, severity, or source IP address."""
        query = db.query(IncidentModel)
        if status:
            query = query.filter(IncidentModel.status == status)
        if severity:
            query = query.filter(IncidentModel.severity == severity)
        if source_ip:
            query = query.filter(IncidentModel.source_ip == source_ip)
        return query.order_by(IncidentModel.created_at.desc()).all()

    @staticmethod
    def get_incidents_by_ip(db: Session, source_ip: str) -> List[IncidentModel]:
        """Lists all active and historical incidents associated with a specific host IP."""
        return db.query(IncidentModel).filter(IncidentModel.source_ip == source_ip).order_by(IncidentModel.created_at.desc()).all()

