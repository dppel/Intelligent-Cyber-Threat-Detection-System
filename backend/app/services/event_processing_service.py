# ==============================================================================
# EventProcessingService: Near Real-Time Telemetry Pipeline & Latency Engine
# ==============================================================================

import os
import time
import json
import asyncio
import pandas as pd
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session
from datetime import datetime, timezone

from app.storage.database import SecurityLogModel, BehavioralProfileModel, ThreatRankingModel
from app.storage.repository import ThreatRepository
from app.services.realtime_anomaly_service import RealtimeAnomalyService
from app.services.threat_stream_service import ThreatStreamService
from app.services.analytics_stream_service import AnalyticsStreamService
from app.websocket.websocket_manager import ws_manager
from src.anomaly_detection import CybersecurityFeatureEngineer
from src.anomaly_rules import CyberThreatRulesEngine
from app.utils.logging_config import logger

class EventProcessingService:
    """
    Coordinates the near real-time streaming ingestion pipeline.
    Parses logs, updates behavioral profiles, triggers Isolation Forest ML,
    applies heuristic rules, runs risk rankings, and broadcasts WebSocket delta updates.
    """

    # Performance Ingestion & Throughput Tracking
    _total_events_processed = 0
    _latency_history: List[float] = []

    @classmethod
    def get_performance_metrics(cls) -> Dict[str, Any]:
        """
        Exposes event throughput counts and average ingestion latency statistics.
        """
        avg_latency = sum(cls._latency_history) / len(cls._latency_history) if cls._latency_history else 0.0
        return {
            "total_events_processed": cls._total_events_processed,
            "average_latency_ms": round(avg_latency, 2),
            "latency_history_len": len(cls._latency_history)
        }

    @classmethod
    async def process_incoming_event(cls, db: Session, event: Dict[str, Any], log_type: str) -> Dict[str, Any]:
        """
        Processes a single security event in near real-time.
        Saves raw log, performs dynamic profiling, runs ML and Rules,
        recalculates dynamic Threat Scores, and broadcasts via WebSockets.
        """
        start_time = time.time()
        cls._total_events_processed += 1

        source_ip = event.get("source_ip")
        if not source_ip:
            logger.warning("[Ingest] Received event with missing source IP.")
            return {"status": "error", "message": "Missing source IP"}

        logger.info(f"[Ingest] Real-time event received from IP {source_ip} (Type: {log_type})")

        # Check if source IP is actively quarantined by dynamic firewall
        if ThreatRepository.is_ip_quarantined(db, source_ip):
            logger.warning(f"[Firewall] Short-circuiting quarantined host: {source_ip} (Type: {log_type})")
            
            # Persist blocked log with "Blocked" status
            try:
                blocked_log = {
                    "timestamp": event.get("timestamp") or datetime.utcnow().isoformat(),
                    "source_ip": source_ip,
                    "destination_ip": event.get("destination_ip"),
                    "username": event.get("username") or event.get("user_id"),
                    "status": "Blocked",
                    "bytes_sent": int(event.get("bytes_sent") or 0) if log_type == "network" else None,
                    "bytes_received": int(event.get("bytes_received") or 0) if log_type == "network" else None,
                    "dest_port": int(event.get("dest_port") or 0) if log_type == "network" else None
                }
                ThreatRepository.save_security_logs_bulk(db, [blocked_log], log_type)
            except Exception as e:
                logger.error(f"[Firewall] Failed to persist blocked log for {source_ip}: {str(e)}")
                db.rollback()

            # Broadcast firewall blocking details to live WebSockets feed
            latency_ms = (time.time() - start_time) * 1000
            cls._latency_history.append(latency_ms)
            if len(cls._latency_history) > 100:
                cls._latency_history.pop(0)

            perf = cls.get_performance_metrics()
            
            firewall_payload = {
                "type": "firewall_block",
                "log_type": log_type,
                "source_ip": source_ip,
                "timestamp": blocked_log["timestamp"],
                "firewall_action": "Blocked",
                "reason": "Host quarantined due to severe security threats.",
                "latency_ms": round(latency_ms, 2),
                "performance": perf
            }
            await ws_manager.broadcast(firewall_payload, "live")
            
            # Broadcast to live feed as standard blocked event
            event_payload = {
                "type": "event",
                "log_type": log_type,
                "source_ip": source_ip,
                "timestamp": blocked_log["timestamp"],
                "status": "Blocked",
                "details": f"Connection dropped by dynamic firewall.",
                "latency_ms": round(latency_ms, 2),
                "performance": perf
            }
            await ws_manager.broadcast(event_payload, "live")

            return {
                "status": "blocked",
                "latency_ms": round(latency_ms, 2),
                "anomaly_detected": False,
                "risk_tier": "Quarantined"
            }

        # 1. Persist the raw security log into the SQLite DB
        try:
            # Re-map/normalize fields to match DB insert requirements
            normalized_log = {
                "timestamp": event.get("timestamp") or datetime.utcnow().isoformat(),
                "source_ip": source_ip,
                "destination_ip": event.get("destination_ip"),
                "username": event.get("username") or event.get("user_id"),
                "status": event.get("status") or event.get("login_status"),
                "bytes_sent": int(event.get("bytes_sent") or 0) if log_type == "network" else None,
                "bytes_received": int(event.get("bytes_received") or 0) if log_type == "network" else None,
                "dest_port": int(event.get("dest_port") or 0) if log_type == "network" else None
            }
            ThreatRepository.save_security_logs_bulk(db, [normalized_log], log_type)
        except Exception as e:
            logger.error(f"[Ingest] Failed to persist raw log for IP {source_ip}: {str(e)}")
            db.rollback()
            return {"status": "error", "message": "DB Persistence Error"}

        # 2. Retrieve historical logs specifically for this source IP to update profile
        try:
            logs_q = db.query(SecurityLogModel).filter(
                SecurityLogModel.source_ip == source_ip,
                SecurityLogModel.log_type == log_type
            ).all()
            logs_list = [l.to_dict() for l in logs_q]
            df_ip_logs = pd.DataFrame(logs_list)
        except Exception as e:
            logger.error(f"[Ingest] Database retrieval error for IP {source_ip}: {str(e)}")
            return {"status": "error", "message": "DB Retrieval Error"}

        # 3. Dynamic Feature Engineering specifically for this host
        df_profile = pd.DataFrame()
        if log_type == "auth":
            # Rename columns to match what aggregate_auth_features expects
            df_logs_mapped = df_ip_logs.rename(columns={"status": "login_status", "username": "user_id"}).copy()
            df_profile = CybersecurityFeatureEngineer.aggregate_auth_features(df_logs_mapped)
        elif log_type == "network":
            # Rename columns to match aggregate_network_features expectations
            df_logs_mapped = df_ip_logs.rename(columns={"destination_ip": "dest_ip"}).copy()
            df_profile = CybersecurityFeatureEngineer.aggregate_network_features(df_logs_mapped)

        # 4. Asynchronous non-blocking Machine Learning inference
        is_anomaly = 1
        anomaly_score = 0.0
        anomaly_confidence = 0.0
        
        if not df_profile.empty:
            if log_type == "auth":
                df_profile = await RealtimeAnomalyService.predict_auth_anomalies_async(df_profile)
            elif log_type == "network":
                df_profile = await RealtimeAnomalyService.predict_net_anomalies_async(df_profile)

            # Extract prediction outputs safely
            if not df_profile.empty and "is_anomaly" in df_profile.columns:
                is_anomaly = int(df_profile["is_anomaly"].iloc[0])
                anomaly_score = float(df_profile["anomaly_score"].iloc[0])
                anomaly_confidence = float(df_profile["anomaly_confidence"].iloc[0])

        # 5. Persist the updated Behavioral Profile to the DB (Clean IP-targeted Upsert)
        try:
            if not df_profile.empty:
                profile_row = df_profile.iloc[0]
                total = int(profile_row.get("total_events") or profile_row.get("total_logins") or profile_row.get("total_flows") or 0)
                ooh = float(profile_row.get("out_of_hours_ratio") or 0.0)

                # Gather rest of the metrics to serialize and convert numpy types to native Python scalars
                core_keys = {"source_ip", "profile_type", "total_events", "total_logins", "total_flows", "out_of_hours_ratio"}
                extra_metrics = {}
                for k, v in profile_row.items():
                    if k not in core_keys:
                        if hasattr(v, "item") and not isinstance(v, str):
                            extra_metrics[k] = v.item()
                        elif isinstance(v, (int, float)):
                            extra_metrics[k] = v
                        else:
                            try:
                                extra_metrics[k] = int(v)
                            except (TypeError, ValueError):
                                try:
                                    extra_metrics[k] = float(v)
                                except (TypeError, ValueError):
                                    extra_metrics[k] = str(v)

                extra_metrics["is_anomaly"] = int(is_anomaly) if hasattr(is_anomaly, "item") else int(is_anomaly)
                extra_metrics["anomaly_score"] = float(anomaly_score) if hasattr(anomaly_score, "item") else float(anomaly_score)
                extra_metrics["anomaly_confidence"] = float(anomaly_confidence) if hasattr(anomaly_confidence, "item") else float(anomaly_confidence)

                existing_profile = db.query(BehavioralProfileModel).filter(
                    BehavioralProfileModel.source_ip == source_ip,
                    BehavioralProfileModel.profile_type == log_type
                ).first()

                if existing_profile:
                    existing_profile.total_events = total
                    existing_profile.out_of_hours_ratio = ooh
                    existing_profile.metrics_json = json.dumps(extra_metrics)
                else:
                    new_profile = BehavioralProfileModel(
                        source_ip=source_ip,
                        profile_type=log_type,
                        total_events=total,
                        out_of_hours_ratio=ooh,
                        metrics_json=json.dumps(extra_metrics)
                    )
                    db.add(new_profile)
                db.commit()
        except Exception as e:
            logger.error(f"[Ingest] Behavioral profile persistence failed for IP {source_ip}: {str(e)}")
            db.rollback()

        # 6. Apply rules on all IP logs to detect signature violations
        # Fetch other logs from DB for rules engines
        try:
            all_logs_q = db.query(SecurityLogModel).filter(SecurityLogModel.source_ip == source_ip).all()
            df_ip_all_logs = pd.DataFrame([l.to_dict() for l in all_logs_q])
            
            df_ip_auth = df_ip_all_logs[df_ip_all_logs["log_type"] == "auth"].rename(columns={"status": "login_status", "username": "user_id"}).copy()
            df_ip_net = df_ip_all_logs[df_ip_all_logs["log_type"] == "network"].rename(columns={"destination_ip": "dest_ip"}).copy()
        except Exception as e:
            logger.error(f"[Ingest] Rule verification logs fetch failed: {str(e)}")
            df_ip_auth = pd.DataFrame()
            df_ip_net = pd.DataFrame()

        alerts = []
        if not df_ip_auth.empty:
            bf_alerts = CyberThreatRulesEngine.detect_brute_force(df_ip_auth)
            if not bf_alerts.empty:
                alerts.append(bf_alerts)
        if not df_ip_net.empty:
            ps_alerts = CyberThreatRulesEngine.detect_port_scanning(df_ip_net)
            ex_alerts = CyberThreatRulesEngine.detect_data_exfiltration(df_ip_net)
            web_alerts = CyberThreatRulesEngine.detect_web_exploit_scanning(df_ip_net)
            ldap_alerts = CyberThreatRulesEngine.detect_suspicious_outbound_ldap(df_ip_net)
            if not ps_alerts.empty:
                alerts.append(ps_alerts)
            if not ex_alerts.empty:
                alerts.append(ex_alerts)
            if not web_alerts.empty:
                alerts.append(web_alerts)
            if not ldap_alerts.empty:
                alerts.append(ldap_alerts)

        consolidated_alerts = pd.concat(alerts, ignore_index=True) if alerts else pd.DataFrame()

        # 7. Dynamic threat scoring ranking updates (Clean IP-targeted Upsert)
        # Fetch auth and net profiles for scoring
        try:
            profile_auth_obj = db.query(BehavioralProfileModel).filter(
                BehavioralProfileModel.source_ip == source_ip,
                BehavioralProfileModel.profile_type == "auth"
            ).first()
            df_auth_prof = pd.DataFrame([profile_auth_obj.to_dict()]) if profile_auth_obj else pd.DataFrame()

            profile_net_obj = db.query(BehavioralProfileModel).filter(
                BehavioralProfileModel.source_ip == source_ip,
                BehavioralProfileModel.profile_type == "network"
            ).first()
            df_net_prof = pd.DataFrame([profile_net_obj.to_dict()]) if profile_net_obj else pd.DataFrame()
        except Exception as e:
            logger.error(f"[Ingest] Scoring profiles load failure: {str(e)}")
            df_auth_prof = pd.DataFrame()
            df_net_prof = pd.DataFrame()

        try:
            rankings = await ThreatStreamService.calculate_hybrid_scores_async(
                db, df_auth_prof, df_net_prof, consolidated_alerts
            )
        except Exception as e:
            logger.error(f"[Ingest] Real-time threat calculation failed: {str(e)}")
            rankings = []

        # Find rankings dictionary for this IP specifically
        ip_ranking = next((r for r in rankings if r["source_ip"] == source_ip), None)

        # Check if host ranking hit "Critical" tier for automated firewall quarantine
        if ip_ranking and ip_ranking.get("risk_tier") == "Critical":
            if not ThreatRepository.is_ip_quarantined(db, source_ip):
                logger.error(f"[Firewall] AUTOMATED QUARANTINE TRIGGERED: Host {source_ip} (Threat Score: {ip_ranking['threat_score']}) reached CRITICAL risk tier.")
                
                reason = f"Automated: threat score {ip_ranking['threat_score']:.1f} hit Critical threshold."
                ThreatRepository.quarantine_ip(
                    db=db,
                    ip=source_ip,
                    status="Quarantined",
                    reason=reason,
                    action_type="Automated"
                )

                # Trigger auto incident ticket creation under investigation engine
                try:
                    from app.investigation.incident_service import IncidentService
                    from app.services.intelligence_service import IntelligenceService
                    intel = IntelligenceService.get_or_compute_host_intelligence(db, source_ip)
                    prob = intel.get("escalation_probability", 0.9) if intel else 0.9
                    IncidentService.auto_create_incident_on_threat(
                        db=db,
                        source_ip=source_ip,
                        probability=prob,
                        rules_violated=ip_ranking.get("rule_violations", [])
                    )
                except Exception as inc_ex:
                    logger.error(f"[Incident] Auto-incident generation failed: {str(inc_ex)}")

                # Broadcast mitigation update to live WebSocket dashboard
                mitigation_payload = {
                    "type": "mitigation_alert",
                    "source_ip": source_ip,
                    "status": "Quarantined",
                    "reason": reason,
                    "action_type": "Automated",
                    "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
                }
                asyncio.create_task(ws_manager.broadcast(mitigation_payload, "live"))

                # Simulated SIEM Webhook trigger
                siem_webhook_url = os.getenv("SIEM_WEBHOOK_URL")
                if siem_webhook_url:
                    logger.info(f"[SIEM Webhook] Dispatching incident payload for {source_ip} to webhook {siem_webhook_url}...")
                    asyncio.create_task(cls._dispatch_siem_webhook(siem_webhook_url, mitigation_payload))
                else:
                    logger.info("[SIEM Webhook] No webhook URL configured. Simulated SIEM Alert logged successfully.")

        # 8. Compute latencies and throughput stats
        end_time = time.time()
        latency_ms = (end_time - start_time) * 1000
        cls._latency_history.append(latency_ms)
        if len(cls._latency_history) > 100:  # Bound memory footprint
            cls._latency_history.pop(0)

        perf = cls.get_performance_metrics()
        logger.info(
            f"[Ingest] Completed real-time event pipeline for IP {source_ip} in {latency_ms:.2f}ms. "
            f"Throughput: {perf['total_events_processed']} events, Avg Latency: {perf['average_latency_ms']}ms."
        )

        # 9. Perform WebSockets Broadcasts asynchronously
        # Broadcast the raw event info
        event_payload = {
            "type": "event",
            "log_type": log_type,
            "source_ip": source_ip,
            "timestamp": normalized_log["timestamp"],
            "details": f"Raw {log_type} activity detected.",
            "latency_ms": round(latency_ms, 2),
            "performance": perf
        }
        await ws_manager.broadcast(event_payload, "live")

        # Broadcast anomaly outliers
        if is_anomaly == -1:
            anomaly_payload = {
                "type": "anomaly",
                "source_ip": source_ip,
                "profile_type": log_type,
                "total_events": total,
                "out_of_hours_ratio": ooh,
                "is_anomaly": -1,
                "anomaly_score": round(anomaly_score, 4),
                "anomaly_confidence": round(anomaly_confidence, 4)
            }
            await ws_manager.broadcast(anomaly_payload, "anomalies")
            await ws_manager.broadcast(anomaly_payload, "live")

        # Broadcast threat updates
        if ip_ranking:
            threat_payload = {
                "type": "threat",
                "source_ip": source_ip,
                "threat_score": round(ip_ranking["threat_score"], 2),
                "risk_tier": ip_ranking["risk_tier"],
                "rule_violations": ip_ranking["rule_violations"],
                "auth_confidence": round(ip_ranking["auth_confidence"], 4),
                "net_confidence": round(ip_ranking["net_confidence"], 4),
                "last_updated": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            }
            await ws_manager.broadcast(threat_payload, "threats")
            await ws_manager.broadcast(threat_payload, "live")

        # Re-query updated analytics aggregates and broadcast minimal deltas
        try:
            analytics_metrics = await AnalyticsStreamService.get_summary_metrics_async(db)
            if analytics_metrics:
                analytics_payload = {
                    "type": "analytics",
                    "data": analytics_metrics
                }
                await ws_manager.broadcast(analytics_payload, "analytics")
                await ws_manager.broadcast(analytics_payload, "live")
        except Exception as e:
            logger.error(f"[Ingest] WebSocket analytics aggregate broadcast failure: {str(e)}")

        return {
            "status": "success",
            "latency_ms": round(latency_ms, 2),
            "anomaly_detected": is_anomaly == -1,
            "risk_tier": ip_ranking["risk_tier"] if ip_ranking else "Low"
        }

    @classmethod
    async def _dispatch_siem_webhook(cls, url: str, payload: Dict[str, Any]):
        """Dispatches an incident alert payload to an external SIEM endpoint safely."""
        import urllib.request
        import json
        try:
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST"
            )
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(None, lambda: urllib.request.urlopen(req, timeout=5.0).read())
            logger.info(f"[SIEM Webhook] Alert successfully dispatched to SIEM: {url}")
        except Exception as e:
            logger.error(f"[SIEM Webhook] Failed to deliver webhook alert: {str(e)}")
