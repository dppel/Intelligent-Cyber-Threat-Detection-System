import io
import pandas as pd
from sqlalchemy.orm import Session
from fastapi import UploadFile, HTTPException, status

from src.preprocessing import SecurityDataPreprocessor
from src.anomaly_detection import CybersecurityFeatureEngineer
from src.anomaly_rules import CyberThreatRulesEngine
from app.storage.database import SecurityLogModel
from app.storage.repository import ThreatRepository
from app.services.anomaly_service import AnomalyService
from app.services.threat_service import ThreatService


class ProcessingService:
    """Manages raw logs validation, preprocessing, DB persistence, and pipeline coordination."""

    @staticmethod
    def preprocess_and_persist_logs(db: Session, file: UploadFile, log_type: str) -> int:
        """Reads CSV log stream, cleanses rows via preprocessor, and saves to database."""
        if log_type not in ["auth", "network"]:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid log_type parameter. Must be 'auth' or 'network'."
            )

        try:
            contents = file.file.read()
            # Reset stream pointer
            file.file.seek(0)
            df = pd.read_csv(io.BytesIO(contents))
        except Exception as e:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Failed to read file stream as CSV: {e}"
            )

        preprocessor = SecurityDataPreprocessor()
        
        try:
            if log_type == "auth":
                df_clean = preprocessor.preprocess_login_logs(df)
                
                log_records = []
                for _, row in df_clean.iterrows():
                    log_records.append({
                        "timestamp": row["timestamp"],
                        "source_ip": row["source_ip"],
                        "username": row["user_id"],
                        "status": row["login_status"]
                    })
            else:  # network
                df_clean = preprocessor.preprocess_network_traffic(df)
                
                log_records = []
                for _, row in df_clean.iterrows():
                    log_records.append({
                        "timestamp": row["timestamp"],
                        "source_ip": row["source_ip"],
                        "destination_ip": row["dest_ip"],
                        "dest_port": int(row["dest_port"]),
                        "bytes_sent": int(row["bytes_sent"]),
                        "bytes_received": int(row["bytes_received"])
                    })
                    
        except ValueError as val_err:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Log file columns fail validation checks: {val_err}"
            )
        except Exception as clean_err:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to clean and parse data records: {clean_err}"
            )

        # Persist raw preprocessed logs to SQLite DB
        try:
            ThreatRepository.save_security_logs_bulk(db, log_records, log_type)
        except Exception as db_err:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to save log entries to DB: {db_err}"
            )

        return len(log_records)

    @classmethod
    def run_threat_calculation_pipeline(cls, db: Session):
        """
        Runs feature engineering, signature rule matching, Isolation Forest ML inference,
        and hybrid scoring calculations over all DB records, persisting outcomes.
        """
        # 1. Fetch raw logs from database
        logs_q = db.query(SecurityLogModel).all()
        if not logs_q:
            return
            
        all_logs = [l.to_dict() for l in logs_q]
        df_all = pd.DataFrame(all_logs)
        
        df_auth_raw = df_all[df_all["log_type"] == "auth"]
        df_net_raw = df_all[df_all["log_type"] == "network"]
        
        # Format structures expected by features/rules engines
        # Auth formatting
        if not df_auth_raw.empty:
            df_auth = df_auth_raw.rename(columns={"status": "login_status", "username": "user_id"}).copy()
        else:
            df_auth = pd.DataFrame()
            
        # Network formatting
        if not df_net_raw.empty:
            df_net = df_net_raw.rename(columns={"destination_ip": "dest_ip", "dest_port": "dest_port"}).copy()
        else:
            df_net = pd.DataFrame()
            
        # 2. Perform Feature Engineering / Profiles
        df_auth_profiles = pd.DataFrame()
        df_net_profiles = pd.DataFrame()
        
        if not df_auth.empty:
            df_auth_profiles = CybersecurityFeatureEngineer.aggregate_auth_features(df_auth)
            # ML predictions are computed in memory, and profiles are saved via AnomalyService/ThreatRepository
            
        if not df_net.empty:
            df_net_profiles = CybersecurityFeatureEngineer.aggregate_network_features(df_net)

        # 3. Rule Signature Engine
        alerts = []
        if not df_auth.empty:
            bf_alerts = CyberThreatRulesEngine.detect_brute_force(df_auth)
            if not bf_alerts.empty:
                alerts.append(bf_alerts)
                
        if not df_net.empty:
            ps_alerts = CyberThreatRulesEngine.detect_port_scanning(df_net)
            ex_alerts = CyberThreatRulesEngine.detect_data_exfiltration(df_net)
            if not ps_alerts.empty:
                alerts.append(ps_alerts)
            if not ex_alerts.empty:
                alerts.append(ex_alerts)
                
        consolidated_alerts = pd.concat(alerts, ignore_index=True) if alerts else pd.DataFrame()
        
        # 4. Machine Learning Inference (Isolation Forest)
        # Auth inference
        if not df_auth_profiles.empty:
            df_auth_profiles = AnomalyService.predict_auth_anomalies(df_auth_profiles)
            
        # Network inference
        if not df_net_profiles.empty:
            df_net_profiles = AnomalyService.predict_net_anomalies(df_net_profiles)

        # Persist Behavioral Profiles
        if not df_auth_profiles.empty:
            ThreatRepository.save_behavioral_profiles_bulk(db, df_auth_profiles.to_dict(orient="records"), "auth")
        if not df_net_profiles.empty:
            ThreatRepository.save_behavioral_profiles_bulk(db, df_net_profiles.to_dict(orient="records"), "network")

        # 5. Hybrid Scoring Calculations
        ThreatService.calculate_hybrid_scores(db, df_auth_profiles, df_net_profiles, consolidated_alerts)
