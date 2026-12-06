from fastapi import APIRouter, Depends, File, UploadFile, Form, HTTPException, status
from sqlalchemy.orm import Session
from typing import List, Dict, Any

from app.storage.database import SessionLocal, BehavioralProfileModel
from app.schemas.anomaly_schema import AnomalyEventSchema
from app.services.analytics_service import AnalyticsService
from app.services.processing_service import ProcessingService
from app.services.anomaly_service import AnomalyService

router = APIRouter(
    tags=["Anomalies"]
)

# Dependency to fetch dynamic database session
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@router.get("/", response_model=List[AnomalyEventSchema])
def get_flagged_anomalies(db: Session = Depends(get_db)):
    """Retrieves all source IP behavioral profiles currently flagged as anomalies by scikit-learn models."""
    try:
        return AnalyticsService.get_anomaly_events(db)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to query flagged anomalies: {e}"
        )


@router.post("/upload")
async def upload_security_log(
    log_type: str = Form(..., description="Type of logs inside the file. Must be 'auth' or 'network'"),
    file: UploadFile = File(..., description="CSV file containing login_logs or network_traffic records"),
    db: Session = Depends(get_db)
):
    """
    Accepts raw CSV files, executes schema validation, cleans records via preprocessor,
    appends rows to SQLite, and runs the risk scoring engine automatically.
    """
    try:
        count = ProcessingService.preprocess_and_persist_logs(db, file, log_type)
        # Update metrics collector
        from app.monitoring.metrics import SystemMetricsCollector
        SystemMetricsCollector.get_instance().record_log_ingested(count)
        
        # Log to AuditService
        from app.audit.audit_service import AuditService
        AuditService.log_event(
            db=db,
            action="log_ingestion",
            actor="operator",
            details={"log_type": log_type, "count": count, "filename": file.filename}
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed during file processing checks: {e}"
        )

    # Recalculate complete scoring pipeline
    try:
        ProcessingService.run_threat_calculation_pipeline(db)
    except Exception as pipe_err:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Logs ingested successfully, but threat pipeline calculation failed: {pipe_err}"
        )

    return {
        "message": f"Successfully ingested {count} {log_type} logs. Threat scoring models recalculated."
    }


@router.post("/retrain")
def retrain_anomaly_models(db: Session = Depends(get_db)):
    """
    Pulls all calculated features from profiles, refits both 
    Isolation Forest classifiers, saves them, and hot-updates memory references.
    """
    from app.websocket import event_stream
    event_stream.is_paused = True
    
    try:
        auth_profs = db.query(BehavioralProfileModel).filter(BehavioralProfileModel.profile_type == "auth").all()
        net_profs = db.query(BehavioralProfileModel).filter(BehavioralProfileModel.profile_type == "network").all()
        
        if not auth_profs and not net_profs:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot train models: No behavioral profiles exist in the database yet. Ingest logs first."
            )

        retrained_keys = []
        
        # Train Auth Model
        if auth_profs:
            auth_data = [p.to_dict() for p in auth_profs]
            df_auth = import_pandas().DataFrame(auth_data)
            AnomalyService.train_auth_model(df_auth)
            retrained_keys.append("auth_isolation_forest")
            
        # Train Network Model
        if net_profs:
            net_data = [p.to_dict() for p in net_profs]
            df_net = import_pandas().DataFrame(net_data)
            AnomalyService.train_net_model(df_net)
            retrained_keys.append("network_isolation_forest")
            
        # Rerun threat scoring over database using updated models
        ProcessingService.run_threat_calculation_pipeline(db)
        
        # Log to AuditService
        from app.audit.audit_service import AuditService
        AuditService.log_event(
            db=db,
            action="model_retraining",
            actor="operator",
            details={"retrained_models": retrained_keys}
        )
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed during model retraining pipelines: {e}"
        )
    finally:
        event_stream.is_paused = False
        
    return {
        "message": f"Successfully retrained models: {retrained_keys}.",
        "status": "active"
    }

def import_pandas():
    import pandas as pd
    return pd
