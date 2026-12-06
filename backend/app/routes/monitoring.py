import time
import os
import sys
import platform
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from sqlalchemy.sql import text
from typing import Dict, Any, List, Optional

from app.storage.database import get_db_context
from app.services.anomaly_service import AnomalyService
from app.storage.repository import ThreatRepository

from app.monitoring.metrics import SystemMetricsCollector
from app.monitoring.health_checks import HealthChecker
from app.optimization.analytics_optimizer import AnalyticsOptimizer
from app.mlops.model_metadata import ModelRegistrationRequest
from app.mlops.model_registry import ModelRegistry
from app.audit.audit_service import AuditService

router = APIRouter(tags=["Monitoring"])

# Track application startup time
START_TIME = time.time()

def get_db():
    with get_db_context() as db:
        yield db

@router.get("/health", response_model=Dict[str, Any])
def get_health(db: Session = Depends(get_db)):
    """
    Lightweight health check for automated liveness and readiness probes.
    Ensures that the backend is operational and the database connection is alive.
    """
    try:
        # Perform a fast raw query against SQLite
        db.execute(text("SELECT 1"))
        db_status = "connected"
    except Exception as e:
        db_status = f"disconnected: {str(e)}"
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Database connectivity failed: {str(e)}"
        )

    return {
        "status": "healthy",
        "timestamp": time.time(),
        "database": db_status
    }

@router.get("/status", response_model=Dict[str, Any])
def get_status(db: Session = Depends(get_db)):
    """
    Detailed system status API for SOC analytics, logging status, 
    and operational diagnostic dashboards.
    """
    uptime = time.time() - START_TIME
    
    # 1. Check database connectivity and retrieve record sizes
    try:
        db.execute(text("SELECT 1"))
        db_connectivity = "connected"
        counts = ThreatRepository.get_counts(db)
        crit_count = ThreatRepository.get_active_criticals_count(db)
    except Exception as e:
        db_connectivity = f"error: {str(e)}"
        counts = {"auth_logs": 0, "network_flows": 0, "profiles": 0, "threat_ranks": 0}
        crit_count = 0

    # 2. Check loaded state and file existence of ML Models
    models_state = AnomalyService.get_loaded_states()
    
    # Safe checks for model file paths defined in anomaly service
    auth_trained = os.path.exists(AnomalyService.AUTH_MODEL_PATH) if hasattr(AnomalyService, 'AUTH_MODEL_PATH') else False
    net_trained = os.path.exists(AnomalyService.NET_MODEL_PATH) if hasattr(AnomalyService, 'NET_MODEL_PATH') else False

    return {
        "backend": {
            "status": "operational",
            "uptime_seconds": round(uptime, 2),
            "process_id": os.getpid(),
            "python_version": sys.version,
            "platform": platform.platform()
        },
        "database": {
            "status": db_connectivity,
            "record_counts": counts,
            "active_criticals": crit_count
        },
        "analytics_engine": {
            "auth_model_active": models_state.get("auth_isolation_forest", False),
            "network_model_active": models_state.get("network_isolation_forest", False),
            "auth_model_trained_on_disk": auth_trained,
            "network_model_trained_on_disk": net_trained,
            "isolation_forest_contamination_ratio": 0.03
        }
    }

@router.get("/metrics", response_model=Dict[str, Any])
def get_metrics(db: Session = Depends(get_db)):
    """
    Exposes compiled rolling application operational and database statistics in JSON format.
    """
    collector = SystemMetricsCollector.get_instance()
    metrics = collector.compile_metrics()
    
    # Enrich with optimized db dashboard counts
    optimized_counts = AnalyticsOptimizer.fetch_optimized_dashboard_counts(db)
    metrics["database_counts"] = optimized_counts
    
    return metrics

@router.get("/system/performance", response_model=Dict[str, Any])
def get_performance_diagnostics(db: Session = Depends(get_db)):
    """
    Exposes average/P95 API and ML inference latencies, cache ratios, and deep health diagnostics.
    """
    diagnostics = HealthChecker.run_full_diagnostics(db)
    collector = SystemMetricsCollector.get_instance()
    metrics = collector.compile_metrics()
    
    # Resource metrics using psutil if available
    try:
        import psutil
        process = psutil.Process(os.getpid())
        memory_usage_mb = process.memory_info().rss / (1024 * 1024)
        cpu_percent = process.cpu_percent(interval=None)
    except Exception:
        memory_usage_mb = 0.0
        cpu_percent = 0.0
        
    return {
        "status": diagnostics["status"],
        "diagnostics": diagnostics,
        "api_latencies": metrics["api_latencies_ms"],
        "inference_latencies": metrics["inference_latencies_ms"],
        "cache_ratio": metrics["cache_telemetry"]["hit_ratio"],
        "system_resources": {
            "memory_usage_mb": round(memory_usage_mb, 2),
            "cpu_utilization_percent": round(cpu_percent, 2),
            "uptime_seconds": round(time.time() - START_TIME, 2)
        }
    }

@router.post("/mlops/register", status_code=status.HTTP_201_CREATED)
def register_model(request: ModelRegistrationRequest, db: Session = Depends(get_db)):
    """
    Registers a new ML model or model version into the in-DB registry.
    """
    try:
        registered = ModelRegistry.register_model(db, request)
        AuditService.log_event(
            db=db,
            action="model_registration",
            actor="operator",
            details={"model_name": request.model_name, "version": request.version, "metrics": request.metrics}
        )
        return registered
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Model registration failed: {str(e)}"
        )

@router.get("/mlops/models", response_model=List[Dict[str, Any]])
def list_registered_models(db: Session = Depends(get_db)):
    """
    Retrieves the complete model version history.
    """
    return ModelRegistry.list_models(db)

@router.get("/audit/logs", response_model=List[Dict[str, Any]])
def get_audit_trail(
    action: Optional[str] = None,
    actor: Optional[str] = None,
    ip_address: Optional[str] = None,
    limit: int = 100,
    db: Session = Depends(get_db)
):
    """
    Retrieves a historical list of platform audit logs.
    """
    return AuditService.fetch_audit_logs(
        db=db,
        limit=limit,
        action=action,
        actor=actor,
        ip_address=ip_address
    )

