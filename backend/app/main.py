import time
import logging
import asyncio
from fastapi import FastAPI, Depends, HTTPException, status, UploadFile, File, Form, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from contextlib import asynccontextmanager
from typing import Optional, List, Dict, Any

from app.storage.database import init_db, SessionLocal
from app.storage.repository import ThreatRepository
from app.services.anomaly_service import AnomalyService
from app.schemas.analytics_schema import SystemStatusSchema

# Import modular routers
from app.routes import analytics, anomalies, threats, reports, monitoring, mitigation, predictions, behavior, explanations, intelligence, investigation, contextual, strategic, workflows, orchestration, fusion, governance, forecasting
from app.websocket import websocket_routes, event_stream
from app.utils.logging_config import setup_production_logging
from app.monitoring.performance_monitor import LatencyTrackingMiddleware

# Initialize production logging on startup
setup_production_logging()
logger = logging.getLogger("ThreatDetector")

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Handles startup relational table builds and hot-loading machine learning models."""
    logger.info("Starting up Intelligent Cyber Threat Detection API...")
    init_db()
    
    # Ensure database indexes and log system startup
    try:
        from app.optimization.analytics_optimizer import AnalyticsOptimizer
        from app.audit.audit_service import AuditService
        with SessionLocal() as db:
            AnalyticsOptimizer.ensure_indexes(db)
            # Register active model metadata baseline if not exists
            from app.mlops.model_metadata import ModelRegistrationRequest
            from app.mlops.model_registry import ModelRegistry
            if not ModelRegistry.get_active_model(db, "threat_classifier"):
                ModelRegistry.register_model(
                    db,
                    ModelRegistrationRequest(
                        model_name="threat_classifier",
                        version="v1.0.0-baseline",
                        features=[
                            "failed_login_ratio", "out_of_hours_ratio", "unique_users_targeted",
                            "total_logins", "failed_logins", "total_flows", "total_bytes_sent",
                            "total_bytes_received", "bytes_sent_per_flow_avg", "unique_ports_contacted",
                            "scanned_ports_ratio", "rules_violated_count", "isolation_forest_confidence"
                        ],
                        metrics={"accuracy": 0.95, "f1_score": 0.92},
                        active=True
                    )
                )
            AuditService.log_system_startup(db, {"detail": "FastAPI backend startup initialized", "environment": "production"})
    except Exception as e:
        logger.error(f"Failed during lifespan DB indexing or startup audit logging: {e}")
        
    AnomalyService.load_models()
    
    # Load/train the predictive threat model on startup
    from app.services.prediction_service import PredictionService
    PredictionService.get_predictor()
    
    # Launch dynamic real-time telemetry simulation in the background
    event_stream.simulation_task = asyncio.create_task(event_stream.start_simulation_loop())
    
    yield

    
    logger.info("Shutting down Intelligent Cyber Threat Detection API...")
    # Clean termination of the simulator loop
    if event_stream.simulation_task:
        event_stream.simulation_task.cancel()
        try:
            await event_stream.simulation_task
        except asyncio.CancelledError:
            logger.info("Background telemetry simulator cancelled cleanly.")

# Initialize FastAPI application with descriptive specifications
app = FastAPI(
    title="Modular Intelligent Cyber Threat Detection API",
    description="Production-grade AI and Rules-Engine Cybersecurity Threat Analytics and Anomaly Detection Backend Platform.",
    version="1.2.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan
)

# Register LatencyTrackingMiddleware
app.add_middleware(LatencyTrackingMiddleware)

# Sanitize unhandled exceptions globally to prevent diagnostic leaks
@app.exception_handler(Exception)
async def generic_exception_handler(request: Request, exc: Exception):
    logger.exception(f"Unhandled system exception: {exc}")
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "An internal server error occurred. Transaction telemetry recorded."}
    )

# Enable CORS for cross-origin web browser queries (Flutter Web compatibility)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Add transaction-duration request-logging middleware
@app.middleware("http")
async def log_requests_middleware(request: Request, call_next):
    start_time = time.time()
    try:
        response = await call_next(request)
        process_time = (time.time() - start_time) * 1000
        logger.info(
            f"API Traffic: {request.method} {request.url.path} - "
            f"Status: {response.status_code} - "
            f"Duration: {process_time:.2f}ms"
        )
        return response
    except Exception as e:
        process_time = (time.time() - start_time) * 1000
        logger.error(
            f"API Exception: {request.method} {request.url.path} - "
            f"Failed: {str(e)} - "
            f"Duration: {process_time:.2f}ms"
        )
        raise e

# Dependency to fetch dynamic database session
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# Mount the clean modular routers
app.include_router(analytics.router, prefix="/analytics")
app.include_router(anomalies.router, prefix="/anomalies")
app.include_router(threats.router, prefix="/threats")
app.include_router(reports.router, prefix="/reports")
app.include_router(mitigation.router, prefix="/mitigation")
app.include_router(predictions.router)
app.include_router(behavior.router)
app.include_router(explanations.router)
app.include_router(intelligence.router)
app.include_router(investigation.router)
app.include_router(contextual.router)
app.include_router(strategic.router)
app.include_router(workflows.router)
app.include_router(orchestration.router)
app.include_router(fusion.router)
app.include_router(governance.router)
app.include_router(forecasting.router)
app.include_router(monitoring.router) # Mounts /health and /status directly at the base path
app.include_router(websocket_routes.router) # Mounts /ws endpoints




# Root / health status endpoint
@app.get("/", response_model=SystemStatusSchema, tags=["System"])
def get_system_status(db: Session = Depends(get_db)):
    """Health check endpoint exposing system counters and model load states."""
    try:
        counts = ThreatRepository.get_counts(db)
        crit_count = ThreatRepository.get_active_criticals_count(db)
        loaded_states = AnomalyService.get_loaded_states()
        
        return {
            "status": "healthy",
            "database_records": counts,
            "active_criticals": crit_count,
            "models_loaded": loaded_states
        }
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Health status database checks failed: {e}"
        )


# ==============================================================================
# LEGACY BACKWARD COMPATIBILITY ENDPOINTS
# Exposes legacy routes to ensure zero-downtime transition and pass older tests
# ==============================================================================

@app.post("/logs/upload", tags=["Legacy Compatibility"], include_in_schema=False)
async def legacy_upload(
    log_type: str = Form(..., description="auth or network"),
    file: UploadFile = File(...),
    db: Session = Depends(get_db)
):
    from app.routes.anomalies import upload_security_log
    from fastapi import UploadFile, File, Form
    return await upload_security_log(log_type=log_type, file=file, db=db)


@app.get("/threats", tags=["Legacy Compatibility"], include_in_schema=False)
def legacy_get_threats(
    risk_tier: Optional[str] = None, 
    limit: int = 100, 
    db: Session = Depends(get_db)
):
    from app.routes.threats import get_threats
    return get_threats(risk_tier=risk_tier, limit=limit, db=db)


@app.get("/hosts/{ip}", tags=["Legacy Compatibility"], include_in_schema=False)
def legacy_get_host_details(ip: str, db: Session = Depends(get_db)):
    from app.routes.threats import get_host_details
    return get_host_details(ip=ip, db=db)


@app.post("/models/retrain", tags=["Legacy Compatibility"], include_in_schema=False)
def legacy_retrain_models(db: Session = Depends(get_db)):
    from app.routes.anomalies import retrain_anomaly_models
    return retrain_anomaly_models(db=db)
