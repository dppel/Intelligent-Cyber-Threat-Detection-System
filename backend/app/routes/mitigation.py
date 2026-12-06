import logging
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import List

from app.storage.database import SessionLocal, QuarantineModel
from app.storage.repository import ThreatRepository
from app.schemas.mitigation_schema import QuarantineRequest, ReleaseRequest, QuarantineResponse
from app.websocket.websocket_manager import ws_manager

logger = logging.getLogger("ThreatDetector")

router = APIRouter(
    tags=["Mitigation"]
)

# Dependency to fetch dynamic database session
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@router.get("/active", response_model=List[QuarantineResponse])
def get_active_quarantines(db: Session = Depends(get_db)):
    """Retrieves all host IPs currently quarantined by the dynamic firewall."""
    try:
        return ThreatRepository.get_active_quarantine_ips(db)
    except Exception as e:
        logger.error(f"[API] Failed to fetch active quarantines: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Database query failed: {e}"
        )


@router.get("/logs", response_model=List[QuarantineResponse])
def get_quarantine_logs(limit: int = 100, db: Session = Depends(get_db)):
    """Fetches historical quarantine status change and release logs."""
    try:
        return ThreatRepository.fetch_quarantine_logs(db, limit=limit)
    except Exception as e:
        logger.error(f"[API] Failed to fetch quarantine logs: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Database query failed: {e}"
        )


@router.post("/quarantine", response_model=QuarantineResponse)
async def quarantine_host(payload: QuarantineRequest, db: Session = Depends(get_db)):
    """Manually places a host IP under quarantine, updating firewall policies."""
    try:
        reason = payload.reason or "Manual quarantine action executed by SOC operator."
        record = ThreatRepository.quarantine_ip(
            db=db,
            ip=payload.source_ip,
            status="Quarantined",
            reason=reason,
            action_type="Manual"
        )
        
        # Broadcast mitigation update to live WebSocket dashboard
        mitigation_payload = {
            "type": "mitigation_alert",
            "source_ip": payload.source_ip,
            "status": "Quarantined",
            "reason": reason,
            "action_type": "Manual",
            "timestamp": record.updated_at.isoformat()
        }
        await ws_manager.broadcast(mitigation_payload, "live")
        
        logger.info(f"[Firewall] Host {payload.source_ip} manually placed in quarantine.")
        return record.to_dict()
    except Exception as e:
        logger.error(f"[API] Failed to quarantine host {payload.source_ip}: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Quarantine action failed: {e}"
        )


@router.post("/release", response_model=QuarantineResponse)
async def release_host(payload: ReleaseRequest, db: Session = Depends(get_db)):
    """Removes a host IP from quarantine, restoring its standard network access rules."""
    try:
        # Verify first if currently quarantined
        existing = db.query(QuarantineModel).filter(
            QuarantineModel.source_ip == payload.source_ip,
            QuarantineModel.status == "Quarantined"
        ).first()
        
        if not existing:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Host {payload.source_ip} is not currently quarantined."
            )
            
        record = ThreatRepository.quarantine_ip(
            db=db,
            ip=payload.source_ip,
            status="Released",
            reason="Host released from quarantine manually by SOC operator.",
            action_type="Manual"
        )
        
        # Broadcast mitigation release update to live WebSocket dashboard
        mitigation_payload = {
            "type": "mitigation_alert",
            "source_ip": payload.source_ip,
            "status": "Released",
            "reason": "Host released from quarantine manually by SOC operator.",
            "action_type": "Manual",
            "timestamp": record.updated_at.isoformat()
        }
        await ws_manager.broadcast(mitigation_payload, "live")
        
        logger.info(f"[Firewall] Host {payload.source_ip} released from quarantine.")
        return record.to_dict()
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"[API] Failed to release host {payload.source_ip}: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Release action failed: {e}"
        )
