from fastapi import APIRouter, HTTPException, status, Depends
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
from datetime import datetime, timezone
from typing import List, Dict, Any
import os

from app.storage.database import get_db_context
from app.schemas.report_schema import ReportMetadataSchema
from app.services.reporting_service import ReportingService
from app.utils.logging_config import logger

router = APIRouter(
    tags=["Reports"]
)


@router.get("/", response_model=List[ReportMetadataSchema])
def get_reports_catalog():
    """Lists all available security analysis files, generated reports, distributions, and CSV datasets."""
    try:
        return ReportingService.list_available_reports()
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to generate reports catalog: {e}"
        )


@router.get("/download/{filename}")
def download_report_file(filename: str):
    """Downloads a compiled flat report asset (TXT summaries, CSV datasets, PNG graphs)."""
    filepath = ReportingService.get_report_filepath(filename)
    if not filepath or not os.path.exists(filepath):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Report file '{filename}' was not found inside the local storage archives."
        )

    # Determine standard media type
    if filename.endswith(".txt"):
        media = "text/plain"
    elif filename.endswith(".csv"):
        media = "text/csv"
    elif filename.endswith(".png"):
        media = "image/png"
    else:
        media = "application/octet-stream"

    return FileResponse(
        path=filepath,
        media_type=media,
        filename=filename
    )


@router.post("/generate/executive", response_model=Dict[str, Any])
def generate_executive_pdf_report(
    db: Session = Depends(get_db_context)
):
    """
    Computes SOC KPIs and active incidents list, compiles a C-level executive report 
    (PDF or responsive print-ready HTML fallback), and returns download metadata.
    """
    try:
        from app.reporting.executive_reports import ExecutiveReports
        from app.reporting.pdf_generator import PDFGenerator
        from app.investigation.incident_service import IncidentService
        
        # Calculate KPIs
        kpis = ExecutiveReports.calculate_soc_kpis(db)
        
        # Fetch active incidents
        incidents = IncidentService.list_incidents(db)
        
        # Define output directory
        reports_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "reports"))
        os.makedirs(reports_dir, exist_ok=True)
        
        # Generate report file
        filepath = PDFGenerator.generate_executive_report(kpis, incidents, reports_dir)
        filename = os.path.basename(filepath)
        
        return {
            "status": "success",
            "message": "Executive report compiled successfully.",
            "filename": filename,
            "filepath": filepath,
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        }
    except Exception as e:
        logger.error(f"API Error in POST /reports/generate/executive: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to compile executive report asset")


@router.get("/export/csv/{source_ip}")
def export_host_timeline_to_csv(
    source_ip: str,
    db: Session = Depends(get_db_context)
):
    """
    Assembles chronological security events timeline for an IP 
    and exports it as a downloadable CSV stream.
    """
    try:
        from app.investigation.timeline_builder import TimelineBuilder
        from app.reporting.analytics_exports import AnalyticsExports
        from fastapi.responses import Response
        
        timeline = TimelineBuilder.build_timeline(db, source_ip)
        csv_payload = AnalyticsExports.export_timeline_to_csv(timeline)
        
        headers = {
            "Content-Disposition": f"attachment; filename=timeline_{source_ip.replace('.', '_')}.csv"
        }
        return Response(content=csv_payload, media_type="text/csv", headers=headers)
    except Exception as e:
        logger.error(f"API Error in GET /reports/export/csv/{source_ip}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to export CSV timeline")


@router.get("/export/json/{source_ip}")
def export_host_timeline_to_json(
    source_ip: str,
    db: Session = Depends(get_db_context)
):
    """
    Assembles chronological security events timeline for an IP 
    and exports it as a downloadable JSON document.
    """
    try:
        from app.investigation.timeline_builder import TimelineBuilder
        from app.reporting.analytics_exports import AnalyticsExports
        from fastapi.responses import Response
        
        timeline = TimelineBuilder.build_timeline(db, source_ip)
        json_payload = AnalyticsExports.export_timeline_to_json(timeline)
        
        headers = {
            "Content-Disposition": f"attachment; filename=timeline_{source_ip.replace('.', '_')}.json"
        }
        return Response(content=json_payload, media_type="application/json", headers=headers)
    except Exception as e:
        logger.error(f"API Error in GET /reports/export/json/{source_ip}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to export JSON timeline")
