import os
import glob
from datetime import datetime
from typing import List, Dict, Any
from dotenv import load_dotenv

# Load env variables
load_dotenv()

# Define project-root reports directory path dynamically
ENV_REPORTS_DIR = os.getenv("REPORTS_DIR")
if ENV_REPORTS_DIR:
    REPORTS_DIR = os.path.abspath(ENV_REPORTS_DIR)
else:
    REPORTS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "reports"))

os.makedirs(REPORTS_DIR, exist_ok=True)



class ReportingService:
    """Manages tracking, compiling, and listing compiled flat reports."""

    @staticmethod
    def list_available_reports() -> List[Dict[str, Any]]:
        """Scans the reports/ folder and returns structured metadata for all files found."""
        # Find txt, csv, png files
        files_pattern = os.path.join(REPORTS_DIR, "*")
        matched_files = glob.glob(files_pattern)
        
        report_list = []
        for filepath in matched_files:
            if os.path.isdir(filepath):
                continue
                
            filename = os.path.basename(filepath)
            stat = os.stat(filepath)
            size = stat.st_size
            mod_time = datetime.fromtimestamp(stat.st_mtime)
            
            # Categorize MIME type
            if filename.endswith(".txt"):
                mime = "text/plain"
            elif filename.endswith(".csv"):
                mime = "text/csv"
            elif filename.endswith(".png"):
                mime = "image/png"
            else:
                mime = "application/octet-stream"

            report_list.append({
                "filename": filename,
                "timestamp": mod_time.strftime("%Y-%m-%d %H:%M:%S"),
                "size_bytes": size,
                "format": mime
            })
            
        # Order by newest first
        report_list.sort(key=lambda x: x["timestamp"], reverse=True)
        return report_list

    @staticmethod
    def get_report_filepath(filename: str) -> str:
        """Returns the full path to a file in the reports/ directory if it exists."""
        # Prevent directory traversal attacks by taking the basename
        clean_filename = os.path.basename(filename)
        full_path = os.path.join(REPORTS_DIR, clean_filename)
        
        if os.path.exists(full_path):
            return full_path
        return ""
