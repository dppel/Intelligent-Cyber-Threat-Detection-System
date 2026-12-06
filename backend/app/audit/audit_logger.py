import os
import json
import logging
from datetime import datetime, timezone
from typing import Dict, Any, Optional

class JSONLinesRotator:
    """Writes structured JSON Lines logs to a specified file with proper safety."""
    
    def __init__(self, filepath: str):
        self.filepath = filepath
        # Ensure parent directories exist
        os.makedirs(os.path.dirname(os.path.abspath(filepath)), exist_ok=True)

    def log(self, action: str, actor: str, ip_address: Optional[str], status: str, details: Dict[str, Any]):
        """Appends a new JSON log line to the file."""
        log_entry = {
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "action": action,
            "actor": actor,
            "ip_address": ip_address,
            "status": status,
            "details": details
        }
        
        try:
            with open(self.filepath, "a", encoding="utf-8") as f:
                f.write(json.dumps(log_entry) + "\n")
        except Exception as e:
            # Fallback to standard logging if file write fails
            logging.error(f"Failed to write to audit log file {self.filepath}: {e}")

# Default path for production
PROJECT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
LOG_FILEPATH = os.path.join(PROJECT_DIR, "logs", "audit.json")
audit_file_logger = JSONLinesRotator(LOG_FILEPATH)
