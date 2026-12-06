import os
import time
from typing import Dict, Any
from sqlalchemy.orm import Session
from sqlalchemy import text
from app.mlops.model_registry import ModelRegistry

class HealthChecker:
    """Evaluates the readiness and runtime diagnostics of the entire platform's dependencies."""

    @staticmethod
    def check_database(db: Session) -> Dict[str, Any]:
        """Validates SQLite connection by executing a fast ping query."""
        start_time = time.time()
        try:
            db.execute(text("SELECT 1")).scalar()
            latency = (time.time() - start_time) * 1000
            return {
                "status": "healthy",
                "latency_ms": round(latency, 2)
            }
        except Exception as e:
            return {
                "status": "unhealthy",
                "error": str(e)
            }

    @staticmethod
    def check_ml_models(db: Session) -> Dict[str, Any]:
        """Checks if active threat intelligence models are registered and operational."""
        try:
            active_model = ModelRegistry.get_active_model(db, "threat_classifier")
            if active_model:
                return {
                    "status": "healthy",
                    "active_model": {
                        "name": active_model["model_name"],
                        "version": active_model["version"]
                    }
                }
            else:
                return {
                    "status": "warning",
                    "detail": "No active threat_classifier model registered. Using default/fallback heuristics."
                }
        except Exception as e:
            return {
                "status": "unhealthy",
                "error": str(e)
            }

    @staticmethod
    def check_storage_permissions() -> Dict[str, Any]:
        """Verifies if the platform has proper read and write access to directories."""
        diagnostics = {}
        
        # Directories to verify
        project_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
        paths_to_check = {
            "data_dir": os.path.join(project_dir, "data"),
            "logs_dir": os.path.join(project_dir, "logs")
        }
        
        for name, path in paths_to_check.items():
            if not os.path.exists(path):
                try:
                    os.makedirs(path, exist_ok=True)
                except Exception as e:
                    diagnostics[name] = {
                        "status": "unhealthy",
                        "path": path,
                        "error": f"Directory missing and failed to create: {e}"
                    }
                    continue
                    
            # Try to write and delete a small temporary file to confirm permissions
            temp_file = os.path.join(path, ".permission_test")
            try:
                with open(temp_file, "w") as f:
                    f.write("healthcheck")
                os.remove(temp_file)
                diagnostics[name] = {
                    "status": "healthy",
                    "path": path
                }
            except Exception as e:
                diagnostics[name] = {
                    "status": "unhealthy",
                    "path": path,
                    "error": f"Write test failed: {e}"
                }
                
        # Overall status
        overall = "healthy"
        for detail in diagnostics.values():
            if detail["status"] == "unhealthy":
                overall = "unhealthy"
                break
                
        return {
            "status": overall,
            "details": diagnostics
        }

    @classmethod
    def run_full_diagnostics(cls, db: Session) -> Dict[str, Any]:
        """Aggregates all individual checks into a consolidated diagnostic response."""
        db_check = cls.check_database(db)
        ml_check = cls.check_ml_models(db)
        storage_check = cls.check_storage_permissions()
        
        overall = "healthy"
        if db_check["status"] == "unhealthy" or storage_check["status"] == "unhealthy":
            overall = "unhealthy"
        elif ml_check["status"] == "warning":
            overall = "warning"
            
        return {
            "status": overall,
            "timestamp": time.time(),
            "components": {
                "database": db_check,
                "ml_models": ml_check,
                "storage": storage_check
            }
        }
