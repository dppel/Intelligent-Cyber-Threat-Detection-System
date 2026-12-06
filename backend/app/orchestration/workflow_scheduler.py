import time
import threading
import logging
from typing import Dict, Any, List, Callable
from datetime import datetime
from app.utils.logging_config import logger

class WorkflowScheduler:
    """
    Lightweight task scheduler to coordinate periodic behavioral baseline 
    recomputations and threat forecasting aggregations.
    """
    _jobs = {}
    _running = False
    _scheduler_thread = None

    @classmethod
    def register_job(cls, job_name: str, interval_seconds: int, target_fn: Callable):
        """
        Registers a periodic target function execution.
        """
        cls._jobs[job_name] = {
            "interval": interval_seconds,
            "fn": target_fn,
            "last_executed": 0.0,
            "execution_count": 0,
            "status": "Active"
        }
        logger.info(f"[Scheduler] Registered periodic job '{job_name}' every {interval_seconds}s.")

    @classmethod
    def start_scheduler(cls):
        """
        Starts the background scheduler loop.
        """
        if cls._running:
            return
            
        cls._running = True
        cls._scheduler_thread = threading.Thread(target=cls._scheduler_loop, daemon=True)
        cls._scheduler_thread.start()
        logger.info("[Scheduler] Background scheduler loop active.")

    @classmethod
    def stop_scheduler(cls):
        """
        Stops the background scheduler cleanly.
        """
        cls._running = False
        cls._scheduler_thread = None

    @classmethod
    def get_scheduler_status(cls) -> Dict[str, Any]:
        """
        Retrieves current jobs status and scheduling statistics.
        """
        status_registry = {}
        for k, v in cls._jobs.items():
            status_registry[k] = {
                "interval_seconds": v["interval"],
                "total_runs": v["execution_count"],
                "last_run_timestamp": datetime.fromtimestamp(v["last_executed"]).isoformat() if v["last_executed"] > 0 else "Never",
                "status": v["status"]
            }
        return {
            "scheduler_active": cls._running,
            "registered_jobs_count": len(cls._jobs),
            "jobs": status_registry
        }

    @classmethod
    def _scheduler_loop(cls):
        while cls._running:
            now = time.time()
            for name, job in cls._jobs.items():
                if job["status"] != "Active":
                    continue
                    
                if now - job["last_executed"] >= job["interval"]:
                    try:
                        logger.debug(f"[Scheduler] Executing scheduled job '{name}'...")
                        job["fn"]()
                        job["last_executed"] = now
                        job["execution_count"] += 1
                    except Exception as e:
                        logger.error(f"[Scheduler] Failed executing scheduled job '{name}': {str(e)}")
            time.sleep(0.5)
