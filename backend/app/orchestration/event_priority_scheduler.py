import time
import threading
from typing import Dict, Any, List, Callable
from datetime import datetime
from app.utils.logging_config import logger

class EventPriorityScheduler:
    """
    Dynamic task priority scheduler designed to balance background workloads
    (e.g., Model Retraining, Drift Profiling, Forecasting updates) based on severity.
    Ensures high-priority tasks execute immediately while lower priority profiling
    workloads get throttled dynamically to conserve CPU resources during intense activity.
    """
    _workloads: Dict[str, Dict[str, Any]] = {}
    _running = False
    _scheduler_thread = None
    _resource_contention = False  # Dynamic throttling indicator

    @classmethod
    def register_workload(
        cls, workload_name: str, priority: str, interval_seconds: int, target_fn: Callable
    ):
        """
        Registers a periodic analytical background task with a specific execution priority.
        """
        cls._workloads[workload_name] = {
            "priority": priority.upper(),  # CRITICAL, HIGH, NORMAL, LOW
            "interval": interval_seconds,
            "target_fn": target_fn,
            "last_executed": 0.0,
            "execution_count": 0,
            "execution_history": [],
            "status": "Active"
        }
        logger.info(
            f"[PriorityScheduler] Registered periodic workload '{workload_name}' "
            f"[{priority.upper()}] every {interval_seconds}s."
        )

    @classmethod
    def set_resource_contention(cls, state: bool):
        """
        Enables or disables dynamic throttling for low-priority tasks.
        """
        cls._resource_contention = state
        logger.warning(f"[PriorityScheduler] Resource contention status updated to: {state}")

    @classmethod
    def start_scheduler(cls):
        """
        Starts the background priority execution loop.
        """
        if cls._running:
            return
        cls._running = True
        cls._scheduler_thread = threading.Thread(target=cls._scheduler_loop, daemon=True)
        cls._scheduler_thread.start()
        logger.info("[PriorityScheduler] Background priority execution thread active.")

    @classmethod
    def stop_scheduler(cls):
        """
        Stops the scheduler loop safely.
        """
        cls._running = False
        cls._scheduler_thread = None
        logger.info("[PriorityScheduler] Background priority scheduler stopped.")

    @classmethod
    def get_scheduler_status(cls) -> Dict[str, Any]:
        """
        Returns execution statistics and priority throttling states.
        """
        status_registry = {}
        for k, v in cls._workloads.items():
            status_registry[k] = {
                "priority": v["priority"],
                "interval_seconds": v["interval"],
                "total_runs": v["execution_count"],
                "last_run": datetime.fromtimestamp(v["last_executed"]).isoformat() if v["last_executed"] > 0 else "Never",
                "status": v["status"]
            }
        return {
            "scheduler_active": cls._running,
            "resource_contention_throttling": cls._resource_contention,
            "registered_workloads_count": len(cls._workloads),
            "workloads": status_registry
        }

    @classmethod
    def _scheduler_loop(cls):
        while cls._running:
            now = time.time()
            for name, workload in cls._workloads.items():
                if workload["status"] != "Active":
                    continue

                # Dynamic Throttling Engine:
                # If resource contention is high, delay NORMAL/LOW priority task execution intervals
                priority = workload["priority"]
                effective_interval = workload["interval"]
                if cls._resource_contention:
                    if priority == "LOW":
                        effective_interval *= 3.0  # Triple the interval
                        logger.debug(f"[PriorityScheduler] Throttling LOW priority job '{name}'.")
                    elif priority == "NORMAL":
                        effective_interval *= 1.5  # Increase by 50%
                        logger.debug(f"[PriorityScheduler] Throttling NORMAL priority job '{name}'.")

                if now - workload["last_executed"] >= effective_interval:
                    try:
                        logger.info(f"[PriorityScheduler] Executing '{name}' [{priority}] task...")
                        workload["target_fn"]()
                        workload["last_executed"] = now
                        workload["execution_count"] += 1
                        workload["execution_history"].append({
                            "timestamp": datetime.now().isoformat(),
                            "status": "success"
                        })
                    except Exception as e:
                        logger.error(f"[PriorityScheduler] Failed executing workload '{name}': {str(e)}")
                        workload["execution_history"].append({
                            "timestamp": datetime.now().isoformat(),
                            "status": "failed",
                            "error": str(e)
                        })
            time.sleep(0.5)
