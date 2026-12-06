import queue
import threading
import time
import logging
from typing import Dict, Any, List
from app.utils.logging_config import logger

class AnalyticsPipelineManager:
    """
    Manages modular analytics background ingestion pipeline queues
    and tracks execution telemetry statistics.
    """
    _queue = queue.Queue()
    _workers = []
    _running = False
    
    # Telemetry counters
    _total_processed = 0
    _failed_jobs = 0

    @classmethod
    def start_pipeline(cls, num_workers: int = 3):
        """
        Spawns worker threads to handle asynchronous log analysis offloads.
        """
        if cls._running:
            return
            
        cls._running = True
        cls._workers = []
        for i in range(num_workers):
            t = threading.Thread(target=cls._pipeline_worker, args=(i,), daemon=True)
            t.start()
            cls._workers.append(t)
        logger.info(f"[Orchestration] Started {num_workers} background pipeline workers.")

    @classmethod
    def stop_pipeline(cls):
        """
        Safely stops the worker threads.
        """
        cls._running = False
        for _ in range(len(cls._workers)):
            cls._queue.put(None)
        cls._workers = []

    @classmethod
    def submit_event(cls, event: Dict[str, Any]):
        """
        Pushes a new security event into the asynchronous queue pipeline.
        """
        cls._queue.put(event)

    @classmethod
    def get_telemetry_status(cls) -> Dict[str, Any]:
        """
        Returns metric states of the active pipeline queue.
        """
        return {
            "pipeline_state": "Active" if cls._running else "Idle",
            "active_worker_threads": len(cls._workers),
            "queued_jobs_pending": cls._queue.qsize(),
            "total_processed_jobs": cls._total_processed,
            "failed_jobs_count": cls._failed_jobs
        }

    @classmethod
    def _pipeline_worker(cls, worker_id: int):
        while cls._running:
            job = cls._queue.get()
            if job is None:
                cls._queue.task_done()
                break
                
            try:
                # Simulating preprocessing and scoring
                time.sleep(0.01)
                cls._total_processed += 1
                logger.debug(f"[Worker-{worker_id}] Successfully processed job in pipeline.")
            except Exception as e:
                cls._failed_jobs += 1
                logger.error(f"[Worker-{worker_id}] Pipeline failure: {str(e)}")
            finally:
                cls._queue.task_done()
