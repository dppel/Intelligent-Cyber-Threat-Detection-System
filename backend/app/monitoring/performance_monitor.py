import time
import logging
from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from app.monitoring.metrics import SystemMetricsCollector

logger = logging.getLogger("performance")

class LatencyTrackingMiddleware(BaseHTTPMiddleware):
    """Intercepts incoming HTTP requests, records latencies and response status, warning if slow."""
    
    async def dispatch(self, request: Request, call_next):
        start_time = time.time()
        
        try:
            response = await call_next(request)
            status_code = response.status_code
        except Exception as e:
            # Let the exception bubble up, but make sure to capture statistics first
            latency_ms = (time.time() - start_time) * 1000
            collector = SystemMetricsCollector.get_instance()
            collector.record_api_latency(latency_ms)
            collector.record_response_status(500)
            raise e
            
        latency_ms = (time.time() - start_time) * 1000
        
        # 1. Update the rolling metrics collector
        collector = SystemMetricsCollector.get_instance()
        collector.record_api_latency(latency_ms)
        collector.record_response_status(status_code)
        
        # 2. Warning log if request latency exceeds 500ms (slow request)
        if latency_ms > 500.0:
            logger.warning(
                f"Slow Request Detected: Path={request.url.path} Method={request.method} "
                f"Latency={latency_ms:.2f}ms Status={status_code}"
            )
            
        return response
