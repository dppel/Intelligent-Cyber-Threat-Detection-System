import threading
from collections import deque
import numpy as np
from typing import Dict, Any

class SystemMetricsCollector:
    """Thread-safe singleton collector for real-time application and ML telemetry."""
    
    _instance = None
    _lock = threading.Lock()
    
    @classmethod
    def get_instance(cls):
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    def __init__(self):
        # Prevent re-initialization if already created via get_instance
        self._metrics_lock = threading.Lock()
        self.active_websockets = 0
        self.total_logs_ingested = 0
        self.rules_triggered = 0
        
        self.response_counts = {
            "2xx": 0,
            "4xx": 0,
            "5xx": 0,
            "other": 0
        }
        
        # Capped deques for fast rolling latency statistics without memory leakage
        self.api_latencies = deque(maxlen=1000)
        self.inference_latencies = deque(maxlen=1000)
        
        # Cache stats
        self.cache_hits = 0
        self.cache_misses = 0

    def increment_websockets(self):
        with self._metrics_lock:
            self.active_websockets += 1

    def decrement_websockets(self):
        with self._metrics_lock:
            if self.active_websockets > 0:
                self.active_websockets -= 1

    def record_log_ingested(self, count: int = 1):
        with self._metrics_lock:
            self.total_logs_ingested += count

    def record_rule_triggered(self):
        with self._metrics_lock:
            self.rules_triggered += 1

    def record_response_status(self, status_code: int):
        with self._metrics_lock:
            if 200 <= status_code < 300:
                self.response_counts["2xx"] += 1
            elif 400 <= status_code < 500:
                self.response_counts["4xx"] += 1
            elif 500 <= status_code < 600:
                self.response_counts["5xx"] += 1
            else:
                self.response_counts["other"] += 1

    def record_api_latency(self, latency_ms: float):
        with self._metrics_lock:
            self.api_latencies.append(latency_ms)

    def record_inference_latency(self, latency_ms: float):
        with self._metrics_lock:
            self.inference_latencies.append(latency_ms)

    def record_cache_hit(self):
        with self._metrics_lock:
            self.cache_hits += 1

    def record_cache_miss(self):
        with self._metrics_lock:
            self.cache_misses += 1

    def _calculate_percentiles(self, latencies_list) -> Dict[str, float]:
        if not latencies_list:
            return {"avg": 0.0, "p90": 0.0, "p95": 0.0, "p99": 0.0}
        
        arr = np.array(latencies_list)
        return {
            "avg": float(round(np.mean(arr), 2)),
            "p90": float(round(np.percentile(arr, 90), 2)),
            "p95": float(round(np.percentile(arr, 95), 2)),
            "p99": float(round(np.percentile(arr, 99), 2)),
        }

    def compile_metrics(self) -> Dict[str, Any]:
        with self._metrics_lock:
            total_cache_ops = self.cache_hits + self.cache_misses
            cache_hit_ratio = (self.cache_hits / total_cache_ops) if total_cache_ops > 0 else 0.0
            
            api_stats = self._calculate_percentiles(list(self.api_latencies))
            inf_stats = self._calculate_percentiles(list(self.inference_latencies))
            
            return {
                "active_websockets": self.active_websockets,
                "total_logs_ingested": self.total_logs_ingested,
                "rules_triggered": self.rules_triggered,
                "response_status_counts": self.response_counts.copy(),
                "api_latencies_ms": api_stats,
                "inference_latencies_ms": inf_stats,
                "cache_telemetry": {
                    "hits": self.cache_hits,
                    "misses": self.cache_misses,
                    "hit_ratio": round(cache_hit_ratio, 4)
                }
            }
