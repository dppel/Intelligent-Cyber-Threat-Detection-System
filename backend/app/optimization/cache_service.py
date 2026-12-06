import time
import threading
from typing import Dict, Any, Optional
from app.monitoring.metrics import SystemMetricsCollector

class TTLCache:
    """Thread-safe, memory-efficient in-memory key-value cache with Time-To-Live expiration."""

    def __init__(self, default_ttl: float = 300.0):
        self.default_ttl = default_ttl
        self.store = {}
        self.lock = threading.Lock()

    def get(self, key: str) -> Optional[Any]:
        """Fetches value from cache, automatically evicting expired entries."""
        now = time.time()
        collector = SystemMetricsCollector.get_instance()
        
        with self.lock:
            if key not in self.store:
                collector.record_cache_miss()
                return None
                
            value, expiry = self.store[key]
            if expiry < now:
                # Evict expired entry
                del self.store[key]
                collector.record_cache_miss()
                return None
                
            collector.record_cache_hit()
            return value

    def set(self, key: str, value: Any, ttl: Optional[float] = None):
        """Stores a value in the cache with specific or default TTL."""
        ttl_val = ttl if ttl is not None else self.default_ttl
        expiry = time.time() + ttl_val
        
        with self.lock:
            self.store[key] = (value, expiry)

    def clear(self):
        """Clears all cached entries."""
        with self.lock:
            self.store.clear()

    def delete(self, key: str):
        """Deletes a specific key from cache."""
        with self.lock:
            if key in self.store:
                del self.store[key]

# Default global cache instance (e.g. for SHAP attributions, analytics dashboards)
analytics_cache = TTLCache(default_ttl=60.0)
