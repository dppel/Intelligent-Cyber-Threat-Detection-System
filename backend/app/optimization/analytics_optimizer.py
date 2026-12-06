import logging
from sqlalchemy.orm import Session
from sqlalchemy import text
from app.optimization.cache_service import analytics_cache
from app.storage.repository import ThreatRepository

logger = logging.getLogger("optimizer")

class AnalyticsOptimizer:
    """Executes SQLite optimization indexing and implements analytical cache wrappers."""

    @staticmethod
    def ensure_indexes(db: Session):
        """Dynamically creates performance-tuning indexes on core tables to boost query speeds."""
        indexes = [
            # Security logs indexes
            "CREATE INDEX IF NOT EXISTS idx_security_logs_source_ip ON security_logs (source_ip)",
            "CREATE INDEX IF NOT EXISTS idx_security_logs_log_type_timestamp ON security_logs (log_type, timestamp)",
            
            # Behavioral profiles index
            "CREATE INDEX IF NOT EXISTS idx_behavioral_profiles_ip_type ON behavioral_profiles (source_ip, profile_type)",
            
            # Threat rankings indexes
            "CREATE INDEX IF NOT EXISTS idx_threat_rankings_score ON threat_rankings (threat_score DESC)",
            
            # Audit logs indexes
            "CREATE INDEX IF NOT EXISTS idx_audit_logs_action_timestamp ON audit_logs (action, timestamp DESC)",
            "CREATE INDEX IF NOT EXISTS idx_audit_logs_ip ON audit_logs (ip_address)",
            
            # Prediction tracker index
            "CREATE INDEX IF NOT EXISTS idx_prediction_tracker_ver ON prediction_tracker (model_version, timestamp DESC)"
        ]
        
        try:
            for idx_query in indexes:
                db.execute(text(idx_query))
            db.commit()
            logger.info("Operational database indexes verified and successfully loaded.")
        except Exception as e:
            logger.error(f"Failed to create optimization indexes: {e}")

    @staticmethod
    def fetch_optimized_dashboard_counts(db: Session, force_refresh: bool = False) -> dict:
        """Fetches counts of security events, profiles, and active threats, using cache if available."""
        cache_key = "dashboard_counts"
        
        if not force_refresh:
            cached_val = analytics_cache.get(cache_key)
            if cached_val is not None:
                return cached_val
                
        # Cache miss, retrieve from raw database
        counts = ThreatRepository.get_counts(db)
        active_criticals = ThreatRepository.get_active_criticals_count(db)
        
        result = {
            "total_security_logs": counts["total_security_logs"],
            "auth_logs": counts["auth_logs"],
            "network_logs": counts["network_logs"],
            "behavioral_profiles": counts["behavioral_profiles"],
            "active_critical_threats": active_criticals
        }
        
        # Cache the result for 15 seconds to avoid heavy loads
        analytics_cache.set(cache_key, result, ttl=15.0)
        return result
