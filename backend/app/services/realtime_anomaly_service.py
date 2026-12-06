# ==============================================================================
# RealtimeAnomalyService: Non-Blocking Machine Learning Telemetry Evaluator
# ==============================================================================

import asyncio
import pandas as pd
from typing import Dict, Any
from app.services.anomaly_service import AnomalyService
from app.utils.logging_config import logger

class RealtimeAnomalyService:
    """
    Coordinates machine learning pipeline evaluations asynchronously.
    Runs scikit-learn Isolation Forest predictions on background thread pools
    using asyncio.to_thread, ensuring zero-blocking latency spikes.
    """

    @staticmethod
    async def predict_auth_anomalies_async(df_profiles: pd.DataFrame) -> pd.DataFrame:
        """
        Fits baseline/predicts login outliers using Isolation Forest in a worker thread.
        Avoids blocking the main thread execution context.
        """
        if df_profiles.empty:
            return df_profiles
        try:
            logger.debug("[ML] Executing Auth Isolation Forest inference on thread pool")
            return await asyncio.to_thread(AnomalyService.predict_auth_anomalies, df_profiles)
        except Exception as e:
            logger.error(f"[ML] Error in async Auth Isolation Forest: {str(e)}")
            return df_profiles

    @staticmethod
    async def predict_net_anomalies_async(df_profiles: pd.DataFrame) -> pd.DataFrame:
        """
        Fits baseline/predicts network flow outliers using Isolation Forest in a worker thread.
        """
        if df_profiles.empty:
            return df_profiles
        try:
            logger.debug("[ML] Executing Net Isolation Forest inference on thread pool")
            return await asyncio.to_thread(AnomalyService.predict_net_anomalies, df_profiles)
        except Exception as e:
            logger.error(f"[ML] Error in async Net Isolation Forest: {str(e)}")
            return df_profiles
