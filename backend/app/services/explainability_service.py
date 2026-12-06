import os
import logging
import pandas as pd
from typing import Dict, Any

from ai.explainability.xai_engine import CyberThreatExplainer
from app.services.prediction_service import PredictionService
from app.utils.logging_config import logger

HISTORICAL_DATA_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "data", "historical"))
HISTORICAL_CSV_PATH = os.path.join(HISTORICAL_DATA_DIR, "historical_threat_data.csv")

class ExplainabilityService:
    """
    Manages loading and computing SHAP explanation attributions for host behaviors.
    """
    _explainer = None

    @classmethod
    def get_explainer(cls) -> CyberThreatExplainer:
        """
        Retrieves the globally shared explainer instance, loading background dataset on-demand.
        """
        if cls._explainer is not None:
            return cls._explainer
            
        predictor = PredictionService.get_predictor()
        
        # Load background data
        if os.path.exists(HISTORICAL_CSV_PATH):
            try:
                bg_df = pd.read_csv(HISTORICAL_CSV_PATH)
                logger.info(f"Loaded background explanation dataset from '{HISTORICAL_CSV_PATH}' ({len(bg_df)} samples).")
            except Exception as e:
                logger.error(f"Failed to load background CSV: {str(e)}. Generating fallback reference.")
                bg_df = cls._generate_fallback_background()
        else:
            logger.info("Background CSV not found. Generating default explanation reference.")
            bg_df = cls._generate_fallback_background()
            
        cls._explainer = CyberThreatExplainer(predictor, bg_df)
        return cls._explainer

    @classmethod
    def explain_host_behavior(cls, host_metrics: Dict[str, Any]) -> Dict[str, float]:
        """
        Calculates local feature attributions for a given host profile dictionary.
        """
        explainer = cls.get_explainer()
        try:
            return explainer.explain_host(host_metrics)
        except Exception as e:
            logger.error(f"Error computing behavioral explanations: {str(e)}")
            # Return baseline empty dict or equal weights
            predictor = PredictionService.get_predictor()
            return {col: 0.0 for col in predictor.FEATURE_COLS}

    @classmethod
    def _generate_fallback_background(cls) -> pd.DataFrame:
        """
        Synthesizes a minimal default reference dataset for explanation calculations when CSV is missing.
        """
        predictor = PredictionService.get_predictor()
        cols = predictor.FEATURE_COLS
        
        # Generate 50 mock rows of mostly normal behaviors
        data = []
        for _ in range(50):
            row = {}
            for col in cols:
                row[col] = 0.0
            data.append(row)
            
        return pd.DataFrame(data)
