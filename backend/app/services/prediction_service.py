import os
import logging
from typing import Dict, Any

from ai.prediction.threat_predictor import CyberThreatPredictor
from app.utils.logging_config import logger

MODELS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "models"))
MODEL_PATH = os.path.join(MODELS_DIR, "threat_predictor.joblib")

class PredictionService:
    """
    Manages loading, execution, and retraining of the predictive threat model.
    """
    _predictor = None

    @classmethod
    def get_predictor(cls) -> CyberThreatPredictor:
        """
        Retrieves the globally shared predictor model instance, loading it on-demand.
        """
        if cls._predictor is not None:
            return cls._predictor
            
        if os.path.exists(MODEL_PATH):
            try:
                cls._predictor = CyberThreatPredictor.load_model(MODEL_PATH)
                logger.info("Successfully loaded CyberThreatPredictor from persistent disk.")
            except Exception as e:
                logger.error(f"Failed to load predictive threat model: {str(e)}")
                cls._predictor = None
        else:
            logger.warning(f"Predictive model checkpoint not found at '{MODEL_PATH}'. Attempting auto-train baseline...")
            try:
                # Trigger training script dynamically
                from ai.training.train_predictive_model import train_and_evaluate_model
                train_and_evaluate_model()
                cls._predictor = CyberThreatPredictor.load_model(MODEL_PATH)
            except Exception as e:
                logger.error(f"Failed to auto-train threat predictor baseline: {str(e)}")
                cls._predictor = None
                
        # If still None, initialize an untrained predictor
        if cls._predictor is None:
            cls._predictor = CyberThreatPredictor()
            
        return cls._predictor

    @classmethod
    def predict_escalation(cls, host_metrics: Dict[str, Any]) -> float:
        """
        Wrapper to run inference on a host's behavioral metrics and return the threat escalation probability.
        """
        predictor = cls.get_predictor()
        if predictor.model is None:
            logger.warning("Predictive threat model is not trained. Returning default baseline probability.")
            # Default baseline: if rules are violated, return 0.5, else 0.1
            rules_count = int(host_metrics.get("rules_violated_count", 0))
            return 0.5 if rules_count > 0 else 0.1
            
        try:
            return predictor.predict_probability(host_metrics)
        except Exception as e:
            logger.error(f"Prediction error occurred: {str(e)}")
            return 0.1
