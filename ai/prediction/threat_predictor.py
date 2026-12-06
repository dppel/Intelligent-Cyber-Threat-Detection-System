import os
import logging
import joblib
import pandas as pd
import numpy as np

logger = logging.getLogger("ThreatPredictor")

# Try to import XGBoost, set flag
try:
    import xgboost as xgb
    XGBOOST_AVAILABLE = True
    logger.info("XGBoost is successfully imported and available.")
except ImportError:
    XGBOOST_AVAILABLE = False
    logger.warning("XGBoost is not available. Predictive model will fall back to scikit-learn models.")

from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier

class CyberThreatPredictor:
    """
    Predictive machine learning pipeline for cyber threat escalation analysis.
    Uses XGBoost or scikit-learn fallback pipelines to determine the probability
    that a given host's behavioral footprint represents an escalating critical threat.
    """
    
    FEATURE_COLS = [
        "failed_login_ratio",
        "out_of_hours_ratio",
        "unique_users_targeted",
        "total_logins",
        "failed_logins",
        "total_flows",
        "total_bytes_sent",
        "total_bytes_received",
        "bytes_sent_per_flow_avg",
        "unique_ports_contacted",
        "scanned_ports_ratio",
        "rules_violated_count",
        "isolation_forest_confidence"
    ]
    
    def __init__(self, use_fallback_only: bool = False):
        self.model = None
        self.model_type = None
        self.use_fallback_only = use_fallback_only
        
    def train(self, df_features: pd.DataFrame, target_col: str = "threat_escalated"):
        """
        Trains the classifier on historical behavioral matrices.
        """
        X = df_features[self.FEATURE_COLS].fillna(0.0)
        y = df_features[target_col].fillna(0).astype(int)
        
        if XGBOOST_AVAILABLE and not self.use_fallback_only:
            try:
                logger.info("Training predictive threat model with XGBoost Classifier...")
                self.model = xgb.XGBClassifier(
                    n_estimators=100,
                    max_depth=4,
                    learning_rate=0.08,
                    random_state=42,
                    eval_metric="logloss"
                )
                self.model.fit(X, y)
                self.model_type = "xgboost"
                logger.info("Successfully trained predictive XGBoost model.")
                return
            except Exception as e:
                logger.error(f"Failed to train XGBoost model: {str(e)}. Falling back to scikit-learn...")
                
        # Fallback scikit-learn Gradient Boosting Classifier
        logger.info("Training predictive threat model with scikit-learn GradientBoostingClassifier...")
        self.model = GradientBoostingClassifier(
            n_estimators=100,
            max_depth=4,
            learning_rate=0.08,
            random_state=42
        )
        self.model.fit(X, y)
        self.model_type = "sklearn_gb"
        logger.info("Successfully trained predictive scikit-learn GradientBoosting model.")

    def predict_probability(self, host_metrics: dict) -> float:
        """
        Predicts threat escalation probability (0.0 to 1.0) for a host's behavioral metrics.
        """
        if self.model is None:
            raise ValueError("Predictor has not been trained or loaded yet.")
            
        # Parse and fill features
        features_dict = {}
        for col in self.FEATURE_COLS:
            val = host_metrics.get(col, 0.0)
            # Ensure float conversion or default values
            try:
                features_dict[col] = [float(val)]
            except (ValueError, TypeError):
                features_dict[col] = [0.0]
                
        df_row = pd.DataFrame(features_dict)
        
        # Inference
        probs = self.model.predict_proba(df_row)[0]
        # Class 1 probability (escalated threat)
        prob = float(probs[1])
        return prob

    def save_model(self, filepath: str):
        """
        Persists the trained model state to disk.
        """
        if self.model is None:
            raise ValueError("No model state to save. Train a model first.")
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        
        state = {
            "model": self.model,
            "model_type": self.model_type,
            "feature_cols": self.FEATURE_COLS
        }
        joblib.dump(state, filepath)
        logger.info(f"Persisted model state to '{filepath}'")

    @classmethod
    def load_model(cls, filepath: str) -> "CyberThreatPredictor":
        """
        Loads a serialized model state from disk.
        """
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"Predictive model checkpoint not found: {filepath}")
            
        state = joblib.load(filepath)
        predictor = cls()
        predictor.model = state["model"]
        predictor.model_type = state["model_type"]
        logger.info(f"Loaded predictive threat model ('{predictor.model_type}') from checkpoint.")
        return predictor
