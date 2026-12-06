import logging
import pandas as pd
import numpy as np

logger = logging.getLogger("XAIEngine")

try:
    import shap
    SHAP_AVAILABLE = True
    logger.info("SHAP is successfully imported and available.")
except ImportError:
    SHAP_AVAILABLE = False
    logger.warning("SHAP is not available. Explanations will use background heuristic fallbacks.")

class CyberThreatExplainer:
    """
    Computes local feature attribution scores (SHAP values) for a given host IP's behavior.
    Explains exactly why a host has been flagged with a particular threat probability
    by showing feature contributions (e.g. out-of-hours ratio, failed logins).
    """
    
    def __init__(self, predictor, background_df: pd.DataFrame):
        self.predictor = predictor
        self.feature_cols = predictor.FEATURE_COLS
        self.background_data = background_df[self.feature_cols].fillna(0.0)
        self.explainer = None
        self.shap_available = SHAP_AVAILABLE
        
        # Initialize SHAP explainer if available and model is ready
        if self.shap_available and self.predictor.model is not None:
            try:
                # TreeExplainer is extremely fast and robust for XGBoost and sklearn Tree models
                self.explainer = shap.TreeExplainer(self.predictor.model)
                logger.info("Successfully initialized SHAP TreeExplainer.")
            except Exception as e:
                logger.warning(f"Could not initialize TreeExplainer: {str(e)}. Falling back to KernelExplainer...")
                try:
                    # Sample background for speed
                    sample_bg = self.background_data.sample(n=min(50, len(self.background_data)), random_state=42)
                    self.explainer = shap.KernelExplainer(self.predictor.model.predict_proba, sample_bg)
                    logger.info("Successfully initialized SHAP KernelExplainer.")
                except Exception as ex:
                    logger.error(f"Could not initialize KernelExplainer either: {str(ex)}. Disabling SHAP.")
                    self.shap_available = False

    def explain_host(self, host_metrics: dict) -> dict:
        """
        Explains a host's prediction by computing SHAP values (or fallback attributions).
        Returns a dictionary mapping feature names to their respective attribution weights.
        """
        # Parse metrics into feature row
        features_dict = {}
        for col in self.feature_cols:
            val = host_metrics.get(col, 0.0)
            try:
                features_dict[col] = float(val)
            except (ValueError, TypeError):
                features_dict[col] = 0.0
                
        df_row = pd.DataFrame([features_dict])
        
        # 1. SHAP Explanation
        if self.shap_available and self.explainer is not None:
            try:
                # Calculate SHAP values
                if hasattr(self.explainer, "shap_values"):
                    shap_results = self.explainer.shap_values(df_row)
                    
                    # For classifiers, shap_values is a list of two arrays (for class 0 and class 1).
                    # We want class 1 (threat escalated) attributions.
                    if isinstance(shap_results, list) and len(shap_results) == 2:
                        shap_vals = shap_results[1][0]
                    elif isinstance(shap_results, np.ndarray) and len(shap_results.shape) == 3:
                        # Some versions of tree-explainer return [samples, features, classes]
                        shap_vals = shap_results[0, :, 1]
                    elif isinstance(shap_results, np.ndarray) and len(shap_results.shape) == 2:
                        # Binary classification TreeExplainer sometimes returns an array of shape [1, features]
                        # representing log-odds contribution or direct class 1 contribution.
                        shap_vals = shap_results[0]
                    else:
                        shap_vals = shap_results[0] if isinstance(shap_results, list) else shap_results
                        
                    attributions = {}
                    for col, val in zip(self.feature_cols, shap_vals):
                        attributions[col] = float(val)
                        
                    logger.debug(f"Computed dynamic SHAP attributions: {attributions}")
                    return attributions
            except Exception as e:
                logger.error(f"SHAP inference failed dynamically: {str(e)}. Triggering fallback explainer...")
                
        # 2. Heuristic Background Fallback Explanation
        # Calculates how many standard deviations the host's features are from the background mean
        attributions = {}
        bg_means = self.background_data.mean()
        bg_stds = self.background_data.std().replace(0.0, 1.0) # avoid division by zero
        
        for col in self.feature_cols:
            host_val = features_dict[col]
            mean_val = bg_means[col]
            std_val = bg_stds[col]
            
            # Simple Z-score as a representation of feature deviation / anomalous weight
            z_score = (host_val - mean_val) / std_val
            
            # Bound and scale it to reflect contribution to threat risk
            # For features like logins or bytes, a positive deviation increases threat risk
            weight = z_score * 0.1
            attributions[col] = float(np.clip(weight, -0.5, 0.5))
            
        logger.debug(f"Computed background fallback attributions: {attributions}")
        return attributions
