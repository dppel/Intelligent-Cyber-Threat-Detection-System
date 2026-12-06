import os
import logging
import pandas as pd
from typing import Dict, Any, List
from dotenv import load_dotenv

from src.anomaly_detection import CyberAnomalyDetector
from app.storage.database import BehavioralProfileModel

# Load environment variables
load_dotenv()

logger = logging.getLogger("ThreatDetector")

# Define project-root models folder path dynamically
ENV_MODELS_DIR = os.getenv("MODELS_DIR")
if ENV_MODELS_DIR:
    MODELS_DIR = os.path.abspath(ENV_MODELS_DIR)
else:
    MODELS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "models"))

os.makedirs(MODELS_DIR, exist_ok=True)
AUTH_MODEL_PATH = os.path.join(MODELS_DIR, "auth_isolation_forest.pkl")
NET_MODEL_PATH = os.path.join(MODELS_DIR, "net_isolation_forest.pkl")



class AnomalyService:
    """Manages ML Isolation Forest model lifecycles, disk loading/saving, and predictions."""
    
    # Static detector instance shared globally in memory
    detector = CyberAnomalyDetector()

    @classmethod
    def load_models(cls):
        """Loads serialized model pickle files from disk into memory."""
        try:
            if os.path.exists(AUTH_MODEL_PATH):
                cls.detector.auth_model = cls.detector.load_model(AUTH_MODEL_PATH)
                logger.info("Successfully loaded Authentication Isolation Forest model.")
            else:
                cls.detector.auth_model = None
        except Exception as e:
            cls.detector.auth_model = None
            logger.error(f"Failed to load Auth ML model: {e}")

        try:
            if os.path.exists(NET_MODEL_PATH):
                cls.detector.net_model = cls.detector.load_model(NET_MODEL_PATH)
                logger.info("Successfully loaded Network Isolation Forest model.")
            else:
                cls.detector.net_model = None
        except Exception as e:
            cls.detector.net_model = None
            logger.error(f"Failed to load Network ML model: {e}")

    @classmethod
    def train_auth_model(cls, df_profiles: pd.DataFrame):
        """Fits the Auth Isolation Forest model on the provided profile DataFrame and saves it."""
        df = df_profiles.copy()
        if "total_events" in df.columns:
            df["total_logins"] = df["total_events"]
        
        cls.detector.train_auth_model(df)
        cls.detector.save_model(cls.detector.auth_model, AUTH_MODEL_PATH)
        logger.info("Authentication Isolation Forest successfully retrained.")

    @classmethod
    def train_net_model(cls, df_profiles: pd.DataFrame):
        """Fits the Network Isolation Forest model on the provided profile DataFrame and saves it."""
        df = df_profiles.copy()
        if "total_events" in df.columns:
            df["total_flows"] = df["total_events"]

        cls.detector.train_network_model(df)
        cls.detector.save_model(cls.detector.net_model, NET_MODEL_PATH)
        logger.info("Network Isolation Forest successfully retrained.")

    @classmethod
    def predict_auth_anomalies(cls, df_profiles: pd.DataFrame) -> pd.DataFrame:
        """Inference wrapper for authentication profiles."""
        if cls.detector.auth_model is None:
            # Auto train a baseline if it doesn't exist yet
            cls.train_auth_model(df_profiles)
        
        feature_cols = ["total_logins", "failed_logins", "failed_login_ratio", "unique_users_targeted", "out_of_hours_ratio"]
        df = df_profiles.copy()
        if "total_events" in df.columns:
            df["total_logins"] = df["total_events"]

        return cls.detector.predict_anomalies(cls.detector.auth_model, df, feature_cols)

    @classmethod
    def predict_net_anomalies(cls, df_profiles: pd.DataFrame) -> pd.DataFrame:
        """Inference wrapper for network profiles."""
        if cls.detector.net_model is None:
            # Auto train a baseline if it doesn't exist yet
            cls.train_net_model(df_profiles)
            
        feature_cols = ["total_flows", "total_bytes_sent", "total_bytes_received", "bytes_sent_per_flow_avg", "unique_ports_contacted", "scanned_ports_ratio", "out_of_hours_ratio"]
        df = df_profiles.copy()
        if "total_events" in df.columns:
            df["total_flows"] = df["total_events"]

        return cls.detector.predict_anomalies(cls.detector.net_model, df, feature_cols)

    @classmethod
    def get_loaded_states(cls) -> Dict[str, bool]:
        """Returns indicators denoting whether ML model assets are loaded in memory."""
        return {
            "auth_isolation_forest": cls.detector.auth_model is not None,
            "network_isolation_forest": cls.detector.net_model is not None
        }
