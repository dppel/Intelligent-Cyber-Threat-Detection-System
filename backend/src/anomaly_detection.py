import os
import pickle
import logging
import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest

logger = logging.getLogger("ThreatDetector")

class CybersecurityFeatureEngineer:
    """
    Transforms individual event logs into aggregated behavioral profiles by Source IP,
    constructing critical features designed to identify cybersecurity threats.
    """
    
    @staticmethod
    def aggregate_auth_features(df_logins):
        """
        Aggregates login logs to profile the authentication behavior of each Source IP.
        
        Features Engineered:
        - total_logins: Login volume.
        - failed_logins: Login failure count.
        - failed_login_ratio: Ratio of failed attempts to total attempts (signals brute-force/spraying).
        - unique_users_targeted: Count of unique username accounts targeted.
        - out_of_hours_ratio: Ratio of logins occurring during off-hours (22:00 to 06:00).
        """
        if df_logins.empty:
            return pd.DataFrame()
            
        df = df_logins.copy()
        df["timestamp"] = pd.to_datetime(df["timestamp"])
        
        # Flag out of hours (10:00 PM to 6:00 AM)
        df["is_out_of_hours"] = df["timestamp"].dt.hour.apply(lambda h: 1 if h >= 22 or h < 6 else 0)
        
        profiles = []
        
        for ip, group in df.groupby("source_ip"):
            total = len(group)
            failed = len(group[group["login_status"] == "Failed"])
            failed_ratio = failed / total if total > 0 else 0.0
            unique_users = group["user_id"].nunique()
            out_of_hours = group["is_out_of_hours"].sum()
            out_of_hours_ratio = out_of_hours / total if total > 0 else 0.0
            
            profiles.append({
                "source_ip": ip,
                "total_logins": total,
                "failed_logins": failed,
                "failed_login_ratio": failed_ratio,
                "unique_users_targeted": unique_users,
                "out_of_hours_ratio": out_of_hours_ratio
            })
            
        profiles_df = pd.DataFrame(profiles)
        logger.info(f"Engineered authentication behavioral profiles for {len(profiles_df)} unique source IPs.")
        return profiles_df

    @staticmethod
    def aggregate_network_features(df_net):
        """
        Aggregates network traffic flows to profile flow footprint per Source IP.
        
        Features Engineered:
        - total_flows: Flow transaction frequency.
        - total_bytes_sent: Volume of data uploaded (outbound).
        - total_bytes_received: Volume of data downloaded (inbound).
        - bytes_sent_per_flow_avg: Average bytes sent per session (helps find exfil).
        - unique_ports_contacted: Count of distinct target ports queried.
        - scanned_ports_ratio: Unique ports queried / total flows (high value indicates scanning).
        - out_of_hours_ratio: Ratio of connections in night hours (22:00 to 06:00).
        """
        if df_net.empty:
            return pd.DataFrame()
            
        df = df_net.copy()
        df["timestamp"] = pd.to_datetime(df["timestamp"])
        df["is_out_of_hours"] = df["timestamp"].dt.hour.apply(lambda h: 1 if h >= 22 or h < 6 else 0)
        
        profiles = []
        
        for ip, group in df.groupby("source_ip"):
            total_flows = len(group)
            bytes_sent = group["bytes_sent"].sum()
            bytes_recv = group["bytes_received"].sum()
            avg_sent = group["bytes_sent"].mean()
            unique_ports = group["dest_port"].nunique()
            scan_ratio = unique_ports / total_flows if total_flows > 0 else 0.0
            out_of_hours = group["is_out_of_hours"].sum()
            out_of_hours_ratio = out_of_hours / total_flows if total_flows > 0 else 0.0
            
            profiles.append({
                "source_ip": ip,
                "total_flows": total_flows,
                "total_bytes_sent": bytes_sent,
                "total_bytes_received": bytes_recv,
                "bytes_sent_per_flow_avg": avg_sent,
                "unique_ports_contacted": unique_ports,
                "scanned_ports_ratio": scan_ratio,
                "out_of_hours_ratio": out_of_hours_ratio
            })
            
        profiles_df = pd.DataFrame(profiles)
        logger.info(f"Engineered network behavioral profiles for {len(profiles_df)} unique source IPs.")
        return profiles_df


class CyberAnomalyDetector:
    """
    Orchestrates unsupervised anomaly detection using Isolation Forests.
    Fits models, performs inference, extracts decision metrics, and saves model states.
    """
    
    def __init__(self, contamination=0.03, random_state=42):
        self.contamination = contamination
        self.random_state = random_state
        self.auth_model = None
        self.net_model = None
        
    def train_auth_model(self, df_features):
        """
        Trains an Isolation Forest on Authentication Behavioral Profiles.
        """
        feature_cols = [
            "total_logins", "failed_logins", "failed_login_ratio", 
            "unique_users_targeted", "out_of_hours_ratio"
        ]
        X = df_features[feature_cols].fillna(0)
        
        self.auth_model = IsolationForest(
            contamination=self.contamination,
            random_state=self.random_state,
            n_estimators=120
        )
        self.auth_model.fit(X)
        logger.info("Fitted Isolation Forest for Authentication Anomalies.")
        
    def train_network_model(self, df_features):
        """
        Trains an Isolation Forest on Network Behavioral Profiles.
        """
        feature_cols = [
            "total_flows", "total_bytes_sent", "total_bytes_received", 
            "bytes_sent_per_flow_avg", "unique_ports_contacted", 
            "scanned_ports_ratio", "out_of_hours_ratio"
        ]
        X = df_features[feature_cols].fillna(0)
        
        self.net_model = IsolationForest(
            contamination=self.contamination,
            random_state=self.random_state,
            n_estimators=120
        )
        self.net_model.fit(X)
        logger.info("Fitted Isolation Forest for Network Anomalies.")

    def predict_anomalies(self, model, df_features, feature_cols):
        """
        Performs inference using a trained model.
        
        Returns:
            - is_anomaly: 1 if normal, -1 if anomaly
            - anomaly_score: float (raw decision value; lower/negative means more anomalous)
            - anomaly_confidence: float scaled between [0.0, 1.0] representing degree of anomaly
        """
        if model is None:
            raise ValueError("Model is not trained. Fit the model before running inference.")
            
        X = df_features[feature_cols].fillna(0)
        
        # Predictions: 1 = normal, -1 = anomaly
        preds = model.predict(X)
        
        # Decision function: raw anomaly scores (lower is more anomalous, negative indicates outliers)
        scores = model.decision_function(X)
        
        # Map decision function scores to anomaly confidence [0, 1] range:
        # Lower decision scores (negative) have higher confidence of anomaly
        min_score = np.min(scores) if len(scores) > 0 else 0.0
        max_score = np.max(scores) if len(scores) > 0 else 1.0
        score_range = max_score - min_score if max_score != min_score else 1.0
        
        # Scale: negative values mapped to higher confidence
        confidences = 1.0 - ((scores - min_score) / score_range)
        
        results = df_features.copy()
        results["is_anomaly"] = preds
        results["anomaly_score"] = scores
        results["anomaly_confidence"] = confidences
        
        return results

    def save_model(self, model, filepath):
        """
        Serializes and saves a model to disk.
        """
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        with open(filepath, "wb") as f:
            pickle.dump(model, f)
        logger.info(f"Persisted model to '{filepath}'")

    def load_model(self, filepath):
        """
        Loads a serialized model from disk.
        """
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"Model checkpoint not found: {filepath}")
        with open(filepath, "rb") as f:
            model = pickle.load(f)
        logger.info(f"Loaded model checkpoint from '{filepath}'")
        return model
