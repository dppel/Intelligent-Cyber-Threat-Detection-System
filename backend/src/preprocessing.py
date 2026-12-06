import os
import logging
import pandas as pd
import numpy as np
from sklearn.preprocessing import MinMaxScaler, LabelEncoder

logger = logging.getLogger("ThreatDetector")

class SecurityDataPreprocessor:
    """
    Handles loading, validation, cleaning, and transformation of cybersecurity logs.
    Prepares raw data for rules engine and future machine learning models.
    """
    
    def __init__(self, raw_dir="data/raw", processed_dir="data/processed"):
        self.raw_dir = raw_dir
        self.processed_dir = processed_dir
        self.scaler = MinMaxScaler()
        self.label_encoders = {}

    def load_dataset(self, file_name):
        """
        Loads a CSV security dataset and validates its structure.
        """
        file_path = os.path.join(self.raw_dir, file_name)
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"Raw data file not found: {file_path}")
            
        df = pd.read_csv(file_path)
        logger.info(f"Loaded {file_name}: {df.shape[0]} rows, {df.shape[1]} columns.")
        return df

    def validate_columns(self, df, required_columns, dataset_name="Dataset"):
        """
        Validates that required columns exist in the DataFrame.
        """
        missing = [col for col in required_columns if col not in df.columns]
        if missing:
            raise ValueError(f"Missing required columns in {dataset_name}: {missing}")
        logger.debug(f"{dataset_name} column validation passed.")

    def preprocess_login_logs(self, df):
        """
        Preprocesses login logs:
        - Validates schema
        - Parses datetime and extracts temporal features
        - Handles missing values
        - Encodes categorical targets (binary encoding for login_status)
        """
        required_cols = [
            "timestamp", "event_id", "user_id", "source_ip", 
            "login_status", "device_id", "failure_reason", "location"
        ]
        self.validate_columns(df, required_cols, "Login Logs")
        
        # Avoid modifying the original dataframe
        df_clean = df.copy()

        # 1. Parse Datetime & Feature Extraction
        df_clean["timestamp"] = pd.to_datetime(df_clean["timestamp"])
        df_clean["hour"] = df_clean["timestamp"].dt.hour
        df_clean["day_of_week"] = df_clean["timestamp"].dt.dayofweek
        df_clean["is_weekend"] = df_clean["timestamp"].dt.dayofweek.isin([5, 6]).astype(int)
        
        # 2. Handle Missing Values
        # Replace NaN values in categorical fields
        df_clean["failure_reason"] = df_clean["failure_reason"].fillna("N/A")
        df_clean["location"] = df_clean["location"].fillna("Unknown")
        
        # 3. Categorical Encoding
        # Convert login_status to binary: Success = 1, Failed = 0
        df_clean["login_status_encoded"] = df_clean["login_status"].apply(
            lambda x: 1 if str(x).strip().lower() == "success" else 0
        )
        
        # Standard Label Encoding for User ID and Location (for future ML models)
        for col in ["user_id", "location"]:
            le = LabelEncoder()
            df_clean[f"{col}_encoded"] = le.fit_transform(df_clean[col].astype(str))
            self.label_encoders[col] = le
            
        logger.info("Successfully cleaned and preprocessed Login Logs.")
        return df_clean

    def preprocess_network_traffic(self, df):
        """
        Preprocesses network traffic logs:
        - Validates schema
        - Parses datetime and extracts temporal features
        - Encodes protocols (One-Hot / Binary)
        - Scales numeric fields (bytes, packets, duration) using MinMaxScaler
        """
        required_cols = [
            "timestamp", "flow_id", "source_ip", "dest_ip", 
            "dest_port", "protocol", "bytes_sent", "bytes_received", 
            "packet_count", "duration"
        ]
        self.validate_columns(df, required_cols, "Network Traffic")
        
        df_clean = df.copy()

        # 1. Parse Datetime & Feature Extraction
        df_clean["timestamp"] = pd.to_datetime(df_clean["timestamp"])
        df_clean["hour"] = df_clean["timestamp"].dt.hour
        df_clean["day_of_week"] = df_clean["timestamp"].dt.dayofweek
        df_clean["is_weekend"] = df_clean["timestamp"].dt.dayofweek.isin([5, 6]).astype(int)

        # 2. Missing Value Imputation
        df_clean["bytes_sent"] = df_clean["bytes_sent"].fillna(0)
        df_clean["bytes_received"] = df_clean["bytes_received"].fillna(0)
        df_clean["packet_count"] = df_clean["packet_count"].fillna(0)
        df_clean["duration"] = df_clean["duration"].fillna(0.0)

        # 3. Encoding Categorical Data
        # Protocol: TCP = 1, UDP = 0, others = -1
        df_clean["protocol_encoded"] = df_clean["protocol"].apply(
            lambda x: 1 if str(x).upper() == "TCP" else (0 if str(x).upper() == "UDP" else -1)
        )

        # 4. Feature Scaling (MinMax Normalization)
        # Required to prevent numeric fields with huge variances (like bytes) from dominating distance metrics in ML models
        numeric_cols = ["bytes_sent", "bytes_received", "packet_count", "duration"]
        scaled_cols = [f"{col}_scaled" for col in numeric_cols]
        
        df_clean[scaled_cols] = self.scaler.fit_transform(df_clean[numeric_cols])
        
        logger.info("Successfully cleaned, encoded, and scaled Network Traffic.")
        return df_clean

    def save_processed_data(self, df, file_name):
        """
        Saves preprocessed DataFrame to the processed directory.
        """
        os.makedirs(self.processed_dir, exist_ok=True)
        file_path = os.path.join(self.processed_dir, file_name)
        df.to_csv(file_path, index=False)
        logger.info(f"Saved processed dataset to '{file_path}'")
        return file_path
