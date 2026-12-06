import os
import sys
import logging
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score, f1_score

# Add root directory to python path to import properly
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "backend")))

from ai.prediction.threat_predictor import CyberThreatPredictor
from data.historical.generate_historical_data import generate_historical_dataset

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
logger = logging.getLogger("TrainPredictiveModel")

def train_and_evaluate_model():
    """
    Orchestrates the entire training pipeline for the threat escalation model.
    """
    root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    
    # Path configuration
    data_dir = os.path.join(root_dir, "data", "historical")
    csv_path = os.path.join(data_dir, "historical_threat_data.csv")
    
    # Target output model path
    models_dir = os.path.join(root_dir, "backend", "models")
    os.makedirs(models_dir, exist_ok=True)
    model_output_path = os.path.join(models_dir, "threat_predictor.joblib")
    
    # 1. Ensure dataset exists
    if not os.path.exists(csv_path):
        logger.info(f"Historical dataset not found at '{csv_path}'. Triggering dynamic data generation...")
        df = generate_historical_dataset(csv_path)
    else:
        logger.info(f"Loading historical threat dataset from '{csv_path}'...")
        df = pd.read_csv(csv_path)
        
    # 2. Train-Test Split
    predictor = CyberThreatPredictor()
    feature_cols = predictor.FEATURE_COLS
    
    X = df[feature_cols].fillna(0.0)
    y = df["threat_escalated"].fillna(0).astype(int)
    
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    
    logger.info(f"Dataset split completed. Train size: {len(X_train)}, Test size: {len(X_test)}")
    
    # 3. Train Model
    df_train = X_train.copy()
    df_train["threat_escalated"] = y_train
    
    predictor.train(df_train, target_col="threat_escalated")
    
    # 4. Evaluate Model
    y_pred = predictor.model.predict(X_test)
    y_pred_proba = predictor.model.predict_proba(X_test)[:, 1]
    
    acc = accuracy_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    
    logger.info("=" * 60)
    logger.info("CLASSIFICATION PERFORMANCE REPORT:")
    logger.info(f"Model Type Trained: {predictor.model_type}")
    logger.info(f"Test Accuracy: {acc:.4f}")
    logger.info(f"Test F1-Score: {f1:.4f}")
    logger.info("-" * 60)
    report_dict = classification_report(y_test, y_pred, output_dict=True)
    logger.info(f"Normal Class (0) Precision: {report_dict['0']['precision']:.4f}, Recall: {report_dict['0']['recall']:.4f}")
    logger.info(f"Threat Class (1) Precision: {report_dict['1']['precision']:.4f}, Recall: {report_dict['1']['recall']:.4f}")
    logger.info("=" * 60)
    
    # 5. Persist Model State
    predictor.save_model(model_output_path)
    logger.info(f"Predictive threat analytics model pipeline training complete.")
    
if __name__ == "__main__":
    train_and_evaluate_model()
