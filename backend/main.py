import os
import argparse
import logging
import uvicorn
from datetime import datetime

# Local imports
from src.utils import generate_synthetic_data, ensure_directories
from src.preprocessing import SecurityDataPreprocessor
from src.anomaly_rules import CyberThreatRulesEngine
from src.anomaly_detection import CybersecurityFeatureEngineer, CyberAnomalyDetector
from src.threat_scoring import HybridThreatScorer
from src.reporting import CyberAnalyticsReporter
from src.analytics import CybersecurityAnalytics
from app.storage.database import init_db, get_db_context, SecurityLogModel
from app.storage.repository import ThreatRepository

# Configure logger
logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
logger = logging.getLogger("ThreatDetector")

def seed_database_from_preprocessed(df_logins, df_net):
    """
    Clears the SQLite tables and seeds them with preprocessed data records
    to sync database storage with current synthetic logs.
    """
    logger.info("Syncing and seeding SQLite database tables with preprocessed security logs...")
    
    with get_db_context() as db:
        # Wipe existing logs to prevent duplicates when running seed pipeline
        db.query(SecurityLogModel).delete()
        db.commit()

        # Insert logins
        logins_list = []
        for _, row in df_logins.iterrows():
            logins_list.append({
                "timestamp": row["timestamp"],
                "source_ip": row["source_ip"],
                "username": row["user_id"],
                "status": row["login_status"]
            })
        ThreatRepository.save_security_logs_bulk(db, logins_list, "auth")

        # Insert network
        net_list = []
        for _, row in df_net.iterrows():
            net_list.append({
                "timestamp": row["timestamp"],
                "source_ip": row["source_ip"],
                "destination_ip": row["dest_ip"],
                "dest_port": int(row["dest_port"]),
                "bytes_sent": int(row["bytes_sent"]),
                "bytes_received": int(row["bytes_received"])
            })
        ThreatRepository.save_security_logs_bulk(db, net_list, "network")
        
        logger.info(f"Database successfully seeded with {len(logins_list)} logins and {len(net_list)} traffic flows.")


def run_batch_pipeline():
    """
    Executes the batch processing pipeline (synthetic log generation, 
    preprocessing, profiling, rule matching, ML predictions, and reporting),
    while also seeding and populating the centralized SQLite database.
    """
    # Create required folder structures
    ensure_directories()
    os.makedirs("models", exist_ok=True)
    os.makedirs("data/analytics", exist_ok=True)
    
    logger.info("=" * 60)
    logger.info(" STARTING BATCH CYBER DETECTOR PIPELINE & SEEDING ENGINE (PHASE 3) ")
    logger.info("=" * 60)

    # 1. Initialize SQLite Database Tables
    init_db()

    # 2. Check or Generate Synthetic Data
    raw_login_path = "data/raw/login_logs.csv"
    raw_net_path = "data/raw/network_traffic.csv"
    
    if not os.path.exists(raw_login_path) or not os.path.exists(raw_net_path):
        logger.info("Synthetic log files not found. Triggering generator...")
        generate_synthetic_data(num_records=1000)
    else:
        logger.info("Loaded raw cybersecurity CSV logs.")

    # 3. Loading & Preprocessing Events
    preprocessor = SecurityDataPreprocessor()
    
    df_raw_logins = preprocessor.load_dataset("login_logs.csv")
    df_clean_logins = preprocessor.preprocess_login_logs(df_raw_logins)
    preprocessor.save_processed_data(df_clean_logins, "clean_login_logs.csv")
    
    df_raw_net = preprocessor.load_dataset("network_traffic.csv")
    df_clean_net = preprocessor.preprocess_network_traffic(df_raw_net)
    preprocessor.save_processed_data(df_clean_net, "clean_network_traffic.csv")

    # 4. Sync Database with Raw Preprocessed Data
    seed_database_from_preprocessed(df_clean_logins, df_clean_net)

    # 5. Behavioral Feature Engineering (Aggregations by IP)
    logger.info("Running Behavioral Feature Engineering...")
    df_auth_profiles = CybersecurityFeatureEngineer.aggregate_auth_features(df_clean_logins)
    df_net_profiles = CybersecurityFeatureEngineer.aggregate_network_features(df_clean_net)

    # 6. Machine Learning Anomaly Detection (Isolation Forest)
    logger.info("Training Isolation Forest Anomaly Detection Models...")
    detector = CyberAnomalyDetector(contamination=0.03, random_state=42)
    
    # Train and predict Auth anomalies
    detector.train_auth_model(df_auth_profiles)
    auth_cols = ["total_logins", "failed_logins", "failed_login_ratio", "unique_users_targeted", "out_of_hours_ratio"]
    df_auth_anomaly_profiles = detector.predict_anomalies(detector.auth_model, df_auth_profiles, auth_cols)
    detector.save_model(detector.auth_model, "models/auth_isolation_forest.pkl")
    
    # Train and predict Network anomalies
    detector.train_network_model(df_net_profiles)
    net_cols = ["total_flows", "total_bytes_sent", "total_bytes_received", "bytes_sent_per_flow_avg", "unique_ports_contacted", "scanned_ports_ratio", "out_of_hours_ratio"]
    df_net_anomaly_profiles = detector.predict_anomalies(detector.net_model, df_net_profiles, net_cols)
    detector.save_model(detector.net_model, "models/net_isolation_forest.pkl")

    # 7. Persist Behavioral Profiles to DB
    with get_db_context() as db:
        ThreatRepository.save_behavioral_profiles_bulk(db, df_auth_anomaly_profiles.to_dict(orient="records"), "auth")
        ThreatRepository.save_behavioral_profiles_bulk(db, df_net_anomaly_profiles.to_dict(orient="records"), "network")

    # 8. Auditing Security Rule Signatures
    logger.info("Auditing security rule signatures...")
    brute_alerts = CyberThreatRulesEngine.detect_brute_force(df_clean_logins)
    scan_alerts = CyberThreatRulesEngine.detect_port_scanning(df_clean_net)
    exfil_alerts = CyberThreatRulesEngine.detect_data_exfiltration(df_clean_net)
    
    analytics_consolidator = CybersecurityAnalytics()
    consolidated_alerts = analytics_consolidator.consolidate_alerts(
        brute_alerts, scan_alerts, exfil_alerts
    )

    # 9. Hybrid Threat Scoring (Blending Rules + ML Anomaly Scores)
    logger.info("Calculating unified hybrid Threat Scores...")
    scorer = HybridThreatScorer(ml_influence=8.0)
    df_threat_ranks = scorer.calculate_scores(
        df_auth_anomaly_profiles, df_net_anomaly_profiles, consolidated_alerts
    )

    # 10. Persist Threat Rankings to DB
    with get_db_context() as db:
        rankings_to_save = []
        for idx, row in df_threat_ranks.iterrows():
            ip = row["source_ip"]
            auth_conf = 0.0
            net_conf = 0.0
            
            rules_triggered = []
            if not consolidated_alerts.empty:
                rules_triggered = list(consolidated_alerts[consolidated_alerts["source_ip"] == ip]["alert_type"].unique())
                
            ip_auth = df_auth_anomaly_profiles[df_auth_anomaly_profiles["source_ip"] == ip]
            if not ip_auth.empty and "anomaly_confidence" in ip_auth.columns:
                auth_conf = float(ip_auth["anomaly_confidence"].iloc[0]) if ip_auth["is_anomaly"].iloc[0] == -1 else 0.0
                
            ip_net = df_net_anomaly_profiles[df_net_anomaly_profiles["source_ip"] == ip]
            if not ip_net.empty and "anomaly_confidence" in ip_net.columns:
                net_conf = float(ip_net["anomaly_confidence"].iloc[0]) if ip_net["is_anomaly"].iloc[0] == -1 else 0.0
                
            rankings_to_save.append({
                "source_ip": ip,
                "threat_score": float(row["threat_score"]),
                "risk_tier": row["risk_tier"],
                "rule_violations": rules_triggered,
                "auth_confidence": auth_conf,
                "net_confidence": net_conf
            })
        ThreatRepository.save_threat_rankings_bulk(db, rankings_to_save)

    # 11. Saving Flat CSVs & Chart Generations
    reporter = CyberAnalyticsReporter()
    reporter.save_csv_reports(
        df_auth_anomaly_profiles, df_net_anomaly_profiles, df_threat_ranks
    )
    reporter.generate_anomaly_visuals(
        df_auth_anomaly_profiles, df_net_anomaly_profiles
    )

    # 12. Report Compile & Print
    report_text = reporter.compile_cyber_threat_report(
        df_clean_logins, df_clean_net, consolidated_alerts, df_threat_ranks,
        df_auth_anomaly_profiles, df_net_anomaly_profiles
    )
    
    timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_filename = f"reports/hybrid_threat_report_{timestamp_str}.txt"
    with open(report_filename, "w") as f:
        f.write(report_text)
        
    logger.info(f"Saved hybrid security threat report: '{report_filename}'")
    print("\n" + report_text + "\n")
    logger.info("Batch processing and database seeding complete.")
    logger.info("=" * 60)


def start_api_server():
    """Starts the FastAPI development server using Uvicorn."""
    init_db()  # Make sure schema is initialized
    logger.info("Starting FastAPI server on http://127.0.0.1:8000 ...")
    uvicorn.run("app.main:app", host="127.0.0.1", port=8000, reload=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Intelligent Cyber Threat Detection Platform orchestrator CLI."
    )
    group = parser.add_mutually_exclusive_group(required=False)
    group.add_argument(
        "--pipeline", "-p",
        action="store_true",
        help="Run the batch pipeline to generate, clean, profile logs and seed the SQLite database."
    )
    group.add_argument(
        "--server", "-s",
        action="store_true",
        help="Launch the FastAPI REST API web server."
    )
    
    args = parser.parse_args()
    
    # If no arguments provided, default to starting the API server
    if not args.pipeline and not args.server:
        logger.info("No arguments specified. Defaulting to launching the FastAPI REST server.")
        start_api_server()
    elif args.pipeline:
        run_batch_pipeline()
    elif args.server:
        start_api_server()
