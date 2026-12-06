import os
import pytest
import pandas as pd
import numpy as np
from src.preprocessing import SecurityDataPreprocessor
from src.anomaly_rules import CyberThreatRulesEngine
from src.analytics import CybersecurityAnalytics

# ==============================================================================
# 1. UNIT TESTS FOR PREPROCESSING
# ==============================================================================

def test_timestamp_parsing_and_feature_extraction():
    """
    Verifies that the preprocessor parses dates and extracts hour, day_of_week, and is_weekend.
    """
    preprocessor = SecurityDataPreprocessor()
    
    # Create tiny mock login log dataframe
    mock_logins = pd.DataFrame({
        "timestamp": ["2026-05-23T14:30:00", "2026-05-24T02:15:00"], # Saturday and Sunday
        "event_id": ["LGN-1", "LGN-2"],
        "user_id": ["admin", "jdoe"],
        "source_ip": ["192.168.1.10", "192.168.1.20"],
        "login_status": ["Success", "Failed"],
        "device_id": ["DEV-1", "DEV-2"],
        "failure_reason": [np.nan, "Incorrect password"],
        "location": ["US", "GR"]
    })
    
    df_clean = preprocessor.preprocess_login_logs(mock_logins)
    
    assert df_clean["hour"].iloc[0] == 14
    assert df_clean["hour"].iloc[1] == 2
    assert df_clean["day_of_week"].iloc[0] == 5 # Saturday
    assert df_clean["is_weekend"].iloc[0] == 1
    assert df_clean["is_weekend"].iloc[1] == 1

def test_missing_values_imputation():
    """
    Verifies that nulls in categorical and numeric fields are handled cleanly.
    """
    preprocessor = SecurityDataPreprocessor()
    
    mock_logins = pd.DataFrame({
        "timestamp": ["2026-05-23T14:30:00"],
        "event_id": ["LGN-1"],
        "user_id": ["admin"],
        "source_ip": ["192.168.1.10"],
        "login_status": ["Failed"],
        "device_id": ["DEV-1"],
        "failure_reason": [np.nan], # missing
        "location": [np.nan]         # missing
    })
    
    df_clean = preprocessor.preprocess_login_logs(mock_logins)
    
    assert df_clean["failure_reason"].iloc[0] == "N/A"
    assert df_clean["location"].iloc[0] == "Unknown"

def test_numerical_scaling():
    """
    Verifies that the MinMaxScaler scales traffic numbers correctly within range [0, 1].
    """
    preprocessor = SecurityDataPreprocessor()
    
    mock_net = pd.DataFrame({
        "timestamp": ["2026-05-23T14:30:00", "2026-05-23T14:31:00", "2026-05-23T14:32:00"],
        "flow_id": ["NET-1", "NET-2", "NET-3"],
        "source_ip": ["192.168.1.10", "192.168.1.10", "192.168.1.10"],
        "dest_ip": ["8.8.8.8", "8.8.8.8", "8.8.8.8"],
        "dest_port": [80, 80, 80],
        "protocol": ["TCP", "TCP", "TCP"],
        "bytes_sent": [100, 500, 1000],
        "bytes_received": [50, 250, 500],
        "packet_count": [2, 10, 20],
        "duration": [1.0, 5.0, 10.0]
    })
    
    df_clean = preprocessor.preprocess_network_traffic(mock_net)
    
    assert df_clean["bytes_sent_scaled"].min() == 0.0
    assert df_clean["bytes_sent_scaled"].max() == 1.0
    assert df_clean["bytes_sent_scaled"].iloc[1] == pytest.approx(4/9) # midpoint scaling check (500 is 4/9th of the range [100, 1000])

# ==============================================================================
# 2. UNIT TESTS FOR DETECTION RULES
# ==============================================================================

def test_brute_force_detection_rule():
    """
    Ensures that brute force rule flags rapid failed logins from a single IP.
    """
    # 5 attempts in 5 minutes needed
    mock_attempts = pd.DataFrame({
        "timestamp": [
            "2026-05-23T10:00:00",
            "2026-05-23T10:00:10",
            "2026-05-23T10:00:20",
            "2026-05-23T10:00:30",
            "2026-05-23T10:00:40"
        ],
        "source_ip": ["198.51.100.45"] * 5,
        "login_status": ["Failed"] * 5,
        "user_id": ["admin"] * 5
    })
    
    alerts = CyberThreatRulesEngine.detect_brute_force(mock_attempts, max_attempts=5, window_minutes=5)
    
    assert not alerts.empty
    assert len(alerts) == 1
    assert alerts["source_ip"].iloc[0] == "198.51.100.45"
    assert alerts["event_count"].iloc[0] == 5

def test_port_scan_detection_rule():
    """
    Ensures that port scanning rules flag contacting too many unique ports in short time.
    """
    # 5 ports contacted
    mock_net = pd.DataFrame({
        "timestamp": [f"2026-05-23T12:00:0{i}" for i in range(5)],
        "source_ip": ["203.0.113.111"] * 5,
        "dest_ip": ["192.168.1.50"] * 5,
        "dest_port": [21, 22, 23, 80, 443], # 5 unique ports
        "protocol": ["TCP"] * 5,
        "bytes_sent": [40] * 5,
        "bytes_received": [0] * 5,
        "packet_count": [1] * 5,
        "duration": [0.001] * 5
    })
    
    alerts = CyberThreatRulesEngine.detect_port_scanning(mock_net, max_ports=5, window_seconds=60)
    
    assert not alerts.empty
    assert len(alerts) == 1
    assert alerts["source_ip"].iloc[0] == "203.0.113.111"

def test_exfiltration_detection_rule():
    """
    Ensures that static byte limits or standard-deviation limits flag heavy uploads.
    """
    mock_net = pd.DataFrame({
        "timestamp": ["2026-05-23T14:00:00", "2026-05-23T14:05:00"],
        "source_ip": ["192.168.1.25", "192.168.1.12"],
        "dest_ip": ["198.51.100.99", "8.8.8.8"],
        "dest_port": [443, 443],
        "protocol": ["TCP", "TCP"],
        "bytes_sent": [1000 * 1024 * 1024, 1500], # 1000 MB (exfil) vs 1.5 KB
        "bytes_received": [2000, 2000],
        "packet_count": [20, 20],
        "duration": [5.0, 5.0]
    })
    
    # Detect with a 500 MB threshold
    alerts = CyberThreatRulesEngine.detect_data_exfiltration(mock_net, static_threshold_mb=500.0)
    
    assert not alerts.empty
    assert len(alerts) == 1
    assert alerts["source_ip"].iloc[0] == "192.168.1.25"
    assert "Critical" in alerts["severity"].iloc[0]

# ==============================================================================
# 3. PHASE 2: ADVANCED UNIT TESTS (ML & SCORING)
# ==============================================================================

def test_feature_engineering_aggregation():
    """
    Verifies behavioral feature aggregation by Source IP.
    """
    from src.anomaly_detection import CybersecurityFeatureEngineer
    
    mock_logins = pd.DataFrame({
        "timestamp": ["2026-05-23T14:00:00", "2026-05-23T14:05:00", "2026-05-23T23:30:00"], # Last one out-of-hours (23:30)
        "source_ip": ["192.168.1.10", "192.168.1.10", "192.168.1.10"],
        "login_status": ["Success", "Failed", "Failed"],
        "user_id": ["admin", "admin", "jdoe"]
    })
    
    df_features = CybersecurityFeatureEngineer.aggregate_auth_features(mock_logins)
    
    assert not df_features.empty
    assert len(df_features) == 1
    assert df_features["total_logins"].iloc[0] == 3
    assert df_features["failed_logins"].iloc[0] == 2
    assert df_features["failed_login_ratio"].iloc[0] == pytest.approx(2/3)
    assert df_features["unique_users_targeted"].iloc[0] == 2
    assert df_features["out_of_hours_ratio"].iloc[0] == pytest.approx(1/3)

def test_isolation_forest_pipeline():
    """
    Verifies train, predict, confidence scoring, and serialization of anomaly detector.
    """
    from src.anomaly_detection import CyberAnomalyDetector
    
    # Generate mock features for 10 normal hosts and 1 clear outlier
    data = []
    for i in range(10):
        data.append({
            "source_ip": f"192.168.1.{10+i}",
            "total_logins": 5,
            "failed_logins": 0,
            "failed_login_ratio": 0.0,
            "unique_users_targeted": 1,
            "out_of_hours_ratio": 0.0
        })
    # Add outlier IP
    data.append({
        "source_ip": "198.51.100.45",
        "total_logins": 100,
        "failed_logins": 80,
        "failed_login_ratio": 0.8,
        "unique_users_targeted": 15,
        "out_of_hours_ratio": 0.9
    })
    
    df_features = pd.DataFrame(data)
    
    detector = CyberAnomalyDetector(contamination=0.1, random_state=42)
    detector.train_auth_model(df_features)
    
    auth_cols = ["total_logins", "failed_logins", "failed_login_ratio", "unique_users_targeted", "out_of_hours_ratio"]
    results = detector.predict_anomalies(detector.auth_model, df_features, auth_cols)
    
    assert "is_anomaly" in results.columns
    assert "anomaly_confidence" in results.columns
    # Check that our outlier IP is marked as an anomaly (-1)
    outlier_res = results[results["source_ip"] == "198.51.100.45"].iloc[0]
    assert outlier_res["is_anomaly"] == -1
    assert outlier_res["anomaly_confidence"] > 0.8
    
    # Check model persistence
    tmp_path = "models/test_auth_model.pkl"
    detector.save_model(detector.auth_model, tmp_path)
    assert os.path.exists(tmp_path)
    
    loaded_model = detector.load_model(tmp_path)
    assert loaded_model is not None
    os.remove(tmp_path) # Cleanup

def test_hybrid_threat_scoring():
    """
    Verifies threat score equations correctly combine rule triggers and ML probabilities.
    """
    from src.threat_scoring import HybridThreatScorer
    
    mock_auth = pd.DataFrame([{
        "source_ip": "198.51.100.45",
        "is_anomaly": -1,
        "anomaly_confidence": 0.9,
        "failed_logins": 15
    }])
    
    mock_net = pd.DataFrame([{
        "source_ip": "198.51.100.45",
        "is_anomaly": 1,
        "anomaly_confidence": 0.1,
        "total_flows": 10
    }])
    
    mock_alerts = pd.DataFrame([{
        "source_ip": "198.51.100.45",
        "alert_type": "Brute-Force Attack"
    }])
    
    scorer = HybridThreatScorer(ml_influence=8.0)
    scores = scorer.calculate_scores(mock_auth, mock_net, mock_alerts)
    
    assert not scores.empty
    res = scores.iloc[0]
    
    # Let's verify score breakdown:
    # Rule = 10.0 (Brute force weight)
    # ML Auth = 0.9 (confidence) * 8.0 (influence) = 7.2
    # ML Net = 0.0 (not an anomaly)
    # Auth Freq = 15 * 0.15 = 2.25
    # Net Freq = min(10 * 0.05, 2.0) = 0.5
    # Total Score = 10.0 + 7.2 + 0.0 + 2.25 + 0.5 = 19.95
    assert res["threat_score"] == pytest.approx(19.95)
    assert res["risk_tier"] == "Critical"


def test_web_exploit_scanning_rule():
    """
    Ensures that web exploit scanning rules flag rapid HTTP queries from a single IP.
    """
    mock_net = pd.DataFrame({
        "timestamp": [f"2026-05-23T12:00:0{i}" for i in range(10)],
        "source_ip": ["192.168.1.170"] * 10,
        "dest_ip": ["192.168.1.10"] * 10,
        "dest_port": [80] * 10,
        "bytes_sent": [200] * 10,
        "bytes_received": [600] * 10
    })
    
    alerts = CyberThreatRulesEngine.detect_web_exploit_scanning(mock_net, max_web_flows=10, window_seconds=60)
    
    assert not alerts.empty
    assert len(alerts) == 1
    assert alerts["source_ip"].iloc[0] == "192.168.1.170"
    assert alerts["event_count"].iloc[0] == 10
    assert "Web Exploit Scanning" in alerts["alert_type"].iloc[0]


def test_suspicious_outbound_ldap_rule():
    """
    Ensures that outbound connections to LDAP/RMI ports from internal hosts are flagged.
    """
    mock_net = pd.DataFrame({
        "timestamp": ["2026-05-23T14:00:00", "2026-05-23T14:05:00"],
        "source_ip": ["10.0.0.15", "192.168.1.10"],
        "dest_ip": ["198.51.100.100", "8.8.8.8"],
        "dest_port": [389, 443], # LDAP (389) vs HTTPS (443)
        "bytes_sent": [150, 1500],
        "bytes_received": [2400, 3000]
    })
    
    alerts = CyberThreatRulesEngine.detect_suspicious_outbound_ldap(mock_net)
    
    assert not alerts.empty
    assert len(alerts) == 1
    assert alerts["source_ip"].iloc[0] == "10.0.0.15"
    assert "Suspicious Outbound Connection" in alerts["alert_type"].iloc[0]


