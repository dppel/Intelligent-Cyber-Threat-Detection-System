# API Endpoints & Integration Guide

The FastAPI backend exposes standard RESTful endpoints for system monitoring, log processing, threat intelligence, and machine learning model retraining.

---

## 1. System Health & Diagnostics

### Liveness Probe (`GET /health`)
Used by Docker orchestration or load-balancers to check container viability.

* **Request**:
  ```bash
  curl -X GET http://localhost:8000/health
  ```
* **Response (200 OK)**:
  ```json
  {
    "status": "healthy",
    "timestamp": "2026-05-22T06:39:19.456123",
    "database": "connected"
  }
  ```

### Deep SOC Diagnostics (`GET /status`)
Returns deep runtime metrics, memory utilization, process uptime, and database records count.

* **Request**:
  ```bash
  curl -X GET http://localhost:8000/status
  ```
* **Response (200 OK)**:
  ```json
  {
    "status": "operational",
    "environment": "production",
    "uptime_seconds": 3600.45,
    "system_metrics": {
      "process_id": 1,
      "memory_usage_mb": 42.68
    },
    "data_metrics": {
      "database_connected": true,
      "total_anomalies_logged": 1420,
      "unresolved_threats_count": 312
    },
    "model_metrics": {
      "model_loaded": true,
      "model_type": "Isolation Forest"
    }
  }
  ```

---

## 2. Threat Intake & Analytics

### Log Upload (`POST /api/logs/upload`)
Uploads raw CSV network log files to trigger features extraction, rule-based scanning, and ML anomaly scoring.

* **Request**:
  ```bash
  curl -X POST http://localhost:8000/api/logs/upload \
    -F "file=@sample_network_traffic.csv"
  ```
* **Response (201 Created)**:
  ```json
  {
    "status": "success",
    "processed_records": 100,
    "anomalies_detected": 14,
    "message": "Network traffic pipeline executed successfully."
  }
  ```

### Threat History Feed (`GET /api/threats`)
Retrieves filtered and paginated threat incidents.

* **Query Parameters**:
  * `severity`: Filter by `HIGH`, `MEDIUM`, `LOW`
  * `resolved`: Filter by resolution state (`true`/`false`)
  * `limit`: Page size limit (default `50`)
* **Request**:
  ```bash
  curl -X GET "http://localhost:8000/api/threats?severity=HIGH&resolved=false"
  ```
* **Response (200 OK)**:
  ```json
  [
    {
      "id": 104,
      "timestamp": "2026-05-22T09:30:00",
      "source_ip": "192.168.1.15",
      "destination_ip": "10.0.0.4",
      "threat_score": 85.5,
      "severity": "HIGH",
      "rule_trigger": "Brute-Force Connection Attempt",
      "is_resolved": false
    }
  ]
  ```

---

## 3. Host Profiling & Intelligence

### Host Detail Feed (`GET /api/threats/hosts/{ip_address}`)
Retrieves historical security scorecards, metrics, and incident counts for a specific IP.

* **Request**:
  ```bash
  curl -X GET http://localhost:8000/api/threats/hosts/192.168.1.15
  ```
* **Response (200 OK)**:
  ```json
  {
    "ip_address": "192.168.1.15",
    "incident_count": 8,
    "average_threat_score": 62.4,
    "last_seen": "2026-05-22T09:30:00",
    "historical_incidents": [
      {
        "timestamp": "2026-05-22T09:30:00",
        "threat_score": 85.5,
        "rule_trigger": "Brute-Force Connection Attempt"
      }
    ]
  }
  ```

---

## 4. MLOps Core Operations

### Model Retraining (`POST /api/models/retrain`)
Retrains the Isolation Forest model on historical dataset records stored in the SQLite database.

* **Request**:
  ```bash
  curl -X POST http://localhost:8000/api/models/retrain
  ```
* **Response (200 OK)**:
  ```json
  {
    "status": "success",
    "message": "Isolation Forest model retrained successfully on historical traffic.",
    "dataset_records_used": 5420,
    "new_model_evaluation_metrics": {
      "contamination_rate": 0.05
    }
  }
  ```
