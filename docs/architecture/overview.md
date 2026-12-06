# System Architecture Overview

The **Intelligent Cyber Threat Detection System** is a production-grade, portfolio-ready SOC (Security Operations Center) monitoring platform. It integrates classic rule-based network traffic analysis with deep machine learning anomaly detection to scoring and highlight cyber threat risks.

---

## High-Level Architecture Diagram

```mermaid
graph TD
    %% Frontend Layer
    subgraph Frontend [Client Layer: Flutter Web SOC Dashboard]
        FE[Flutter Web UI] -->|REST / JSON| APIGW[Reverse Proxy / Nginx]
    end

    %% Backend Layer
    subgraph Backend [Core Service Layer: FastAPI REST Server]
        APIGW -->|Route Requests| App[FastAPI Application]
        App -->|Query/Persist| DB[(SQLite Database)]
        App -->|Execute| LogSys[Production Log System]
        App -->|Trigger| Pipe[Detection & Pipeline Engine]
    end

    %% Engine Layer
    subgraph Engine [Intelligence Layer: Hybrid Threat Engine]
        Pipe -->|Rule Evaluation| RRules[Rule-Based IDS Engine]
        Pipe -->|Feature Engineering| Scaler[StandardScaler Profile]
        Pipe -->|Vector Analysis| IF[Isolation Forest Model]
        
        RRules -->|Rule Scores| Hybrid[Hybrid Threat Scorer]
        IF -->|Anomaly Outliers| Hybrid
    end

    %% Storage Volume mapping
    subgraph Storage [Persistent Storage Volume Bindings]
        DB -.->|Mounted Flat File| HostDB[./backend/data/threat_system.db]
        LogSys -.->|Rotating JSON File| HostLog[./backend/logs/cyber_threat_system.log]
    end
```

---

## 1. Modular Processing Layer (Pipeline & Feature Engineering)
The analytical pipeline resides in the `src/` modular layer and implements strict end-to-end data pipeline operations:
* **Missing Value Imputation**: Automatically imputes and fixes incomplete headers or packets using historical statistical profiles.
* **Feature Extraction & Aggregation**: Extracts temporal patterns, converts raw network timestamps, and maps categories to numerical payloads.
* **Adaptive Scaling**: Uses scikit-learn standard scaling profiles cached in the backend to normalize traffic volumes before ML evaluation.

---

## 2. Intelligence Layer (Hybrid Threat Scoring)
The system employs a dual-engine architecture to score network threats:

### A. Deterministic Rule-Based Engine
Detects known malicious patterns instantly without requiring model execution:
* **Brute-Force Detections**: Triggers when failed login attempts from a single host exceed 5 attempts within a 1-minute window.
* **Port Scans**: Highlights parallel connection attempts to more than 10 unique destination ports from the same source IP in short intervals.
* **Data Exfiltration**: Marks any payload transfer exceeding 10MB in a single transaction.

### B. Machine Learning Anomaly Detection
Detects unknown or complex zero-day threats:
* **Isolation Forest Model**: Fits high-dimensional traffic vectors and isolates anomalies by calculating isolation distances.
* **Dynamic Threat Score**: Merges deterministic rule matches and model anomaly probabilities into a single unified threat score $S \in [0, 100]$.

---

## 3. Storage & Persistence
The server utilizes **SQLite** as its relational storage engine:
* Structured schemas map anomalies, host profiles, and historical metrics.
* Parent directory auto-creation ensures the database flat file initializes correctly in any mapped container environment.
* Configured using SQLAlchemy ORM with connection pool integrity.
