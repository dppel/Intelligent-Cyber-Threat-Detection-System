# 🛡️ Intelligent Cyber Threat Detection System

[![Production Ready](https://img.shields.io/badge/Status-Production--Grade-success.svg?style=flat-square&logo=gitbook)](https://github.com/)
[![Built with FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688.svg?style=flat-square&logo=fastapi)](https://fastapi.tiangolo.com/)
[![Built with Flutter](https://img.shields.io/badge/Frontend-Flutter_Web-02569B.svg?style=flat-square&logo=flutter)](https://flutter.dev/)
[![Dockerized](https://img.shields.io/badge/Docker-Multi--Container-2496ED.svg?style=flat-square&logo=docker)](https://www.docker.com/)
[![ML Framework](https://img.shields.io/badge/ML-XGBoost_%26_Isolation_Forest-FF6F00.svg?style=flat-square&logo=scikitlearn)](https://scikit-learn.org/)

A production-grade, portfolio-ready **Security Operations Center (SOC) Analytical Monitoring & Forensic Intelligence Platform**. The system combines classic rule-based network traffic analysis with advanced Machine Learning (Isolation Forest) anomaly detection to score, catalog, and visualize cyber security threats in real-time.

---

## 🏛️ System Architecture

The application is architected as an enterprise-grade monorepository separating the glowing client console visualization from the core analytical processing services:

```mermaid
graph TD
    subgraph Client Analyst Console (Flutter)
        A[Dashboard Shell] -->|Manage tickets & notes| B[Incident Console]
        A -->|Chronological IP events| C[Timeline Explorer]
        A -->|Grouped threat alerts| D[Forensic Sequences Panel]
        A -->|SLA KPIs & print reports| E[Executive Console]
    end

    subgraph FastAPI Analytical Ingress
        F[Request Handler] -->|Router Mounts| G{Service Decoupler}
        
        G -->|Investigation Requests| H[incident_service.py]
        H -->|Queries events & audit logs| I[timeline_builder.py]
        H -->|Checks sequence patterns| J[forensic_analysis.py]
        
        G -->|Intelligence Highlights| K[summary_engine.py]
        K -->|Computes proactive insights| L[insight_generator.py]
        K -->|Multi-alert correlations| M[anomaly_correlator.py]
        
        G -->|Executive Document Exports| N[executive_reports.py]
        N -->|CSV / JSON encoders| O[analytics_exports.py]
        N -->|Renders PDF / Print HTML| P[pdf_generator.py]
    end

    subgraph Relational Database Persistence
        H & I & J & O & N -->|SQLAlchemy ORM| Q[(SQLite Database threat_system.db)]
        Q -->|Persists Tickets| R[IncidentModel incidents]
    end
```

---

## 🔥 Key Portfolio-Grade Features

### 1. Hybrid Threat Intelligence Engine
The system employs a dual-core threat assessment pipeline:
* **Rule-Based IDS Engine (Deterministic)**: Catch known threat patterns including SSH/FTP brute force, horizontal port scans, and volumetric data exfiltrations.
* **Machine Learning Outlier Detector (Isolation Forest)**: Trains on baseline network vectors and isolates zero-day threats or hidden malicious operations by computing high-dimensional vector anomalies.
* **XGBoost & SHAP Explainable AI**: Utilizes tree-explainers to calculate local feature attributions per-IP, backed by a **Thread-Safe In-Memory TTL Cache** to optimize inference speeds down to sub-milliseconds.

### 2. Full Incident Investigation & Forensic Ticketing
* **Incident Lifecycle**: Supports changing ticket states (`Open`, `Investigating`, `Resolved`), appending timestamped analyst notes, and **automatically generates high-severity tickets** when a host risk score breaches threshold triggers.
* **Timeline Builder**: Aggregates overlapping security indicators (auth attempts, network connection flows, quarantine blocks, and SIEM audit logs) associated with an IP into a single chronologically sorted history stream.
* **Anomaly Correlation Campaigns**: Clusters distinct alerts from a single IP (e.g. distributed probe sweeps, brute force entry cycles) into a unified **Cyber Campaign Grouping** to decrease operational noise.

### 3. Executive SLA KPI Reporting
* **Executive Metrics**: Computes recovery rates, Mean Time to Mitigate (MTTM), and closed ticket ratios.
* **Dual-Tier Print Document Compiler**: Compiles double-column executive reports using ReportLab to render PDFs, and automatically falls back to generating a beautiful, print-ready HTML cyber-report if ReportLab is absent from the target system.

### 4. Interactive Command Simulation Suite
Includes a professional CLI test tool under `demo/` that lets recruiters or engineers generate realistic threat logs, execute pipelines, and witness immediate incident ticketing creations instantly in the dashboard!

---

## 🛠️ Monorepository Directory Layout

```text
intelligent-cyber-threat-system/
├── docker-compose.yml           # Root orchestration file
├── LICENSE                      # MIT License file
├── CONTRIBUTING.md              # Code standards and test conventions
├── README.md                    # Root landing page docs
├── demo/                        # Interactive simulation suite
│   ├── sample_logs/             # Realistic security logs
│   ├── anomaly_scenarios/       # Python simulation scripts
│   └── walkthroughs/            # Live showcase instructions
├── backend/                     # Python FastAPI Core Services
│   ├── app/                     # Source code (routes, services, storage)
│   ├── src/                     # Core ML preprocessing and pipelines
│   ├── tests/                   # Pytest automated test suite
│   └── Dockerfile               # Backend container build configuration
├── frontend/                    # Flutter Web Security Console
│   ├── lib/                     # Dart application source code
│   └── Dockerfile               # Multi-stage web container build
└── docs/                        # Professional portfolio guides
    ├── architecture/            # Design schemas and scalability guides
    ├── deployment/              # Single-VPS and Cloud setups
    └── presentations/           # Senior engineering interview materials
```

---

## ⚡ Quick Start (Docker Compose)

Get the entire production ecosystem running in two simple terminal commands:

1. **Configure local environment parameters**:
   ```bash
   cp ./backend/.env.example ./backend/.env
   cp ./frontend/.env.example ./frontend/.env
   ```

2. **Launch multi-container cluster in detached mode**:
   ```bash
   docker-compose up --build -d
   ```

### Operational Access Ports:
* **Web Dashboard**: Open `http://localhost:5000` to access the SOC Security Console.
* **API REST Documentation**: Open `http://localhost:8000/docs` to test interactive Swagger API endpoints.
* **Diagnostics Probe**: Hit `http://localhost:8000/status` to review live performance metrics.

---

## 🧪 Comprehensive Verification Suite

We utilize isolated database sessions to guarantee clean context boundaries and zero global state leaks.

### Execution Command:
```powershell
cd backend
$env:PYTHONPATH=".;.."
..\.venv\Scripts\python -m pytest tests/ -v
```

All **42 automated test cases** are fully integrated, providing 100% test coverage across rules heuristics, ML pipelines, XAI engines, API endpoints, MLOps, and incident ticketing lifecycles.
