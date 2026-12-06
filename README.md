# Intelligent Cyber Threat Detection System

Defensive cybersecurity analytics and monitoring system built in Python. It combines rule-based detection, machine learning (Isolation Forest and XGBoost), SHAP explainability, and a Streamlit dashboard on top of a FastAPI backend and SQLite storage.

## Overview

The system ingests authentication and network flow logs, detects anomalous host behavior, scores and prioritizes risk, and exposes results through a REST API and an interactive web dashboard.

Main components:
- **Backend (`backend/`)**: FastAPI application with modular routes for anomaly detection, threat intelligence fusion, behavioral drift, operational forecasting, incident investigations, explainability, and model governance.
- **AI/ML (`backend/ai/`, `backend/src/`)**: Isolation Forest for unsupervised anomaly detection, XGBoost for escalation prediction, and SHAP for per-host feature attribution.
- **Dashboard (`dashboard/`)**: Streamlit and Plotly interface connected directly to the local database and analytics services.
- **Optional Flutter UI (`frontend/`)**: Legacy web client kept for reference; the primary interface is the Python Streamlit dashboard.

## Project Structure

```text
intelligent-cyber-threat-system/
├── backend/
│   ├── ai/                     # Prediction, explainability, behavioral, and training modules
│   ├── app/
│   │   ├── explainability/     # SHAP engine, auditing, and explanation formatting
│   │   ├── governance/         # Provenance logging, explanation registry, model traceability
│   │   ├── intelligence/       # Fusion, adaptive risk, drift analysis, forecasting
│   │   ├── investigations/     # Playbooks, context builder, triage recommendations
│   │   ├── orchestration/      # Event routing, priority scheduler, workflow notifications
│   │   ├── routes/             # FastAPI route definitions
│   │   ├── services/           # Business logic services
│   │   ├── storage/            # SQLAlchemy models and repository
│   │   └── main.py             # FastAPI entry point
│   ├── src/                    # Preprocessing, rule engine, anomaly detection, scoring
│   ├── tests/                  # Pytest suite
│   ├── requirements.txt
│   └── Dockerfile
├── dashboard/
│   ├── components/             # Streamlit views (overview, anomalies, threats, SHAP, etc.)
│   ├── app.py                  # Streamlit entry point
│   ├── data_service.py         # Data and analytics bridge
│   ├── theme.py                # Styling and Plotly defaults
│   └── Dockerfile
├── demo/                       # Sample logs and simulation scripts
├── docs/                       # Architecture diagrams and documentation
├── docker-compose.yml
└── run_dashboard.py            # Launcher script for the Streamlit dashboard
```

## Prerequisites

- Python 3.11+
- `pip` and `venv`
- Docker and Docker Compose (optional, for containerized deployment)

## Installation (Local Python)

1. Clone the repository:
   ```bash
   git clone https://github.com/dppel/Intelligent-Cyber-Threat-Detection-System.git
   cd Intelligent-Cyber-Threat-Detection-System
   ```

2. Create and activate a virtual environment:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
   On Linux/macOS:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

3. Install dependencies:
   ```bash
   pip install -r backend/requirements.txt
   ```

4. Create the backend environment file:
   ```bash
   cp backend/.env.example backend/.env
   ```

## Running the System

### Option 1: Streamlit Dashboard (100% Python)

Start the dashboard directly from the project root:
```bash
python run_dashboard.py
```
Or via Streamlit CLI:
```bash
streamlit run dashboard/app.py --server.port 8501
```

Open `http://localhost:8501` in your browser.

### Option 2: FastAPI Backend API

Start the REST API server from the `backend/` directory:
```powershell
cd backend
$env:PYTHONPATH="."
uvicorn app.main:app --host 0.0.0.0 --port 8000
```
On Linux/macOS:
```bash
cd backend
PYTHONPATH=. uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Available endpoints:
- Interactive API docs (Swagger): `http://localhost:8000/docs`
- Health check: `http://localhost:8000/health`
- System status: `http://localhost:8000/`

### Option 3: Docker Compose

Build and start the backend and Streamlit dashboard containers:
```bash
cp backend/.env.example backend/.env
docker-compose up --build -d backend dashboard
```

Services:
- Streamlit Dashboard: `http://localhost:8501`
- FastAPI Backend: `http://localhost:8000/docs`

Stop containers:
```bash
docker-compose down
```

## Running Tests

Run the backend test suite from the `backend/` directory:
```powershell
cd backend
$env:PYTHONPATH=".;.."
pytest tests/ -v
```

To run specific phase tests (e.g., governance, fusion, drift, forecasting):
```powershell
pytest tests/test_phase13.py -v
```

## License

MIT License. See [LICENSE](LICENSE) for details.
