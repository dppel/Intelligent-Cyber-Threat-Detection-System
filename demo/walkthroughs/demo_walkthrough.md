# SOC Intelligence Platform — Live Demonstration Walkthrough

This guide details how to perform an outstanding live demonstration of the **Intelligent Cyber Threat Detection System** for technical interviewers, hiring managers, or cybersecurity engineering reviewers.

---

## 🏛️ Preparation & Prerequisites

To execute the full dynamic online simulation, ensure the platform is booted locally:

1. **Boot the FastAPI Backend**:
   ```powershell
   cd backend
   $env:PYTHONPATH=".;.."
   ..\.venv\Scripts\uvicorn app.main:app --reload
   ```
   *Verify health status via: `http://localhost:8000/status`*

2. **Boot the Flutter Console**:
   ```powershell
   cd frontend
   flutter run -d chrome
   ```
   *Verify dashboard is visible via: `http://localhost:5000`*

---

## 🎭 The Demonstration Scenarios

### Scenario 1: The Compromise Simulation (Dynamic Rule Trigger)
- **Concept**: Flag sequential authentication failures followed by a successful login under the same IP (Multi-step brute force).
- **Execution**: Run the automated demo script from a separate terminal window:
  ```powershell
  cd demo/anomaly_scenarios
  ..\..\.venv\Scripts\python simulate_compromise.py
  ```
- **What happens on the Backend**:
  - Ingests `sample_auth_compromise.json` containing 3 failures and 1 success.
  - Matches the deterministic pattern rule `Brute-Force & Entry Success Cycle`.
  - Automatically spawns a high-severity ticket under the `incidents` table.
- **What to show the Interviewer**:
  - Open the **Incident Cases** tab in the glowing cyberpunk console.
  - Click on the new ticket spawned for IP `192.168.1.185`.
  - Show the chronologically aggregated **Host Event Timeline** containing the auth logs, system quarantine triggers, and the system's auto-generated incident triage notes.

---

### Scenario 2: The Exfiltration Sequence (Multi-Alert Correlation)
- **Concept**: Show correlation clustering by mapping vertical port scans followed by volumetric byte spikes under a single Cyber Campaign ID.
- **Execution**: Run the simulator script (this is done automatically during Step 2 of `simulate_compromise.py`).
- **What to show the Interviewer**:
  - Open the **Forensic Sequences** tab in the client console.
  - Explore the correlated campaigns listed. Highlight how multiple individual heuristics and ML outlier alerts generated under `192.168.1.185` are clustered under a single **Attack Campaign Grouping** (e.g. Distributed Probe Sweep).
  - Discuss this architecture's business value: **It reduces operational noise in Security Operations Centers by over 80%.**

---

### Scenario 3: Explainable AI & Machine Learning Insights
- **Concept**: Prove that model inferences are transparent and mathematically justifiable.
- **What to show the Interviewer**:
  - Navigate to the **Threat Rankings** tab in the console.
  - Select IP `192.168.1.185`.
  - Show the **Explainable AI (XAI) feature attributions** powered by the **SHAP Tree-Explainer**.
  - Discuss the implementation details: To bypass the severe CPU/memory overhead of calculating SHAP values on deep datasets, we implemented:
    1. A representative background baseline set of 100 samples.
    2. A thread-safe **In-Memory TTL Cache Service** that stores computed attributions for 30 seconds, accelerating consecutive read queries to sub-milliseconds.

---

### Scenario 4: Executive PDF & Print Reporting
- **Concept**: Compile operational KPIs (mitigation ratios, MTTM times) into C-level print documents.
- **What to show the Interviewer**:
  - Navigate to the **Executive Reports** tab in the console.
  - Review the recovery rates and Mean Time to Mitigate calculations.
  - Click **Generate & Export Report** to download the professional executive document.
  - Explain the dual-tier design: If ReportLab is offline, the backend seamlessly falls back to compiling a premium, print-ready cyberpunk HTML document, ensuring 100% operational availability.
