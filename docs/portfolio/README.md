# Portfolio Guide: AI-Assisted Cybersecurity Intelligence Console

This document serves as an interview preparation guide and system design walkthrough for presenting the **Intelligent Cyber Threat Detection System** during senior AI/cybersecurity engineering interviews.

---

## 🏛️ System Design & Architectural Highlights

### 1. Granular Pipeline Decoupling
The system features strict separation of concerns following SOLID principles:
- **FastAPI Ingestion**: Processes security logs asynchronously via middleware layers.
- **Rules Heuristics**: Deterministic rules process network logs to flag signature alerts immediately.
- **Tree-Explainer AI**: Computes local feature attributions per-IP via SHAP with statistical Z-score fallbacks.
- **SIEM Auditing**: Dual-tier rotating JSON Lines logger records operations with database backups.

### 2. Operational telemetry & Observability Singleton
- Uses a thread-safe singleton metrics collector (`SystemMetricsCollector`) mapping rolling P95/P99 latency math to avoid overhead.
- Features deep probes (`HealthChecker`) evaluating database latency, local storage write capabilities, and operational model states.

---

## 💬 Interview Q&A Talking Points

### Q: Why SQLite instead of PostgreSQL for this prototype?
> **Answer**: For demonstration portfolios, SQLite facilitates zero-configuration instant local runs and seamless integration tests using `:memory:` databases, guaranteeing no state leakage. The DB access layer uses **SQLAlchemy**, making the schema completely PostgreSQL-ready by simply swapping the connection string.

### Q: How did you optimize the Tree-Explainer SHAP latency?
> **Answer**: SHAP explainer runs add severe CPU overhead when analyzing deep model profiles. We implemented two optimizations:
> 1. Used a representative background dataset of 100 samples instead of the full database.
> 2. Engineered a thread-safe **In-Memory TTL Caching Layer** that holds calculated local attributions for 30 seconds, bringing subsequent read requests down to sub-millisecond speeds.

### Q: What is the Anomaly Correlation Engine and why is it important?
> **Answer**: In real-world Security Operations Centers (SOC), security analysts are overwhelmed by thousands of disconnected alerts. The Anomaly Correlation Engine clusters multiple alerts from the same IP (e.g. brute-force logins followed by port sweeps and volumetric surges) into a single unified **Attack Campaign** with chronological timelines, decreasing noise and accelerating investigation loops.

---

## 🚀 Live Demonstration Walkthrough Scenarios

1. **The Compromise Scenario**:
   - Upload security log file with brute force login failures followed by successful entry.
   - Show the dynamic timeline capture failed auth logs, auto-generate a high-priority SOC incident ticket, and append chronological forensic note comments.
2. **The Exfiltration Sequence**:
   - Trigger port scan heuristics and volumetric exfiltration network logs.
   - Inspect the **Forensic Sequences** tab in the dashboard showing the linked "Reconnaissance to Exfiltration Sequence" campaign glowing with risk ratings.
3. **The Executive Download**:
   - Click the **Executive Reports** tab in the glowing cyberpunk console.
   - Click "Generate Report" to compile operations recovery rates, closed ratios, and MTTM indicators into a clean print-ready document.
