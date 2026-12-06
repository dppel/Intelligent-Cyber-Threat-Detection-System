# Scalability & Deployment Playbook — Production Roadmap

This document serves as an engineering blueprint for migrating the **Intelligent Cyber Threat Detection System** from a local portfolio prototype to an enterprise-grade, high-availability, and horizontally scaled production cloud ecosystem.

---

## 🏛️ 1. PostgreSQL Database Migration

While SQLite is ideal for zero-configuration local runs and isolated testing environments, production operations require a relational database supporting high concurrency.

### Implementation Checklist:
1. **Connection String Swap**:
   The persistence layer utilizes **SQLAlchemy**. Migrating requires swapping the connection string in `backend/app/storage/database.py` (or setting it via `.env` overrides):
   ```python
   # SQLite: sqlite:///./data/threat_system.db
   # PostgreSQL: postgresql://username:password@postgres-host:5432/dbname
   ```
2. **Schema Synchronization with Alembic**:
   Initialize database migration tracking:
   ```bash
   pip install alembic
   alembic init alembic
   ```
   Configure `alembic/env.py` to point to the SQLAlchemy model base (`Base.metadata`) for automated diff-checking and migrations script generations:
   ```bash
   alembic revision --autogenerate -m "Initial migrations"
   alembic upgrade head
   ```

---

## ⚡ 2. Redis Integration & WebSocket Horizontal Scaling

In a multi-node production deployment (e.g. running behind a Kubernetes ingress or load-balancer), client WebSockets will connect to different backend server instances. To ensure dynamic broadcast updates reach all clients, we implement **Redis**.

```mermaid
graph TD
    Client1[Analyst Web Console 1] -->|WebSocket| Node1[FastAPI Server Instance 1]
    Client2[Analyst Web Console 2] -->|WebSocket| Node2[FastAPI Server Instance 2]
    
    Node1 -->|Publish Event| RedisChannel[Redis Pub/Sub Channel]
    RedisChannel -->|Broadcast Delta| Node2
    Node2 -->|Push Update| Client2
```

### Blueprints:
* **WebSocket Pub/Sub Channel**:
  FastAPI server nodes subscribe to a common Redis channel. When a server processes a security telemetry log and flags an anomaly, it publishes the payload to Redis, which dynamically broadcasts the event across all active FastAPI nodes.
* **API Caching**:
  Redis replaces the in-memory TTL Cache Service for computed XAI SHAP attributions, allowing sharing computed attributes across scaled nodes and keeping cache hits under 1ms.

---

## ⚙️ 3. Decoupled Background Workers (Celery & Redis)

Model retraining (Isolation Forest) and Explainer attribution calculations (SHAP) are CPU-bound. Keeping them on the primary FastAPI server blocks the event loop and delays live ingestion.

### Implementation Checklist:
1. **Celery Worker Setup**:
   Create a dedicated worker process for model execution:
   ```python
   # backend/app/tasks/worker.py
   from celery import Celery

   celery_app = Celery("cyber_tasks", broker="redis://localhost:6379/0", backend="redis://localhost:6379/0")

   @celery_app.task
   def compute_shap_explanations_async(source_ip, features):
       # CPU-heavy execution
       return shap_values
   ```
2. **FastAPI Offloading**:
   FastAPI endpoints delegate work to Celery instantly, returning a `202 Accepted` status with a task tracking ID:
   ```python
   @router.post("/explain")
   def explain(ip: str):
       task = compute_shap_explanations_async.delay(ip)
       return {"task_id": task.id, "status": "processing"}
   ```

---

## 🚀 4. Production Cloud Deployment Options

### Option A: Local Multi-Container Docker Compose (Current Setup)
Designed for immediate execution and local reviews. It orchestrates the FastAPI service, Flutter web dashboard, and Nginx proxy in a secure bridged network.

### Option B: Cloud VPS Deployment (Render / Railway)
1. **FastAPI Core**:
   Deploy the backend service from the `backend/` subdirectory. Connect it to a managed PostgreSQL database add-on. Set environmental secrets:
   - `DATABASE_URL`: Managed PG connection string.
   - `MODEL_RETRAIN_CRON`: Periodic scheduler setup.
2. **Flutter UI**:
   Deploy the web static assets from `frontend/` as a static site, pointing its API requests base URL target at the deployed FastAPI cloud domain.

### Option C: High-Availability Cloud (Kubernetes & Helm)
Deploy the system inside a Kubernetes cluster to support auto-scaling under high-traffic volumetric spikes:
- **FastAPI Deployment**: Scaled horizontally with a Horizontal Pod Autoscaler (HPA) monitoring CPU spikes.
- **Nginx Ingress**: Route HTTP/WS endpoints cleanly.
- **StatefulSet**: Manage Redis pub/sub brokers and PostgreSQL instances safely.
