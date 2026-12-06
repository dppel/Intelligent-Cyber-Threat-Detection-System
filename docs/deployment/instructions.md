# Deployment Instructions & Operational Readiness

This document outlines the procedures for deploying the **Intelligent Cyber Threat Detection System** to local, Virtual Private Server (VPS), and popular cloud environments (Render, Railway).

---

## 1. Local & VPS Deployment (Docker Compose)

Docker Compose is the recommended path for production-style local execution and single-instance VPS deployments.

### Prerequisites
* Ensure Docker and Docker Compose are installed on the host.
* Verify port `8000` (FastAPI) and port `5000` (Nginx/Flutter Web Dashboard) are not in use by other processes.

### Deployment Steps
1. **Clone the Repository**:
   ```bash
   git clone https://github.com/your-username/intelligent-cyber-threat-system.git
   cd intelligent-cyber-threat-system
   ```

2. **Configure Environments**:
   * Create `./backend/.env` from `./backend/.env.example`.
   * Create `./frontend/.env` from `./frontend/.env.example`.
   * Update `API_URL` in `./frontend/.env` to match your domain or VPS IP address if not running on `localhost`.

3. **Orchestrate Container Startup**:
   ```bash
   docker-compose up --build -d
   ```

4. **Verify Container Health**:
   ```bash
   docker-compose ps
   ```
   Ensure both containers show a `healthy` or `running` state.

---

## 2. Dynamic Volume Persistence & Backups

To prevent loss of system historical records, trained ML parameters, and operational log events, the `docker-compose.yml` mounts native host directories inside the backend container.

### Volume Mapping Specifications
* **SQLite Database**: Mapped to `./backend/data` on the host computer. Backup this folder to save all historical security logs.
* **Production Logs**: Mapped to `./backend/logs` on the host. This folder receives rotating flat JSON logs (`cyber_threat_system.log`) for ingestion by log monitors.
* **Security Reports**: Mapped to `./backend/reports` on the host, containing generated PDF summary reports.

### Database Backup Script Example (Cron Job on VPS)
To schedule daily automatic backups of your SOC database:
```bash
#!/bin/bash
BACKUP_DIR="/var/backups/threat_system"
mkdir -p "$BACKUP_DIR"
cp ./backend/data/threat_system.db "$BACKUP_DIR/threat_system_$(date +%F).db"
# Keep only the last 30 backups
find "$BACKUP_DIR" -type f -mtime +30 -name "*.db" -exec rm {} \;
```

---

## 3. Cloud Deployment (Render & Railway)

The modular monorepository makes it extremely easy to deploy services independently to Serverless container engines.

### Deploying the Backend on Render
1. Sign in to [Render](https://render.com) and create a **Web Service**.
2. Connect your Git repository.
3. Set the following fields:
   * **Root Directory**: `backend`
   * **Runtime**: `Docker`
4. In the **Environment** tab, add your environmental variables (e.g. `ENV=production`, `PORT=10000`).
5. Render will automatically detect the `./backend/Dockerfile` and trigger a compile pipeline.

### Deploying the Frontend on Render
1. Create another **Web Service** or **Static Site** on Render.
2. Connect the same Git repository.
3. If using **Web Service**:
   * **Root Directory**: `frontend`
   * **Runtime**: `Docker`
   * Set **Environment Variables**: `API_URL=https://your-backend-render-url.onrender.com`
4. If using **Static Site** (Highly Cost-Efficient):
   * Since Flutter Web compiles to static HTML5 assets, you can build it locally or use Render's build command:
     * **Build Command**: `cd frontend && flutter build web --release --dart-define=API_URL=https://your-backend-render-url.onrender.com`
     * **Publish Directory**: `frontend/build/web`
