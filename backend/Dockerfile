# ==============================================================================
# Production Dockerfile for Cyber Threat Detection System (Backend)
# ==============================================================================

# Use official lightweight Python image
FROM python:3.11-slim

# Set environment variables
# Python won't try to write .pyc files; stdout/stderr are unbuffered
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV PORT=8000
ENV ENV=production

# Set system working directory
WORKDIR /app

# Install system dependencies (build-essential, etc.) for SciPy compilation if needed
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install python dependencies first to cache this layer
COPY requirements.txt /app/
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

# Copy backend application source code and models
COPY app/ /app/app/
COPY src/ /app/src/
COPY models/ /app/models/
COPY ai/ /app/ai/
COPY main.py /app/

# Create persistent directories inside the container for SQLite DB, logs, and reports
RUN mkdir -p /app/data /app/logs /app/reports \
    && chmod -R 777 /app/data /app/logs /app/reports

# Expose API port
EXPOSE 8000

# Perform container liveness checking
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD curl -f http://localhost:8000/health || exit 1

# Start FastAPI server using Uvicorn
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
