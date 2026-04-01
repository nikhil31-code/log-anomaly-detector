# ── Stage 1: Base image ───────────────────────────────────────────────────────
FROM python:3.11-slim

# Labels
LABEL maintainer="nikhil31-code"
LABEL description="Log Anomaly Detector — Isolation Forest + Streamlit"
LABEL version="1.0.0"

# ── System deps ───────────────────────────────────────────────────────────────
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# ── Working directory ─────────────────────────────────────────────────────────
WORKDIR /app

# ── Install Python dependencies ───────────────────────────────────────────────
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

# ── Copy project files ────────────────────────────────────────────────────────
COPY app/       ./app/
COPY logs/      ./logs/
COPY models/    ./models/

# ── Create models directory if it doesn't exist ───────────────────────────────
RUN mkdir -p models logs

# ── Generate sample logs at build time ────────────────────────────────────────
RUN python app/generate_logs.py --lines 5000 --output logs/sample_server.log --ratio 0.07

# ── Expose Streamlit port ─────────────────────────────────────────────────────
EXPOSE 8501

# ── Health check ──────────────────────────────────────────────────────────────
HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
    CMD curl -f http://localhost:8501/_stcore/health || exit 1

# ── Streamlit config ──────────────────────────────────────────────────────────
ENV STREAMLIT_SERVER_PORT=8501
ENV STREAMLIT_SERVER_ADDRESS=0.0.0.0
ENV STREAMLIT_BROWSER_GATHER_USAGE_STATS=false
ENV STREAMLIT_SERVER_HEADLESS=true

# ── Entrypoint ────────────────────────────────────────────────────────────────
CMD ["streamlit", "run", "app/dashboard.py", \
     "--server.port=8501", \
     "--server.address=0.0.0.0", \
     "--server.headless=true"]
