FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VA_HOST=0.0.0.0 \
    VA_PORT=8899 \
    VA_OUTPUT_BASE=/app/VA_Reports_Output

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3-gi \
    python3-cairo \
    gir1.2-pango-1.0 \
    libcairo2 \
    libpango-1.0-0 \
    libpangocairo-1.0-0 \
    fonts-dejavu-core \
    fonts-liberation \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir uvicorn starlette python-multipart Pillow httpx pytest

COPY va_guardian/ ./va_guardian/
COPY va_report_cli.py jalankan_va_agent_dashboard.sh ./

RUN mkdir -p /app/VA_Reports_Output && chmod +x jalankan_va_agent_dashboard.sh va_report_cli.py

EXPOSE 8899

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8899/health', timeout=3)" || exit 1

CMD ["python3", "va_guardian/app.py"]
