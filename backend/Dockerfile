FROM python:3.11-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY app /app/app
RUN useradd --create-home recon && mkdir -p /app/data/artifacts && chown -R recon:recon /app/data
USER recon
CMD ["uvicorn", "app.api:app", "--host", "0.0.0.0", "--port", "8000"]
