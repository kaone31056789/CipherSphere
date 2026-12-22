FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 CIPHERSPHERE_ENV=production
WORKDIR /srv
COPY requirements.lock .
RUN pip install --no-cache-dir -r requirements.lock
COPY wsgi.py .
COPY ciphersphere ciphersphere
RUN useradd --system --no-create-home app
USER app

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://localhost:8000/healthz', timeout=4)"]

# One process on purpose: the rate limits live in its memory, so they cover the whole site.
# Without a SECRET_KEY, each start makes its own; a redeploy then ends open demo sessions.
CMD ["sh", "-c", "export SECRET_KEY=\"${SECRET_KEY:-$(python -c 'import secrets; print(secrets.token_urlsafe(48))')}\"; exec gunicorn wsgi:app --bind 0.0.0.0:8000 --workers 1 --threads 12 --timeout 60 --worker-tmp-dir /dev/shm"]
