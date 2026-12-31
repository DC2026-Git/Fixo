FROM python:3.12-slim

# Security updates for the base system, then a dedicated user with no special rights.
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 --shell /usr/sbin/nologin fixo

WORKDIR /app
COPY requirements.txt .
# --require-hashes: install only the exact, checksum-verified packages listed.
RUN pip install --no-cache-dir --require-hashes -r requirements.txt
COPY fixo ./fixo
RUN chmod -R a-w /app   # the app cannot modify its own code

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 TMPDIR=/tmp
# Set these in your hosting dashboard, never in this file:
#   GEMINI_API_KEY  (the Claude key)   FIXO_PASSWORD  (the team password, 12+ characters)
# The host (Render, Cloud Run, etc.) supplies PORT; Fixo reads it automatically.
USER fixo
HEALTHCHECK --interval=60s --timeout=5s CMD python -c "import os,urllib.request;urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\",\"8787\")}/healthz',timeout=4)" || exit 1
CMD ["python", "-m", "fixo", "--host", "0.0.0.0"]
