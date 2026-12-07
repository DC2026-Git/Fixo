FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY fixo ./fixo
ENV PYTHONUNBUFFERED=1
# Set these in your hosting dashboard, never in this file:
#   ANTHROPIC_API_KEY  (the Claude key)   FIXO_PASSWORD  (the team password)
# The host (Render, Cloud Run, etc.) supplies PORT; Fixo reads it automatically.
CMD ["python", "-m", "fixo", "--host", "0.0.0.0"]
