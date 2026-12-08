FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --create-home fixo
COPY fixo ./fixo
USER fixo
ENV PYTHONUNBUFFERED=1
CMD ["python", "-m", "fixo", "--host", "0.0.0.0"]
