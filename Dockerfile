
FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y mosquitto mosquitto-clients \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 10000

CMD ["sh", "-c", "mosquitto -c /etc/mosquitto/mosquitto.conf -d && gunicorn --workers 1 --threads 8 --bind 0.0.0.0:${PORT:-10000} app:app"]
