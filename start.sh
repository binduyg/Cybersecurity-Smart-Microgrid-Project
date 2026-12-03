
#!/bin/sh
set -e

mosquitto -c /etc/mosquitto/mosquitto.conf -d

exec gunicorn --workers 1 --threads 8 --bind "0.0.0.0:${PORT:-10000}" app:app
