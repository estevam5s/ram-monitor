#!/bin/bash
# Publica o Monitor de RAM (contêiner ram-monitor). A senha fica no Traefik, em zz-estevam-extra.yaml.
# Uso: ./deploy.sh   Volta: /opt/ram-monitor/anterior
set -euo pipefail
cd "$(dirname "$0")"; HOST=${VPS_HOST:-root@77.216.203.35}; SSH="ssh -i ${VPS_KEY:-$HOME/.ssh/nexodesk-vps} -o BatchMode=yes"
python3 -m py_compile app.py && rm -rf __pycache__
$SSH "$HOST" 'cd /opt/ram-monitor && mkdir -p anterior && cp -p app.py index.html anterior/'
rsync -a --delete --exclude '._*' -e "$SSH" publico "$HOST:/opt/ram-monitor/"
rsync -a -e "$SSH" app.py index.html "$HOST:/opt/ram-monitor/"
$SSH "$HOST" 'set -e
chown -R root:root /opt/ram-monitor/publico /opt/ram-monitor/app.py /opt/ram-monitor/index.html; chmod -R u=rwX,go=rX /opt/ram-monitor/publico
docker rm -f ram-monitor >/dev/null
docker run -d --name ram-monitor --restart unless-stopped --pid host --security-opt label=disable --memory 160m --network easypanel -e PYTHONUNBUFFERED=1 \
  -v /opt/ram-monitor/app.py:/app/app.py:ro -v /opt/ram-monitor/index.html:/app/index.html:ro -v /opt/ram-monitor/publico:/app/publico:ro -v /opt/ram-monitor/dados:/dados \
  -v /sys/fs/cgroup:/sys/fs/cgroup:ro -v /var/run/docker.sock:/var/run/docker.sock:ro python:3.13-slim python /app/app.py >/dev/null
sleep 4; docker exec ram-monitor python -c "import urllib.request as u;print(u.urlopen(\"http://127.0.0.1:8080/saude\").read().decode())"'
