#!/usr/bin/env bash
# Bring up each day of the lab, scan it and record the traffic into recordings/.
set -euo pipefail
cd "$(dirname "$0")/.."
python="$(command -v python)"
order=0
for day in monday friday; do
  docker compose -f "lab/$day.yml" up -d --quiet-pull
  sleep 30
  docker compose -f "lab/$day.yml" ps
  sudo "$python" -m portwatch.scan 172.30.0.10-20 --iface portlab --names lab/names.json \
    --name "Lab network, ${day^}" --order "$order" --out "recordings/$day"
  docker compose -f "lab/$day.yml" down
  order=$((order + 1))
done
