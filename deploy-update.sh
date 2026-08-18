#!/bin/sh
set -eu
cd /home/vamsi1603/pi-network-guardian
docker compose -f docker-compose.remote.yml pull
docker compose -f docker-compose.remote.yml up -d --remove-orphans
