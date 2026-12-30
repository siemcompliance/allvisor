#!/bin/sh
# Starts AllVisor with Docker Compose. It creates what is missing and never changes what is already there.
#   ./start.sh              the data goes to the database of config/database.yaml. Without that file, to a file in the volume
#   ./start.sh --postgres   the first time: with a PostgreSQL of its own
set -e
cd "$(dirname "$0")"
say() { printf '%s\n' "$*"; }
docker compose version >/dev/null 2>&1 || { say "Docker with Compose is needed, and permission to use it. If it is installed, try: sudo $0"; exit 1; }
chmod 700 .      # what is inside has to be readable by the container; this closes it to other users

if [ "$1" = --postgres ]; then
  if [ -e config/database.yaml ]; then say "config/database.yaml already says which database is used. It has not been changed."
  else
    [ -e .env ] || cp env.example .env
    grep -q '^COMPOSE_FILE=' .env || echo 'COMPOSE_FILE=compose.yaml:compose.postgres.yaml' >> .env
    [ -s secrets/database_password ] || head -c 24 /dev/urandom | base64 > secrets/database_password
    printf '%s\n' 'type: postgresql' 'host: postgres' 'database: allvisor' 'user: allvisor' 'password_file: /run/secrets/database_password' 'ca_file: /certificate/server.crt' > config/database.yaml
  fi
elif [ -n "$1" ]; then sed -n '2,4s/^# *//p' "$0"; exit 1; fi

[ -e .env ] || cp env.example .env
[ -e secrets/database_password ] || : > secrets/database_password
chmod 644 secrets/database_password
[ ! -e config/database.yaml ] || chmod 644 config/database.yaml
# The volumes are created apart, so that "docker compose down -v" cannot delete them
for v in $(docker compose config --format json | tr -d ' \n' | grep -o '"name":"[^"]*","external":true' | cut -d'"' -f4); do
  docker volume inspect "$v" >/dev/null 2>&1 || docker volume create "$v" >/dev/null
done
docker compose up -d --wait || { docker compose logs --tail 20 allvisor; exit 1; }
docker compose logs --no-log-prefix --since 10m allvisor
