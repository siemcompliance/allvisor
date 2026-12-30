#!/bin/bash
# A disposable PostgreSQL with its own TLS authority, for the tests. Needs root and an installed PostgreSQL.
#   tests/lab/postgres.sh DIR PORT [create | start | stop]
# "create" shows the value for ALLVISOR_TEST_PG. "stop" is abrupt, like a power cut: ALLVISOR_TEST_PG_CUT="tests/lab/postgres.sh DIR PORT"
set -e
D=$1; P=$2; B=$(ls -d /usr/lib/postgresql/*/bin | sort -V | tail -1)
case ${3:-create} in
  stop) exec su postgres -c "$B/pg_ctl -D $D -m immediate stop";;
  start) exec su postgres -c "$B/pg_ctl -w -D $D -l $D/log start";;
esac
mkdir -p "$D"; chown postgres "$D"
su postgres -c "$B/initdb -A scram-sha-256 --pwfile=<(echo super) -U postgres -E UTF8 --locale=C.UTF-8 $D" >/dev/null
cd "$D"; E="-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes"
openssl req -x509 $E -days 30 -subj /CN=TestCA -keyout ca.key -out ca.pem 2>/dev/null
openssl req $E -subj /CN=localhost -keyout server.key -out s.csr 2>/dev/null
openssl x509 -req -in s.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile <(echo "subjectAltName=DNS:localhost") -out server.crt 2>/dev/null
chown postgres server.* ca.*; chmod 600 server.key; chmod 644 ca.pem
printf "ssl=on\nport=$P\nlisten_addresses='127.0.0.1'\nunix_socket_directories='$D'\nmax_connections=200\n" >> postgresql.conf
printf "hostssl all all 127.0.0.1/32 scram-sha-256\nlocal all postgres trust\n" > pg_hba.conf
su postgres -c "$B/pg_ctl -w -D $D -l $D/log start" >/dev/null
su postgres -c "psql -q -h $D -p $P" <<< "CREATE ROLE allvisor LOGIN PASSWORD 'pg-se''cret' CREATEDB"
echo "{\"host\": \"localhost\", \"port\": $P, \"user\": \"allvisor\", \"password\": \"pg-se'cret\", \"ca\": \"$D/ca.pem\"}"
