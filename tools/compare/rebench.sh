#!/usr/bin/env bash
# rebench.sh <binary> <port> [ONLY list]   benchmark a build against the reference MySQL
cd "$(dirname "$0")" || exit 1
rm -rf "run/$2"; RUSTSQL_BIN=$1 ./serve.sh start "$2" >/dev/null
ONLY="$3" node perf.cjs "rustsql:$2:app:auditpass" "mysql:${MYSQL_PORT:-33984}:root:$MYSQL_PASSWORD" 2>&1 | tail -40
./serve.sh stop "$2" >/dev/null
