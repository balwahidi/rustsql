#!/usr/bin/env bash
# serve.sh start <port> [serve flags...]  starts RustSQL on a data directory of its own under run/<port>
# serve.sh stop <port>                    stops only the server that this script started on that port
here="$(cd "$(dirname "$0")" && pwd)"
cmd=$1; port=$2; shift 2
dir="$here/run/$port"; bin="${RUSTSQL_BIN:-$here/../../target/release/rustsql}"
case $cmd in
  start)
    mkdir -p "$dir/data"
    data="$dir/data"; command -v cygpath >/dev/null && data="$(cygpath -m "$data")"
    RUSTSQL_PASSWORD=auditpass "$bin" serve --port "$port" --user app --database app_db --data-dir "$data" "$@" > "$dir/out.log" 2> "$dir/err.log" &
    echo $! > "$dir/pid"
    for _ in $(seq 50); do grep -q '"ready":true' "$dir/out.log" && { cat "$dir/out.log"; exit 0; }; sleep 0.1; done
    echo "NOT READY"; cat "$dir/out.log" "$dir/err.log"; exit 1;;
  stop) kill "$(cat "$dir/pid")" 2>/dev/null; rm -f "$dir/pid"; echo stopped;;
esac
