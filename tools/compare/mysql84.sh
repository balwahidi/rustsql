#!/bin/bash
# Sets up and starts the MySQL 8.4 that the scripts here compare with, for x86-64 Linux without root
# rights and without touching the system: the packages of Ubuntu, unpacked into a directory.
#   ./mysql84.sh start [directory]   (default: run/mysql84; the port is MYSQL_PORT, default 33984)
#   ./mysql84.sh sql [directory]     a client as root; reads SQL from the standard input
#   ./mysql84.sh stop [directory]
set -euo pipefail
D=${2:-$(dirname "$(readlink -f "$0")")/run/mysql84}
PORT=${MYSQL_PORT:-33984}
case "${1:-}" in start | sql | stop) mkdir -p "$D" ;; *) sed -n '2,6p' "$0"; exit 2 ;; esac
D=$(readlink -f "$D")
L=$D/root/usr/lib/x86_64-linux-gnu
run() { local program=$1; shift; "$L/ld-linux-x86-64.so.2" --library-path "$L" "$D/root/usr/$program" "$@"; }

unpack() {
    mkdir -p "$D/deb" "$D/root" "$D/tmp"
    (cd "$D" && python3 -I - <<'E'
import gzip, hashlib, re, subprocess, urllib.request
site = "https://archive.ubuntu.com/ubuntu/"
packages = {}
for part in ("", "-updates", "-security"):
    for area in ("main", "universe"):
        url = f"{site}dists/questing{part}/{area}/binary-amd64/Packages.gz"
        text = gzip.decompress(urllib.request.urlopen(url).read()).decode(errors="replace")
        for block in text.split("\n\n"):
            fields = dict(re.findall(r"^(Package|Version|Filename|Depends|SHA256): (.*)$", block, re.M))
            if "Package" in fields:
                packages[fields["Package"]] = fields
skipped = {"debconf", "perl", "perl-base", "init-system-helpers", "adduser"}
wanted, done = ["mysql-server-core", "mysql-client-core"], set()
while wanted:
    name = wanted.pop()
    if name in done or name in skipped or name not in packages:
        continue
    done.add(name)
    package = packages[name]
    data = urllib.request.urlopen(site + package["Filename"]).read()
    assert hashlib.sha256(data).hexdigest() == package["SHA256"], name
    with open(f"deb/{name}.deb", "wb") as file:
        file.write(data)
    subprocess.run(["dpkg-deb", "-x", f"deb/{name}.deb", "root"], check=True)
    wanted += [re.split(r"[ (|:]", d)[0] for d in re.split(r",\s*", package.get("Depends", ""))]
E
    )
}

server() {
    run sbin/mysqld --no-defaults --user="$(id -un)" --basedir="$D/root/usr" \
        --lc-messages-dir="$D/root/usr/share/mysql" --datadir="$D/data" --port="$PORT" \
        --socket="$D/s.sock" --mysqlx=OFF --tmpdir="$D/tmp" --secure-file-priv= --local-infile=1 \
        --log-error="$D/err.log" --sql-mode=STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION \
        --default-time-zone=+00:00 --character-set-server=utf8mb4 \
        --collation-server=utf8mb4_0900_ai_ci --skip-log-bin --innodb-buffer-pool-size=64M \
        --bind-address=127.0.0.1 "$@"
}

client() { run bin/mysql --no-defaults -uroot -S "$D/s.sock" "$@"; }

case $1 in
start)
    [ -x "$D/root/usr/sbin/mysqld" ] || unpack
    [ -d "$D/data" ] || server --initialize-insecure
    server > /dev/null 2>&1 &
    disown
    for _ in $(seq 120); do
        if client -N -e "SELECT CONCAT('MySQL ', VERSION(), ' on port ', @@port)" 2> /dev/null; then exit 0; fi
        sleep 0.5
    done
    tail -5 "$D/err.log" >&2
    exit 1
    ;;
sql) client ;;
stop) client -e SHUTDOWN ;;
esac
