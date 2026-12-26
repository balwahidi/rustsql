#!/usr/bin/env python3
"""Checks that nothing on the data directory bypasses `rustsql::storage::disk`.

Runs the same statements twice: on a server in a test process, where the observer of disk.rs sees
each operation, and on the real binary under `strace -f`. Both lists of writes, creations,
renames, unlinks, truncations and syncs under the server's directories (data, WAL archive and
backup) are then compared file by file. Exit status 1 if they differ. Needs Linux, strace and the
right to trace a child process. Run from anywhere:

    python3 tools/compare/strace_disk.py [--keep]
"""
import collections, difflib, os, re, shutil, signal, subprocess, sys, tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HELPER = os.path.join(REPO, "tests", "zz_disk_trace.rs")
CALLS = ("openat,open,creat,write,pwrite64,writev,pwritev,pwritev2,copy_file_range,sendfile,"
         "fallocate,truncate,ftruncate,fsync,fdatasync,sync_file_range,msync,mmap,"
         "rename,renameat,renameat2,unlink,unlinkat,rmdir,mkdir,mkdirat,link,linkat,symlink,"
         "symlinkat")


def cargo(*args, **env):
    subprocess.run(["cargo", *args], cwd=REPO, check=True, env=dict(os.environ, **env))


def client(part=None, port=None, root=None):
    env = {"DISK_TRACE_PART": str(part or "")}
    if port:
        env["DISK_TRACE_PORT"] = str(port)
    if root:
        env["DISK_TRACE_ROOT"] = root
    cargo("test", "-q", "--locked", "--test", "zz_disk_trace", **env)


def serve_traced(root, part, out):
    binary = os.path.join(REPO, "target", "debug", "rustsql")
    server = subprocess.Popen(
        ["strace", "-f", "-y", "-qq", "-s", "0", "-e", "trace=" + CALLS, "-o", out, binary,
         "serve", "--port", "0", "--user", "app", "--database", "app_db",
         "--data-dir", root + "/data", "--backup-dir", root + "/backup",
         "--wal-archive-dir", root + "/archive"],
        stdout=subprocess.PIPE, text=True, env=dict(os.environ, RUSTSQL_PASSWORD="auditpass"))
    pid = None
    try:
        ready = server.stdout.readline()
        port = int(re.search(r'"port":(\d+)', ready).group(1))
        pid = int(open(root + "/data/rustsql.lock").read())
        client(part=part, port=port)
    finally:
        # The server itself, which this script started: strace ends with it.
        if pid:
            os.kill(pid, signal.SIGTERM)
        else:
            server.kill()
        server.wait(timeout=60)
    return pid


def calls(trace):
    """The complete calls of a strace file, with the two halves of one joined."""
    started = {}
    for line in open(trace, errors="replace"):
        pid, _, text = line.rstrip("\n").partition(" ")
        text = text.strip()
        if text.endswith("<unfinished ...>"):
            started[pid] = text[: -len("<unfinished ...>")]
            continue
        resumed = re.match(r"<\.\.\. \w+ resumed>(.*)", text)
        if resumed:
            text = started.pop(pid, "") + resumed.group(1)
        call = re.match(r"(\w+)\((.*)\)\s+= (-?\w+)", text)
        if call and not call.group(3).startswith("-"):
            yield call.group(1), call.group(2), call.group(3)


def from_strace(traces, root):
    ops, exists = [], set()

    def inside(path):
        return path == root or path.startswith(root + "/")

    def add(op, path, *rest):
        if inside(path):
            ops.append(" ".join([op, path[len(root) + 1:] or ".", *rest]))

    for trace in traces:
        for name, args, result in calls(trace):
            fds = re.findall(r"(?:\d+|AT_FDCWD)<([^>]*)>", args)
            strings = re.findall(r'"((?:[^"\\]|\\.)*)"', args)

            def at(k):
                # The k-th path given as a string, below the directory given before it.
                path = strings[k]
                if not path.startswith("/"):
                    path = os.path.join(fds[k], path) if fds else os.path.abspath(path)
                return os.path.normpath(path)

            if name in ("openat", "open", "creat"):
                path = at(0)
                if ("O_CREAT" in args or name == "creat") and path not in exists:
                    exists.add(path)
                    add("create", path)
                elif "O_TRUNC" in args:
                    add("truncate", path, "0")
            elif name in ("write", "pwrite64", "writev", "pwritev", "pwritev2", "sendfile"):
                if fds:
                    add("write", fds[0], result)
            elif name == "copy_file_range":
                add("write", fds[1], result)
            elif name in ("ftruncate", "truncate"):
                path = fds[0] if name == "ftruncate" else at(0)
                add("truncate", path, args.rsplit(",", 1)[1].strip())
            elif name in ("fsync", "fdatasync", "sync_file_range"):
                add("sync", fds[0])
            elif name in ("rename", "renameat", "renameat2", "link", "linkat"):
                old, new = at(0), at(1)
                if inside(old) or inside(new):
                    kind = "rename" if name.startswith("rename") else "link"
                    ops.append(f"{kind} {old[len(root) + 1:]} {new[len(root) + 1:]}")
                exists = {new + p[len(old):] if p == old or p.startswith(old + "/") else p
                          for p in exists}
            elif name in ("unlink", "unlinkat", "rmdir"):
                path = at(0)
                exists.discard(path)
                add("rmdir" if name == "rmdir" or "AT_REMOVEDIR" in args else "unlink", path)
            elif name in ("mkdir", "mkdirat"):
                add("mkdir", at(0))
            elif name in ("symlink", "symlinkat", "fallocate"):
                if any(inside(p) for p in fds + strings):
                    ops.append(f"{name} {args}")
            elif name in ("mmap", "msync"):
                if "MAP_SHARED" in args and any(inside(p) for p in fds):
                    ops.append(f"{name} {args}")
    return ops


def by_file(ops, pid):
    """One list per file, with what differs from run to run taken out."""
    files = collections.defaultdict(list)
    for op in ops:
        op = re.sub(rf"(?<!\d){pid}(?!\d)", "PID", op)
        op = re.sub(r"[0-9a-f]{16,}", "ID", op)
        # The counters in the names of temporary files go on over the two starts of one process.
        op = re.sub(r"PID([._])\d+", r"PID\1N", op)
        words = op.split()
        kind, path = words[0], words[1]
        rest = words[2:]
        # These hold the process id and times, whose length is not always the same.
        if kind == "write" and re.search(r"rustsql\.lock|rustsql\.auto\.cnf|\.json", path):
            rest = []
        seen = files[path]
        # One write of the observer can take several calls, and several can be one copy.
        if kind == "write" and seen and seen[-1].startswith("write"):
            if rest and seen[-1] != "write":
                seen[-1] = f"write {int(seen[-1].split()[1]) + int(rest[0])}"
            continue
        seen.append(" ".join([kind, *rest]))
    return files


def main():
    work = os.path.realpath(tempfile.mkdtemp(prefix="rustsql_strace_"))
    # Names of the same length, so that files that hold paths come out the same size.
    observed, real = work + "/watched", work + "/straced"
    for root in (observed, real):
        os.makedirs(root + "/backup")
    shutil.copy(os.path.join(os.path.dirname(os.path.abspath(__file__)), "disk_trace.rs"), HELPER)
    try:
        cargo("build", "-q", "--locked", "--bin", "rustsql")
        client(root=observed)
        traces, pids = [], []
        for part in (1, 2):
            traces.append(f"{work}/strace{part}.txt")
            pids.append(serve_traced(real, part, traces[-1]))
    finally:
        os.remove(HELPER)
    lines = open(observed + ".ops").read().split("\n")
    test_pid = next(line.split()[2] for line in lines if line.startswith("# pid"))
    seen = by_file([l for l in lines if l and not l.startswith("#")], test_pid)
    ops = from_strace(traces, real)
    for pid in pids:
        ops = [re.sub(rf"(?<!\d){pid}(?!\d)", "PID", op) for op in ops]
    real_files = by_file(ops, pids[-1])

    different = 0
    for path in sorted(set(seen) | set(real_files)):
        a, b = seen.get(path, []), real_files.get(path, [])
        if a != b:
            different += 1
            print(f"--- {path}: observer {len(a)} operations, strace {len(b)}")
            for line in difflib.unified_diff(a, b, "observer", "strace", lineterm="", n=2):
                print("   ", line)
    count = sum(map(len, real_files.values()))
    kinds = collections.Counter(op.split()[0] for ops in real_files.values() for op in ops)
    print(f"{count} operations on {len(real_files)} paths under strace: {dict(kinds)}")
    print(f"{different} paths differ")
    if "--keep" in sys.argv or different:
        print("kept in", work)
    else:
        shutil.rmtree(work)
    sys.exit(1 if different else 0)


if __name__ == "__main__":
    main()
