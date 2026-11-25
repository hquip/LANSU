"""Own a separate local PostgreSQL instance for the Windows/WSL launcher."""
import argparse
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import signal
import subprocess
import sys
import time


LOG_RETENTION_SECONDS = 7 * 24 * 60 * 60
LOG_RETENTION_CHECK_SECONDS = 60 * 60
ROTATED_LOG = re.compile(r"postgresql-\d{4}-\d{2}-\d{2}_\d{6}\.log")


def prune_postgres_logs(data):
    try:
        active_paths = (data / "current_logfiles").read_text(encoding="utf-8")
        active_names = {Path(path).name for _, path in
                        (line.split(maxsplit=1) for line in active_paths.splitlines())}
        if not active_names:
            return
        fd = os.open(data / "pg_log", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            cutoff = time.time() - LOG_RETENTION_SECONDS
            with os.scandir(fd) as entries:
                for entry in entries:
                    if (ROTATED_LOG.fullmatch(entry.name)
                            and entry.name not in active_names
                            and entry.is_file(follow_symlinks=False)
                            and entry.stat(follow_symlinks=False).st_mtime < cutoff):
                        os.unlink(entry.name, dir_fd=fd)
        finally:
            os.close(fd)
    except (OSError, ValueError) as error:
        print("Could not prune PostgreSQL logs: " + str(error), file=sys.stderr)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    parser.add_argument("--root", default="/home/lansu-local")
    parser.add_argument("--seed", default="")
    args = parser.parse_args()
    config = json.loads(Path(args.config).read_text(encoding="utf-8"))
    database = config["database"]
    if database.get("host") != "127.0.0.1" or database.get("dbname") != "lansu":
        raise RuntimeError("Local database helper requires its own loopback lansu configuration")
    root = Path(args.root)
    if not root.is_absolute() or root.is_symlink():
        raise RuntimeError("Invalid local runtime directory")
    root.mkdir(mode=0o755, parents=True, exist_ok=True)
    install = root / "postgres"
    if not (install / "bin/postgres").is_file():
        seed = Path(args.seed) if args.seed else None
        if seed is None or not (seed / "bin/postgres").is_file():
            raise RuntimeError("PostgreSQL binaries missing; supply -PostgresSeed once or configure an existing database")
        if install.exists():
            raise RuntimeError("Incomplete PostgreSQL installation; inspect the runtime directory")
        shutil.copytree(seed, install, symlinks=True)
    identity = pwd.getpwnam("nobody")
    data = root / "pg-data"
    socket = root / "socket"
    for directory in (data, socket):
        if directory.is_symlink():
            raise RuntimeError("Redirected PostgreSQL data directory")
        directory.mkdir(mode=0o700, exist_ok=True)
        os.chown(directory, identity.pw_uid, identity.pw_gid)
        os.chmod(directory, 0o700)
    bindir = install / "bin"
    runuser = shutil.which("runuser") or "/usr/sbin/runuser"
    if not Path(runuser).is_file():
        raise RuntimeError("Local PostgreSQL requires the runuser utility")

    def owned(program, *arguments, **kwargs):
        return subprocess.run(
            [runuser, "-u", "nobody", "--", str(bindir / program), *arguments],
            check=True, **kwargs
        )

    if not (data / "PG_VERSION").exists():
        password_file = root / "init-password"
        fd = os.open(password_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(database["password"] + "\n")
            os.chown(password_file, identity.pw_uid, identity.pw_gid)
            owned("initdb", "-D", str(data), "-U", database["user"],
                  "--pwfile", str(password_file), "--auth-local=trust",
                  "--auth-host=scram-sha-256", "--encoding=UTF8", "--locale=C.UTF-8")
        finally:
            password_file.unlink(missing_ok=True)
    status = subprocess.run(
        [runuser, "-u", "nobody", "--", str(bindir / "pg_ctl"), "-D", str(data), "status"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    if status.returncode == 0:
        print("Local PostgreSQL is already running", flush=True)
        return
    child = subprocess.Popen([
        runuser, "-u", "nobody", "--", str(bindir / "postgres"),
        "-D", str(data), "-h", "127.0.0.1", "-p", str(database["port"]),
        "-k", str(socket),
        "-c", "dynamic_shared_memory_type=mmap",
        "-c", "logging_collector=on",
        "-c", "log_directory=pg_log",
        "-c", "log_filename=postgresql-%Y-%m-%d_%H%M%S.log",
        "-c", "log_truncate_on_rotation=off",
        "-c", "log_rotation_age=1d",
        "-c", "log_rotation_size=10MB",
    ])

    def stop(*_):
        subprocess.run(
            [runuser, "-u", "nobody", "--", str(bindir / "pg_ctl"),
             "-D", str(data), "-m", "fast", "-w", "stop"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        for _ in range(60):
            if child.poll() is not None:
                raise RuntimeError("Local PostgreSQL exited during startup")
            ready = subprocess.run(
                [str(bindir / "pg_isready"), "-h", str(socket), "-d", "postgres",
                 "-p", str(database["port"]), "-U", database["user"]],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            if ready.returncode == 0:
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("Local PostgreSQL startup timed out")
        query = owned("psql", "-h", str(socket), "-p", str(database["port"]),
                      "-U", database["user"], "-d", "postgres", "-Atc",
                      "SELECT 1 FROM pg_database WHERE datname='lansu'",
                      capture_output=True, text=True)
        if query.stdout.strip() != "1":
            owned("createdb", "-h", str(socket), "-p", str(database["port"]),
                  "-U", database["user"], database["dbname"])
        print("Dedicated local LANSU database is ready", flush=True)
        while True:
            prune_postgres_logs(data)
            try:
                code = child.wait(timeout=LOG_RETENTION_CHECK_SECONDS)
                break
            except subprocess.TimeoutExpired:
                continue
        if code:
            raise RuntimeError("Local PostgreSQL exited")
    except BaseException:
        stop()
        raise


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("Local database startup failed: " + str(error), file=sys.stderr)
        sys.exit(1)
