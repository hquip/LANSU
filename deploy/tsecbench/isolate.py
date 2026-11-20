#!/usr/local/bin/python3
"""Run the native workspace worker in a private, unprivileged chroot.

This backend needs only the ordinary outer container's chroot capability. It
does not mount a Docker socket, require user namespaces or expose /app, state,
credentials, /proc or host file descriptors to model-selected commands.
"""
import argparse
from contextlib import contextmanager
import ctypes
import fcntl
import json
import os
from pathlib import Path
import shutil
import select
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time

MAX_BYTES = 256 * 1024 * 1024
MAX_FILES = 100000
POOL = Path("/opt/lansu-isolate-pool")
POOL_UID_BASE = 60000


DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def workspace_copy(source, target, unprivileged=False, uid=65534):
    """Snapshot an untrusted tree without following even racing symlinks.

    The destination must be a new, private tree. Validate every link after the
    copy so link chains cannot hide an escape, and validate before sync-back.
    """
    target = Path(target)
    target.mkdir(parents=True, exist_ok=True)
    files = total = 0

    def copy_directory(source_fd, destination):
        nonlocal files, total
        destination.chmod(0o755)
        if unprivileged:
            os.chown(destination, uid, uid)
        with os.scandir(source_fd) as entries:
            for entry in entries:
                files += 1
                if files > MAX_FILES:
                    raise RuntimeError("isolated workspace file count exceeded")
                info = os.stat(entry.name, dir_fd=source_fd, follow_symlinks=False)
                output = destination / entry.name
                if stat.S_ISLNK(info.st_mode):
                    output.symlink_to(os.readlink(entry.name, dir_fd=source_fd))
                elif stat.S_ISDIR(info.st_mode):
                    child_fd = os.open(entry.name, DIRECTORY_FLAGS, dir_fd=source_fd)
                    try:
                        output.mkdir()
                        copy_directory(child_fd, output)
                    finally:
                        os.close(child_fd)
                elif stat.S_ISREG(info.st_mode):
                    # NONBLOCK avoids hanging if a regular file becomes a FIFO.
                    fd = os.open(entry.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=source_fd)
                    with os.fdopen(fd, "rb") as original:
                        opened = os.fstat(original.fileno())
                        if not stat.S_ISREG(opened.st_mode):
                            raise RuntimeError("workspace file changed type")
                        with output.open("xb") as copied:
                            while True:
                                block = original.read(min(65536, MAX_BYTES - total + 1))
                                if not block:
                                    break
                                total += len(block)
                                if total > MAX_BYTES:
                                    raise RuntimeError("isolated workspace byte limit exceeded")
                                copied.write(block)
                    output.chmod(stat.S_IMODE(opened.st_mode) & 0o777)
                    if unprivileged:
                        os.chown(output, uid, uid)
                else:
                    raise RuntimeError("special files are not supported in an isolated workspace")

    source_fd = os.open(source, DIRECTORY_FLAGS)
    try:
        copy_directory(source_fd, target)
    finally:
        os.close(source_fd)
    root = target.resolve()
    for directory, dirs, names in os.walk(target, followlinks=False):
        for name in dirs + names:
            item = Path(directory) / name
            if item.is_symlink():
                link = os.readlink(item)
                if Path(link).is_absolute() or not item.resolve().is_relative_to(root):
                    raise RuntimeError("workspace symlink escapes its root")


def workspace_sync(source, target):
    """Apply a validated private snapshot without following target symlinks."""
    def remove(parent_fd, name):
        info = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            fd = os.open(name, DIRECTORY_FLAGS, dir_fd=parent_fd)
            try:
                for child in os.listdir(fd):
                    remove(fd, child)
            finally:
                os.close(fd)
            os.rmdir(name, dir_fd=parent_fd)
        else:
            os.unlink(name, dir_fd=parent_fd)

    def sync_directory(source_directory, target_fd):
        entries = {item.name: item for item in source_directory.iterdir()}
        for name in os.listdir(target_fd):
            if name not in entries:
                remove(target_fd, name)
        for name, item in entries.items():
            info = item.lstat()
            try:
                existing = os.stat(name, dir_fd=target_fd, follow_symlinks=False)
            except FileNotFoundError:
                existing = None
            if stat.S_ISDIR(info.st_mode):
                if existing is not None and not stat.S_ISDIR(existing.st_mode):
                    remove(target_fd, name)
                    existing = None
                if existing is None:
                    os.mkdir(name, 0o755, dir_fd=target_fd)
                fd = os.open(name, DIRECTORY_FLAGS, dir_fd=target_fd)
                try:
                    sync_directory(item, fd)
                finally:
                    os.close(fd)
            else:
                if existing is not None:
                    remove(target_fd, name)
                if stat.S_ISLNK(info.st_mode):
                    os.symlink(os.readlink(item), name, dir_fd=target_fd)
                else:
                    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=target_fd)
                    with os.fdopen(fd, "wb") as copied, item.open("rb") as original:
                        shutil.copyfileobj(original, copied)
                        os.fchmod(copied.fileno(), stat.S_IMODE(info.st_mode) & 0o777)

    target_fd = os.open(target, DIRECTORY_FLAGS)
    try:
        sync_directory(Path(source), target_fd)
    finally:
        os.close(target_fd)


def runtime_tree(source, destination):
    def readonly_link(src, dst):
        info = os.stat(src)
        mode = info.st_mode
        if info.st_uid != 0 or stat.S_IMODE(mode) & 0o022:
            shutil.copyfile(src, dst)
            os.chmod(dst, stat.S_IMODE(mode) & ~0o022)
        else:
            try:
                os.link(src, dst)
            except OSError:
                shutil.copy2(src, dst)
        return dst
    if Path(source).is_symlink():
        Path(destination).symlink_to(os.readlink(source))
    else:
        shutil.copytree(source, destination, symlinks=True, copy_function=readonly_link)
        for directory, _, _ in os.walk(destination, followlinks=False):
            os.chmod(directory, stat.S_IMODE(os.stat(directory).st_mode) & ~0o022)


def no_new_privileges():
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(38, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "cannot restrict isolated process privileges")
    # A helper crash must not leave its trusted root-launch child running.
    if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() == 1:
        raise RuntimeError("cannot bind isolated process lifetime")


def build_runtime(jail, uid=65534):
    jail = Path(jail)
    jail.chmod(0o755)
    for name, mode in (("workspace", 0o755), ("tmp", 0o1777), ("dev", 0o755), ("etc", 0o755)):
        (jail / name).mkdir(mode=mode)
        (jail / name).chmod(mode)
    os.chown(jail / "workspace", uid, uid)
    for name in ("usr", "bin", "sbin", "lib", "lib64"):
        if Path("/" + name).exists():
            runtime_tree("/" + name, jail / name)
    for name in ("hosts", "resolv.conf", "nsswitch.conf", "passwd", "group", "ld.so.cache", "ld.so.conf"):
        if Path("/etc", name).is_file():
            shutil.copyfile(Path("/etc", name), jail / "etc" / name)
    for name in ("ssl", "alternatives", "ld.so.conf.d"):
        if Path("/etc", name).is_dir():
            runtime_tree(Path("/etc", name), jail / "etc" / name)
    for name, minor in (("null", 3), ("zero", 5), ("random", 8), ("urandom", 9)):
        os.mknod(jail / "dev" / name, stat.S_IFCHR | 0o666, os.makedev(1, minor))
        (jail / "dev" / name).chmod(0o666)


def prepare_pool(path, slots):
    import pwd
    path = Path(path)
    if not path.is_absolute() or path.exists() or not 1 <= slots <= 8:
        raise RuntimeError("pool preparation requires a new absolute directory and 1..8 slots")
    if any(POOL_UID_BASE <= user.pw_uid < POOL_UID_BASE + slots for user in pwd.getpwall()):
        raise RuntimeError("isolated pool UID range is already assigned")
    path.mkdir(mode=0o700)
    for index in range(slots):
        jail = path / ("slot-" + str(index))
        jail.mkdir(mode=0o755)
        build_runtime(jail, POOL_UID_BASE + index)
        print("prepared isolated runtime slot " + str(index), flush=True)
    marker = path / "pool.json"
    marker.write_text(json.dumps({"version": 1, "slots": slots, "uid_base": POOL_UID_BASE}))
    marker.chmod(0o600)


def kill_pool_processes(uid):
    """Recover only this dedicated slot's UID, using stable PID identities."""
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        raise RuntimeError("pooled isolation requires pidfd support")
    pending = []
    try:
        for entry in Path("/proc").iterdir():
            if not entry.name.isdecimal():
                continue
            fd = None
            try:
                fd = os.pidfd_open(int(entry.name))
                status = (entry / "status").read_text()
                line = next(line for line in status.splitlines() if line.startswith("Uid:"))
                if all(int(value) == uid for value in line.split()[1:]):
                    signal.pidfd_send_signal(fd, signal.SIGKILL)
                    pending.append(fd)
                    fd = None
            except (ProcessLookupError, FileNotFoundError):
                pass
            finally:
                if fd is not None:
                    os.close(fd)
        if pending:
            remaining = set(pending)
            until = time.monotonic() + 2
            while remaining:
                ready, _, _ = select.select(list(remaining), [], [], max(0, until - time.monotonic()))
                remaining.difference_update(ready)
                if remaining and time.monotonic() >= until:
                    raise RuntimeError("previous isolated processes did not terminate")
    finally:
        for fd in pending:
            os.close(fd)


def clear_pool_workspace(jail):
    with tempfile.TemporaryDirectory(prefix="lansu-empty-") as empty:
        for name in ("workspace", "tmp"):
            workspace_sync(empty, jail / name)


@contextmanager
def isolated_root():
    if not POOL.exists():
        with tempfile.TemporaryDirectory(prefix="lansu-jail-") as directory:
            jail = Path(directory)
            build_runtime(jail)
            yield jail, 65534
        return
    info = POOL.lstat()
    marker = POOL / "pool.json"
    marker_info = marker.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o022 or not stat.S_ISREG(marker_info.st_mode) or marker_info.st_uid != 0 or stat.S_IMODE(marker_info.st_mode) & 0o022:
        raise RuntimeError("untrusted isolated runtime pool")
    config = json.loads(marker.read_text())
    slots = config.get("slots", 0)
    if config.get("version") != 1 or config.get("uid_base") != POOL_UID_BASE or not isinstance(slots, int) or not 1 <= slots <= 8:
        raise RuntimeError("invalid isolated runtime pool")
    until = time.monotonic() + 10
    while time.monotonic() < until:
        for index in range(slots):
            fd = os.open(POOL / ("slot-" + str(index) + ".lock"), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            locked = False
            try:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = True
                except BlockingIOError:
                    continue
                jail = POOL / ("slot-" + str(index))
                entry = jail.lstat()
                if not stat.S_ISDIR(entry.st_mode) or entry.st_uid != 0 or stat.S_IMODE(entry.st_mode) & 0o022:
                    raise RuntimeError("untrusted isolated runtime slot")
                uid = POOL_UID_BASE + index
                kill_pool_processes(uid)
                clear_pool_workspace(jail)
                for name in ("hosts", "resolv.conf"):
                    shutil.copyfile(Path("/etc", name), jail / "etc" / name)
                try:
                    yield jail, uid
                finally:
                    kill_pool_processes(uid)
                    clear_pool_workspace(jail)
                return
            finally:
                if locked:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
        time.sleep(0.05)
    raise RuntimeError("isolated runtime slots are busy; retry after current work finishes")


def adopt_descendants():
    # Detached commands must be reaped by this helper instead of container PID 1.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(36, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "cannot adopt isolated descendants")


def reap_descendants():
    children_file = Path("/proc/self/task") / str(os.getpid()) / "children"
    deadline = time.monotonic() + 1
    while True:
        children = children_file.read_text().split()
        if not children:
            return
        for child in children:
            try:
                os.kill(int(child), signal.SIGKILL)
            except ProcessLookupError:
                pass
        while True:
            try:
                pid, _ = os.waitpid(-1, os.WNOHANG)
                if not pid:
                    break
            except ChildProcessError:
                break
        if time.monotonic() >= deadline:
            raise RuntimeError("isolated descendants did not terminate")
        time.sleep(0.01)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker")
    parser.add_argument("--workspace")
    parser.add_argument("--prepare-pool")
    parser.add_argument("--pool-size", type=int, default=4)
    parser.add_argument("--probe", action="store_true")
    parser.add_argument("--probe-proxy", action="store_true")
    args = parser.parse_args()
    probing = args.probe or args.probe_proxy
    if sys.platform != "linux" or os.geteuid() != 0:
        raise RuntimeError("this backend requires the dedicated root container")
    if args.prepare_pool:
        prepare_pool(args.prepare_pool, args.pool_size)
        return 0
    if not args.worker or not args.workspace:
        raise RuntimeError("isolated worker and workspace are required")
    worker, workspace = Path(args.worker).resolve(), Path(args.workspace).resolve()
    if not worker.is_file() or not workspace.is_dir() or worker.is_relative_to(workspace):
        raise RuntimeError("invalid isolated worker or workspace")
    adopt_descendants()
    process = None
    cancelled = threading.Event()

    def kill_group(sig):
        if process is not None:
            try:
                os.killpg(process.pid, sig)
            except ProcessLookupError:
                pass

    def force_stop():
        if process is not None and process.poll() is None:
            kill_group(signal.SIGKILL)

    def cancel(*_):
        cancelled.set()
        if process is None:
            raise InterruptedError("isolated worker cancelled")
        kill_group(signal.SIGTERM)
        timer = threading.Timer(1, force_stop)
        timer.daemon = True
        timer.start()

    signal.signal(signal.SIGTERM, cancel)
    signal.signal(signal.SIGINT, cancel)
    line = b""
    request = {}
    if not probing:
        line = sys.stdin.buffer.readline(2 * 1024 * 1024 + 1)
        if len(line) > 2 * 1024 * 1024 or not line.endswith(b"\n"):
            raise RuntimeError("invalid isolated worker request")
        request = json.loads(line)
    with isolated_root() as (jail, uid):
        temporary_worker = jail / ".worker-install"
        shutil.copyfile(worker, temporary_worker)
        temporary_worker.chmod(0o755)
        temporary_worker.replace(jail / "xbai-worker")
        if not probing:
            workspace_copy(workspace, jail / "workspace", unprivileged=True, uid=uid)
        command = ["/usr/sbin/chroot", "--userspec=" + str(uid) + ":" + str(uid), "--groups=" + str(uid), str(jail), "/xbai-worker"]
        if args.probe_proxy:
            command.append("--probe-proxy")
        elif args.probe:
            command.append("--probe")
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/tmp", "TMPDIR": "/tmp", "LANG": "C.UTF-8"}
        process = subprocess.Popen(command, stdin=subprocess.PIPE, env=env, start_new_session=True, preexec_fn=no_new_privileges)
        if not probing:
            process.stdin.write(line)
            process.stdin.flush()
            def forward():
                try:
                    # Raw reads avoid holding BufferedReader's lock in a daemon
                    # thread when a successful request exits with stdin still open.
                    while True:
                        block = os.read(sys.stdin.fileno(), 65536)
                        if not block:
                            break
                        process.stdin.write(block)
                        process.stdin.flush()
                except (BrokenPipeError, OSError):
                    pass
                finally:
                    try:
                        process.stdin.close()
                    except OSError:
                        pass
                    # EOF is the host's cancellation signal. Give the worker's
                    # context cancellation time to finish, then kill a stuck tool.
                    if process.poll() is None:
                        cancelled.set()
                        timer = threading.Timer(1, force_stop)
                        timer.daemon = True
                        timer.start()
            threading.Thread(target=forward, daemon=True).start()
        else:
            process.stdin.close()
        try:
            code = process.wait()
            reap_descendants()
            if not probing and not cancelled.is_set() and not request.get("readonly", False):
                # Validate a complete private snapshot before touching the original.
                with tempfile.TemporaryDirectory(prefix="lansu-sync-") as snapshot:
                    workspace_copy(jail / "workspace", snapshot)
                    workspace_sync(snapshot, workspace)
            return code
        finally:
            kill_group(signal.SIGKILL)
            reap_descendants()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print("isolated worker failed: " + str(error), file=sys.stderr)
        sys.exit(1)
