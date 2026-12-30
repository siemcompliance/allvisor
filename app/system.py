"""What changes from one operating system to another, in one place. The rest of the program does not ask where it runs."""
import os
import re
import subprocess
import sys

WINDOWS = os.name == "nt"
# Windows' ssh has neither shared connections nor an agent that can be started for one task. The variable lets Linux test that path.
PLAIN_SSH = WINDOWS or bool(os.environ.get("ALLVISOR_PLAIN_SSH"))
TMP = None if WINDOWS else "/tmp"      # the default folder of macOS is too long for a socket
HIDDEN = dict(creationflags=subprocess.CREATE_NO_WINDOW) if WINDOWS else {}      # no black window for each command
DETACHED = (dict(creationflags=subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP) if WINDOWS
            else dict(start_new_session=True))      # survives if the panel closes
_FAR = 1 << 30      # on Windows a locked byte cannot be read: one that does not exist is locked


def terminal(f):
    """Is there a person on the other side? Windows says yes of NUL, which is what a service gets, and there nobody would answer a question."""
    if not f or not f.isatty():
        return False
    if WINDOWS:
        import ctypes
        import msvcrt
        return bool(ctypes.windll.kernel32.GetConsoleMode(ctypes.c_void_p(msvcrt.get_osfhandle(f.fileno())), ctypes.byref(ctypes.c_ulong())))
    return True


def throwaway(folder):
    """In a container: is that folder in a volume that Docker made without a name, which nobody would find again?"""
    try:
        with open("/proc/self/mountinfo") as f:
            return any(m[4] == str(folder) and re.search(r"/volumes/[0-9a-f]{64}/_data$", m[3]) for m in map(str.split, f))
    except OSError:
        return False


def lock(f, wait=False):
    """Exclusive lock on an open file, which the system frees if the process dies. -> whether it was obtained"""
    if WINDOWS:
        import msvcrt
        p = os.lseek(f.fileno(), 0, os.SEEK_CUR)
        os.lseek(f.fileno(), _FAR, os.SEEK_SET)
        try:
            msvcrt.locking(f.fileno(), msvcrt.LK_LOCK if wait else msvcrt.LK_NBLCK, 1)
            return True
        except OSError:
            return False
        finally:
            os.lseek(f.fileno(), p, os.SEEK_SET)
    import fcntl
    try:
        fcntl.flock(f, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        return True
    except BlockingIOError:
        return False


def ssh_path(p):
    """A path inside an ssh option. Windows' own bars and the spaces would break it."""
    p = str(p)
    return '"' + p.replace("\\", "/") + '"' if WINDOWS else p


def awake(order):
    """The computer must not sleep halfway through a migration."""
    if sys.platform == "darwin":
        return ["caffeinate", "-is", *order]
    if WINDOWS:
        import ctypes
        ctypes.windll.kernel32.SetThreadExecutionState(0x80000001)
    return order


def ping(address):
    """Does anyone answer at that address?"""
    how = ["-n", "1", "-w", "1000"] if WINDOWS else ["-c", "1", "-t", "1"] if sys.platform == "darwin" else ["-c", "1", "-W", "1"]
    try:
        r = subprocess.run(["ping", *how, address], capture_output=True, timeout=4, **HIDDEN)
        return r.returncode == 0 and (not WINDOWS or b"TTL=" in r.stdout)
    except (OSError, subprocess.TimeoutExpired):
        return False


def who_listens(port):
    """Name and process of the program that has a port taken, or empty."""
    try:
        if WINDOWS:
            r = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True, timeout=10, **HIDDEN)
            pid = next(l.split()[-1] for l in r.stdout.splitlines() if f":{port} " in l and "LISTEN" in l)
            return f"It is held by process {pid}.\n"
        r = subprocess.run(["lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN"], capture_output=True, text=True, timeout=10)
        p = r.stdout.splitlines()[1].split()
        return f"It is held by \"{p[0]}\", process {p[1]}.\n"
    except (OSError, IndexError, StopIteration, subprocess.TimeoutExpired):
        return ""


def private_file(path, data):
    """Creates a file only this user can read, and refuses if it already exists."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
