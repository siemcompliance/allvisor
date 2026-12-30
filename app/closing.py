"""Closing inside a container. When it stops, everything in it dies, also the migration that is running in another process.
So this copy first refuses anything new, waits for what it has halfway, and only then closes. Outside containers the migration goes on by itself."""
import sys
import threading
import time

from . import config, copies, jobs

_asked = threading.Event()
SIGN_IN = ("/api/enter", "/api/second_factor", "/api/step_up", "/api/sign_out")      # to look at how it goes


def asked():
    return _asked.is_set()


def halfway():
    """What this process has under way, without asking the database, which may not answer."""
    r = []
    for d in (config.DATA_DIR / "jobs").iterdir():
        if (d / "latch").exists() and not (d / "finish").exists() and not jobs._dead(d.name):
            r.append(f"a migration, a check or a measurement ({d.name[:8]})")
    n = copies.me.busy
    return r + ([f"{n} change{'s' * (n > 1)} on servers"] if n else [])


def _say(text):
    print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {text}", file=sys.stderr, flush=True)


def ask(finish):
    """finish(): really closes. Called from a signal, more than once if the person insists."""
    if _asked.is_set():
        return
    _asked.set()

    def waits():
        said = 0
        while l := halfway():
            if time.time() - said > 300:
                _say(f"Asked to stop. Waiting for {', '.join(l)}. Nothing new is accepted. To stop at once, at your own risk: docker kill")
                said = time.time()
            time.sleep(1)
        if said:
            time.sleep(4)      # the result is written down by the watcher of jobs
            _say("Finished. Closing.")
        finish()
    threading.Thread(target=waits, daemon=True).start()


def report():
    """python -m app busy: also what other processes and copies of this same folder left noted down."""
    from .db import database
    copies.me.home, r = copies._home(), []
    with database() as c:
        for t in c.execute("SELECT * FROM jobs WHERE state='running'").fetchall():
            if jobs.mine(t):
                r.append(f"{jobs.TEXT[t['type']]}{' of ' + t['vm'] if t['vm'] else ''}, from {t['source']}{' to ' + t['target'] if t['target'] else ''}")
        for t in c.execute("SELECT * FROM changes WHERE state='applying'").fetchall():
            r.append(f"A change on {t['server_name']}")
        for t in c.execute("SELECT * FROM gateways WHERE state='working'").fetchall():
            r.append(f"The gateway {t['name']}")
        if c.execute("SELECT 1 FROM incidents WHERE state IN ('isolating','starting')").fetchone():
            r.append("High availability is starting VMs")
    return r
