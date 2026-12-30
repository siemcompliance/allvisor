"""Launches the migrator in a separate process, so that it survives if the panel closes.

Internal use: python -m app.runner FOLDER  (the SSH key arrives through standard input)
"""
import json
import os
import signal
import subprocess
import sys
import time
from contextlib import nullcontext
from pathlib import Path

from . import ssh, system


def main(folder):
    d = Path(folder)
    e = json.loads((d / "spec.json").read_text())
    pem = sys.stdin.read()
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
    latch = open(d / "latch", "w")
    system.lock(latch, wait=True)
    rc = 1
    with open(d / "output.log", "w") as out_path:
        try:
            with (nullcontext() if e["demo"] else ssh.agent(pem)) as s:
                order = list(e["order"])
                env = dict(os.environ, PYTHONUNBUFFERED="1")
                if e["demo"]:
                    env["PATH"] = e["bin"] + os.pathsep + env["PATH"]
                else:
                    order += [x for o in ssh.options(s) for x in ("--ssh-option", o)]
                rc = subprocess.run(system.awake(order), stdin=subprocess.DEVNULL, stdout=out_path, stderr=out_path, env=env, **system.HIDDEN).returncode
        except Exception as x:
            print(time.strftime("%H:%M:%S"), f"The migrator could not be launched: {x}", file=out_path)
    (d / "finish.tmp").write_text(str(rc))
    os.replace(d / "finish.tmp", d / "finish")


if __name__ == "__main__":
    main(sys.argv[1])
