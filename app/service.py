"""Starts the panel by itself with the computer: systemd on Linux, launchd on macOS, the task scheduler on Windows."""
import os
import plistlib
import shlex
import subprocess
import sys
from pathlib import Path

from . import config, system

NAME = "allvisor"


def _do(*order, ok=True):
    r = subprocess.run(order, capture_output=True, text=True, errors="replace")
    if ok and r.returncode:
        raise SystemExit(f"\"{' '.join(order)}\" failed: {(r.stderr or r.stdout).strip()}")
    return r.returncode == 0


def _linux(install):
    root = os.geteuid() == 0
    how = ["systemctl"] if root else ["systemctl", "--user"]
    f = Path("/etc/systemd/system" if root else Path.home() / ".config/systemd/user") / f"{NAME}.service"
    if not install:
        _do(*how, "disable", "--now", NAME, ok=False)
        f.unlink(missing_ok=True)
        _do(*how, "daemon-reload", ok=False)
        return
    f.parent.mkdir(parents=True, exist_ok=True)
    quoted = lambda x: '"' + str(x).replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%") + '"'
    f.write_text(f"""[Unit]
Description={config.APP_NAME}
After=network-online.target
Wants=network-online.target

[Service]
WorkingDirectory={str(config.ROOT_DIR).replace('%', '%%')}
Environment=PYTHONDONTWRITEBYTECODE=1 {quoted(f'ALLVISOR_DATA={config.DATA_DIR}')}
ExecStart={quoted(sys.executable)} -m app
Restart=on-failure
RestartSec=5
# A migration in progress survives a restart of the panel
KillMode=process
UMask=0077
NoNewPrivileges=yes

[Install]
WantedBy={'multi-user.target' if root else 'default.target'}
""")
    _do(*how, "daemon-reload")
    _do(*how, "enable", "--now", NAME)
    if not root and not _do("loginctl", "enable-linger", ok=False):
        print("It will start when you sign in. To start it with the computer, run: sudo loginctl enable-linger " + shlex.quote(os.environ.get("USER", "")))


def _mac(install):
    f = Path.home() / f"Library/LaunchAgents/{NAME}.plist"
    domain = f"gui/{os.getuid()}"
    _do("launchctl", "bootout", f"{domain}/{NAME}", ok=False)
    if not install:
        f.unlink(missing_ok=True)
        return
    f.parent.mkdir(parents=True, exist_ok=True)
    log = str(config.DATA_DIR / "service.log")
    f.write_bytes(plistlib.dumps(dict(Label=NAME, ProgramArguments=[sys.executable, "-m", "app"], WorkingDirectory=str(config.ROOT_DIR), RunAtLoad=True,
                                      KeepAlive=dict(SuccessfulExit=False), AbandonProcessGroup=True, StandardOutPath=log, StandardErrorPath=log,
                                      EnvironmentVariables=dict(PYTHONDONTWRITEBYTECODE="1", ALLVISOR_DATA=str(config.DATA_DIR), PATH="/usr/bin:/bin:/usr/sbin:/sbin"))))
    _do("launchctl", "bootstrap", domain, str(f))


def _windows(install):
    if not install:
        _do("schtasks", "/End", "/TN", NAME, ok=False)
        _do("schtasks", "/Delete", "/F", "/TN", NAME, ok=False)
        return
    f = config.DATA_DIR / "service.cmd"
    f.write_text(f'@echo off\r\nchcp 65001 >nul\r\ncd /d "{config.ROOT_DIR}"\r\nset "ALLVISOR_DATA={config.DATA_DIR}"\r\nset PYTHONUTF8=1\r\nset PYTHONDONTWRITEBYTECODE=1\r\n'
                 f'"{sys.executable}" -m app >> "{config.DATA_DIR / "service.log"}" 2>&1\r\n', encoding="utf-8", newline="")
    _do("schtasks", "/Create", "/F", "/SC", "ONLOGON", "/TN", NAME, "/TR", f'"{f}"')
    _do("schtasks", "/Run", "/TN", NAME)
    print("It will start each time you sign in to Windows.")


def run(what):
    if what not in ("install", "remove"):
        raise SystemExit("Use: python -m app service install, or: python -m app service remove")
    config.prepare()
    if what == "install" and not config.CERT:
        from . import tls
        tls.prepare()
        if not tls.trusted() and system.terminal(sys.stdin):
            tls.trust()
    (_windows if system.WINDOWS else _mac if sys.platform == "darwin" else _linux)(what == "install")
    print(f"{config.APP_NAME} runs as a service at {config.ORIGIN}" if what == "install" else "Service removed. Your data has not been touched.")
