"""python -m app                       start the panel
python -m app reset-2fa USER        delete the second factor of someone who got locked out
python -m app service install       start it by itself with the computer (also: service remove)
python -m app database              where the data is, and how to move it to PostgreSQL
python -m app busy                  what is under way: before stopping or updating (exit code 1 if there is something)
python -m app join FILE             add this computer to an AllVisor that is already on PostgreSQL"""
import os
import socket
import subprocess
import sys
import threading
import webbrowser

import uvicorn

from . import config, system, tls


def main():
    if system.WINDOWS and not sys.flags.utf8_mode:      # its default encoding cannot write every name
        try:
            raise SystemExit(subprocess.run([sys.executable, "-X", "utf8", "-m", "app", *sys.argv[1:]], env={**os.environ, "PYTHONUTF8": "1"}).returncode)
        except KeyboardInterrupt:
            raise SystemExit(0)
    if len(sys.argv) == 3 and sys.argv[1] == "service":
        from . import service
        return service.run(sys.argv[2])
    if len(sys.argv) == 3 and sys.argv[1] == "reset-2fa":
        from . import db
        from .db import audit, database
        config.prepare()
        db.init()
        with database(write=True) as c:
            u = c.execute("SELECT id FROM users WHERE lower(name)=lower(?)", (sys.argv[2],)).fetchone()
            if not u:
                raise SystemExit("That user does not exist.")
            c.execute("UPDATE users SET totp=NULL WHERE id=?", (u[0],))
            for t in ("passkeys", "codes", "sessions"):
                c.execute(f"DELETE FROM {t} WHERE user_id=?", (u[0],))
            audit(c, sys.argv[2], "console", "Second factor reset", "From the computer's console")
        print("Done. They will have to register a new second factor the next time they sign in.")
        return
    if len(sys.argv) > 1 and sys.argv[1] in ("database", "join"):
        from . import move
        return move.console(sys.argv[1:])
    if sys.argv[1:] == ["busy"]:
        from . import closing, db
        config.prepare()
        db.init()
        l = closing.report()
        print("\n".join(l) or "Nothing is under way.")
        raise SystemExit(bool(l))
    if len(sys.argv) > 1:
        raise SystemExit(__doc__)
    config.prepare()
    cert, tls_key = tls.prepare()
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE if system.WINDOWS else socket.SO_REUSEADDR, 1)
        try:
            s.bind((config.LISTEN, config.PORT))
        except OSError:
            if not config.CERT and tls.is_this_panel():
                print(f"\nThe panel is already open at {config.ORIGIN}")
                if system.terminal(sys.stdout):
                    webbrowser.open(config.ORIGIN)
                return
            raise SystemExit(f"\nTHE PANEL DID NOT START: another program is using port {config.PORT}.\n"
                             f"{tls.who_uses()}Close it and try again, or use another port with ALLVISOR_PORT.\n"
                             f"What you now see at {config.ORIGIN} is not this panel.")
    from . import copies, db
    if not copies.hold_folder():
        raise SystemExit(f"\nTHE PANEL DID NOT START: another one is already using the data in {config.DATA_DIR}.")
    db.init()
    if not cert:
        cert, tls_key = tls.for_balancer()
    copies.sign_in()
    from . import main as m
    if not config.CERT and not config.PROXIES and not tls.trusted() and system.terminal(sys.stdin):
        tls.trust()
    if config.HTTP_PORT:
        tls.redirect()
    url = config.ORIGIN + "/"
    if m.configured():
        m.INITIAL_CODE.unlink(missing_ok=True)      # another copy may have used it
    else:
        code = m.initial_code()
        url += "#setup=" + code
        if config.ANY:
            print(f"\nFirst run. Open https://IP-OF-THIS-SERVER:{config.PORT} in a browser and create your administrator account.\nThe browser warns because the certificate is made by {config.APP_NAME} itself: go on.\n\n  Setup code: {code}\n\nOr, on this same computer:")
        else:
            print("\nFirst run. Create your administrator account here:")
    print(f"\n  {url}\n\nData in {config.DATA_DIR}. {'' if config.CONTAINER else 'To stop the panel, press Ctrl+C.'}\n", flush=True)
    if config.CONTAINER and system.throwaway(config.DATA_DIR):
        print(f"WARNING: {config.DATA_DIR} has no volume with a name. If this container is deleted, the accounts and the saved credentials go with it. Create it again with -v allvisor-data:{config.DATA_DIR}\n", flush=True)
    if config.PROXIES and not config.CERT:
        print(f"The balancer must trust {tls.BALANCER_CA} to talk to this copy.\n", flush=True)
    if system.terminal(sys.stdout):
        threading.Timer(1.5, webbrowser.open, (url,)).start()
    options = dict(host=config.LISTEN, port=config.PORT, log_level="warning", proxy_headers=False, timeout_graceful_shutdown=6,      # open and silent connections, like those of a balancer, would hold it for 30 s
                server_header=False, ws="websockets-sansio", ws_max_size=2**22, ws_per_message_deflate=False, ssl_certfile=str(cert), ssl_keyfile=str(tls_key))
    if config.CONTAINER:
        from . import closing

        class Server(uvicorn.Server):
            def handle_exit(self, sig, frame):
                closing.ask(lambda: setattr(self, "should_exit", True))
        Server(uvicorn.Config(m.app, **options)).run()
    else:
        uvicorn.run(m.app, **options)


main()
