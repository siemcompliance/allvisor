"""python -m app.health: can this copy serve people? For Docker's health check. It does not load the rest of the program."""
import os
import ssl
import sys
import urllib.request

x = ssl.create_default_context()      # it talks to itself, by the address of the container, for which no certificate is issued
x.check_hostname, x.verify_mode = False, ssl.CERT_NONE
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=x))
try:
    opener.open(f"https://127.0.0.1:{os.environ.get('ALLVISOR_PORT') or 8701}/api/health", timeout=8).read()
except OSError as e:
    print(e)
    sys.exit(1)
