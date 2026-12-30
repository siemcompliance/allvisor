#!/usr/bin/env python3
"""Connects an AI assistant that starts local programs (MCP over stdio) with an AllVisor panel (MCP over HTTPS).

    ALLVISOR_MCP_TOKEN=avm_... python3 allvisor-mcp.py https://panel.example.com/mcp [--ca authority.pem]

It only passes messages on. It needs nothing but Python 3.8 or later. The token is taken from the environment, because the
arguments of a program can be seen by the other users of the computer.
"""
import argparse
import base64
import json
import os
import ssl
import sys
import threading
import urllib.error
import urllib.request

OUT = threading.Lock()


def say(m):
    with OUT:
        sys.stdout.buffer.write(json.dumps(m, ensure_ascii=False).encode() + b"\n")
        sys.stdout.buffer.flush()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):      # the token is only for the address that was typed
        return None


def plain(v):
    v = str(v)
    return v if v.isascii() and v.isprintable() and v == v.strip() else "=?base64?" + base64.b64encode(v.encode()).decode() + "?="


class Bridge:
    def __init__(self, url, token, context):
        self.url, self.token, self.version = url, token, None
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect, urllib.request.HTTPSHandler(context=context))

    def heads(self, m):
        h = {"Authorization": "Bearer " + self.token, "Content-Type": "application/json", "Accept": "application/json, text/event-stream", "User-Agent": "allvisor-mcp"}
        p = m.get("params") if isinstance(m, dict) and isinstance(m.get("params"), dict) else {}
        said = (p.get("_meta") or {}).get("io.modelcontextprotocol/protocolVersion") if isinstance(p.get("_meta"), dict) else None
        if said:      # revisions without sessions: each message says what it is, also in its headers
            h.update({"MCP-Protocol-Version": plain(said), "Mcp-Method": plain(m.get("method"))})
            if "name" in p:
                h["Mcp-Name"] = plain(p["name"])
        elif self.version and isinstance(m, dict) and m.get("method") != "initialize":
            h["MCP-Protocol-Version"] = self.version
        return h

    def send(self, m):
        i = m.get("id") if isinstance(m, dict) else None
        try:
            try:
                with self.opener.open(urllib.request.Request(self.url, json.dumps(m).encode(), self.heads(m)), timeout=120) as r:
                    body = r.read()
            except urllib.error.HTTPError as e:
                body = e.read()
                try:
                    json.loads(body)["jsonrpc"]
                except (ValueError, KeyError, TypeError):
                    raise OSError("the panel answered with the error %s" % e.code)
            if not body:
                return
            r = json.loads(body)
            if isinstance(r, dict):
                if r.get("id") is None and i is not None:
                    r["id"] = i
                if isinstance(m, dict) and m.get("method") == "initialize":
                    self.version = (r.get("result") or {}).get("protocolVersion")
            if i is not None or isinstance(m, list):
                say(r)
        except (OSError, ValueError) as e:
            why = getattr(e, "reason", None) or e
            hint = " The certificate is not trusted: give the authority file of the panel with --ca." if isinstance(why, ssl.SSLCertVerificationError) else ""
            print("allvisor-mcp: %s%s" % (why, hint), file=sys.stderr, flush=True)
            if i is not None:
                say(dict(jsonrpc="2.0", id=i, error=dict(code=-32000, message="The panel could not be reached: %s.%s" % (why, hint))))


def main():
    a = argparse.ArgumentParser(description="Connects an AI assistant with an AllVisor panel.")
    a.add_argument("url", help="address of the panel, like https://localhost:8701/mcp")
    a.add_argument("--ca", help="file of the authority that signs the certificate of the panel")
    x = a.parse_args()
    token = os.environ.get("ALLVISOR_MCP_TOKEN", "").strip()
    if not token:
        sys.exit("The variable ALLVISOR_MCP_TOKEN is missing. The token is created in the panel, in \"AI assistants\".")
    if not x.url.startswith("https://"):
        sys.exit("The address of the panel starts with https://")
    url = x.url if x.url.rstrip("/").endswith("/mcp") else x.url.rstrip("/") + "/mcp"
    context = ssl.create_default_context(cafile=x.ca)
    if not x.ca and not context.cert_store_stats()["x509_ca"] and os.path.exists("/etc/ssl/cert.pem"):      # Python for macOS comes without authorities
        context.load_verify_locations("/etc/ssl/cert.pem")
    b, first, going = Bridge(url, token, context), True, []
    for line in sys.stdin.buffer:
        if not line.strip():
            continue
        try:
            m = json.loads(line)
        except ValueError:
            say(dict(jsonrpc="2.0", id=None, error=dict(code=-32700, message="It is not valid JSON.")))
            continue
        if first or isinstance(m, dict) and m.get("method") == "initialize":      # the next ones depend on its answer
            first = False
            b.send(m)
            continue
        t = threading.Thread(target=b.send, args=(m,))
        t.start()
        going = [y for y in going if y.is_alive()] + [t]
    for t in going:      # the assistant has closed: what was under way still gets its answer
        t.join()


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, BrokenPipeError):
        pass
