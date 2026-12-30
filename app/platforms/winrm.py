"""PowerShell on a Windows server through WinRM (WS-Management), always over HTTPS with the certificate pinned by its fingerprint.

Only what the panel needs: one shell, one command, one script. The script travels through standard input, so that neither it nor
its data show up in the list of processes, and its data goes apart, as JSON: nothing from a VM's name can become an order.
"""
import base64
import hashlib
import http.client
import json
import re
import secrets
import time
import uuid
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape, quoteattr

import spnego
from cryptography import x509
from spnego.channel_bindings import GssChannelBindings
from spnego.exceptions import SpnegoError

from ..proxmox import NoAnswer, _open
from ..ssh import ConnectionFailure

S, A = "http://www.w3.org/2003/05/soap-envelope", "http://schemas.xmlsoap.org/ws/2004/08/addressing"
W, P = "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd", "http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd"
R, T = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell", "http://schemas.xmlsoap.org/ws/2004/09/transfer"
FAULT = "http://schemas.microsoft.com/wbem/wsman/1/wsmanfault"
STILL = "2150858793"      # nothing to say yet: ask again
LARGEST = 64 * 2**20
# It reads the real script from standard input. In base64 it has no character that a command line could change.
BOOT = base64.b64encode("$s=-join $input;Invoke-Expression ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s.Trim())))".encode("utf-16-le")).decode()
HEAD = """$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';$WarningPreference='SilentlyContinue'
$a=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%s'))|ConvertFrom-Json
function Say($o){[Console]::Out.Write('%s'+[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $o -Depth 8 -Compress)))+'%s')}
try{
%s
}catch{Say @{failure="$($_.Exception.Message)";id="$($_.FullyQualifiedErrorId)"}}
"""


class _Fault(Exception):
    def __init__(self, code, text):
        super().__init__(text)
        self.code = code


def _binding(der):
    """Ties the sign-in to this very TLS connection: servers that demand it accept it, and it is no good on another one."""
    a = x509.load_der_x509_certificate(der).signature_hash_algorithm
    return GssChannelBindings(application_data=b"tls-server-end-point:" + hashlib.new(a.name if a and a.name in ("sha384", "sha512") else "sha256", der).digest())


class _Line:
    """One connection, signed in with NTLM. The password never travels: only the proof that it is known."""
    def __init__(self, conn, password, timeout):
        self.address = conn["address"]
        self.k, h = _open(conn["address"], conn["port"], timeout)
        if h != conn["fingerprint"]:
            self.k.close()
            raise ConnectionFailure("The certificate of the server has changed since you added it. If you renewed it, remove the connection and add it again.")
        self.k.auto_open = 0     # the sign-in belongs to this connection: if it is closed, it is over
        self.url = f"https://{conn['address']}:{conn['port']}/wsman"
        self.asked = False       # has any order gone out?
        try:
            c = spnego.client(conn["user"], password, hostname=conn["address"], service="http", protocol="ntlm", options=spnego.NegotiateOptions.use_ntlm,
                              channel_bindings=_binding(self.k.sock.getpeercert(True)))
            st, w, _ = self._http(None, c.step())
            m = re.search(r"Negotiate ([A-Za-z0-9+/=]+)", w)
            if st != 401 or not m:
                raise ConnectionFailure(f"{self.address} does not accept signing in with a user and a password over WinRM." if st == 401 else f"WinRM does not answer as expected on {self.address} (HTTP {st}).")
            self.proof = c.step(base64.b64decode(m[1]))
        except SpnegoError as e:
            self.k.close()
            raise ConnectionFailure(f"Could not sign in to {self.address}: {e}")
        except BaseException:
            self.k.close()
            raise

    def _http(self, body, token=None):
        head = {"Content-Type": "application/soap+xml;charset=UTF-8", "Connection": "Keep-Alive"}
        if token:
            head["Authorization"] = "Negotiate " + base64.b64encode(token).decode()
        try:
            self.k.request("POST", "/wsman", body or b"", head)
            r = self.k.getresponse()
            b = r.read(LARGEST + 1)
        except (OSError, http.client.HTTPException) as e:
            raise (NoAnswer if self.asked else ConnectionFailure)(f"The connection with {self.address} was cut: {str(e) or type(e).__name__}")
        if len(b) > LARGEST:
            raise NoAnswer(f"{self.address} answers with too much data.")
        return r.status, ", ".join(r.headers.get_all("WWW-Authenticate") or []), b

    def ask(self, action, body, shell=None, options=(), seconds=20):
        o = "".join(f'<w:Option Name="{n}">{v}</w:Option>' for n, v in options)
        x = (f'<s:Envelope xmlns:s="{S}" xmlns:a="{A}" xmlns:w="{W}" xmlns:p="{P}" xmlns:r="{R}"><s:Header><a:To>{escape(self.url)}</a:To>'
             f'<a:ReplyTo><a:Address s:mustUnderstand="true">{A}/role/anonymous</a:Address></a:ReplyTo><w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize>'
             f'<a:MessageID>uuid:{uuid.uuid4()}</a:MessageID><w:Locale s:mustUnderstand="false" xml:lang="en-US"/><p:DataLocale s:mustUnderstand="false" xml:lang="en-US"/>'
             f'<w:OperationTimeout>PT{seconds}S</w:OperationTimeout><w:ResourceURI s:mustUnderstand="true">{R}/cmd</w:ResourceURI><a:Action s:mustUnderstand="true">{action}</a:Action>'
             + (f'<w:SelectorSet><w:Selector Name="ShellId">{escape(shell)}</w:Selector></w:SelectorSet>' if shell else "") + (f"<w:OptionSet>{o}</w:OptionSet>" if o else "")
             + f"</s:Header><s:Body>{body}</s:Body></s:Envelope>").encode()
        proof, self.proof = self.proof, None
        st, _, b = self._http(x, proof)
        if st == 401:
            raise ConnectionFailure(f"{self.address} rejected the user or the password. After several failures in a row Windows may lock the account.")
        if b"<!DOCTYPE" in b[:2000]:
            raise ConnectionFailure(f"What answers at {self.address} is not WinRM.")
        try:
            t = ET.fromstring(b)
        except ET.ParseError:
            raise ConnectionFailure(f"WinRM does not answer as expected on {self.address} (HTTP {st}).")
        if st != 200:
            f = t.find(f".//{{{FAULT}}}WSManFault")
            text = " ".join("".join(t.find(f".//{{{S}}}Reason").itertext()).split()) if t.find(f".//{{{S}}}Reason") is not None else f"HTTP {st}"
            raise _Fault(f.get("Code") if f is not None else "", text)
        return t


def run(conn, password, script, data=None, limit=60):
    """Runs a script that finishes with "Say something". -> what it said

    ConnectionFailure if it did not run or if it said that it failed; NoAnswer if it is not known how it ended.
    """
    mark = [f"<{secrets.token_hex(12)}>" for _ in range(2)]
    text = HEAD % (base64.b64encode(json.dumps(data or {}).encode()).decode(), *mark, script)
    line, until, shell = _Line(conn, password, 60), time.time() + limit, None
    try:
        try:
            t = line.ask(f"{T}/Create", "<r:Shell><r:InputStreams>stdin</r:InputStreams><r:OutputStreams>stdout stderr</r:OutputStreams></r:Shell>", options=[("WINRS_NOPROFILE", "TRUE"), ("WINRS_CODEPAGE", "65001")])
            shell = next((x.text for x in t.iter() if x.tag == f"{{{R}}}ShellId" or x.tag == f"{{{W}}}Selector" and x.get("Name") == "ShellId"), None)
            t = line.ask(f"{R}/Command", f"<r:CommandLine><r:Command>powershell.exe</r:Command><r:Arguments>-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {BOOT}</r:Arguments></r:CommandLine>", shell,
                         [("WINRS_CONSOLEMODE_STDIN", "TRUE"), ("WINRS_SKIP_CMD_SHELL", "FALSE")])
            cid = quoteattr(t.find(f".//{{{R}}}CommandId").text)
            line.asked = True        # from here on, the script may have started
            line.ask(f"{R}/Send", f'<r:Send><r:Stream Name="stdin" CommandId={cid} End="true">{base64.b64encode(base64.b64encode(text.encode()) + chr(10).encode()).decode()}</r:Stream></r:Send>', shell)
            out, code = {"stdout": b"", "stderr": b""}, None
            while code is None:
                if time.time() > until:
                    raise NoAnswer(f"{conn['address']} has not finished in time. Check it on the server.")
                try:
                    t = line.ask(f"{R}/Receive", f"<r:Receive><r:DesiredStream CommandId={cid}>stdout stderr</r:DesiredStream></r:Receive>", shell)
                except _Fault as e:
                    if e.code == STILL:
                        continue
                    raise NoAnswer(f"{conn['address']} stopped answering halfway: {e}")
                for x in t.iter(f"{{{R}}}Stream"):
                    if x.text and x.get("Name") in out:
                        out[x.get("Name")] += base64.b64decode(x.text)
                for x in t.iter(f"{{{R}}}CommandState"):
                    if x.get("State", "").endswith("/Done"):
                        code = (x.findtext(f"{{{R}}}ExitCode") or "0").strip()
        except _Fault as e:
            if line.asked:
                raise NoAnswer(f"{conn['address']} did not say whether it did it: {e}")
            raise ConnectionFailure(f"{conn['address']} does not let this user run PowerShell over WinRM: {e}")
        finally:
            if shell:
                try:
                    line.ask(f"{T}/Delete", "", shell)
                except (_Fault, ConnectionFailure):
                    pass
    finally:
        line.k.close()
    o = out["stdout"].decode(errors="replace")
    i, j = o.find(mark[0]), o.rfind(mark[1])
    if i < 0 or j < i:
        raise NoAnswer(f"PowerShell on {conn['address']} ended without an answer (exit code {code}). {_words(out['stderr'])}".strip())
    r = json.loads(base64.b64decode(o[i + len(mark[0]):j]))
    if isinstance(r, dict) and "failure" in r:
        raise ConnectionFailure(str(r["failure"]).strip()[:600] or "The server gave no reason.")
    return r


def _words(b):
    """PowerShell writes its errors as XML when nobody is looking."""
    t = b.decode(errors="replace")
    return " ".join(re.sub(r"_x000[DA]_", " ", " ".join(re.findall(r'<S S="Error">(.*?)</S>', t)) or ("" if "CLIXML" in t else t)).split())[:400]
