"""The WinRM of a Windows server: WS-Management over HTTPS with NTLM, that runs what it is asked for in the PowerShell of this computer."""
import base64
import os
import socket
import subprocess
import tempfile
import threading
import uuid
import xml.etree.ElementTree as ET

import spnego
import test_prepare as tp

R = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"
S = "http://www.w3.org/2003/05/soap-envelope"
STATE = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/"
FAULT = '<s:Fault><s:Reason><s:Text xml:lang="en-US">{t}</s:Text></s:Reason><s:Detail><f:WSManFault xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault" Code="{c}"/></s:Detail></s:Fault>'


class WinRM(tp.API):
    disable_nagle_algorithm = True
    env, shells, signs, cut, cut_after, deny, seen = {}, {}, 0, None, None, False, []

    def setup(self):
        super().setup()
        self.who = self.ctx = None

    def soap(self, body, st=200):
        self.reply(st, f'<s:Envelope xmlns:s="{S}" xmlns:rsp="{R}"><s:Header/><s:Body>{body}</s:Body></s:Envelope>', Content_Type="application/soap+xml;charset=UTF-8")

    def fault(self, code, text):
        self.soap(FAULT.format(c=code, t=text), 500)

    def do_POST(self):
        cls, body = type(self), self.body()
        a = self.headers.get("Authorization")
        if self.path != "/wsman":
            return self.reply(404, "")
        if a:
            self.ctx = self.ctx or spnego.server(protocol="ntlm", options=spnego.NegotiateOptions.use_ntlm)
            try:
                out = self.ctx.step(base64.b64decode(a.split()[1]))
            except spnego.exceptions.SpnegoError:
                return self.reply(401, "", WWW_Authenticate="Negotiate")
            if not self.ctx.complete:
                return self.reply(401, "", WWW_Authenticate="Negotiate " + base64.b64encode(out).decode())
            self.who = self.ctx.client_principal
            cls.signs += 1
        if not self.who:
            return self.reply(401, "", WWW_Authenticate="Negotiate")
        t = ET.fromstring(body)
        action = next(x.text for x in t.iter() if x.tag.endswith("addressing}Action")).rsplit("/", 1)[1]
        shell = next((x.text for x in t.iter() if x.tag.endswith("}Selector")), None)
        cls.seen.append(body)
        if cls.cut == action:
            cls.cut = None
            self.close_connection = True
            return self.connection.shutdown(socket.SHUT_RDWR)
        if cls.deny:
            return self.fault(5, "Access is denied.")
        if action != "Create" and shell not in cls.shells:
            return self.fault(2150858843, "The shell was not found on the server.")
        getattr(self, "on_" + action)(t, shell)

    def on_Create(self, t, _):
        i = str(uuid.uuid4()).upper()
        type(self).shells[i] = {}
        self.soap(f"<rsp:Shell><rsp:ShellId>{i}</rsp:ShellId></rsp:Shell>")

    def on_Command(self, t, shell):
        assert t.find(f".//{{{R}}}Command").text == "powershell.exe"
        a = t.find(f".//{{{R}}}Arguments").text.split()
        assert len(" ".join(a)) < 8000          # what a command line accepts on Windows
        c = dict(p=subprocess.Popen(["pwsh", *[x for i, x in enumerate(a) if "Policy" not in x and "Bypass" not in x]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    env={**os.environ, **self.env, "PSModulePath": tp.LAB, "NO_COLOR": "1", "HOME": tempfile.gettempdir()}), sent=False, polls=0)
        i = str(uuid.uuid4()).upper()
        type(self).shells[shell][i] = c
        self.soap(f"<rsp:CommandResponse><rsp:CommandId>{i}</rsp:CommandId></rsp:CommandResponse>")

    def on_Send(self, t, shell):
        x = t.find(f".//{{{R}}}Stream")
        c = self.shells[shell][x.get("CommandId")]
        script = base64.b64decode(base64.b64decode(x.text)).decode()       # its disks are imaginary: the module also answers for the files
        c["p"].stdin.write(base64.b64encode(("Import-Module Hyper-V\n" + script).encode()) + b"\n")
        assert x.get("End") == "true"
        if self.cut_after and self.cut_after in base64.b64decode(base64.b64decode(x.text)).decode():
            type(self).cut, type(self).cut_after = "Receive", None

        def ends():
            c["out"], c["err"] = c["p"].communicate()
        c["t"] = threading.Thread(target=ends)
        c["t"].start()
        self.soap("<rsp:SendResponse/>")

    def on_Receive(self, t, shell):
        i = t.find(f".//{{{R}}}DesiredStream").get("CommandId")
        c = self.shells[shell][i]
        c["polls"] += 1
        c["t"].join(.7)
        if c["t"].is_alive():
            return self.fault(2150858793, "The WS-Management service cannot complete the operation within the time specified in OperationTimeout.")
        b = lambda n, d, end="": f'<rsp:Stream Name="{n}" CommandId="{i}"{end}>{base64.b64encode(d).decode()}</rsp:Stream>'
        o = c["out"]
        if not c["sent"] and len(o) > 200:          # the output comes in pieces
            c["sent"] = len(o) // 2
            return self.soap(f'<rsp:ReceiveResponse>{b("stdout", o[:c["sent"]])}<rsp:CommandState CommandId="{i}" State="{STATE}Running"/></rsp:ReceiveResponse>')
        self.soap(f'<rsp:ReceiveResponse>{b("stdout", o[c["sent"] or 0:])}{b("stderr", c["err"])}<rsp:CommandState CommandId="{i}" State="{STATE}Done"><rsp:ExitCode>{c["p"].returncode}</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse>')

    def on_Delete(self, t, shell):
        for c in type(self).shells.pop(shell).values():
            c["p"].kill()
        self.soap("")
