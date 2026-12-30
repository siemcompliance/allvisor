"""Signs up and signs in with a passkey made here, checking the parts that must be refused."""
import base64
import hashlib
import json
import struct

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from conftest import PASSWORD

b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class Device:
    """What the browser and the fingerprint reader do."""
    def __init__(self, origin):
        self.origin, self.k, self.id, self.n = origin, ec.generate_private_key(ec.SECP256R1()), b"device-one-" + b"0" * 10, 0

    def _data(self, type, challenge, origin=None):
        return json.dumps(dict(type=type, challenge=challenge, origin=origin or self.origin, crossOrigin=False)).encode()

    def _auth(self, flags, extra=b""):
        self.n += 1
        return hashlib.sha256(b"localhost").digest() + bytes([flags]) + struct.pack(">I", self.n) + extra

    def _cred(self, **r):
        return dict(id=b64(self.id), rawId=b64(self.id), type="public-key", clientExtensionResults={}, response={k: b64(v) for k, v in r.items()})

    def sign_up(self, o):
        p = self.k.public_key().public_numbers()
        key = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: p.x.to_bytes(32, "big"), -3: p.y.to_bytes(32, "big")})
        a = self._auth(0x45, b"\0" * 16 + struct.pack(">H", len(self.id)) + self.id + key)
        return self._cred(clientDataJSON=self._data("webauthn.create", o["challenge"]), attestationObject=cbor2.dumps(dict(fmt="none", attStmt={}, authData=a)))

    def sign_in(self, o, origin=None, flags=0x05):
        c, a = self._data("webauthn.get", o["challenge"], origin), self._auth(flags)
        return self._cred(clientDataJSON=c, authenticatorData=a, signature=self.k.sign(a + hashlib.sha256(c).digest(), ec.ECDSA(hashes.SHA256())))


def test_passkey(panel, admin):
    dev = Device(panel.url)
    admin("security/passkey", dict(cred=dev.sign_up(admin("security/passkey/options", {})), name="Laptop"))
    c = panel.client()
    assert c("enter", dict(name="boss", password=PASSWORD))["factors"] == dict(totp=True, passkeys=1)
    ask = lambda: c("second_factor/options", {})
    c("second_factor", dict(cred=dev.sign_in(ask(), origin="https://localhost.example")), wait=400)     # another website
    c("second_factor", dict(cred=dev.sign_in(ask(), flags=0x01)), wait=400)                             # without fingerprint or PIN
    c("second_factor", dict(cred=Device(panel.url).sign_in(ask())), wait=400)                           # another device
    good = dev.sign_in(ask())
    assert c("second_factor", dict(cred=good))["stage"] == "complete"
    assert c("state")["stage"] == "complete" and admin("security")["passkeys"][0]["used_at"]
    c("step_up", dict(cred=good), wait=400)      # the same answer is not valid twice
    c("step_up/x", {}, wait=405)
    c("step_up", dict(cred=dev.sign_in(ask())))
    log = [x["detail"] for x in admin("audit_log")]
    assert "Second factor: passkey" in log and "passkey" in log
