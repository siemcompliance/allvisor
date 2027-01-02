"""An HTTPS connection for the platforms with a web API. The certificate is pinned by its fingerprint, and nothing is sent before checking it."""
import http.client
import json
import time

from ..config import APP_NAME
from ..proxmox import NoAnswer, _open
from ..ssh import ConnectionFailure

LARGEST = 256 * 2**20


class Refused(ConnectionFailure):
    """The server says no."""
    def __init__(self, status, text, data=None):
        self.status, self.data = status, data
        super().__init__(text)


class Line:
    def __init__(self, conn, timeout=60):
        self.conn, self.timeout, self.k, self.used = conn, timeout, None, 0
        self._connect()

    def _connect(self):
        self.close()
        self.k, h = _open(self.conn["address"], self.conn["port"], self.timeout)
        self.k.auto_open = 0       # http.client would open another one by itself, to whoever answers, after the server closes the first
        if h != self.conn["fingerprint"]:
            self.close()
            raise ConnectionFailure("The certificate of the server has changed since you added it. If you renewed it, remove the connection and add it again.")

    def send(self, method, path, body=None, head=None, order=False):
        """-> (status, headers, body). order: it changes something, so it is sent only once, and if the answer does not arrive it is not known whether it was done."""
        for last in (order, True):
            if self.k.sock is None or order and time.monotonic() - self.used > 2:       # the server may have closed an idle one
                self._connect()
            try:
                self.k.request(method, path, body, {"User-Agent": APP_NAME, "Connection": "keep-alive", **(head or {})})
                r = self.k.getresponse()
                b = r.read(LARGEST + 1)
                self.used = time.monotonic()
                break
            except (OSError, http.client.HTTPException) as e:
                self.k.close()
                if last or isinstance(e, TimeoutError):
                    raise (NoAnswer if order else ConnectionFailure)(f"The connection with {self.conn['address']} was cut: {str(e) or type(e).__name__}")
        if len(b) > LARGEST:
            raise (NoAnswer if order else ConnectionFailure)("The answer of the server is too large.")
        return r.status, r.headers, b

    def json(self, method, path, data=None, head=None, order=False, reason=None):
        """-> (what it answers, headers). reason: how this platform explains a refusal, given what it answered."""
        s, h, b = self.send(method, path, None if data is None else json.dumps(data).encode(), {"Accept": "application/json", **({} if data is None else {"Content-Type": "application/json"}), **(head or {})}, order)
        try:
            j = json.loads(b) if b.strip() else {}
        except ValueError:
            j = None
        if 200 <= s < 300 and j is not None:
            return j, h
        if order and (s >= 500 or s < 400) and j is None:       # a proxy in the middle, for example
            raise NoAnswer(f"The server answered with an error (HTTP {s}), and it is not known whether it did it.")
        try:
            text = reason(s, j) if reason and j is not None else ""
        except (AttributeError, KeyError, IndexError, TypeError):
            text = ""
        raise Refused(s, (text or {401: "It rejected the user or the password.", 403: "The user has no permission for this.", 404: "It is not on the server."}.get(s) or f"What answers at {self.conn['address']} is not what was expected (HTTP {s}).")[:400], j)

    def close(self):
        if self.k:
            self.k.close()


def follow(look, limit, late, every=1):
    """Repeats look until it says something other than None, which is returned. What was ordered is already under way, so not being able to look is not a failure."""
    until = time.time() + limit
    while True:
        try:
            r = look()
        except Refused as e:
            if e.status not in (429, 500, 502, 503, 504):
                raise NoAnswer(f"It was started, but it is not known how it ended: {e}")
            r = None
        except ConnectionFailure as e:
            raise NoAnswer(f"It was started, but it is not known how it ended: {e}")
        if r is not None:
            return r
        if time.time() > until:
            raise NoAnswer(late)
        time.sleep(every)
        every = min(every * 1.3, 5)
