"""One HTTPS request to a server of the person's own configuration: no redirect, no proxy, an end at the deadline, and
an answer to whether the request left this computer. Standard library only."""
from __future__ import annotations

import time
from urllib.parse import urlsplit

MAX_ANSWER_BYTES = 1024 * 1024
CONNECT_TIMEOUT = 2.0
SOCKET_TIMEOUT = 4.0


def _net_errors() -> tuple:
    """The errors of one request. http.client and ssl are imported only when a request runs: every hook call
    imports this module, and the two cost about 20 ms (hook time without a user-scope server stays as it was)."""
    import http.client
    import ssl
    return (OSError, http.client.HTTPException, ssl.SSLError)


class Refused(Exception):
    """No value: the reason names keys, the origin and the status, never a value."""


def _cafile(cfg: dict) -> str | None:
    f = cfg.get("client_vault_cafile")
    return f if isinstance(f, str) and f else None


def _request(cfg: dict, method: str, url: str, headers: dict, body: bytes | None, deadline: float,
             patient: bool = False, peer_check=None, before_send=None):
    """_send in a thread that the caller waits for until the deadline only: a socket timeout bounds one read, not a
    server that sends one header line every few seconds. `patient`: only the deadline bounds the connection and each
    read (a command the person typed on a slow network); else CONNECT_TIMEOUT and SOCKET_TIMEOUT do too. `peer_check`:
    called with the server's certificate after the handshake and before the request; it raises to stop the request.
    `before_send`: called after the handshake, right before the first byte of the request; it raises to stop it.

    An error with `not_sent` True (sent_before): the request surely never left this computer. The connection or the
    TLS handshake failed, a check before the request refused it, or the deadline came before the request started; in
    the last case the thread never starts the request later, and the error has `deadline` True too (the caller's
    time ended, which says nothing about the network). The caller waits for `before_send` once it started: it writes
    one small file."""
    import threading
    box: dict = {}
    gate = threading.Lock()

    def ready() -> None:
        # the deadline and the start of the request decide under one lock: one or the other, never both
        with gate:
            if box.get("cancelled"):
                late = TimeoutError("no time left before the request")
                late.deadline = True
                raise late
            if before_send is not None:
                before_send()
            box["sending"] = True

    def run() -> None:
        try:
            box["ok"] = _send(cfg, method, url, headers, body, deadline, patient, peer_check, ready)
        except BaseException as exc:  # noqa: BLE001 - handed to the caller
            box["err"] = exc
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(max(0.0, deadline - time.monotonic()) + 0.1)
    with gate:
        if "ok" not in box and "err" not in box:
            box["cancelled"] = True
    if "ok" in box:
        return box["ok"]
    if "err" in box:
        raise box["err"]
    exc = TimeoutError("the server took too long")
    exc.not_sent = not box.get("sending")
    exc.deadline = True
    raise exc


def sent_before(exc: BaseException) -> bool:
    """False when the error of _request says the request surely never left this computer."""
    return not getattr(exc, "not_sent", False)


def _send(cfg: dict, method: str, url: str, headers: dict, body: bytes | None, deadline: float,
          patient: bool = False, peer_check=None, ready=None):
    """One HTTPS request with no redirect and no proxy. Returns (status, headers, body) with the body cut above
    MAX_ANSWER_BYTES + 1, so a longer body is seen as too long. An error before the first byte of the request (no
    time, the connection, the handshake, peer_check, `ready`) carries `not_sent` True."""
    import http.client
    parts = urlsplit(url)
    conn = None
    bounded = True                  # the caller's deadline, not CONNECT_TIMEOUT, bounds the connection
    try:
        left = deadline - time.monotonic()
        if left <= 0.2:
            raise TimeoutError("no time left")
        bounded = patient or left < CONNECT_TIMEOUT
        from .detection.remote import tls_context
        ctx = tls_context(_cafile(cfg))
        conn = http.client.HTTPSConnection(parts.hostname, 443 if parts.port is None else parts.port,
                                           timeout=left if patient else min(CONNECT_TIMEOUT, left),
                                           context=ctx)
        conn.connect()
        if peer_check is not None:
            peer_check(conn.sock.getpeercert())          # the deposit's tripwire (D9): before any byte of the body
        left = max(0.2, deadline - time.monotonic())
        conn.sock.settimeout(left if patient else min(SOCKET_TIMEOUT, left))
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        if ready is not None:
            ready()
    except BaseException as exc:
        if conn is not None:
            conn.close()
        try:
            exc.not_sent = True
            # socket.timeout is no TimeoutError before Python 3.10; http.client loaded socket already, so it is read
            # from sys.modules, not imported here (C33: only the modules of a service import a network library)
            import sys
            sock = sys.modules.get("socket")
            timeouts = (TimeoutError,) + ((sock.timeout,) if sock is not None else ())
            if bounded and isinstance(exc, timeouts):
                exc.deadline = True
        except AttributeError:
            pass
        raise
    try:
        conn.request(method, path, body=body, headers=headers)
        answer = conn.getresponse()
        chunks, size = [], 0
        while size <= MAX_ANSWER_BYTES:
            if time.monotonic() > deadline:
                raise TimeoutError("the answer took too long")
            chunk = answer.read(65536)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        return answer.status, {k.lower(): v for k, v in answer.getheaders()}, b"".join(chunks)
    finally:
        conn.close()


def _is_json(headers: dict) -> bool:
    return headers.get("content-type", "").split(";")[0].strip().lower() == "application/json"
