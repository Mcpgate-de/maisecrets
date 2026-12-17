"""A certificate for 127.0.0.1 and a quiet HTTP server, for the fake servers of the harness and the tests. Standard
library and the openssl command only."""
from __future__ import annotations

import os
import ssl
import subprocess
import sys
from http.server import ThreadingHTTPServer


def make_cert(folder: str, ca_name: str = "maisecrets test CA") -> tuple[str, str]:
    """A test CA and a certificate for 127.0.0.1 and localhost signed by it: (cert file, key file). The cert file holds
    the leaf and then the CA, so it is both the server's chain and the CA file of a client. Codex (rustls) refuses a
    self-signed CA certificate as the server's own certificate, and Python 3.13+ needs the key identifiers."""
    cert, key = os.path.join(folder, "cert.pem"), os.path.join(folder, "key.pem")
    ca, ca_key = os.path.join(folder, "ca.pem"), os.path.join(folder, "ca-key.pem")
    csr, ext = os.path.join(folder, "leaf.csr"), os.path.join(folder, "leaf.ext")
    leaf = os.path.join(folder, "leaf.pem")

    def run(*args: str) -> None:
        subprocess.run(list(args), check=True, capture_output=True)
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=" + ca_name,
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", ca_key, "-out", ca)
    run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost", "-keyout", key, "-out", csr)
    with open(ext, "w") as f:
        f.write("subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=critical,CA:FALSE\n"
                "extendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                "authorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n")
    run("openssl", "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial", "-days", "1",
        "-extfile", ext, "-out", leaf)
    with open(cert, "w") as f, open(leaf) as a, open(ca) as b:
        f.write(a.read() + b.read())
    return cert, key


class _QuietServer(ThreadingHTTPServer):
    """A client that closes before it reads the answer is no fault of the server: a test of a timeout or a size limit
    closes on purpose. socketserver printed a traceback for each one (BrokenPipeError, or an SSLError on the TLS
    socket), and the noise hid the real failures of a CI log (2026-10-16). Any other error is printed as before."""

    def handle_error(self, request, client_address) -> None:
        if isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError, ssl.SSLError)):
            return
        super().handle_error(request, client_address)
