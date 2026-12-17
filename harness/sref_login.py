"""The login of the person to the fake gateway (sref_server.py), for a harness scenario: a process of its own with the
temp home of the scenario in its environment. Arguments: the MCP URL and the certificate file."""
from __future__ import annotations

import os
import ssl
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class _Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


def main(url: str, cert: str) -> None:
    from maisecrets import sref_client
    from maisecrets.vault import Vault, load_config

    def browser(page: str) -> None:
        ctx = ssl.create_default_context(cafile=cert)
        try:
            urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _Stay()).open(page)
        except urllib.error.HTTPError as exc:
            urllib.request.urlopen(exc.headers["Location"], timeout=5).read()
    cfg = load_config()
    if not cfg.get("allow_plaintext_store"):
        raise SystemExit("no temp home in the environment")
    sref_client.login(cfg, Vault(cfg).backend, sref_client.discover(cfg, url), browser, wait=20)


if __name__ == "__main__":
    main(*sys.argv[1:])
