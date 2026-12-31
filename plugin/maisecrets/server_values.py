"""The values of Sensitive References (sref_client.py) for the hooks: fetch them from the gateway that sent them,
record and release them, and find their places in a text. Kept apart from hooks.py, whose file must stay under the size
limit of the plugin directory."""
from __future__ import annotations

from .placeholder import find_refs
from .sref_hooks import audit_name as _audit_name, fetch as _sref_fetch
from .vault import Vault


def _server_fetch(cfg: dict, vault: Vault, keys: list[str], session: str | None,
                  sink: tuple[str, str] = ("process", "sh")) -> tuple[dict, str | None]:
    """The values of Sensitive References (sref_client.py), from the gateway that sent them, all or none.
    Returns (key -> (value, origin), None) or ({}, the reason without a value). Nothing is recorded yet."""
    if not keys:
        return {}, None
    from . import server_net
    names = ", ".join(f"⟦{k}⟧" for k in keys)
    try:
        return _sref_fetch(cfg, vault.backend, keys, session, sink), None
    except server_net.Refused as exc:
        return {}, (f"maisecrets: cannot get the value of {names} from the server that sent it: {exc}. Do not ask "
                    "the user for the value; tell them this reason.")


def _server_release(vault: Vault, got: dict, session: str | None, tool: str, context: str) -> tuple[dict, str | None]:
    """The limiter record and one audit line per server value (`KEY@host`, and the gateway's audit id of a Sensitive
    Reference's release when it sent one; rotated like every audit line), then
    the values are kept for an hour, so an echo in a later tool result is redacted to the reference.
    Returns (key -> value, None) or ({}, the reason)."""
    if not got:
        return {}, None
    from urllib.parse import urlsplit

    from . import released_values
    names = {k: f"{_audit_name(k)}@{urlsplit(o).hostname}" for k, (_v, o) in got.items()}
    # the gateway's audit id of a Sensitive Reference's release (sref_hooks.Got), so the person can match its audit
    status = vault.record_server(list(names.values()), session, tool, context,
                                 {names[k]: getattr(g, "audit_id", None) for k, g in got.items()})
    if status != "ok":
        return {}, (f"maisecrets: no value from the server is released ({status}). Tell the user.")
    released_values.remember_released(vault.backend, session, got)
    return {k: v for k, (v, _origin) in got.items()}, None


def _elsewhere_reason(keys: list[str]) -> str:
    names = ", ".join(f"⟦{k}⟧" for k in keys)
    return (f"maisecrets: {names} came from a server in another session or more than 24 hours ago, or its time lies "
            "ahead of the clock of this computer, so it does not resolve here. Call that server's tool again in this "
            "session and use the new tokens.")


def _all_refs(text: str, values: dict) -> list[tuple[str, int, int]]:
    """The stored-value placeholders of text, and the references that have a value in `values`."""
    out = find_refs(text)
    if "sref:" in text:
        from . import sref_client
        out += [(r[1:-1], a, b) for r, _c, a, b in sref_client.find(text) if r[1:-1] in values]
    return out
