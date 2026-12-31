"""The consents of `ssh_consent` (maisecrets/ssh_consent.py): which hosts a write may reach without a question.

A consent covers a host, or the hosts of its group in `ssh_host_groups`, for one session and one agent
(the main thread or one subagent: subagents share the session id, and a subagent that read untrusted
text must not inherit the main thread's yes; plan review of #8, 2026-10-06), for APPROVAL_HOURS.

How a yes is proven, since the hook cannot see the answer to its own `ask` and a hook entry point can be
called by anyone (an agent can run `run.sh post-tool` with a payload it wrote):

- Claude Code: the native yes to the ask allows that one command and records nothing (a yes that silently
  opened an 8-hour window surprised the person, 2026-10-07). A window opens only from the person's own prompt
  `maisecrets: allow ssh HOST` (source user, the whole prompt; a tool call that carries it is refused).
- Codex, which cannot ask: the refusal names a sentence with a code that the hook made at that moment
  (`maisecrets: allow ssh HOST CODE`); typed alone as the next prompt, it grants. Text written before the
  refusal (a pasted document, a headless prompt built from an issue) cannot know the code.

The store keeps only hashes of tokens and codes, and of the session and hosts of an ask count
(#117). Limit, as for every file of the user: a program that runs
as the user outside the sandbox can write this store; the hook refuses commands that name it.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import time

from .vault import HOME, _lock_for, atomic_write, read_text_retry

APPROVAL_SECONDS = 8 * 3600
CODE_SECONDS = 10 * 60
ASK_SECONDS = 24 * 3600              # how long the ask count of a session and host lives after its last ask
STORE = "ssh-consent.json"


def _path():
    return HOME / STORE


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _who(session: str, agent: str | None) -> str:
    return f"{session}|{agent or ''}"


def _load() -> dict:
    try:
        data = json.loads(read_text_retry(_path()))
    except (OSError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    for k in ("codes", "approved", "asks"):
        if not isinstance(data.get(k), dict):
            data[k] = {}
    now = time.time()
    data["codes"] = {k: v for k, v in data["codes"].items() if isinstance(v, dict) and v.get("until", 0) > now}
    data["asks"] = {k: v for k, v in data["asks"].items() if isinstance(v, dict) and isinstance(v.get("n"), int)
                    and isinstance(v.get("until"), (int, float)) and v["until"] > now}
    for who, hosts in list(data["approved"].items()):
        kept = {h: u for h, u in (hosts.items() if isinstance(hosts, dict) else []) if isinstance(u, (int, float))
                and u > now}
        if kept:
            data["approved"][who] = kept
        else:
            del data["approved"][who]
    return data


def _save(data: dict) -> None:
    atomic_write(_path(), json.dumps(data, sort_keys=True))


def covered(session: str | None, agent: str | None, hosts: list[str]) -> bool:
    """Whether every host has an unexpired consent for this session and agent."""
    if not session or not hosts:
        return False
    approved = _load()["approved"].get(_who(session, agent), {})
    return all(h in approved for h in hosts)


def grant_typed(session: str, hosts: list[str]) -> list[str]:
    """The person typed `maisecrets: allow ssh HOST` as their own prompt (Claude Code, source user): writes to these
    hosts run without a question for APPROVAL_SECONDS, in this session, for the main thread. A subagent asks for
    itself, as before."""
    with _lock_for(HOME / ".ssh-consent.lock"):
        data = _load()
        until = time.time() + APPROVAL_SECONDS
        data["approved"].setdefault(_who(session, None), {}).update({h: until for h in hosts})
        _save(data)
    return sorted(hosts)


def count_ask(session: str | None, agent: str | None, hosts: list[str]) -> int:
    """The number of this ask for these hosts in this session and agent, this one included (#117: from the second
    one the question names the window first). The key is a hash: no host, no command and no value in clear text. The
    count only changes a text, never a decision; a store that cannot be written counts 1."""
    if not session or not hosts:
        return 1
    key = _h(f"{_who(session, agent)}|{','.join(sorted(set(hosts)))}")
    try:
        with _lock_for(HOME / ".ssh-consent.lock"):
            data = _load()
            n = data["asks"].get(key, {}).get("n", 0) + 1
            data["asks"][key] = {"n": n, "until": time.time() + ASK_SECONDS}
            _save(data)
    except Exception:                # the count changes a text only: no failure of the store may stop the ask
        return 1
    return n


def new_code(session: str, agent: str | None, hosts: list[str]) -> str:
    """A code for the Codex sentence, made when the hook refuses; six digits, ten minutes, one use."""
    code = f"{secrets.randbelow(10 ** 6):06d}"
    with _lock_for(HOME / ".ssh-consent.lock"):
        data = _load()
        data["codes"][_h(f"{session}|{code}")] = {"who": _who(session, agent), "hosts": sorted(set(hosts)),
                                                  "until": time.time() + CODE_SECONDS}
        _save(data)
    return code


def grant_by_code(session: str, host: str, code: str) -> list[str] | None:
    """The person typed the sentence with its host and code: the hosts it grants, or None."""
    with _lock_for(HOME / ".ssh-consent.lock"):
        data = _load()
        rec = data["codes"].get(_h(f"{session}|{code}"))
        if not rec or host not in rec["hosts"]:
            return None
        del data["codes"][_h(f"{session}|{code}")]
        until = time.time() + APPROVAL_SECONDS
        data["approved"].setdefault(rec["who"], {}).update({h: until for h in rec["hosts"]})
        _save(data)
    return rec["hosts"]


def drop_codes(session: str) -> None:
    """A prompt that is not the sentence ends the open codes of its session: the refusal says "the next prompt"."""
    data = _load()
    if not any(str(v.get("who", "")).startswith(session + "|") for v in data["codes"].values()):
        return
    with _lock_for(HOME / ".ssh-consent.lock"):
        data = _load()
        data["codes"] = {k: v for k, v in data["codes"].items() if not str(v.get("who", "")).startswith(session + "|")}
        _save(data)


# #209: an entry for the real host name did not cover the alias of the ssh config, and consent asks came again
_AS_WRITTEN = ("An approval and an autonomous host hold for the host as maisecrets names it in this message "
               "([user@]host[:port]): "
               "an alias of your ssh config and the real host name are two entries. A session approval covers the "
               "other members of its host group; the autonomous list covers them only when its entry is the group's "
               "name. ")


def unread_form(c: dict) -> bool:
    """Whether an ask is for a form the hook cannot read (the first branch of ask_text)."""
    return c["kind"] == "unknown" or not c["hosts"]


def ask_text(c: dict, n: int = 1) -> str:
    """The question of a Claude Code ask for an ssh write (hooks._consent_ask_text counts n)."""
    if unread_form(c):
        return (f"maisecrets: this command starts ssh in a form the hook cannot read ({c['why']}). Allow it only if "
                "you know what it does on the remote side. The next one asks again.")
    named = ", ".join(c["named"])
    more = [h for h in c["hosts"] if h not in c["named"]]
    group = f" and the hosts of its group ({', '.join(more)})" if more else ""
    hours = APPROVAL_SECONDS // 3600
    if n >= 2:
        # from the second ask for a host the window comes first (#117: a person approved ten reads one by one); only
        # in the main thread, since a typed window covers the main thread and a subagent asks for itself
        return (f"maisecrets: this is ask {n} for {named} in this session. To let such commands to {named}{group} "
                f"run without asking for {hours} hours in this session, send as your own prompt: "
                f"maisecrets: allow ssh {c['named'][0]}. A yes allows only this command. "
                f"Approve this ssh command? maisecrets cannot check it as read-only ({c['why']}). "
                "For a host where the AI may always work without asking: "
                f"maisecrets: ssh autonomous {c['named'][0]}. " + _AS_WRITTEN +
                "The deny list (mkfs, dd to a device, rm -rf /) always stays on.")
    # the first sentence says what a yes means: this command only. The window is a separate, typed act
    return (f"maisecrets: approve this ssh command to {named}? maisecrets cannot check it as read-only "
            f"({c['why']}). A yes allows only this command. "
            f"To let such commands to {named}{group} run without asking for "
            f"{hours} hours in this session, send this as your own prompt: "
            f"maisecrets: allow ssh {c['named'][0]}. For a host where the AI may always work without asking: "
            f"maisecrets: ssh autonomous {c['named'][0]}. " + _AS_WRITTEN +
            "The deny list (mkfs, dd to a device, rm -rf /) always stays on.")
