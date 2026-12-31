"""/maisecrets ner: one source of names for tool results (setting `remote_detector`, maisecrets/remote_layer.py).

    /maisecrets ner local          the service on this computer, http://127.0.0.1:8765/ (`on` is the same)
    /maisecrets ner url URL        a service of the team on a private network
    /maisecrets ner off            the rules alone
    /maisecrets ner                which source is set, and whether it answers

Codex: `maisecrets: ner local` (or url URL, off) alone as the prompt. The change is a setting, so only a prompt the
person typed makes it (settings.py), with the limits of C22 (docs/THREAT-MODEL.md); a tool call that carries the
sentence is refused. Exactly one source: a
fallback to another one would send the text somewhere the person did not choose. A source that does not answer
leaves the rules alone, as before. The tuning keys of the setting (timeout_ms, max_timeout_ms, timeout_scales,
classes, min_score, max_chars, language) stay when the source changes.

A service that is not on this computer gets every finding of the rules as filler (remote.py), and the text of the
tool result goes there: a team decides that, not a default.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
from urllib.parse import urlsplit

from .detection import remote

LOCAL_URL = "http://127.0.0.1:8765/"
IMAGE = "mcpgate/ner"
# the first tag whose container proves its secret (NER_CLIENT_SECRET, #1699)
FIRST_SECRET_IMAGE = IMAGE + ":v2.0.3584"
# what `run.sh ner start` runs: a fixed tag, pinned by its digest (multi-arch index on Docker Hub, 2026-12-16), never
# `latest`, which docker does not pull again when an old one is on the machine
SECRET_IMAGE = IMAGE + ":v2.0.4780@sha256:20699a2f3c69062a233a1fdf107b38b277b2d67ef1f1491ddd5bb64c9ba97b63"
START = f"docker run -d --name ner --restart unless-stopped --cpus 2 --memory 1536m -p 127.0.0.1:8765:8765 {IMAGE}"
# the keys a source sets; any other key of the setting is the person's tuning and stays
SOURCE_KEYS = ("url", "format", "model", "allow_network", "mask", "ask_labels", "gateway", "gateway_url")

_NER_RE = re.compile(r"\A\s*(?:/maisecrets:ner|maisecrets:\s*ner)\s+(?:(off|local|on)|url\s+(\S+)|"
                     r"gateway\s+(\S+)|"
                     r"fallback\s+(?:(off)|url\s+(\S+))|updates\s+(on|off)|"
                     r"unavailable\s+(rules|withhold))\s*\Z", re.I)
# the same sentence anywhere in a tool call (settings.IN_A_COMMAND_RE)
from .forms import SLASH as _SLASH  # noqa: E402 - each slash form of a command (the entry forms too)
IN_A_COMMAND = (r"(?:" + _SLASH + r"ner|maisecrets:\s*ner)\s+(?:off|local|on|url|gateway|fallback|updates|"
                r"unavailable)\b|"
                # a server name alone: one word that ends the quoted prompt or the command
                r"(?:" + _SLASH + r"ner|maisecrets:\s*ner)\s+(?!all\b)[\w.-]+(?=\s*(?:[\"'`]|\Z))")


# an argument the hook does not know: the slash form with any text, the Codex form with one word only (a sentence that
# starts with "maisecrets: ner" is a question to the AI, not a command)
_OTHER_RE = re.compile(r"\A\s*(?:/maisecrets:ner\s+(\S.{0,400}?)|maisecrets:\s*ner\s+([^\s?!]{1,200}))\s*\Z",
                       re.I | re.S)
# the arguments that change nothing: the view with the details (ner_view.py)
VIEW_WORDS = ("all",)
# the words of the command: never taken as the name of a server (`prompts`: a form of older versions, now answered
# with the valid forms)
KEYWORDS = ("off", "local", "on", "url", "gateway", "fallback", "prompts", "updates", "unavailable",
            "start") + VIEW_WORDS


def parse(prompt) -> str | None:
    """`off`, `local`, `url:<URL>`, `gateway:<URL or server name>`, `fallback:off`, `fallback:url:<URL>`, `updates:on`,
    `updates:off`, `unavailable:<choice>` when the whole prompt is a change of the setting,
    `other:<text>` for an argument the command does not know (a server name, or an answer with the valid forms), else
    None (no argument, `all`, or no /maisecrets ner prompt)."""
    m = _NER_RE.match(prompt) if isinstance(prompt, str) else None
    if not m:
        other = _OTHER_RE.match(prompt) if isinstance(prompt, str) else None
        if not other:
            return None
        text = (other.group(1) or other.group(2)).strip()
        return None if text.lower() in VIEW_WORDS else "other:" + text
    if m.group(1):
        return "off" if m.group(1).lower() == "off" else "local"
    if m.group(2):
        return "url:" + m.group(2)
    if m.group(3):
        return "gateway:" + m.group(3)
    if m.group(6):
        return "updates:" + m.group(6).lower()
    if m.group(7):
        return "unavailable:" + m.group(7).lower()
    return "fallback:off" if m.group(4) else "fallback:url:" + m.group(5)


def check_url(url: str) -> str:
    """Why maisecrets does not use this URL, or ""."""
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return "it is no address maisecrets can read"           # an open [ of an IPv6 address
    if parts.scheme.lower() not in ("http", "https") or not host:
        return "it is no http:// or https:// address with a host"
    if parts.username or parts.password:
        return "it holds a user name or a password; the service takes none"
    if parts.query or parts.fragment:
        return "it holds a ? or a # part"
    try:
        port = parts.port
    except ValueError:
        return "its port is no number from 1 to 65535"
    if port == 0:
        return "its port is no number from 1 to 65535"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None               # a name: its addresses are checked at each connection (remote.private_http_only)
    if parts.scheme.lower() == "http" and ip is not None and not remote._private(host):
        return ("it is plain http to a public address, so tool results would cross the internet in clear text; "
                "use https or a private address")
    return ""


def updated(current, word: str) -> dict:
    """The new value of the setting for `word` (from parse), the tuning keys of `current` kept."""
    current = dict(current) if isinstance(current, dict) else {}
    if word.startswith("unavailable:"):
        # what a tool result gets while the service gives no answer: the rules alone (the default) or nothing
        if word == "unavailable:withhold":
            current["unavailable"] = "withhold"
        else:
            current.pop("unavailable", None)
        return current
    if word.startswith("updates:"):
        # not a source key either: the image of the local service follows the plugin unless this is false
        if word == "updates:off":
            current["auto_update"] = False
        else:
            current.pop("auto_update", None)
        return current
    if word == "fallback:off":
        current.pop("fallback", None)
        return current
    if word.startswith("fallback:url:"):
        url = word[len("fallback:url:"):]
        current["fallback"] = {"url": url, "format": "hf", "ask_labels": True,
                               **({} if remote.is_local(url) else {"allow_network": True})}
        return current
    keep = {k: v for k, v in current.items() if k not in SOURCE_KEYS}
    keep.pop("prompts", None)               # the switch of older versions: a set source reads prompts too
    if word == "off":
        keep.pop("fallback", None)          # off is off: no fallback answers either
        return keep
    if word.startswith("gateway:"):
        # the gateway of /maisecrets:sref login (#33): its name endpoint and a token come at each tool result
        from .mcp_servers import origin_of
        given = word[len("gateway:"):]
        origin = origin_of(given) or given
        return {**keep, "gateway": origin, "gateway_url": given, "url": origin, "format": "hf",
                "allow_network": True}
    url = LOCAL_URL if word == "local" else word[4:]
    # the service of this command is mcpgate/ner (examples/ner_service.py): it takes `labels` for classes in `classes`
    new = {**keep, "url": url, "format": "hf", "ask_labels": True}
    if not remote.is_local(url):
        new["allow_network"] = True
    return new


FORMS = ("local", "url URL", "gateway URL", "gateway NAME (a server of /maisecrets sref)", "off", "all",
         "unavailable rules|withhold", "updates on|off", "fallback url URL|off")


def _servers() -> dict:
    """name -> URL of the MCP servers of the person's configuration (the list of /maisecrets sref), or {}."""
    from . import mcp_servers
    try:
        servers = mcp_servers.user_servers()
    except Exception:  # noqa: BLE001 - a configuration that cannot be read has no names
        return {}
    return servers if isinstance(servers, dict) else {}


# a word of the command typed without its value: what is missing, and the form that names it
_MISSING = {"gateway": ("a server name or URL", "NAME"), "url": ("the address of the service", "URL"),
            "updates": ("on or off", "on"), "unavailable": ("rules or withhold", "rules"),
            "fallback": ("url URL or off", "url URL")}


# Cowork: a gateway there is a claude.ai connector, not an MCP server of the VM's configuration, so only its address
# names it; and it needs a login of this task (#134: the device login, `maisecrets: sref login URL`). Without that
# login `ner gateway NAME` or `ner gateway URL` changes nothing
COWORK_GATEWAY = ("maisecrets: in Cowork a gateway name service needs a login to the gateway in this task first. "
                  "Send maisecrets: sref login URL (the address of the gateway's MCP server), then maisecrets: ner "
                  "gateway URL. If the gateway offers no login for Cowork, set it in Claude Code in the terminal. "
                  "Nothing was changed.")


def _cowork_login(url: str) -> bool:
    """Whether this Cowork task holds a gateway login for the origin of `url` (a device login, #134)."""
    from . import sref_client
    from .vault import load_config, make_backend
    from .mcp_servers import origin_of
    origin = origin_of(url)
    if not origin:
        return False
    try:
        return sref_client.logged_in(make_backend(load_config()), origin)
    except Exception:  # noqa: BLE001 - a store that cannot be read holds no login that can be used
        return False


def typed_word(word: str, slash: bool = True) -> tuple:
    """(the word to write, "") or (None, the answer) for a word of parse. A server name of the person's
    configuration becomes `gateway:<its URL>`: after `gateway`, or alone when it is no keyword. Any other argument is
    answered with the valid forms, and nothing changes. In Cowork a gateway URL with a login of this task (#134) is
    taken; a name, or a URL without that login, gets COWORK_GATEWAY."""
    from . import cowork
    if word.startswith("gateway:") and cowork.active():
        url = word[len("gateway:"):]
        if "://" in url and _cowork_login(url):
            return word, ""
        return None, COWORK_GATEWAY
    out = _resolve_word(word, slash)
    # a bare server name (`ner NAME`) resolves to a gateway only here; in Cowork its list holds claude.ai connectors
    if isinstance(out[0], str) and out[0].startswith("gateway:") and cowork.active():
        return None, COWORK_GATEWAY
    return out


def _resolve_word(word: str, slash: bool) -> tuple:
    """typed_word without the Cowork check."""
    cmd = "/maisecrets ner" if slash else "maisecrets: ner"
    sref = "/maisecrets sref" if slash else "maisecrets: sref"
    if word.startswith("gateway:") and "://" not in word:
        name = word[len("gateway:"):]
        url = _servers().get(name)
        if url:
            return "gateway:" + str(url), ""
        names = sorted(n for n in _servers() if re.fullmatch(r"[\w.-]{1,64}", n))[:10]
        have = f" (it has: {', '.join(names)})" if names else ""
        # never the typed name: only the names of the configuration are named
        return None, (f"maisecrets: your configuration has no MCP server of that name{have}; {sref} lists "
                      f"them, and {cmd} gateway URL takes an address. Nothing was changed.")
    if word.startswith("other:"):
        text = word[len("other:"):]
        # `ner gateway` without a value said "the command does not know gateway" (UX test, 2026-11-17)
        missing = _MISSING.get(text.lower())
        if missing:
            # a count and the command that lists them, never a name: a name can be a stored value (Gate A, 2026-11-17)
            n = len(_servers()) if text.lower() == "gateway" else 0
            have = f" {n} server(s) of your configuration can be named; {sref} lists them." if n else ""
            return None, (f"maisecrets: {text.lower()} needs {missing[0]}: {cmd} {text.lower()} {missing[1]}.{have} "
                          "Nothing was changed.")
        if text.lower() not in KEYWORDS and not any(c.isspace() for c in text):
            url = _servers().get(text)
            if url:
                return "gateway:" + str(url), ""
        forms = ", ".join(f.replace("/maisecrets sref", sref) for f in FORMS)
        return None, (f"maisecrets: the command does not know this argument. {cmd} takes: {forms}; without an "
                      "argument it shows the source. Nothing was changed.")
    return word, ""


def describe(conf) -> str:
    """One line: the source in effect."""
    url = conf.get("url") if isinstance(conf, dict) else None
    if not url:
        return "names from a service: off (the rules alone)"
    # "prompts": false is left only by a machine policy (home.load_config)
    prompts = ("tool results only; prompts: the policy" if conf.get("prompts") is False
               else "tool results and your prompts")
    if conf.get("gateway"):
        return (f"names from a service: the gateway {conf['gateway']} (its login; {prompts}; the findings of "
                "the rules go there as filler)")
    where = ("on this computer" if remote.is_local(str(url))
             else f"on the network; {prompts}; the findings of the rules go there as filler")
    fb = conf.get("fallback") if isinstance(conf.get("fallback"), dict) else {}
    tail = (f"; fallback {fb['url']} while it does not answer, tool results only" if fb.get("url") else "")
    return f"names from a service: {url} ({where}){tail}"


_OPENERS: list = []
_OPENERS_LOCK = threading.Lock()


def _opener():
    """No proxy and no redirect: the probe asks the address of the setting and no other. urllib.request (and with it
    http.client, ssl and the email parser) is imported at the first probe, not in each hook process that imports this
    module through the settings (#129)."""
    with _OPENERS_LOCK:
        if not _OPENERS:
            _OPENERS.append(_new_opener())
    return _OPENERS[0]


def _new_opener():
    import urllib.request

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None          # a redirect is an answer, not a second address to ask (codex review)
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def scope(conf) -> str:
    """One line: what the service reads. A prompt only where the client rewrites it (Claude Code with the mod)."""
    url = str(conf.get("url") or "") if isinstance(conf, dict) else ""
    network = bool(url) and (bool(conf.get("gateway")) or not remote.is_local(url))
    if url and conf.get("prompts") is False:
        return ("It masks person names in what the AI reads (files, command output, tool results). Your prompts keep "
                "the rules alone: the machine policy says so. It may mask a few extra words.")
    where = (f" Your prompts go to {conf.get('gateway') or url} for this, with the rules' findings as filler."
             if network else "")
    return ("It masks person names in what the AI reads (files, command output, tool results) and in your prompts "
            f"in Claude Code.{where} In Codex it covers what the AI reads only. It may mask a few extra words.")


def unavailable_line(conf) -> str:
    """One line: what a tool result gets while the service gives no answer."""
    if isinstance(conf, dict) and conf.get("unavailable") == "withhold":
        return ("While the name service gives no answer, maisecrets withholds the tool result from the AI, and your "
                "screen names the reason. /maisecrets ner unavailable rules lets the rules alone mask it.")
    return ("While the name service gives no answer, the rules alone mask a tool result, and your screen shows "
            "'names not checked' with the reason. /maisecrets ner unavailable withhold keeps such a result from "
            "the AI.")


def updates_line(conf) -> str:
    """One line: whether the image of the local service follows the plugin."""
    if isinstance(conf, dict) and conf.get("auto_update") is False:
        return ("The image of the local service stays as it is (updates off). /maisecrets ner updates on lets it "
                "follow the plugin again.")
    return ("The image of the local service follows the plugin: a session start gives it the image this version "
            "pins. /maisecrets ner updates off keeps it as it is.")


def _tag(image: str) -> str:
    return image.split("@", 1)[0].rpartition(":")[2] if ":" in image.split("@", 1)[0] else "latest"


def image_state(conf, tool: str) -> tuple:
    """(kind, the tag of the container's image, the pin as the lines name it) of the container `ner` against the image
    this version pins. kind: "" (no container of mcpgate/ner), pinned, newer (an older pin: it stays), not_ours (not
    set up by maisecrets), updates_off, failed (a new one did not start; tried again in a day), behind (the next
    session start updates it)."""
    from . import ner_secret
    cid, _running, image, image_id = _inspect(tool, "ner")
    if not cid or not _ours_image(image):
        return "", "", ""
    pinned = _tag(SECRET_IMAGE)
    if image == SECRET_IMAGE:
        return "pinned", pinned, pinned
    if _tag(image) == pinned:
        pinned += " by its digest"          # the same tag without the pin, or pushed again
    if not _behind(tool, image, image_id):
        return "newer", _tag(image), pinned
    if cid != ner_secret.container_of(ner_secret.endpoint(LOCAL_URL)):
        return "not_ours", _tag(image), pinned
    if isinstance(conf, dict) and conf.get("auto_update") is False:
        return "updates_off", _tag(image), pinned
    if _failed_recently():
        return "failed", _tag(image), pinned
    return "behind", _tag(image), pinned


def image_line(conf, tool: str, state: tuple | None = None) -> str:
    """One line for /maisecrets ner all: the image of the container `ner` against the one this version pins."""
    kind, have, pinned = state if state is not None else image_state(conf, tool)
    return {
        "": "",
        "pinned": f"image: {pinned}, the one this version pins",
        "newer": f"image: {have}; this version pins {pinned}, an older one, so it stays",
        "not_ours": (f"image: {have}; this version pins {pinned}, but the container was not set up by maisecrets, so "
                     f"it is not updated. To change that: {os.path.basename(tool)} rm -f ner, then /maisecrets ner "
                     "again."),
        "updates_off": f"image: {have}; this version pins {pinned} (updates off: /maisecrets ner updates on)",
        "failed": (f"image: {have}; a container of {pinned} did not start, so the old one runs on. maisecrets tries "
                   "again in a day."),
        "behind": f"image: {have}; this version pins {pinned}, and the next session start updates it",
    }[kind]


def _get(url: str, path: str, timeout: float):
    with _opener().open(url.rstrip("/") + path, timeout=timeout) as r:
        return r.status, r.read(65536)


def _address_refused(url: str, allow_network: bool, timeout: float) -> str:
    """Why the detector would refuse the addresses this URL gives now, or "": without allow_network every address must
    be loopback, and plain http only to private addresses (remote.RemoteDetector._connection). The lookup runs within
    `timeout`. The probe asks its own lookup again, so this is a check of the setting, not a pin: the probe never
    sends text (codex review of 0.8.7)."""
    import socket
    import threading
    parts = urlsplit(url)
    box: dict = {}

    def look() -> None:
        try:
            box["addrs"] = [a[4][0] for a in socket.getaddrinfo(parts.hostname, parts.port or 80,
                                                                 type=socket.SOCK_STREAM)]
        except (OSError, ValueError, UnicodeError) as exc:
            box["error"] = exc
    th = threading.Thread(target=look, daemon=True)
    th.start()
    th.join(timeout)
    addrs = box.get("addrs")
    if not addrs:
        return "its name does not resolve in time"
    if not allow_network and not all(remote._loopback(a) for a in addrs):
        return "its name resolves to another computer, and allow_network is not set"
    if parts.scheme.lower() == "http" and not all(remote._private(a) for a in addrs):
        return ("plain http to an address that is not private is not used; use https or a private address "
                "(/maisecrets ner url URL)")
    return ""


def _plain(value, limit: int) -> str:
    """A value of the service's /info as one line of printable text: its answer must not add a line to the output that
    commands/ner.md reads (codex review: a `start:` line from /info)."""
    return "".join(c if c.isprintable() else "?" for c in str(value))[:limit]


def probe(conf, timeout: float = 1.0) -> tuple[bool, str]:
    """(answers, one line): GET /health, then /info for the model and the types it can name."""
    url = str(conf.get("url") or "") if isinstance(conf, dict) else ""
    if not url:
        return False, ""
    if url.startswith("unix:"):
        return False, "the service: a Unix socket; this command does not probe one"
    if not remote.is_local(url) and conf.get("allow_network") is not True:
        return False, "the service: not asked (not on this computer, and allow_network is not set)"
    why = _address_refused(url, conf.get("allow_network") is True, timeout)
    if why:
        # the rules the detector applies at each connection: a setting it would refuse is not shown as working
        return False, f"the service: not asked; {why}"
    t0 = time.monotonic()
    try:
        status, _ = _get(url, "/health", timeout)
    except (OSError, urllib.error.URLError, ValueError) as exc:
        return False, f"the service: does not answer ({type(exc).__name__})"
    if status != 200:
        return False, f"the service: answers HTTP {status} at /health"
    ms = (time.monotonic() - t0) * 1000
    try:
        _, body = _get(url, "/info", timeout)
        info = json.loads(body)
        model = _plain(info.get("model", "?"), 120)
        labels = info.get("labels")
        kinds = ", ".join(_plain(x, 20) for x in labels[:10]) if isinstance(labels, list) else "PER"
    except (OSError, urllib.error.URLError, ValueError, AttributeError):
        return True, f"the service: answers ({ms:.0f} ms); /info does not name its model"
    return True, f"the service: answers ({ms:.0f} ms), model {model}, types {kinds}"


def make_backend_for(conf) -> object:
    from .vault import load_config, make_backend
    return make_backend(load_config())


def _proves(conf) -> bool:
    """A real proof, as a tool result gets it: the detector of the setting asks the service with a neutral text."""
    from . import remote_layer
    from .vault import load_config
    det, _why = remote_layer.from_config(load_config())
    if det is None:
        return False
    _spans, status = det.ask("A check of the name service.", [])
    return status.state == "ok"


def _info(conf) -> dict:
    """GET /info of the source, or {} when it cannot be read."""
    import urllib.request
    from .detection.remote import tls_context
    try:
        with urllib.request.urlopen(str(conf.get("url")).rstrip("/") + "/info", timeout=2,
                                    context=tls_context()) as r:
            doc = json.loads(r.read(65536).decode("utf-8"))
        return doc if isinstance(doc, dict) else {}
    except (OSError, urllib.error.URLError, ValueError, AttributeError):
        return {}


def container_tool() -> str:
    """The absolute path of docker or podman, the first one on PATH, or "". The restart runs this path, not a name
    that PATH resolves again (codex review of 0.8.7)."""
    for name in ("docker", "podman"):
        found = shutil.which(name)
        if found:
            return os.path.abspath(found)
    return ""


# the session start runs follow_pin in a process of its own: the plugin's Python, isolated (-I), the plugin folder as
# the only import path, the container tool by its absolute path; no shell and no value of the setting on its command
_KEEP = ("import sys\n"
         "sys.path.insert(0, sys.argv[1])\n"
         "from maisecrets import ner_setup\n"
         "ner_setup.follow_pin(sys.argv[2])\n")
PREV = "ner-prev"                 # the old container while a new image starts; renamed back if the new one fails
PROOF_WAIT_S = 90.0               # a new container loads its model before it can prove the secret
BACK_OFF_S = 86400.0              # a pin whose container did not start is tried again after a day, not at each start
START_WAIT_S = 10.0               # run.sh ner start waits this long for an update that holds the lock


def _quiet() -> dict:
    """No console window for docker on Windows (a hook may have none, and each call would open one)."""
    return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)} if os.name == "nt" else {}


def _docker(tool: str, *args: str, timeout: float = 120, env=None):
    return subprocess.run([tool, *args], capture_output=True, text=True, timeout=timeout, env=env, **_quiet())


def _norm(image: str) -> str:
    """An image reference as maisecrets writes it: podman may add docker.io/ (and library/) in front."""
    for prefix in ("docker.io/library/", "docker.io/"):
        if image.startswith(prefix):
            return image[len(prefix):]
    return image


def _ours_image(image: str) -> bool:
    image = _norm(image)
    return image == IMAGE or image.startswith((IMAGE + ":", IMAGE + "@"))


def _release(image: str):
    """The release in a tag of mcpgate/ner (v2.0.3798 → (2, 0, 3798)), or None (latest, a digest alone)."""
    m = re.search(r":v(\d+)\.(\d+)\.(\d+)(?:@|\Z)", _norm(image))
    return tuple(int(x) for x in m.groups()) if m else None


def _update_path():
    from .vault import HOME
    return HOME / "ner-update.json"


def _failed_recently(now: float | None = None) -> bool:
    """Whether a container of this pin did not start within BACK_OFF_S."""
    try:
        d = json.loads(_update_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(d, dict) or d.get("failed") != SECRET_IMAGE or not isinstance(d.get("t"), (int, float)):
        return False
    return (now or time.time()) - d["t"] < BACK_OFF_S


def _note_update(failed: bool) -> None:
    from .home import atomic_write
    try:
        if failed:
            atomic_write(_update_path(), json.dumps({"failed": SECRET_IMAGE, "t": int(time.time())}) + "\n")
        else:
            _update_path().unlink(missing_ok=True)
    except OSError:
        pass


def restart_local(conf) -> bool:
    """At a session start, for the local source: in the background, start the container `ner` again after a reboot,
    and give a container that maisecrets set up the image this plugin version pins (follow_pin). The session start
    never waits for docker. Without a container that maisecrets set up, a service that answers needs nothing. True
    when the background process was started."""
    url = str(conf.get("url") or "") if isinstance(conf, dict) else ""
    if url.rstrip("/") != LOCAL_URL.rstrip("/"):
        return False
    tool = container_tool()
    if not tool:
        return False
    from . import ner_secret
    recorded = bool(ner_secret.container_of(ner_secret.endpoint(LOCAL_URL)))
    if not recorded:
        ok, _line = probe(conf, timeout=0.3)
        if ok:
            return False
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    flags = {}
    if os.name == "nt":
        # its own process group, no console: closing the client does not end an update halfway
        flags = {"creationflags": getattr(subprocess, "DETACHED_PROCESS", 0)
                 | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)}
    else:
        flags = {"start_new_session": True}
    subprocess.Popen([sys.executable, "-I", "-c", _KEEP, root, tool], stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **flags)
    # follow_pin never makes a first container (no download from a setting alone): without a container that
    # maisecrets set up, the session start says the service is not running and names /maisecrets:ner local
    return recorded


# the container's share of this computer: without a limit the service starts one worker per core and can take the
# whole laptop. Half the cores, at least 2 and at most 4 (the production sidecar runs with 4), and the memory of the
# production limit (ai-gateway #1869: the sidecar sizes itself by its container limit)
MEMORY_LIMIT = "1536m"


def cpu_limit(engine_cpus: int = 0) -> int:
    """Half the cores, 2 to 4, and never more than the container engine has: a docker VM, colima or a podman
    machine often has fewer CPUs than the host, and a --cpus above them stops the start (Gate A)."""
    want = max(2, min(4, (os.cpu_count() or 2) // 2))
    return min(want, engine_cpus) if engine_cpus > 0 else want


def _engine_cpus(tool: str) -> int:
    """The CPUs of the container engine (docker info NCPU, podman info Host.CPUs), or 0 when it does not say."""
    fmt = "{{.Host.CPUs}}" if os.path.basename(tool).startswith("podman") else "{{.NCPU}}"
    try:
        r = _docker(tool, "info", "--format", fmt, timeout=30)
        return int(r.stdout.strip()) if r.returncode == 0 and r.stdout.strip().isdigit() else 0
    except (OSError, subprocess.SubprocessError, ValueError):
        return 0


def _run_container(tool: str, secret: str, image: str) -> tuple[int, str, str]:
    """(exit code, container id, last error line) of a new container `ner` from `image` with `secret`. The secret goes
    to docker in the environment, never on the command line, where `ps` shows it."""
    env = dict(os.environ, NER_CLIENT_SECRET=secret)
    r = _docker(tool, "run", "-d", "--name", "ner", "--restart", "unless-stopped", "-e", "NER_CLIENT_SECRET",
                "--cpus", str(cpu_limit(_engine_cpus(tool))), "--memory", MEMORY_LIMIT,
                "-p", "127.0.0.1:8765:8765", image, timeout=900, env=env)
    cid = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else ""
    return r.returncode, cid, (r.stderr.strip().splitlines() or ["no reason given"])[-1][:200]


def _inspect(tool: str, name: str) -> tuple[str, str, str, str]:
    """(id, running, image reference, image id) of a container, or four empty strings."""
    r = _docker(tool, "container", "inspect", "-f", "{{.Id}} {{.State.Running}} {{.Image}} {{.Config.Image}}", name,
                timeout=30)
    if r.returncode != 0:
        return "", "", "", ""
    parts = r.stdout.strip().split(" ", 3)
    if len(parts) < 4:
        return "", "", "", ""
    cid, running, image_id, image = parts
    return cid, running, _norm(image), image_id


def _image_id(tool: str, image: str) -> str:
    r = _docker(tool, "image", "inspect", "-f", "{{.Id}}", image, timeout=30)
    return r.stdout.strip() if r.returncode == 0 else ""


def _behind(tool: str, image: str, image_id: str) -> bool:
    """Whether the image of the container is older than the pin: only forward. An older plugin version in an open
    session must not take a newer image back (Opus review)."""
    have, want = _release(image), _release(SECRET_IMAGE)
    if have is None or want is None:
        return False                  # no release to compare: never replaced on a guess
    if have != want:
        return have < want
    pinned = _image_id(tool, SECRET_IMAGE)
    return image != SECRET_IMAGE and (not pinned or pinned != image_id)    # the same tag, not the pinned digest


def _proved(conf, wait: float) -> bool:
    deadline = time.monotonic() + wait
    while True:
        try:
            if _proves(conf):
                return True
        except Exception:  # noqa: BLE001 - not yet: the model is still loading
            pass
        if time.monotonic() >= deadline:
            return False
        time.sleep(1)


def follow_pin(tool: str, conf=None) -> str:
    """The background work of a session start (restart_local), one session at a time (a lock; a second one does
    nothing). A stopped container `ner` of mcpgate/ner is started first. A container that maisecrets set up (its id
    is the one kept in ner-containers.json) whose image is older than SECRET_IMAGE gets the pinned image: pull while
    the old one runs (a failed pull changes nothing), stop the old one and rename it to ner-prev, run a new one with
    the same secret, and only when the new one proves the secret is the old one removed with its image. Otherwise the
    new one goes, ner-prev is renamed back and started, and this pin waits BACK_OFF_S. The setting
    `"auto_update": false` (/maisecrets ner updates off) keeps the image. A container started by hand, or one with
    another image, is never replaced. Gives what it did, for the tests and the probes."""
    from . import ner_secret
    from .home import LockTimeout, _Lock
    from .vault import HOME, load_config
    if conf is None:
        conf = load_config().get("remote_detector")
    conf = conf if isinstance(conf, dict) else {}
    lock = _Lock(HOME / ".ner-update.lock")
    lock.LOCK_DEADLINE = 0.2
    ep = ner_secret.endpoint(LOCAL_URL)
    try:
        with lock:
            cid, running, image, image_id = _inspect(tool, "ner")
            if not cid:
                # an update that ended halfway (a kill, a logout): the old container waits as ner-prev
                prev = _inspect(tool, PREV)
                if prev[0] and prev[0] == ner_secret.container_of(ep):
                    _docker(tool, "rename", prev[0], "ner")
                    _docker(tool, "start", prev[0])
                    return "recovered"
                return "none"
            if not _ours_image(image):
                return "foreign"             # another container of that name is someone else's
            outcome = "running"
            if running != "true":
                _docker(tool, "start", "ner")    # after a reboot: the service first, a download later
                outcome = "started"
            if cid != ner_secret.container_of(ep) or conf.get("auto_update") is False:
                return outcome
            if not _behind(tool, image, image_id) or _failed_recently():
                return outcome
            secret = ner_secret.secret_of(make_backend_for(conf), ep)
            if not secret or _docker(tool, "pull", SECRET_IMAGE, timeout=3600).returncode != 0:
                return outcome
            _docker(tool, "stop", cid, timeout=60)
            _docker(tool, "rename", cid, PREV)
            rc, new, _err = _run_container(tool, secret, SECRET_IMAGE)
            if rc == 0 and new and _proved(conf, PROOF_WAIT_S):
                ner_secret.move(ep, new)
                _docker(tool, "rm", "-f", cid, timeout=60)
                if image_id and image_id != _image_id(tool, SECRET_IMAGE):
                    _docker(tool, "rmi", image_id)
                _note_update(failed=False)
                return "updated"
            # the new image did not prove the secret: it goes (by id; under the lock, a container named ner that is
            # not ner-prev can only be the one this run made), and the old one comes back as it was
            made = new or _inspect(tool, "ner")[0]
            if made and made != cid:
                _docker(tool, "rm", "-f", made, timeout=60)
            _docker(tool, "rename", cid, "ner")
            _docker(tool, "start", cid)
            _note_update(failed=True)
            return "kept"
    except (LockTimeout, OSError, subprocess.SubprocessError):
        return "busy"


def start_local(cfg: dict) -> tuple[int, list]:
    """`run.sh ner start` (#1699), run by the AI after the person said yes: the container `ner` on 127.0.0.1:8765 with
    a secret it must prove before each text. The secret goes to docker in the environment (never on the command line,
    where `ps` shows it) and into the store; the container id beside it. An existing container `ner` that maisecrets
    did not start is left as it is: it runs unchecked, and the output says how to replace it. It takes the lock of
    follow_pin: an update that runs is never crossed by a second container."""
    from .home import LockTimeout, _Lock
    from .vault import HOME
    tool = container_tool()
    if not tool:
        return 1, ["Neither docker nor podman is installed. Install one of them (Docker Desktop, OrbStack, Podman)."]
    lock = _Lock(HOME / ".ner-update.lock")
    lock.LOCK_DEADLINE = START_WAIT_S
    try:
        with lock:
            return _start_local(cfg, tool)
    except LockTimeout:
        return 1, ["maisecrets is updating the image of the local service right now (a download can take a few "
                   "minutes). Run /maisecrets ner again in a minute."]


# the person's typed choice `ner local` starts the service at once, in the background, by the start of
# `run.sh ner start` (no question first, 0.9.19). Only a typed route does it: a setting of a policy or of an earlier
# session never starts a download (the session start only starts a container that exists, follow_pin)
TYPED_ROUTES = ("typed prompt", "slash command", "settings pane")
START_NOTE = ("maisecrets: I am loading the name service mcpgate/ner (about 690 MB, 1 to 2 GB on disk) and starting "
              "it on 127.0.0.1:8765 only. That takes a few minutes. To turn it off: /maisecrets ner off (a download "
              "that runs ends by itself first).")
STILL_RUNS = ("The start of the name service still runs and ends by itself; send /maisecrets ner off again after "
              "it.")
START_LOG = "ner-start.log"
# the test suite sets it (tests/_isolate.py): a test that types `ner local` never starts a real container (docker may
# run on the machine of the tests)
NO_START_ENV = "MAISECRETS_NO_CONTAINER_START"


def start_running() -> bool:
    """Whether a start or an update of the local service runs now: it holds the lock of start_local and follow_pin."""
    from .home import LockTimeout, _Lock
    from .vault import HOME
    lock = _Lock(HOME / ".ner-update.lock")
    try:
        lock.enter(0)
    except (LockTimeout, OSError):
        return True
    lock.__exit__(None, None, None)
    return False


def start_typed(route: str) -> bool:
    """The start after the person typed `ner local` (settings.apply_typed): `run.sh ner start` in the background, as
    the panel started it in 0.9.18. True when a start runs now. Nothing starts for a route that is not the person's
    typed choice, without docker or podman, when the service answers already, or while a start runs."""
    if route not in TYPED_ROUTES or os.environ.get(NO_START_ENV) == "1":
        return False
    if not container_tool():
        return False
    if start_running():
        return True
    ok, _line = probe({"url": LOCAL_URL}, timeout=0.3)
    if ok:
        return False
    from .vault import HOME
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    flags = ({"creationflags": getattr(subprocess, "DETACHED_PROCESS", 0)
              | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)} if os.name == "nt"
             else {"start_new_session": True})
    try:
        HOME.mkdir(mode=0o700, parents=True, exist_ok=True)
        # no bytecode from the detached start: not into the plugin folder (Codex binds its hook trust to the folder's
        # contents) and not into a cache folder of the caller, which may be gone before the start ends
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPYCACHEPREFIX"}
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        with open(HOME / START_LOG, "w", encoding="utf-8") as f:
            subprocess.Popen([sys.executable, "-m", "maisecrets.cli", "ner", "start"], cwd=root, stdout=f,
                             stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env, **flags)
    except OSError:
        return False
    return True


def _start_local(cfg: dict, tool: str) -> tuple[int, list]:
    from . import ner_secret
    from .vault import make_backend
    ep = ner_secret.endpoint(LOCAL_URL)
    backend = make_backend(cfg)
    r = _docker(tool, "container", "inspect", "-f", "{{.Id}} {{.Config.Image}}", "ner", timeout=30)
    if r.returncode == 0:
        cid, _, image = r.stdout.strip().partition(" ")
        if not _ours_image(image):
            return 1, ["A container named ner exists with another image. maisecrets leaves it alone; remove or rename "
                       "it to let maisecrets start its own."]
        _docker(tool, "start", "ner")
        if ner_secret.secret_of(backend, ep) and ner_secret.container_of(ep) == cid:
            return 0, ["started: the container ner that maisecrets set up; it proves its secret before each text."]
        return 0, ["started: the container ner, which was not set up by maisecrets, so it is not checked. To have it "
                   f"checked: {os.path.basename(tool)} rm -f ner, then /maisecrets ner again."]
    secret = ner_secret.new_secret()
    rc, cid, err = _run_container(tool, secret, SECRET_IMAGE)
    if rc != 0:
        return 1, ["The container did not start: " + err]
    try:
        ner_secret.keep(backend, ep, secret, cid)
    except Exception as exc:  # noqa: BLE001 - a container whose secret is not kept would be checked by nobody
        # by its id, never by the name: a container ner that replaced it meanwhile is not this one
        if cid:
            _docker(tool, "rm", "-f", cid, timeout=60)
        return 1, [f"The secret could not be stored ({type(exc).__name__}); the container was removed again."]
    return 0, ["started: the container ner with a secret of its own; it proves the secret before each text."]


def report(conf, wait: float = 0.0, facts: dict | None = None) -> tuple[int, list]:
    """(exit code, lines) for /maisecrets ner all: the source, whether it answers (waiting up to `wait` seconds), and
    for the local source that does not answer the command that starts it. The exit code is 0 when the source answers
    or is off, 3 when the local service needs a start, 4 when the gateway source needs a login with the name scope
    (commands/ner.md runs it after the person's /maisecrets ner gateway URL), 1 otherwise. `facts` gets what was
    checked, for the short view (ner_view.py)."""
    facts = facts if facts is not None else {}
    lines = [describe(conf)]
    url = conf.get("url") if isinstance(conf, dict) else None
    if not url:
        lines.append("To turn it on: /maisecrets ner local (the service on this computer), url URL (a service of your "
                     "team) or gateway URL (the gateway of your login), as your own prompt.")
        return 0, lines
    lines.append(scope(conf))
    lines.append(unavailable_line(conf))
    lines.append(counts_line())
    if conf.get("gateway"):
        return _gateway_report(conf, lines, facts)
    local = str(url).rstrip("/") == LOCAL_URL.rstrip("/")
    facts["local"] = local
    deadline = time.monotonic() + wait
    ok, line = probe(conf)
    while not ok and time.monotonic() < deadline:
        time.sleep(1)
        ok, line = probe(conf)
    lines.append(line)
    facts["answers"], facts["probe"] = ok, line
    if ok and local:
        from . import ner_secret
        ep = ner_secret.endpoint(LOCAL_URL)
        if not ner_secret.container_of(ep):
            facts["proof"] = "unchecked"
            lines.append("not checked: the container was not set up by maisecrets (run.sh ner start does that)")
        elif not ner_secret.secret_of(make_backend_for(conf), ep):
            facts["proof"] = "lost"
            lines.append("the secret maisecrets kept for the container cannot be read, so the container gets no text. "
                         "Remove it (docker rm -f ner) and run /maisecrets ner again.")
            return 1, lines
        elif not _info(conf).get("client_secret"):
            # an image before the secret check: it gets no text, and the fault is the image, not an impostor
            facts["proof"] = "old"
            lines.append(f"the container cannot prove its secret: its image is older than {FIRST_SECRET_IMAGE}. "
                         "Remove it (docker rm -f ner) and run /maisecrets ner again; until then it gets no text.")
            return 1, lines
        elif not _proves(conf):
            facts["proof"] = "impostor"
            lines.append("the service on 127.0.0.1:8765 is not the container that maisecrets started: it cannot prove "
                         "the secret, so it gets no text. Stop it, and run /maisecrets ner again.")
            return 1, lines
        else:
            facts["proof"] = "ok"
            lines.append("checked: the container proved the secret maisecrets gave it, just now and before each text")
        tool = container_tool()
        facts["tool"] = os.path.basename(tool) if tool else ""
        try:
            state = image_state(conf, tool) if tool else ("", "", "")
        except (OSError, subprocess.SubprocessError):
            state = ("", "", "")
        facts["image"] = state
        line = image_line(conf, tool, state) if tool else ""
        if line:
            lines.append(line)
            lines.append(updates_line(conf))
    if ok:
        # the load from GET /metrics (ai-gateway #1869): numbers only; a service without it says so, never fails
        from .ner_metrics import bearer_of, load_line
        bearer = ""
        if local:
            from . import ner_secret
            ep = ner_secret.endpoint(LOCAL_URL)
            secret = ner_secret.secret_of(make_backend_for(conf), ep) if ner_secret.container_of(ep) else ""
            bearer = bearer_of(secret) if secret else ""
        load = load_line(str(url), bearer=bearer)
        facts["load"] = load
        lines.append(load)
        return 0, lines
    lines.append("Until it answers, the rules mask tool results alone, as without the service.")
    if local:
        tool = container_tool()
        facts["tool"] = os.path.basename(tool) if tool else ""
        if tool and start_running():
            # a start runs (it holds the lock of start_local): no second start
            facts["starting"] = True
            lines.append("starting: maisecrets loads the image mcpgate/ner and starts it in the background; that takes "
                         "a few minutes.")
            return 1, lines
        if tool:
            # exit code 3: only the person's typed `ner local` starts it (commands/ner.md)
            lines.append(f"start: /maisecrets ner local (with {os.path.basename(tool)})")
            return 3, lines
        lines.append("Neither docker nor podman is installed. Install one of them (Docker Desktop, OrbStack, Podman), "
                     f"then run: {START}. Or use a service of your team: /maisecrets ner url URL. Or turn it off: "
                     "/maisecrets ner off.")
    elif not remote.is_local(str(url)):
        lines.append("Check the address with the team that runs the service.")
    return 1, lines


def _gateway_report(conf: dict, lines: list, facts: dict) -> tuple[int, list]:
    """The gateway source as a tool result meets it: its discovery, the login with the name scope, one short request.
    /health of the gateway says nothing about the login, so it is not asked."""
    from . import ner_gateway, ner_health, remote_layer
    from .home import load_config
    ner_gateway.LAST["cause"] = ""
    det, why = remote_layer.from_config({**load_config(), "remote_detector": conf})
    if det is None:
        lines.append(f"the gateway: not asked; {why}")
        facts["why"] = why
        # #133: the cause the detector recorded, not a word of the reason: "the login is being renewed" or a store
        # that cannot be read now is no missing login
        cause = ner_gateway.LAST.get("cause") or ""
        facts["cause"] = cause
        if cause in ("no_login", "login_ended", "renewal_uncertain", "older_ended", "no_scope"):
            name = gateway_server(conf)
            facts["login"], facts["server"] = ("scope" if cause == "no_scope" else "none"), name
            lines.append(f"login: run.sh sref login{(' ' + name) if name else ''}")
            return 4, lines
        if cause in ("unreachable", "store"):
            facts["login"] = cause
            facts["state"] = ner_health.fact_and_step(cause, conf)[0]
            since = ner_health.since_text(conf)
            facts["since"] = since.strip()
            lines.append(f"the gateway: {facts['state']}; the login stays")
        return 1, lines
    facts["login"] = "ok"
    pieces = getattr(det, "pieces", None)
    if isinstance(pieces, bool):
        # #105: whether the gateway announces `ner_pieces`; without it a text over max_chars gets the rules alone
        facts["pieces"], facts["max_chars"] = pieces, det.max_chars
        lines.append(f"long texts: in pieces of {det.max_chars:,} characters (the gateway admits pieces); each "
                     f"request waits up to {det.timeout * 1000:,.0f} ms" if pieces else
                     f"long texts: over {det.max_chars:,} characters the rules alone (this gateway takes no pieces); "
                     f"each request waits up to {det.timeout * 1000:,.0f} ms")
        at_once = getattr(det, "parallel", None)
        if pieces and isinstance(at_once, int) and not isinstance(at_once, bool):
            # #105: the pieces of one text in flight at once (`ner_parallel` of the gateway, 1 without it)
            facts["parallel"] = at_once
            lines.append(f"at once: {at_once} piece{'s' if at_once != 1 else ''} of one text (the gateway's "
                         f"ner_parallel{'' if at_once != 1 else ', or none announced'})")
        announced = getattr(det, "gateway_deadline_ms", None)
        if isinstance(announced, int) and "timeout_ms" in conf:
            # the person's timeout_ms wins over the gateway's deadline (remote_layer.from_config): say so
            facts["own_wait"] = (det.timeout * 1000, announced)
            lines.append(f"wait: your timeout_ms ({det.timeout * 1000:,.0f} ms) replaces the gateway's deadline "
                         f"({announced:,} ms); remove timeout_ms to wait as the gateway says")
    _spans, st = det.ask("A check of the name service.", [])
    from . import ner_gateway
    doc, why_none = ner_gateway.status({**load_config(), "remote_detector": conf}, conf)
    facts["status"], facts["status_why"] = doc, why_none
    load = ner_gateway.status_line(doc) if doc is not None else f"load: no load data ({why_none})"
    if st.available:
        facts["answers"], facts["ms"] = True, st.ms
        lines.append(f"the gateway: answers ({st.ms:.0f} ms) with your login")
        lines.append(load)
        return 0, lines
    facts["answers"], facts["why"] = False, st.reason or st.state
    lines.append(load)
    lines.append(f"the gateway: gives no result ({st.reason or st.state}); the rules mask tool results alone until it "
                 "does")
    return 1, lines


def gateway_server(conf: dict) -> str:
    """The name of the MCP server of the user configuration whose origin is the gateway of this source, or ""."""
    from . import mcp_servers
    from .mcp_servers import origin_of
    want = str(conf.get("gateway") or "")
    try:
        servers = mcp_servers.user_servers()
    except Exception:  # noqa: BLE001 - no name: `sref login` alone then works for one server
        return ""
    names = [k for k, v in servers.items() if origin_of(str(v)) == want]
    return names[0] if len(names) == 1 and re.fullmatch(r"[\w.-]{1,64}", names[0]) else ""


# ------------------------------------------------- what a source reads --
def gateway_set_line(cfg: dict, conf: dict, codex: bool = False) -> str:
    """The answer when the person sets the gateway as the name source (field case 2026-12-10: the old line read like an
    error under the client's "Prompt dropped by a hook"). No store read and no request (Codex review): /maisecrets ner
    checks the login live."""
    from urllib.parse import urlsplit
    host = urlsplit(str(conf.get("gateway") or "")).hostname or str(conf.get("gateway") or "the gateway")
    return (f"maisecrets: done. Names are now found by the gateway {host}. Each tool result goes there for the check "
            f"({prompts_of(cfg, conf, codex)}); maisecrets takes your stored values and its other findings out first. "
            "/maisecrets ner checks that your login allows it; without that permission, send /maisecrets sref login "
            "once.")


def prompts_of(cfg: dict, conf: dict, codex: bool = False) -> str:
    """What happens to the prompts a person types, for a set name source. Only the mod's rewrite in Claude Code
    sends them (remote_layer.prompt_names); Codex cannot rewrite a prompt, and a name never blocks one."""
    if codex:
        return "in Codex the prompts you type keep the rules alone"
    if conf.get("prompts") is False:
        return "your prompts: the policy decides"
    if cfg.get("rewrite_prompts") is False:
        return "the prompts you type keep the rules alone: rewrite_prompts is off"
    # not "each": the mod sends no command of maisecrets and no prompt it blocks (Codex review round 4)
    return "and the prompts you type, where the maisecrets mod rewrites them in Claude Code"


SENT_NOTE = ("The text of each tool result and of each prompt you type goes to {where}, with the findings of the "
             "rules and your stored values replaced by filler.")
LOCAL_NOTE = "It checks each tool result and each prompt you type, on this computer."
PROMPTS_NOTE = ("maisecrets: the name service you set now checks your prompts too (the findings of the rules "
                "and your stored values replaced). /maisecrets ner shows it.")
PROMPTS_NOTE_MARK = "ner-prompts-note"


def claim_prompts_note(home=None) -> bool:
    """True once per home: the marker file is new. Written when the note is shown, and when the person sets a source
    (the answer to the command says the same)."""
    from .vault import HOME
    try:
        fd = os.open(os.path.join(str(home or HOME), PROMPTS_NOTE_MARK), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except OSError:
        return False                     # there already, or not writable: no note rather than one each start
    os.close(fd)
    return True


def prompts_note(conf, home=None) -> str | None:
    """The note for the first session start after the update that sends prompts to a source on the network (url or
    gateway, not a policy's "prompts": false), once per home; None otherwise."""
    url = str(conf.get("url") or "") if isinstance(conf, dict) else ""
    network = bool(url) and (bool(conf.get("gateway")) or not remote.is_local(url))
    if not network or conf.get("prompts") is False:
        return None
    return PROMPTS_NOTE if claim_prompts_note(home) else None


# --------------------------------------------------------- the down note --
# a line for the person (the hook's systemMessage), once per session; the model gets nothing of it
DOWN_NOTE = ("maisecrets: the name service of /maisecrets ner gave no result ({why}), so the rules alone masked this "
             "tool result; names that only the service finds stand in it as they are.")
NOT_OURS_NOTE = ("maisecrets: the service on 127.0.0.1:8765 is not the container maisecrets started, so no text went "
                 "to it and the rules alone masked this tool result. /maisecrets ner starts the right container.")
FALLBACK_NOTE = ("maisecrets: the name service of this computer did not answer, so the fallback set with "
                 "/maisecrets ner checked this tool result. Tool results of this session go there while the local one "
                 "is down; your prompts never do.")
# Codex has no slash commands for plugins: the same notes with the prompt form, sent alone as the person's prompt
DOWN_NOTE_CODEX = ("maisecrets: the name service gave no result ({why}), so the rules alone masked this tool result; "
                   "names that only the service finds stand in it as they are. `maisecrets: ner all`, alone as your "
                   "prompt, shows the service.")
NOT_OURS_NOTE_CODEX = ("maisecrets: the service on 127.0.0.1:8765 is not the container maisecrets started, so no text "
                       "went to it and the rules alone masked this tool result. `maisecrets: ner local`, alone as your "
                       "prompt, starts the right container.")
FALLBACK_NOTE_CODEX = ("maisecrets: the name service of this computer did not answer, so the fallback checked this "
                       "tool result. Tool results of this session go there while the local one is down; your prompts "
                       "never do.")
_NOTES_MAX = 1000          # sessions; an older one may get the note once more


def claim_down_note(home, session) -> bool:
    """True once per session: the first unavailable answer of the service in it. False when the record cannot be
    written (no note rather than one per tool result). Under a lock: two hooks at once give it once."""
    if not session:
        return False
    from .home import LockTimeout, _lock_for, atomic_write
    key = hashlib.sha256(str(session).encode("utf-8")).hexdigest()[:16]
    path = home / "ner-down-notes.json"
    try:
        with _lock_for(home / ".ner-down-notes.lock"):
            try:
                seen = json.loads(path.read_text(encoding="utf-8"))
                seen = seen if isinstance(seen, list) else []
            except (OSError, ValueError):
                seen = []
            if key in seen:
                return False
            atomic_write(path, json.dumps((seen + [key])[-_NOTES_MAX:]))
    except (OSError, LockTimeout):
        return False
    return True


# --------------------------------------------------------------- the NER log --
# One line per request: time, source (local, url, fallback, or rules when no service answered), kind (tool or
# prompt), characters and names. Never text: a sceptic can check where text went, and that no prompt ever went to a
# fallback (akruse-3b, 2026-10-31). /maisecrets:ner shows today's counts and the last lines.
LOG_MAX = 1_000_000          # bytes; above it the older half goes
LAST = {"source": ""}        # the source of the last request of this process (hooks._ner_hint reads it)
# who asked in this process: "" the hooks, "net" the mod's second net (second_net.mask_result). A line of the second
# net says so, so a case in ner.log can be told apart from the result hook's line of the same call (#176)
VIA = {"v": ""}


def _log_path():
    from .vault import HOME
    return HOME / "ner.log"


_VERSION: list = []


def _version() -> str:
    """The plugin version, read once per process: a hook writes a log line for each tool result."""
    if not _VERSION:
        from .events import plugin_version
        _VERSION.append(plugin_version())
    return _VERSION[0]


def log(source: str, kind: str, chars: int, names: int, why: str = "", ms: float = 0.0, share: int = 0,
        cached: int = 0, step: str = "", cause: str = "", setup: float = 0.0) -> None:
    """`why`: the reason no service answered (timeout, too_long, refused …), for a line of the rules alone, or why
    the rest of a text was not checked. `share`: the checked share in percent of a text the service checked only in
    part (#105); 0 for a whole check. `cached`: the characters of the text that the line cache answered (#192)."""
    LAST["source"] = source
    path = _log_path()
    entry = {"t": int(time.time()), "source": source, "kind": kind, "chars": chars, "names": names, "ms": int(ms),
             "v": _version()}
    if why:
        entry["why"] = why
    if share:
        entry["share"] = int(share)
    if cached:
        entry["cached"] = int(cached)
    if step:
        entry["step"] = step[:16]     # the step of a late setup that used the most time: discovery, login, token
    if cause:
        entry["cause"] = cause[:32]       # renewal_uncertain has 17 characters (Gate A of #207)
    if setup >= 1:
        entry["setup_ms"] = round(setup)  # the setup's time of a check that got no answer (Gate B of #207)
    if VIA["v"]:
        entry["via"] = VIA["v"]
    line = json.dumps(entry)
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
        if path.stat().st_size > LOG_MAX:
            from .home import LockTimeout, _lock_for, atomic_write
            try:
                with _lock_for(path.with_name(".ner-log.lock")):
                    lines = path.read_text(encoding="utf-8").splitlines()
                    atomic_write(path, "\n".join(lines[len(lines) // 2:]) + "\n")
            except LockTimeout:
                pass
    except OSError:
        pass                 # the log is for the person; a full disk must not stop a tool result


def today_counts(now: float | None = None) -> dict:
    """{source: requests} of today (local time), prompts per source under "prompt:<source>", the reasons of the rules
    alone under "why:<reason>", under "chars" the characters of today's tool results and under "cached" those of them
    that the line cache kept from the service (#192), and under "other_version" the lines of a plugin version other
    than this one. A line of the rules alone without a reason comes from a version before 0.8.29, which wrote none: a
    session keeps the version it started with, so these lines are not a failure of their own (#25)."""
    start = time.mktime(time.localtime(now or time.time())[:3] + (0, 0, 0, 0, 0, -1))
    counts: dict = {}
    try:
        lines = _log_path().read_text(encoding="utf-8").splitlines()
    except OSError:
        return counts
    current = _version()
    for line in lines:
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if not isinstance(d, dict) or not isinstance(d.get("t"), int) or d["t"] < start:
            continue
        share = d.get("share")
        if isinstance(share, int) and not isinstance(share, bool) and 0 < share < 100:
            # a text checked in part (#105): its own key and the sum of the shares, never a check of the source
            counts["partial"] = counts.get("partial", 0) + 1
            counts["partial_share"] = counts.get("partial_share", 0) + share
        else:
            counts[d.get("source", "?")] = counts.get(d.get("source", "?"), 0) + 1
        chars, cached = d.get("chars"), d.get("cached", 0)
        if d.get("kind") == "tool" and _count(chars) and _count(cached) and cached <= chars:
            # only a tool result goes through the line cache; a row with a wrong count adds to neither sum
            counts["chars"] = counts.get("chars", 0) + chars
            counts["cached"] = counts.get("cached", 0) + cached
        if d.get("v") != current:
            counts["other_version"] = counts.get("other_version", 0) + 1
        if d.get("source") == "rules":
            key = "why:" + str(d.get("why") or ("older version" if "v" not in d else "unknown"))
            counts[key] = counts.get(key, 0) + 1
            if d.get("step") in ("discovery", "login", "token"):
                key = "step:" + d["step"]       # where a setup ran out of time (#207)
                counts[key] = counts.get(key, 0) + 1
        if d.get("kind") == "prompt":
            key = "prompt:" + str(d.get("source", "?"))
            counts[key] = counts.get(key, 0) + 1
    return counts


def _count(n) -> bool:
    return isinstance(n, int) and not isinstance(n, bool) and n >= 0


def cache_share(c: dict) -> int:
    """The share in percent of today's tool-result characters that the line cache kept from the service, 0 without."""
    chars = c.get("chars", 0)
    return c.get("cached", 0) * 100 // chars if chars else 0


def counts_line(now: float | None = None) -> str:
    c = today_counts(now)
    if not c:
        return "today, your sessions on this computer (ner.log): no request yet"
    parts = [f"{k} {c[k]}" for k in ("local", "url", "gateway", "fallback") if c.get(k)]
    if c.get("partial"):
        parts.append(f"in part {c['partial']} ({c.get('partial_share', 0) // c['partial']} % checked on average)")
    if c.get("rules"):
        parts.append(f"rules {c['rules']}")
    whys = sorted(((v, k[4:]) for k, v in c.items() if k.startswith("why:")), reverse=True)
    if whys and c.get("rules"):
        parts[-1] += " (" + ", ".join(f"{w} {v}" for v, w in whys) + ")"
    prompts = sum(v for k, v in c.items() if k.startswith("prompt:"))
    line = (f"today, your sessions on this computer (ner.log): {', '.join(parts)} (rules = no service answered); "
            f"prompts {prompts}, of them to a fallback {c.get('prompt:fallback', 0)}")
    if c.get("cached") and c.get("chars"):
        line += f"; line cache: {cache_share(c)} % of {c['chars']:,} tool-result characters not sent"
    if c.get("other_version"):
        line += (f"; requests from sessions of another version {c['other_version']} (a session keeps the version it "
                 f"started with; a restart moves it to {_version()})")
    return line
