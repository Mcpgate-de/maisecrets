"""The blocked prompt that waits for /maisecrets send, one file per session under the maisecrets home. Moved from
hooks.py (release file size limit); hooks.<name> stays the same object."""
from __future__ import annotations

import time

from . import incidents
from .transcript_scrub import _SESSION_ID_RE


def _wr():
    from . import withheld_results
    return withheld_results


def _pending_path(session: str | None):
    """The session id becomes a file name: only its own shape, never a path (Codex review, 2026-09-28)."""
    from .vault import HOME
    name = session if session and _SESSION_ID_RE.fullmatch(session) else "nosession"
    return HOME / "pending" / f"{name}.txt"


def _save_pending(rewritten: str, session: str | None, result: bool = False) -> None:
    """The rewritten prompt, kept for /maisecrets send. Over SSH or in Remote Control there is
    no clipboard and no visible notice (field report, 2026-09-26). The file holds placeholders, never
    a value; the prompt text around them is the user's own. A notification the person did not type (`result`) joins
    the others that wait (withheld_results.join, #148); a typed prompt replaces them, as it replaces another."""
    from .home import atomic_write
    try:
        p = _pending_path(session)
        with _wr().held(p.parent, code="prompt.pending"):    # one list: never two writers, or a send in between (#155)
            texts = _wr().join(p, rewritten) if result else [rewritten]
            if not result:
                _wr().results_path(p).unlink(missing_ok=True)
            atomic_write(p, "\n\n".join(texts))
    except OSError as exc:
        incidents.note("prompt.pending", exc)


# the two notes of /maisecrets:send. The command files name them whole: a prompt of the person that starts like one
# is still sent (Gate A, 2026-11-17)
NOTHING_WAITING = "(maisecrets: no blocked prompt is waiting. A blocked prompt waits 15 minutes.)"
TWO_WAITING = ("(maisecrets: blocked prompts of two sessions are waiting; paste from the clipboard, or copy the "
               "cleaned prompt from the block message)")


def pending_waits(session: str | None = None) -> bool:
    """Whether a blocked prompt waits for /maisecrets send, as take_pending would find it; nothing is taken."""
    from .vault import HOME
    d = HOME / "pending"
    try:
        if session:
            own = _pending_path(session)
            return bool(_SESSION_ID_RE.fullmatch(session)) and own.exists() and \
                time.time() - own.stat().st_mtime < 15 * 60
        return d.exists() and any(time.time() - c.stat().st_mtime < 15 * 60 for c in d.glob("*.txt"))
    except OSError:
        return False


def take_pending(session: str | None = None) -> str | None:
    """Return and delete the pending prompt. With a session id, that session's own and nothing else:
    another session's prompt holds another conversation's text. Without one (a client that names no
    session to a command), the only fresh prompt, and a notice when two sessions wait."""
    from .vault import HOME
    d = HOME / "pending"
    cands = []
    if session:
        own = _pending_path(session)
        cands = [own] if own.exists() and _SESSION_ID_RE.fullmatch(session) else []
    elif d.exists():
        fresh = [c for c in d.glob("*.txt") if time.time() - c.stat().st_mtime < 15 * 60]
        if len(fresh) > 1:
            # two sessions blocked a prompt; without a session id the newest could belong to the
            # other one and its private text would land here (review, 2026-09-26)
            return TWO_WAITING
        cands = sorted(fresh, key=lambda p: p.stat().st_mtime, reverse=True)[:1]
    cands = [c for c in cands if time.time() - c.stat().st_mtime < 15 * 60]   # a stale prompt is not sent
    if not cands:
        return None
    with _wr().held(d, code="prompt.pending"):   # a result that joins now waits for the next send (#155)
        try:
            text = cands[0].read_text(encoding="utf-8")
        except OSError:
            return None                     # another send took it meanwhile
        texts = _wr().fresh(_wr().results_path(cands[0]))
        if texts is not None:               # an older result in the joined text is sent only within its 15 minutes
            text = "\n\n".join(texts) if texts else None
        for f in (cands[0], _wr().results_path(cands[0])):    # the results it joined go with it (#148)
            try:
                f.unlink()
            except OSError:
                pass
    return text
