"""SessionEnd (hooks/dispatch.py session-end): the values a server gave this session leave the store. The demo does
not end here (maisecrets/demo.py): its lines stay in the session's transcript, so a resumed session stays in the demo,
and only /clear (a new session) leaves them behind. Never an answer: the session is over."""
from __future__ import annotations


def run(payload) -> bool:
    """True when every step ran; False when one failed (the dispatcher writes its incident marker)."""
    session = payload.get("session_id") if isinstance(payload, dict) else None
    if not isinstance(session, str):
        return True
    done = True
    try:
        # the session's line cache of the name service (#192), on its own step: a failure below keeps it not
        from . import remote_layer
        done = remote_layer.drop_cache(session) is not False
    except Exception:  # noqa: BLE001 - the next session end or new cache removes files older than a day
        done = False
    try:
        # a crashed session sends no SessionEnd: then the values go at their expiry, at the latest at the next start
        from . import released_values
        from .vault import Vault, load_config
        released_values.end_session(Vault(load_config()).backend, session)
    except Exception:  # noqa: BLE001 - the expiry and the next session start are the backstop
        return False
    return done
