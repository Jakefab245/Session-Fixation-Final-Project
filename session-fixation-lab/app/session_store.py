"""
Server-side session store and session-ID generators  (Mechanism M1).

Why server-side? Flask's default session is a *signed client-side cookie*:
there is no server record to fixate, rotate or revoke, so the classic
fixation attack (Kolsek 2002) does not map onto it cleanly. Real deployments
that keep state on the server (Flask-Session, PHP, Java EE, Express
express-session) identify a session by an opaque ID in a cookie - that is the
model we implement here so the mechanism is visible line by line.
"""

import random
import secrets
import threading
import time


# ---------------------------------------------------------------------------
# Session-ID generators
# ---------------------------------------------------------------------------
def csprng_id() -> str:
    return secrets.token_urlsafe(32)


class TimeSeededGenerator:
    def __init__(self, seed=None):
        self.seed = int(time.time()) if seed is None else seed
        self._rng = random.Random(self.seed)
        self._lock = threading.Lock()

    def __call__(self) -> str:
        with self._lock:
            return "%032x" % self._rng.getrandbits(128)


def make_generator(name: str):
    if name == "csprng":
        return csprng_id
    if name == "mt_time":
        return TimeSeededGenerator()
    raise ValueError(f"unknown ID_GENERATOR {name!r}")


# ---------------------------------------------------------------------------
# Store
# ---------------------------------------------------------------------------
class SessionStore:
    """In-memory sid -> record map. A record is {"data": {...}, "created": t, "last_seen": t}."""

    def __init__(self, generator, idle_timeout=None, absolute_timeout=None, clock=time.time):
        self._gen = generator
        self._idle = idle_timeout
        self._abs = absolute_timeout
        self._clock = clock
        self._data = {}
        self._lock = threading.Lock()

    # -- creation ---------------------------------------------------------
    def new(self) -> str:
        """Create an empty session with a server-generated ID."""
        with self._lock:
            sid = self._gen()
            while sid in self._data:  # paranoia; never happens with csprng
                sid = self._gen()
            now = self._clock()
            self._data[sid] = {"data": {}, "created": now, "last_seen": now}
            return sid

    def adopt(self, sid: str) -> str:
        with self._lock:
            now = self._clock()
            self._data.setdefault(sid, {"data": {}, "created": now, "last_seen": now})
            return sid

    # -- lookup -----------------------------------------------------------
    def get(self, sid):
        """Return the data dict for sid, or None if unknown/expired."""
        if not sid:
            return None
        with self._lock:
            rec = self._data.get(sid)
            if rec is None:
                return None
            now = self._clock()
            if (self._idle is not None and now - rec["last_seen"] > self._idle) or \
               (self._abs is not None and now - rec["created"] > self._abs):
                del self._data[sid]
                return None
            rec["last_seen"] = now
            return rec["data"]

    def exists(self, sid) -> bool:
        with self._lock:
            return sid in self._data

    # -- lifecycle --------------------------------------------------------
    def rotate(self, old_sid: str, invalidate_old: bool) -> str:
        with self._lock:
            old = self._data.get(old_sid)
            new_sid = self._gen()
            while new_sid in self._data:
                new_sid = self._gen()
            now = self._clock()
            data = old["data"] if old else {}
            self._data[new_sid] = {"data": data, "created": now, "last_seen": now}
            if invalidate_old and old is not None:
                del self._data[old_sid]
            return new_sid

    def destroy(self, sid: str) -> None:
        with self._lock:
            self._data.pop(sid, None)

    def __len__(self):
        return len(self._data)
