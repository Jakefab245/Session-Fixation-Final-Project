"""
Session-Fixation Lab - Flask application factory.

    create_app("secure")      -> all mechanisms on
    create_app("vulnerable")  -> all mechanisms off
    create_app(overrides={...}) -> any custom combination (used by --ablation)

The session layer is written by hand (before_request / after_request) rather
than hidden inside a Flask SessionInterface so that every security decision
- where the ID comes from, when it is rotated, when it is destroyed, which
cookie attributes are set - is a visible, single line of code.
"""

import copy

from flask import Flask, g, request

from .config import get_profile
from .session_store import SessionStore, make_generator
from . import users as users_module
import hashlib 

def client_fingerprint(request): 
    return hashlib.sha256(request.headers.get("User-Agent","").encode()).hexdigest() 


def create_app(profile: str = "secure", overrides: dict | None = None) -> Flask:
    cfg = get_profile(profile)
    if overrides:
        cfg.update(overrides)

    app = Flask(__name__)
    app.config["PROFILE_NAME"] = profile if not overrides else f"{profile}+custom"
    app.config["SEC"] = cfg
    # Cookie name includes the profile so a vulnerable instance on :5000 and a
    # secure instance on :5001 don't overwrite each other's cookie on localhost
    # (cookies are scoped by host, not port).
    app.config["SID_COOKIE"] = f"sid_{profile}"

    app.store = SessionStore(
        make_generator(cfg["ID_GENERATOR"]),
        idle_timeout=cfg["IDLE_TIMEOUT_S"],
        absolute_timeout=cfg["ABSOLUTE_TIMEOUT_S"],
    )
    # Fresh copy of the user DB per app instance so tests don't interfere.
    app.users = copy.deepcopy(users_module.USERS)

    # ------------------------------------------------------------------
    # Session layer (M1 + M3)
    # ------------------------------------------------------------------
    @app.before_request
    def load_session():
        sec = app.config["SEC"]
        sid = request.cookies.get(app.config["SID_COOKIE"])

        # MISUSE: accepting the ID from the URL lets an attacker fixate a
        # victim with nothing more than a link:  /login?sid=ATTACKER_KNOWN
        if sec["ACCEPT_URL_SID"] and request.args.get("sid"):
            sid = request.args["sid"]

        data = app.store.get(sid)
        if data is None:
            if sid and not sec["STRICT_SID"]:
                # MISUSE ("permissive mode"): trust an ID the server never issued.
                sid = app.store.adopt(sid)
                data = app.store.get(sid)
            else:
                # SECURE ("strict mode"): unknown/expired ID -> brand-new
                # server-generated ID. The client cannot choose its ID.
                sid = app.store.new()
                data = app.store.get(sid)

        if sec["BIND_SESSION"] and "bind" in data and data["bind"] != client_fingerprint(request):
            app.store.destroy(sid) #Kills session (Treating it like a hijacked session)
            sid = app.store.new()
            data = app.store.get(sid)

        g.sid = sid
        g.sess = data
        g.sid_dirty = True  # always (re)send cookie; keeps the demo simple

    @app.after_request
    def save_session(response):
        sec = app.config["SEC"]
        if getattr(g, "sid_cleared", False):
            response.delete_cookie(app.config["SID_COOKIE"], path="/")
        elif getattr(g, "sid_dirty", False):
            response.set_cookie(
                app.config["SID_COOKIE"], g.sid,
                httponly=sec["COOKIE_HTTPONLY"],    # JS (and thus XSS) can't read it
                secure=sec["COOKIE_SECURE"],        # never sent over plain HTTP
                samesite=sec["COOKIE_SAMESITE"],    # not sent on cross-site subrequests/POSTs
                path="/",
                # No Domain attribute => host-only cookie; a sibling subdomain
                # can't read it. (A sibling *can* still set one - see README.)
            )
        # Never cache authenticated pages (OWASP Session Mgmt CS, "Cache control").
        response.headers["Cache-Control"] = "no-store"
        return response

    from .routes import bp
    app.register_blueprint(bp)
    return app
