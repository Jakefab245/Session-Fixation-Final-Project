"""
Routes: login (password) -> MFA (TOTP) -> dashboard / transfer / logout.

Authentication state machine (Mechanism M2), stored server-side in g.sess:

    anonymous --(password ok)--> "password" --(TOTP ok)--> "mfa"
        ^                             |                       |
        +----------(logout / too many OTP failures / timeout)-+

Each arrow that raises privilege is a point where the session ID must be
rotated (OWASP: "renew the session ID after any privilege level change").
"""

import functools
import hashlib

from flask import (Blueprint, abort, current_app, g, redirect,
                   render_template, request, url_for)

from . import totp
from .users import check_password 
from . import client_fingerprint

bp = Blueprint("main", __name__)


def sec(key):
    return current_app.config["SEC"][key]


def rotate_session_id():
    """M1 core: give the (soon to be) privileged session a fresh ID."""
    g.sid = current_app.store.rotate(g.sid, invalidate_old=sec("INVALIDATE_OLD_ON_ROTATE"))
    g.sess = current_app.store.get(g.sid)


def destroy_session():
    if sec("SERVER_SIDE_LOGOUT"):
        current_app.store.destroy(g.sid)    # the ID is now worthless everywhere
    else:
        # MISUSE: only the browser forgets the cookie. A copy of the ID held by
        # anyone else (attacker, proxy log, shared PC) keeps working.
        pass
    g.sid_cleared = True


# Messages live in the server-side session (Flask's built-in flash() would
# need Flask's *client-side* signed-cookie session, a second session system).
NOTICES = {"locked": "Too many incorrect codes. Please sign in again.",
           "logout": "Signed out."}


def flash(msg):
    g.sess.setdefault("_notices", []).append(msg)


def sid_fingerprint(sid):
    # Shown in the UI so you can watch rotation happen without printing the
    # raw ID into HTML (which would defeat HttpOnly).
    return hashlib.sha256(sid.encode()).hexdigest()[:10]


@bp.app_context_processor
def inject_globals():
    return dict(profile=current_app.config["PROFILE_NAME"], flags=current_app.config["SEC"],
                sid_fp=sid_fingerprint(g.sid) if "sid" in g else None,
                auth_level=g.sess.get("auth_level") if "sess" in g else None,
                username=g.sess.get("user") if "sess" in g else None,
                notices=(g.sess.pop("_notices", []) if "sess" in g else [])
                + ([NOTICES[request.args["m"]]] if request.args.get("m") in NOTICES else []))


def login_required(view):
    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        if sec("MFA_GATE"):
            ok = g.sess.get("auth_level") == "mfa"
        else:
            # MISUSE: "is somebody logged in?" instead of "did they finish
            # every factor?" -> an attacker with only the password can skip
            # /mfa by browsing straight to /dashboard.
            ok = "user" in g.sess
        if not ok:
            return redirect(url_for("main.login"))
        return view(*args, **kwargs)
    return wrapper


# ---------------------------------------------------------------------------
@bp.get("/")
def index():
    if g.sess.get("auth_level") == "mfa":
        return redirect(url_for("main.dashboard"))
    return redirect(url_for("main.login"))


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    username = request.form.get("username", "")
    if not check_password(username, request.form.get("password", "")):
        flash("Invalid username or password.")
        return render_template("login.html"), 401

    # Authenticate first, then rotate (common real-world ordering). With
    # INVALIDATE_OLD_ON_ROTATE=False this ordering leaks the authenticated
    # state to the old ID - see profile rotate_no_invalidate.
    g.sess.clear()
    g.sess["user"] = username
    g.sess["auth_level"] = "password"
    g.sess["mfa_failures"] = 0 
    if sec("BIND_SESSION"): 
        g.sess["bind"] = client_fingerprint(request) #Bind session to client 
    if sec("ROTATE_ON_LOGIN"):
        rotate_session_id()
    return redirect(url_for("main.mfa"))


@bp.route("/mfa", methods=["GET", "POST"])
def mfa():
    if g.sess.get("auth_level") != "password":
        return redirect(url_for("main.login"))
    if request.method == "GET":
        return render_template("mfa.html")

    user = current_app.users[g.sess["user"]]
    step = totp.verify(user["totp_secret"], request.form.get("code", "").strip())

    if step is not None and sec("MFA_REPLAY_PROTECTION") and step <= user["last_totp_step"]:
        step = None  # RFC 6238 s5.2: an OTP must be accepted at most once

    if step is None:
        g.sess["mfa_failures"] = g.sess.get("mfa_failures", 0) + 1
        limit = sec("MFA_MAX_ATTEMPTS")
        if limit is not None and g.sess["mfa_failures"] >= limit:
            # Burn the half-authenticated session: attacker must redo the
            # password step (which can itself be rate-limited / alerted on).
            destroy_session()
            return redirect(url_for("main.login", m="locked"))
        flash("Incorrect code.")
        return render_template("mfa.html"), 401

    user["last_totp_step"] = step
    g.sess["auth_level"] = "mfa"
    if sec("ROTATE_ON_MFA"):
        rotate_session_id()
    return redirect(url_for("main.dashboard"))


@bp.get("/dashboard")
@login_required
def dashboard():
    user = current_app.users[g.sess["user"]]
    return render_template("dashboard.html", user=user)


@bp.post("/transfer")
@login_required
def transfer():
    """The asset an attacker actually wants: moving money out of the account."""
    user = current_app.users[g.sess["user"]]
    try:
        amount = int(request.form.get("amount", "0"))
    except ValueError:
        abort(400)
    to = request.form.get("to", "")
    if amount <= 0 or amount > user["balance"]:
        flash("Invalid amount.")
    else:
        user["balance"] -= amount
        flash(f"Sent ${amount:,} to {to or 'unknown'}.")
    return redirect(url_for("main.dashboard"))


@bp.post("/logout")
def logout():
    destroy_session()
    return redirect(url_for("main.login", m="logout"))


@bp.get("/healthz")
def healthz():
    return {"profile": current_app.config["PROFILE_NAME"], "sessions": len(current_app.store)}
