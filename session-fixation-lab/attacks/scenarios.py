"""
Attack scenarios, each run in-process against a fresh app with Flask's test
client. Two independent clients play the VICTIM's browser and the
ATTACKER's browser; they share nothing except what the attack transfers.

Every scenario returns a Result(succeeded: bool, trace: list[str]).
"succeeded" always means "the ATTACKER achieved the goal".
"""

import random
import time
from dataclasses import dataclass, field

from app import create_app, totp
from app.users import DEMO_PASSWORDS

BASE = "https://localhost"   # https so Secure cookies are sent by the test client
VICTIM = "alice"
VICTIM_UA="VictimBrowser/1.0" 
ATTACKER_UA="EvilBrowser/1.0"

@dataclass
class Result:
    succeeded: bool
    trace: list = field(default_factory=list)
    note: str = ""


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _client(app, ua=VICTIM_UA):
    c = app.test_client() 
    c.environ_base["HTTP_USER_AGENT"] = ua
    return c

def _attacker(app, ua=ATTACKER_UA): 
    c = app.test_client() 
    c.environ_base["HTTP_USER_AGENT"] = ua
    return c

def _sid(app, client):
    c = client.get_cookie(app.config["SID_COOKIE"], domain="localhost")
    return c.value if c else None


def _plant(app, client, sid):
    client.set_cookie(app.config["SID_COOKIE"], sid, domain="localhost")


def _short(sid):
    return (sid[:12] + "...") if sid and len(sid) > 15 else str(sid)


def _login_password(client, user=VICTIM, password=None):
    return client.post(f"{BASE}/login", data={"username": user,
                       "password": password or DEMO_PASSWORDS[user]})


def _login_full(app, client, user=VICTIM):
    _login_password(client, user)
    code = totp.now_code(app.users[user]["totp_secret"])
    client.post(f"{BASE}/mfa", data={"code": code})
    return code


def _is_logged_in_as(client, user=VICTIM):
    r = client.get(f"{BASE}/dashboard")
    return r.status_code == 200 and f"Welcome, {user}".encode() in r.data


# ---------------------------------------------------------------------------
# M1 - session fixation family
# ---------------------------------------------------------------------------
def fixation_via_url(app) -> Result:
    """Classic Kolsek attack: attacker gets an ID, mails victim a link carrying it."""
    t = []
    attacker, victim = _client(app, ua=ATTACKER_UA), _client(app, ua=VICTIM_UA)
    attacker.get(f"{BASE}/login")
    s = _sid(app, attacker)
    t.append(f"1. Attacker visits site, receives session ID {_short(s)}")
    t.append(f"2. Attacker sends victim link: /login?sid={_short(s)}")
    victim.get(f"{BASE}/login?sid={s}")
    t.append(f"3. Victim clicks link; victim's cookie is now {_short(_sid(app, victim))}"
             + ("  (== attacker's)" if _sid(app, victim) == s else "  (server ignored ?sid)"))
    _login_full(app, victim)
    t.append(f"4. Victim logs in with password AND completes MFA; victim's ID now {_short(_sid(app, victim))}")
    ok = _is_logged_in_as(attacker)
    t.append(f"5. Attacker opens /dashboard with {_short(s)} -> "
             + ("LOGGED IN AS alice (MFA was useless)" if ok else "redirected to login"))
    return Result(ok, t)


def fixation_via_cookie(app) -> Result:
    """
    Attacker can *write* a cookie in the victim's browser (sibling subdomain
    such as evil.example.com -> .example.com, an XSS on another page, or an
    HTTP MITM before HSTS). URL acceptance is irrelevant here; only rotation
    on login (with invalidation) stops it.
    """
    t = []
    attacker, victim = _client(app, ua=ATTACKER_UA), _client(app, ua=VICTIM_UA)
    attacker.get(f"{BASE}/login")
    s = _sid(app, attacker)
    t.append(f"1. Attacker obtains legitimate session ID {_short(s)}")
    _plant(app, victim, s)
    t.append("2. Attacker plants it as a cookie in victim's browser")
    _login_full(app, victim)
    vs = _sid(app, victim)
    t.append(f"3. Victim logs in + MFA; victim's ID is now {_short(vs)}"
             + ("  (unchanged!)" if vs == s else "  (rotated)"))
    t.append(f"4. Server still knows attacker's ID? {app.store.exists(s)}")
    ok = _is_logged_in_as(attacker)
    t.append("5. Attacker replays " + _short(s) + " -> " + ("LOGGED IN AS alice" if ok else "anonymous"))
    return Result(ok, t)


def fixation_invented_id(app) -> Result:
    """Attacker doesn't even visit the site: plants an ID they made up."""
    t = []
    attacker, victim = _client(app, ua=ATTACKER_UA), _client(app, ua=VICTIM_UA)
    s = "attacker-chosen-id-0001"
    _plant(app, victim, s)
    t.append(f"1. Attacker plants self-invented ID '{s}' in victim's browser")
    victim.get(f"{BASE}/login")
    t.append(f"2. Victim loads /login; server " + ("ADOPTED the invented ID" if _sid(app, victim) == s
                                                   else "rejected it and issued a fresh ID (strict mode)"))
    _login_full(app, victim)
    _plant(app, attacker, s)
    ok = _is_logged_in_as(attacker)
    t.append("3. Victim logs in + MFA; attacker replays invented ID -> "
             + ("LOGGED IN AS alice" if ok else "anonymous"))
    return Result(ok, t)


def session_prediction(app, seed_window=900, depth=64) -> Result:
    """
    No fixation at all: attacker observes ONE of their own IDs, recovers the
    generator state, and computes the victim's ID.
    """
    t = []
    attacker, victim = _client(app, ua=ATTACKER_UA), _client(app, ua=VICTIM_UA)
    attacker.get(f"{BASE}/login")
    mine = _sid(app, attacker)
    t.append(f"1. Attacker observes own ID {_short(mine)} (len={len(mine)})")
    _login_full(app, victim)
    t.append("2. Victim logs in normally (password + MFA, rotation on)")

    if len(mine) != 32 or any(c not in "0123456789abcdef" for c in mine):
        t.append("3. ID is 256-bit CSPRNG output: no seed to recover; guessing would take "
                 "~2^255 tries on average -> infeasible")
        return Result(False, t)

    now = int(time.time())
    for seed in range(now - seed_window, now + 2):
        rng = random.Random(seed)
        seq = ["%032x" % rng.getrandbits(128) for _ in range(depth)]
        if mine in seq:
            t.append(f"3. Brute-forced Mersenne-Twister seed = {seed} "
                     f"({now - seed}s before now); our ID is output #{seq.index(mine)}")
            tried = 0
            for cand in seq:
                if cand == mine:
                    continue
                tried += 1
                probe = _attacker(app)
                _plant(app, probe, cand)
                if _is_logged_in_as(probe):
                    t.append(f"4. Tried {tried} predicted IDs; {_short(cand)} is LOGGED IN AS alice")
                    return Result(True, t)
            t.append(f"4. Seed found but none of {tried} predicted IDs was authenticated")
            return Result(False, t)
    t.append("3. Could not recover seed in window")
    return Result(False, t)


def logout_replay(app) -> Result:
    """Attacker has a copy of the victim's ID (shared PC, proxy log, XSS). Victim logs out."""
    t = []
    attacker, victim = _client(app, ua=ATTACKER_UA), _client(app, ua=VICTIM_UA)
    _login_full(app, victim)
    stolen = _sid(app, victim)
    t.append(f"1. Victim logged in; attacker has a copy of ID {_short(stolen)}")
    victim.post(f"{BASE}/logout")
    t.append("2. Victim clicks 'Sign out' (browser cookie removed)")
    t.append(f"3. Server still has the record? {app.store.exists(stolen)}")
    _plant(app, attacker, stolen)
    ok = _is_logged_in_as(attacker)
    t.append("4. Attacker replays stolen ID -> " + ("STILL LOGGED IN AS alice" if ok else "anonymous"))
    return Result(ok, t)


# ---------------------------------------------------------------------------
# M2 - MFA bypass family   (threat actor: holds alice's password from a
# breach dump / credential stuffing, but NOT her phone)
# ---------------------------------------------------------------------------
def mfa_step_skip(app) -> Result:
    t = []
    attacker = _client(app)
    _login_password(attacker)
    t.append("1. Attacker submits alice's leaked password -> redirected to /mfa")
    t.append("2. Attacker ignores /mfa and requests /dashboard directly (forced browsing)")
    ok = _is_logged_in_as(attacker)
    t.append("3. Result: " + ("DASHBOARD SHOWN - second factor never checked" if ok
                              else "redirected; protected pages require auth_level == 'mfa'"))
    return Result(ok, t)


def otp_bruteforce(app, attempts=60) -> Result:
    t = []
    attacker = _client(app, ua=ATTACKER_UA)
    _login_password(attacker)
    secret = app.users[VICTIM]["totp_secret"]
    valid = {totp.hotp(secret, totp.timestep() + d) for d in (-1, 0, 1)}
    guesses = [f"{i:06d}" for i in range(1000) if f"{i:06d}" not in valid][:attempts]
    t.append(f"1. Attacker has password; submits {attempts} wrong 6-digit codes")
    start = time.perf_counter()
    still_open = 0
    for g in guesses:
        r = attacker.post(f"{BASE}/mfa", data={"code": g})
        if r.status_code == 401:     # "Incorrect code" page, still allowed to guess
            still_open += 1
        else:
            break
    rate = still_open / max(time.perf_counter() - start, 1e-9)
    if still_open == attempts:
        # 3 codes are valid at any moment (window +/-1) out of 10^6
        exp_s = (10**6 / 3) / 2 / rate
        t.append(f"2. All {attempts} guesses accepted for evaluation, no lockout "
                 f"(~{rate:,.0f} guesses/s in-process)")
        t.append(f"3. Expected time to hit a valid code at this rate: ~{exp_s/60:.1f} min "
                 "-> MFA reduces to a speed bump")
        return Result(True, t, note="unbounded guessing")
    t.append(f"2. Locked out after {still_open + 1} attempts; half-authenticated session destroyed")
    t.append(f"3. Attacker must redo password step; success chance per round ~{5*3/1e6:.4%}")
    return Result(False, t)


def otp_replay(app) -> Result:
    """Attacker observed a code the victim already used (shoulder-surf, screen share, malware)."""
    t = []
    attacker, victim = _client(app, ua=ATTACKER_UA), _client(app, ua=VICTIM_UA)
    code = _login_full(app, victim)
    t.append(f"1. Victim signs in with code {code}; attacker observes it")
    _login_password(attacker)
    r = attacker.post(f"{BASE}/mfa", data={"code": code})
    # Judge by whether the *MFA step* accepted the code (302 -> /dashboard),
    # not by dashboard access, so this row isn't confounded by step-skip.
    ok = r.status_code == 302 and r.headers["Location"].endswith("/dashboard")
    t.append("2. Attacker (has password) submits the same code within its 30-90s window -> "
             + ("ACCEPTED, logged in as alice" if ok else "rejected (time-step already used)"))
    return Result(ok, t)


# ---------------------------------------------------------------------------
# M3 - cookie attributes (a property check, not an exploit)
# ---------------------------------------------------------------------------
def cookie_flags(app) -> Result:
    c = _client(app)
    r = c.get(f"{BASE}/login")
    hdr = r.headers.get("Set-Cookie", "")
    missing = [f for f in ("HttpOnly", "Secure", "SameSite") if f.lower() not in hdr.lower()]
    t = [f"Set-Cookie: {hdr.split(';')[0][:28]}...; " + "; ".join(p.strip() for p in hdr.split(';')[1:])]
    if missing:
        t.append(f"Missing: {', '.join(missing)} -> "
                 + ("document.cookie exposes the ID to any XSS; " if "HttpOnly" in missing else "")
                 + ("ID can travel over plain HTTP; " if "Secure" in missing else "")
                 + ("sent on cross-site requests" if "SameSite" in missing else ""))
    else:
        t.append("All three attributes present")
    return Result(bool(missing), t, note=",".join(missing))


SCENARIOS = {
    # key: (mechanism, title, fn)
    "fixation_url":        ("M1", "Fixation via crafted link (?sid=)", fixation_via_url),
    "fixation_cookie":     ("M1", "Fixation via planted cookie", fixation_via_cookie),
    "fixation_invented":   ("M1", "Fixation with attacker-invented ID", fixation_invented_id),
    "session_prediction":  ("M1", "Session-ID prediction (weak PRNG)", session_prediction),
    "logout_replay":       ("M1", "Stolen ID reused after logout", logout_replay),
    "mfa_step_skip":       ("M2", "MFA step skip (forced browsing)", mfa_step_skip),
    "otp_bruteforce":      ("M2", "OTP brute force (no attempt limit)", otp_bruteforce),
    "otp_replay":          ("M2", "OTP replay (observed code)", otp_replay),
    "cookie_flags":        ("M3", "Cookie readable by JS / sent over HTTP", cookie_flags),
}


def run(scenario_key, profile="secure", overrides=None) -> Result:
    app = create_app(profile, overrides)
    return SCENARIOS[scenario_key][2](app)
