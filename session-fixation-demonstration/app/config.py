"""
Security profiles ("states") for the multi-state comparison.

Every security control in the app is behind exactly one flag, so each
profile is just a different combination of flags. The attack harness
(attacks/run_matrix.py) runs every attack against every profile and prints
a comparison matrix; --ablation turns off one flag at a time from SECURE.

Mechanism map (see README "Mechanisms"):
  M1 (primary)    Session-ID lifecycle: CSPRNG IDs, strict mode, rotation
                  with invalidation, server-side logout, timeouts
  M2 (supporting) MFA authentication state machine: step gating, attempt
                  limit, OTP replay protection, rotation on privilege change
  M3 (supporting) Cookie hardening: HttpOnly, Secure, SameSite
"""

# ---------------------------------------------------------------------------
# Flags
# ---------------------------------------------------------------------------
# M1 - Session-ID lifecycle
#   ID_GENERATOR            "csprng"  -> secrets.token_urlsafe(32)  (256-bit, os.urandom)
#                           "mt_time" -> random.Random(seed=int(time.time())) (MISUSE)
#   STRICT_SID              reject IDs the server never issued (no "adoption")
#   ACCEPT_URL_SID          read the session ID from ?sid=  (MISUSE, enables link-based fixation)
#   ROTATE_ON_LOGIN         issue a new ID when the password step succeeds
#   INVALIDATE_OLD_ON_ROTATE delete the old ID when rotating (False == PHP's
#                           session_regenerate_id(false) misuse)
#   SERVER_SIDE_LOGOUT      delete the server record on logout (not just the cookie)
#   IDLE_TIMEOUT_S / ABSOLUTE_TIMEOUT_S   None disables
# M2 - MFA state machine
#   MFA_GATE                protected pages require auth_level == "mfa"
#                           (False == only checks that a user is set -> step skip)
#   MFA_MAX_ATTEMPTS        None disables (unlimited OTP guessing)
#   MFA_REPLAY_PROTECTION   refuse an OTP time-step that was already used (RFC 6238 s5.2)
#   ROTATE_ON_MFA           issue a new ID when the MFA step succeeds
# M3 - Cookie hardening
#   COOKIE_HTTPONLY / COOKIE_SECURE / COOKIE_SAMESITE

SECURE = dict(
    ID_GENERATOR="csprng",
    STRICT_SID=True,
    ACCEPT_URL_SID=False,
    ROTATE_ON_LOGIN=True,
    INVALIDATE_OLD_ON_ROTATE=True,
    SERVER_SIDE_LOGOUT=True,
    IDLE_TIMEOUT_S=15 * 60,
    ABSOLUTE_TIMEOUT_S=8 * 60 * 60,
    MFA_GATE=True,
    MFA_MAX_ATTEMPTS=5,
    MFA_REPLAY_PROTECTION=True,
    ROTATE_ON_MFA=True,
    COOKIE_HTTPONLY=True,
    COOKIE_SECURE=True,
    COOKIE_SAMESITE="Lax", 
    BIND_SESSION=True
)

VULNERABLE = dict(
    ID_GENERATOR="csprng",          # IDs are random; the bug is the *lifecycle*
    STRICT_SID=False,
    ACCEPT_URL_SID=True,
    ROTATE_ON_LOGIN=False,
    INVALIDATE_OLD_ON_ROTATE=False,
    SERVER_SIDE_LOGOUT=False,
    IDLE_TIMEOUT_S=None,
    ABSOLUTE_TIMEOUT_S=None,
    MFA_GATE=False,
    MFA_MAX_ATTEMPTS=None,
    MFA_REPLAY_PROTECTION=False,
    ROTATE_ON_MFA=False,
    COOKIE_HTTPONLY=False,
    COOKIE_SECURE=False,
    COOKIE_SAMESITE=None,
    BIND_SESSION=False,
)

PROFILES = {
    # Baseline: every control off.
    "vulnerable": VULNERABLE,
    # Plausible-but-wrong #1: developer rotates, but leaves the old ID alive.
    "rotate_no_invalidate": {**SECURE, "INVALIDATE_OLD_ON_ROTATE": False, "BIND_SESSION": False},
    # Plausible-but-wrong #2: perfect lifecycle, predictable ID generator.
    "predictable_ids": {**SECURE, "ID_GENERATOR": "mt_time", "BIND_SESSION": False},
    # Plausible-but-wrong #3: MFA page exists, but dashboard only checks "user is set".
    "mfa_step_skip": {**SECURE, "MFA_GATE": False},
    # Session layer hardened, MFA layer naive (isolates M2).
    "session_only": {**SECURE, "MFA_GATE": False, "MFA_MAX_ATTEMPTS": None,
                     "MFA_REPLAY_PROTECTION": False, "ROTATE_ON_MFA": False},
    # Everything on.
    "secure": SECURE,
}

# Flags that are switched off one at a time for --ablation.
ABLATION_OFF_VALUES = {
    "ID_GENERATOR": "mt_time",
    "STRICT_SID": False,
    "ACCEPT_URL_SID": True,
    "ROTATE_ON_LOGIN": False,
    "INVALIDATE_OLD_ON_ROTATE": False,
    "SERVER_SIDE_LOGOUT": False,
    "IDLE_TIMEOUT_S": None,
    "MFA_GATE": False,
    "MFA_MAX_ATTEMPTS": None,
    "MFA_REPLAY_PROTECTION": False,
    "ROTATE_ON_MFA": False,
    "COOKIE_HTTPONLY": False, 
    "BIND_SESSION": False
}


def get_profile(name: str) -> dict:
    if name not in PROFILES:
        raise SystemExit(f"Unknown profile {name!r}. Choose from: {', '.join(PROFILES)}")
    return dict(PROFILES[name])
