"""
Regression tests: the secure profile blocks every attack, and every attack
is shown to work against at least one weaker profile (so the test suite
proves each mechanism is *necessary*, not just present).

    pytest -q
"""
import pytest

from app import create_app, totp
from attacks.scenarios import BASE, SCENARIOS, run

# attack -> a profile where it must succeed
EXPECTED_BREAK = {
    "fixation_url": "vulnerable",
    "fixation_cookie": "rotate_no_invalidate",
    "fixation_invented": "vulnerable",
    "session_prediction": "predictable_ids",
    "logout_replay": "vulnerable",
    "mfa_step_skip": "mfa_step_skip",
    "otp_bruteforce": "session_only",
    "otp_replay": "session_only",
    "cookie_flags": "vulnerable",
}


@pytest.mark.parametrize("attack", list(SCENARIOS))
def test_secure_blocks(attack):
    r = run(attack, "secure")
    assert not r.succeeded, "\n".join(r.trace)


@pytest.mark.parametrize("attack,profile", EXPECTED_BREAK.items())
def test_weak_profile_is_broken(attack, profile):
    r = run(attack, profile)
    assert r.succeeded, "\n".join(r.trace)


def test_id_rotates_on_each_privilege_change():
    app = create_app("secure")
    c = app.test_client()
    name = app.config["SID_COOKIE"]
    c.get(f"{BASE}/login")
    s0 = c.get_cookie(name, domain="localhost").value
    c.post(f"{BASE}/login", data={"username": "alice", "password": "correct-horse-battery"})
    s1 = c.get_cookie(name, domain="localhost").value
    c.post(f"{BASE}/mfa", data={"code": totp.now_code(app.users["alice"]["totp_secret"])})
    s2 = c.get_cookie(name, domain="localhost").value
    assert len({s0, s1, s2}) == 3
    assert not app.store.exists(s0) and not app.store.exists(s1)


def test_csprng_id_entropy():
    app = create_app("secure")
    ids = {app.store.new() for _ in range(2000)}
    assert len(ids) == 2000                       # no collisions
    assert all(len(i) == 43 for i in ids)         # 32 bytes base64url, unpadded


def test_totp_rfc6238_vector():
    # RFC 6238 Appendix B, SHA-1, T=59 -> 94287082 (8 digits)
    import base64
    secret = base64.b32encode(b"12345678901234567890").decode()
    assert totp.hotp(secret, 59 // 30, digits=8) == "94287082"
