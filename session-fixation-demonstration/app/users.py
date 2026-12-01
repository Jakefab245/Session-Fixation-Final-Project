"""
Demo user database. Passwords are stored as salted scrypt hashes
(werkzeug.security), never in plaintext. TOTP secrets are fixed so the
demo is reproducible; print the current code with  python tools/totp_now.py (respective user)
"""

from werkzeug.security import check_password_hash, generate_password_hash

_USERS = {
    "alice": {"password": "#Q~l'87?90'oc8%6#Jq&k", "totp_secret": "JBSWY3DPEHPK3PXP",
              "balance": 12_500, "ssn_last4": "4821"},
    "bob":   {"password": "p=*k#b,Q;T/0QA<7[xi-1",    "totp_secret": "KRSXG5CTMVRXEZLU",
              "balance": 310,    "ssn_last4": "1177"},
}

USERS = {
    name: {"pw_hash": generate_password_hash(u["password"]),
           "totp_secret": u["totp_secret"],
           "balance": u["balance"],
           "ssn_last4": u["ssn_last4"],
           "last_totp_step": -1}
    for name, u in _USERS.items()
}

# Exposed only so the attack harness can play the "victim" and the
# "attacker who bought alice's password from a breach dump".
DEMO_PASSWORDS = {name: u["password"] for name, u in _USERS.items()}

_DUMMY_HASH = generate_password_hash("kggFs$T^k5h8@l`1C£pWQ") #unknown user hash, avoiding timing attacks

def check_password(username: str, password: str) -> bool:
    user = USERS.get(username)
    # Hash even for unknown users so response time doesn't reveal valid usernames.
    ok = check_password_hash(user["pw_hash"] if user else _DUMMY_HASH, password or "")
    return bool(user) and ok
