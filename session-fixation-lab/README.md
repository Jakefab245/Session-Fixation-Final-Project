# Session-Fixation-Resistant Authentication (Flask)

A small banking-style web app ("TrustBank") with **password + TOTP login**, built so that
every session-security control can be switched on or off. The same code runs in a
**vulnerable** state, a **secure** state, and several "plausible but wrong" states in between, and
an attack harness runs **9 attacks against every state** to show which control stops which attack.

> Course project, Team 1. Security mechanisms: **M1** session-ID lifecycle management (primary),
> **M2** MFA authentication state machine, **M3** cookie hardening.

---

## Quick start (≈2 minutes)

```bash
python -m venv .venv && source .venv/bin/activate           # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python -m attacks.run_matrix                                 # attack × profile comparison table
python -m attacks.run_matrix --ablation                      # secure minus one control at a time
python -m attacks.run_matrix --trace fixation_url            # step-by-step attack trace, every profile
pytest -q                             # 21 tests: secure blocks everything; each weak profile breaks
```

Run the web app in a browser:

```bash
python run.py --profile vulnerable --port 5000
python run.py --profile secure     --port 5001     # second terminal
```

Open **http://localhost:5000** (use `localhost`, not `127.0.0.1`).
Demo login: `alice` / `correct-horse-battery`. For the 6-digit code run `python tools/totp_now.py alice`
The red/green banner shows the active profile, the current **session fingerprint**
(SHA-256 of the ID, first 10 hex chars), and the auth level. With rotation on you can watch
the fingerprint change after the password step and again after MFA.

---


## Profiles (the states being compared)

Defined in [`app/config.py`](app/config.py). Each is one combination of flags.

| Profile | What it models |
|---|---|
| `vulnerable` | Every control off (still uses a CSPRNG, so the bugs are purely lifecycle bugs). |
| `rotate_no_invalidate` | Developer rotates the ID on login but **keeps the old ID alive**. Plausible-but-wrong. |
| `predictable_ids` | Perfect lifecycle, but IDs come from `random.Random(seed=int(time.time()))`. Plausible-but-wrong. |
| `mfa_step_skip` | MFA page exists, but protected pages only check *"is a user set?"*. Plausible-but-wrong. |
| `session_only` | Session layer fully hardened, MFA layer naive. Isolates M2. |
| `secure` | Everything on. |


For purposes of the demonstration we are going to run with three profiles specifically ("Secure", "Vulnerable", and "Rotate_no_Invalidate")
---

## Live demo (for the presentation)


```bash
# Terminal 1
python run.py --profile vulnerable --port 5000
# Terminal 2: you play the attacker
python -m attacks.live_fixation --port 5000 --profile vulnerable
```
After running these two commands on separate terminals (First Command starts the application via LocalHost, Second is from the attacker side)
1. The script prints a link like `http://localhost:5000/login?sid=…`.
2. Open it in a **private window** (the victim) and log in as alice + TOTP.
3. Press Enter in Terminal 2: the attacker is now on alice's dashboard.

## Repository layout

```
app/
  __init__.py        app factory + session layer (before/after_request)
  config.py          flags and profiles
  session_store.py   server-side store, CSPRNG + weak generators, rotate/destroy
  routes.py          login → mfa → dashboard/transfer/logout
  totp.py            RFC 6238 TOTP on hmac/sha1
  users.py           demo users (scrypt password hashes)
  templates/
attacks/
  scenarios.py       9 attacks (victim + attacker test clients)
  run_matrix.py      comparison matrix, ablation, traces
  live_fixation.py   attacker script against a running server
tests/test_security.py
tools/totp_now.py
```

## Limitations

In-memory store (single process, lost on restart). No CSRF tokens. The OTP brute-force row
shows that guessing is *unbounded* and estimates time to success; it doesn't actually exhaust
10⁶ codes. Real-time phishing relays defeat TOTP regardless of these controls (needs
phishing-resistant MFA such as WebAuthn, which is out of scope).

## References

1. M. Kolšek, *Session Fixation Vulnerability in Web-based Applications*, ACROS Security, 2002.
2. OWASP, *Session Management Cheat Sheet*. https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
3. OWASP, *Multifactor Authentication Cheat Sheet*. https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
4. MITRE, *CWE-384: Session Fixation*. https://cwe.mitre.org/data/definitions/384.html
5. D. M'Raihi et al., *RFC 6238: TOTP*, IETF, 2011. https://datatracker.ietf.org/doc/html/rfc6238
6. A. Barth, *RFC 6265: HTTP State Management Mechanism*, IETF, 2011. https://datatracker.ietf.org/doc/html/rfc6265
7. NIST, *SP 800-63B: Digital Identity Guidelines, Authentication*. https://pages.nist.gov/800-63-3/sp800-63b.html
8. Python docs, *secrets: Generate secure random numbers*. https://docs.python.org/3/library/secrets.html
