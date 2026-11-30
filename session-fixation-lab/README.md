# Session-Fixation-Resistant Authentication (Flask)

A small banking-style web app ("TrustBank") with **password + TOTP login**, built so that
every session-security control can be switched on or off. The same code runs in a
**vulnerable** state, a **secure** state, and several "plausible but wrong" states in between. 

> Course project, Team 1. Security mechanisms: **M1** session-ID lifecycle management (primary),
> **M2** MFA authentication state machine, **M3** cookie hardening.

---

## Quick start (≈2 minutes)

```bash
python -m venv .venv && source .venv/bin/activate           # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python -m attacks.run_matrix                                 # attack × profile comparison table
pytest -q                             # 21 tests: secure blocks everything; each weak profile breaks
```

Run the web app in a browser:

```bash
python run.py --profile vulnerable --port #Specify port number after the --port flag
python run.py --profile rotate_no_invalidate --port # Specify port number here #second terminal
python run.py --profile secure     --port #Specify port number here     # third terminal 
```

Open **http://localhost:your_port_number** (use `localhost`, not `127.0.0.1`).
Demo login: `alice` / `located in app/users.py`. For the 6-digit code run `python tools/totp_now.py alice`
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

## Example Attack
```bash
# Terminal 1
python run.py --profile vulnerable --port your_port_number
# Terminal 2: you play the attacker
python -m attacks.live_fixation --port your_port_number --profile vulnerable
```
After running these two commands on separate terminals (First Command starts the application via LocalHost, Second is from the attacker side)
1. The script prints a link like `http://localhost:your_port_number/login?sid=…`.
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
