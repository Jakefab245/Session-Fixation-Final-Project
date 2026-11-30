# Live demo: presenter script (3 minutes)

**Point to land:** MFA proves who logged in, but the session ID decides who gets access.
Rotation only helps if the old ID is deleted.

## Setup (before you present)

Run everything from the repo root. Stop any old lab server first, then start each in its own terminal:

```
python run.py --profile vulnerable           --port 5000
python run.py --profile rotate_no_invalidate --port 5001
python run.py --profile secure               --port 5002
```

- **Screen:** attacker terminal on the left, Chrome Incognito window (victim) on the right, large fonts.
- **Codes:** keep a spare terminal ready for `python tools/totp_now.py alice`.
- **Victim login:** `alice` / `correct-horse-battery`. Use `localhost` in the browser, not `127.0.0.1`.
- **Between rehearsals:** restart all three servers and open a new Incognito window.

## Act 1: Hijack (0:00–1:00)

`python -m attacks.live_fixation --port 5000 --profile vulnerable`

| Do | Say |
|---|---|
| Open the printed link as the victim | "The attacker got a session ID from the bank and put it in a link." |
| Log in and enter the code; point at the banner | "Alice passed password and MFA. Her fingerprint never changed." |
| Press Enter: **HIJACKED** | "The attacker is in Alice's account and was never asked for a code." |

## Act 2: Almost fixed (1:00–2:00)

`python -m attacks.live_fixation --port 5001 --profile rotate_no_invalidate --mode cookie --transfer 5000`

| Do | Say |
|---|---|
| Open the login page, paste the ID over the cookie value (F12 > Application > Cookies), reload | "URL IDs are now refused, so the attacker plants a cookie. I'm standing in for a hostile sibling subdomain." |
| Check that the banner fingerprint matches the terminal | "The victim now has the attacker's ID." |
| Log in and enter the code | "The fingerprint changed twice. Rotation works, so this looks fixed." |
| Press Enter: **HIJACKED, STOLEN** | "The old ID was never deleted and shares Alice's session." |
| Refresh the victim's dashboard: $7,500 | "Five thousand dollars is gone." |

## Act 3: Fixed (2:00–2:40)

`python -m attacks.live_fixation --port 5002 --profile secure --mode cookie --transfer 5000`

| Do | Say |
|---|---|
| Plant the cookie and log in exactly as in Act 2 | "Same attack, same steps. One setting differs: delete the old ID." |
| Press Enter: **FAILED** | "The planted ID is now worthless, and Alice still has $12,500." |

## Close (2:40–3:00)

Show the matrix (`python -m attacks.run_matrix`, run beforehand):
"Nine attacks. Eight succeed, then one, then none for these three profiles."

## If something goes wrong

| Problem | Do this |
|---|---|
| "Incorrect code" | Codes work once per server. Get a new one after the 30-second step ends. |
| Fingerprint doesn't match after planting | Re-paste the value with no spaces and reload **before** logging in. |
| DevTools lists several `sid_...` cookies | Normal: localhost cookies are shared across ports. Edit the one named for this act's profile. |
| DevTools' lower "Cookie Value" pane shows the old ID | It doesn't refresh. Trust the table row and the banner fingerprint. |
| "No sid_... cookie received" or a timeout | Wrong port or profile, or an old server still owns the port. |
| Browser or server fails | `python -m attacks.run_matrix --trace fixation_cookie --profile rotate_no_invalidate`, then again with `--profile secure` |

## Likely questions

- **Isn't editing the cookie by hand cheating?** It stands in for a sibling subdomain or pre-HSTS network attacker that can write cookies. We assume that capability in the threat model.
- **Why not use the link in all three acts?** Acts 2 and 3 ignore `?sid=`, so a link would only prove that URL IDs are off, not that rotation works.
- **Is OTP brute force solved?** Not fully. The limit is five guesses per password login. A per-account limit is future work.
