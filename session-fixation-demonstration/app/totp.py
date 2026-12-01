import base64
import hashlib
import hmac
import struct
import time

STEP = 30      # seconds per time-step
DIGITS = 6


def hotp(secret_b32: str, counter: int, digits: int = DIGITS) -> str:
    key = base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F                                   # dynamic truncation
    code = (struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def timestep(now=None) -> int:
    return int((time.time() if now is None else now) // STEP)


def now_code(secret_b32: str, now=None) -> str:
    return hotp(secret_b32, timestep(now)) #By using the timestamp instead of counter, this is the implementation of TOTP that we utilize


def verify(secret_b32: str, code: str, window: int = 1, now=None):
    """
    Return the matching time-step (int) if `code` is valid within +/- window
    steps of now, else None. Returning the step lets the caller enforce
    replay protection (refuse a step <= the last one accepted).
    Comparison is constant-time (hmac.compare_digest).
    """
    if not code or not code.isdigit() or len(code) != DIGITS:
        return None
    t = timestep(now)
    for step in range(t - window, t + window + 1):
        if hmac.compare_digest(hotp(secret_b32, step), code):
            return step
    return None
