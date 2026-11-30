"""Print the current TOTP code for a demo user:  python tools/totp_now.py alice"""
import sys, time, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from app import totp
from app.users import USERS

name = sys.argv[1] if len(sys.argv) > 1 else "alice"
code = totp.now_code(USERS[name]["totp_secret"])
print(f"{name}: {code}   (valid ~{totp.STEP - int(time.time()) % totp.STEP}s more)")
