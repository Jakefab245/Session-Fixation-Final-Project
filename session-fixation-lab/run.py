"""
Run one instance of the lab.

    python run.py --profile vulnerable --port 5000
    python run.py --profile secure     --port 5001

Profiles: see app/config.py
"""
import argparse

from app import create_app
from app.config import PROFILES

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", default="secure", choices=list(PROFILES))
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--host", default="127.0.0.1")
    args = ap.parse_args()
    app = create_app(args.profile)
    print(f"\n  Profile '{args.profile}' on http://localhost:{args.port}\n"
          "  NOTE: use 'localhost' (not 127.0.0.1) in the browser - browsers treat\n"
          "  http://localhost as a secure context, so Secure cookies still work.\n")
    app.run(host=args.host, port=args.port, debug=False, threaded=True)
