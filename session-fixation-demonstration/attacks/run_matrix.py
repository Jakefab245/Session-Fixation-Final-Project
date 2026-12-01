"""
Multi-state comparison: run every attack against every profile.

    python -m attacks.run_matrix                 # profile x attack matrix
    python -m attacks.run_matrix --ablation      # SECURE minus one flag at a time
    python -m attacks.run_matrix --trace fixation_url --profile vulnerable
    python -m attacks.run_matrix --markdown > results.md   # paste into report

Cell legend:  VULN  = attack succeeded      ok = attack blocked
"""

import argparse
import sys

from app.config import ABLATION_OFF_VALUES, PROFILES, SECURE
from attacks.scenarios import SCENARIOS, run

VULN, OK = "VULN", "ok"


def matrix(columns):
    """columns: list of (label, profile, overrides)"""
    rows = []
    for key, (mech, title, _) in SCENARIOS.items():
        cells = [VULN if run(key, p, o).succeeded else OK for _, p, o in columns]
        rows.append((mech, key, title, cells))
    return rows


def print_text(columns, rows):
    labels = [c[0] for c in columns]
    w0 = max(len(r[2]) for r in rows) + 6
    widths = [max(len(l), 4) for l in labels]
    print("".ljust(w0) + "  ".join(l.rjust(w) for l, w in zip(labels, widths)))
    print("-" * (w0 + sum(widths) + 2 * len(widths)))
    for mech, _, title, cells in rows:
        print(f"[{mech}] {title}".ljust(w0) + "  ".join(c.rjust(w) for c, w in zip(cells, widths)))
    totals = [sum(r[3][i] == VULN for r in rows) for i in range(len(columns))]
    print("-" * (w0 + sum(widths) + 2 * len(widths)))
    print("attacks that succeed".ljust(w0) + "  ".join(str(t).rjust(w) for t, w in zip(totals, widths)))
    print("\nVULN = attacker succeeded,  ok = attack blocked")


def print_markdown(columns, rows):
    print("| Mech | Attack | " + " | ".join(f"`{c[0]}`" for c in columns) + " |")
    print("|---|---|" + "---|" * len(columns))
    for mech, _, title, cells in rows:
        print(f"| {mech} | {title} | " + " | ".join("❌ succeeds" if c == VULN else "✅ blocked"
                                                    for c in cells) + " |")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ablation", action="store_true", help="SECURE with one flag disabled per column")
    ap.add_argument("--markdown", action="store_true")
    ap.add_argument("--trace", choices=list(SCENARIOS), help="print step-by-step trace for one attack")
    ap.add_argument("--profile", default=None, help="with --trace: profile to run (default: all)")
    args = ap.parse_args()

    if args.trace:
        profs = [args.profile] if args.profile else list(PROFILES)
        for p in profs:
            r = run(args.trace, p)
            print(f"\n=== {SCENARIOS[args.trace][1]}  |  profile: {p}  |  "
                  f"{'ATTACK SUCCEEDED' if r.succeeded else 'ATTACK BLOCKED'} ===")
            for line in r.trace:
                print("   " + line)
        return

    if args.ablation:
        columns = [("secure", "secure", None)]
        for flag, off in ABLATION_OFF_VALUES.items():
            if SECURE[flag] != off:
                columns.append((f"-{flag}", "secure", {flag: off}))
        # Pairs where each control alone is covered by the other:
        columns.append(("-ROTATE_ON_LOGIN -ROTATE_ON_MFA", "secure",
                        {"ROTATE_ON_LOGIN": False, "ROTATE_ON_MFA": False}))
        columns.append(("-ROTATE_* -STRICT_SID", "secure",
                        {"ROTATE_ON_LOGIN": False, "ROTATE_ON_MFA": False, "STRICT_SID": False}))
        # transpose for readability: ablation has many columns
        rows = matrix(columns)
        print("Ablation: each row is SECURE with exactly one control removed.\n")
        names = [r[2] for r in rows]
        print("removed control".ljust(34) + "  attacks that now succeed")
        print("-" * 80)
        for i, (label, _, _) in enumerate(columns):
            broke = [names[j] for j, r in enumerate(rows) if r[3][i] == VULN]
            note = "(baseline)" if i == 0 else "(none - another control still covers it)"
            print(label.ljust(34) + "  " + ("; ".join(broke) if broke else note))
        return

    columns = [(p, p, None) for p in PROFILES]
    rows = matrix(columns)
    (print_markdown if args.markdown else print_text)(columns, rows)


if __name__ == "__main__":
    sys.exit(main())
