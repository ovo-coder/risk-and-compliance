#!/usr/bin/env python3
"""
score_risks.py — read the risk register and show what the scoring implies.

Two things this does that a spreadsheet formula does not:

1. It computes both the inherent score and the effective score, so the value of
   the existing controls is visible as a number instead of an assertion.

2. It checks the register against the two things registers usually get wrong:
   a risk scored against a control it does not have, and a severity that carries
   a priority the likelihood cannot support.

Neither check is a rule. They print observations, because the person reading it
has to decide whether the observation is a mistake.

Usage
-----
    python scripts/score_risks.py
    python scripts/score_risks.py --file data/risk-register.csv --sort effective
    python scripts/score_risks.py --json

Author: Lennox Nyemba
Licence: MIT
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
DEFAULT = HERE / "data" / "risk-register.csv"

# Priority bands. 1-9 is the product of two 1-3 scores, so the bands are not
# evenly spaced in meaning: 3 is "one moderate factor", 4 is "two", 6 is "one
# high and one moderate", 9 is "both high". Reading the number without that
# structure is how a 6 and a 9 get treated as "similar".
#
# NOTE: 6 was missing from this table in the first version, so every 6 fell
# through to the default and printed as "medium" — the same band as 4. The
# table is now exhaustive over the achievable products (1,2,3,4,6,9) and the
# default raises instead of guessing, because a silent default is exactly how
# that bug survived a read-through.
BANDS = {
    1: "low", 2: "low", 3: "medium",
    4: "medium", 6: "high", 9: "critical",
}


def band(score: int) -> str:
    if score not in BANDS:
        raise ValueError(f"priority {score} is not reachable from two 1-3 scores")
    return BANDS[score]


def load(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8-sig")
    lines = [ln for ln in text.splitlines()
             if ln.strip() and not ln.lstrip().startswith("#")]
    rows = list(csv.DictReader(lines))
    if not rows:
        raise ValueError("empty register")
    for r in rows:
        for k in ("likelihood_orig", "severity_orig", "likelihood_eff", "severity_eff"):
            v = int(r[k])
            if not 1 <= v <= 3:
                raise ValueError(f"{r['risk_id']}: {k}={v} outside 1-3")
            r[k] = v
    # Duplicate ids are accepted by DictReader and then quietly corrupt every
    # per-risk lookup downstream — the severity-trap observation picks the first
    # match and the second row's score never gets reported.
    seen: set[str] = set()
    for r in rows:
        if r["risk_id"] in seen:
            raise ValueError(f"duplicate risk_id: {r['risk_id']}")
        seen.add(r["risk_id"])
    return rows


def analyse(rows: list[dict]) -> dict:
    out = []
    for r in rows:
        po = r["likelihood_orig"] * r["severity_orig"]
        pe = r["likelihood_eff"] * r["severity_eff"]
        out.append({
            "risk_id": r["risk_id"],
            "risk": r["risk"],
            "likelihood_orig": r["likelihood_orig"],
            "severity_orig": r["severity_orig"],
            "priority_orig": po,
            "band_orig": band(po),
            "likelihood_eff": r["likelihood_eff"],
            "severity_eff": r["severity_eff"],
            "priority_eff": pe,
            "band_eff": band(pe),
            "control_value": po - pe,
            "notes": r["notes"],
        })

    # Observation 1: a severity of 3 with a likelihood of 1 produces priority 3,
    # which is below a severity 2 / likelihood 2 risk at 4. That ordering is
    # arithmetically correct and operationally wrong — a catastrophic outcome
    # does not wait behind a moderate one just because it is rarer.
    severity_trap = [x["risk_id"] for x in out
                     if x["severity_orig"] == 3 and x["priority_orig"] <= 3]

    # Observation 2: re-scoring that changes nothing. One of these is a finding;
    # all of them would mean the effective score is decoration.
    no_change = [x["risk_id"] for x in out if x["control_value"] == 0]

    return {
        "risks": sorted(out, key=lambda x: -x["priority_eff"]),
        "total_reduction": sum(x["control_value"] for x in out),
        "severity_trap": severity_trap,
        "unchanged_by_rescore": no_change,
        "max_priority": max((x["priority_eff"] for x in out), default=0),
    }


def render(a: dict, ordered_by: str = "effective") -> str:
    out: list[str] = []
    out.append("Risk register")
    out.append("=" * 82)
    out.append(f"{'id':<4}{'risk':<27}{'L':>2}{'S':>2}{'P':>4}"
               f"{'band':>10}   ->{'eL':>3}{'eS':>3}{'eP':>4}{'band':>10}{'delta':>7}")
    out.append("-" * 82)
    for x in a["risks"]:
        name = x["risk"][:26]
        delta = f"-{x['control_value']}" if x["control_value"] else "0"
        # Both bands are printed. The first version printed the *effective*
        # band beside the *inherent* scores, so R2 showed "6 medium" — a 6 is
        # high, and the mismatch was invisible because only one of the two
        # bands was on screen to compare against.
        out.append(f"{x['risk_id']:<4}{name:<27}{x['likelihood_orig']:>2}"
                   f"{x['severity_orig']:>2}{x['priority_orig']:>4}"
                   f"{x['band_orig']:>10}   ->{x['likelihood_eff']:>3}"
                   f"{x['severity_eff']:>3}{x['priority_eff']:>4}"
                   f"{x['band_eff']:>10}{delta:>7}")
    out.append("")
    out.append(f"rows ordered by {ordered_by} priority")
    out.append(f"total priority reduction from existing controls: {a['total_reduction']}")
    out.append("")

    if a["severity_trap"]:
        # The wording has to follow the sort. On an effective-sorted table the
        # claim is that the row sits below cheaper ones *in the reader's view*;
        # on an inherent-sorted table that sentence would be false, because the
        # table itself puts R4 above R1. The relationship being reported is the
        # comparison to any 2x2, not the row position, so say that instead.
        out.append("OBSERVATION — catastrophic severity carrying a medium priority")
        for rid in a["severity_trap"]:
            x = next(y for y in a["risks"] if y["risk_id"] == rid)
            out.append(f"  {rid} '{x['risk']}': severity 3 but priority "
                       f"{x['priority_orig']} — level with any 2x2 and behind a 2x3.")
            out.append("     Worth a response floor that the multiplication alone")
            out.append("     does not produce.")
        out.append("")

    if a["unchanged_by_rescore"]:
        out.append("OBSERVATION — risks the control set does nothing about")
        for rid in a["unchanged_by_rescore"]:
            x = next(y for y in a["risks"] if y["risk_id"] == rid)
            out.append(f"  {rid} '{x['risk']}': priority {x['priority_orig']} "
                       f"inherent and effective")
        out.append("")

    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--file", default=str(DEFAULT))
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--sort", choices=["effective", "inherent"], default="effective")
    args = ap.parse_args()

    path = Path(args.file)
    if not path.is_file():
        print(f"no such file: {path}", file=sys.stderr)
        return 2
    try:
        rows = load(path)
    except (ValueError, KeyError) as exc:
        print(f"cannot read {path}: {exc}", file=sys.stderr)
        return 2

    a = analyse(rows)
    if args.sort == "inherent":
        a["risks"] = sorted(a["risks"], key=lambda x: -x["priority_orig"])

    if args.json:
        print(json.dumps(a, indent=2))
    else:
        print(render(a, args.sort))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
