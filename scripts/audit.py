#!/usr/bin/env python3
"""
audit.py — read a controls assessment and say what it actually establishes.

The script does one thing the source activity did not: it separates a control
that is **missing** from a control that was **never assessed**, and reports them
as different findings with different owners. Everything else here is arithmetic
that a spreadsheet could do, which is the point — the arithmetic is not the
problem, the definition of "pass" is.

Exit codes: 0 = no required gap, 1 = at least one required gap, 2 = bad input.
Useful as a gate in a change pipeline: a controls file that regresses fails.

Usage
-----
    python scripts/audit.py                                  # default file
    python scripts/audit.py --file data/controls-baseline.csv
    python scripts/audit.py --json                           # machine output
    python scripts/audit.py --policy required                # only legal drivers
    python scripts/audit.py --show unknown                   # one status only

Author: Lennox Nyemba
Licence: MIT
"""

from __future__ import annotations

import argparse
import collections
import csv
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
DEFAULT = HERE / "data" / "controls-baseline.csv"

VALID_STATUS = {"in_place", "gap", "unknown"}
VALID_POLICY = {"required", "recommended", "none"}

# Weights for the residual risk figure. These are deliberately simple and
# deliberately stated here rather than buried in the prose, because a weighting
# nobody can find is a weighting nobody can argue with.
#
#   gap + required       3   legal or contractual exposure, plus the control
#   gap + recommended    2   real exposure, no named driver
#   unknown + required   2   unattested: cannot be called either way
#   unknown + recommended 1  unattested, low stakes
#   in_place             0
WEIGHTS = {
    ("gap", "required"): 3,
    ("gap", "recommended"): 2,
    ("unknown", "required"): 2,
    ("unknown", "recommended"): 1,
    ("unknown", "none"): 1,
    ("gap", "none"): 2,
    ("in_place", "required"): 0,
    ("in_place", "recommended"): 0,
    ("in_place", "none"): 0,
}


def load(path: Path) -> list[dict]:
    """Read the controls file, skipping leading `#` comment lines.

    The file carries its own documentation as comments above the header, and a
    comment line containing a comma will be parsed as a one-column row and
    shifted into the header. Stripping comments before csv.DictReader is what
    stops that. The first version did not, and the loader reported every column
    as missing while looking perfectly correct.
    """
    text = path.read_text(encoding="utf-8-sig")   # utf-8-sig eats a BOM too
    lines = [ln for ln in text.splitlines()
             if ln.strip() and not ln.lstrip().startswith("#")]
    if not lines:
        raise ValueError("no data rows after comments")
    rows = list(csv.DictReader(lines))
    if not rows:
        raise ValueError("empty controls file")
    required = {"control", "category", "type", "policy", "status", "evidence"}
    missing = required - set(rows[0].keys())
    if missing:
        raise ValueError(f"missing column(s): {', '.join(sorted(missing))}")
    for r in rows:
        if r["status"] not in VALID_STATUS:
            raise ValueError(f"{r['control']}: bad status {r['status']!r}")
        if r["policy"] not in VALID_POLICY:
            raise ValueError(f"{r['control']}: bad policy {r['policy']!r}")
    return rows


def score(rows: list[dict]) -> dict:
    by_status = collections.Counter(r["status"] for r in rows)
    by_category: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for r in rows:
        by_category[r["category"]][r["status"]] += 1

    weighted = sum(WEIGHTS[(r["status"], r["policy"])] for r in rows)
    ceiling = sum(WEIGHTS[("gap", "required")] for _ in rows) or 1

    # The distinction this whole script exists for. A control that is missing
    # can be bought. A control that was never asked about cannot be prioritised
    # at all, because nobody knows what it would cost.
    testable = [r for r in rows if r["status"] in ("in_place", "gap")]
    unknowns = [r for r in rows if r["status"] == "unknown"]
    coverage = len(testable) / len(rows) if rows else 0.0

    # Coverage of the controls that a framework actually requires. This is the
    # number that matters legally, and it is almost always worse than the
    # headline, because the untested controls are disproportionately required.
    required = [r for r in rows if r["policy"] == "required"]
    required_unknown = [r for r in required if r["status"] == "unknown"]
    required_evidenced = len(required) - len(required_unknown)

    return {
        "controls": len(rows),
        "by_status": dict(by_status),
        "by_category": {k: dict(v) for k, v in by_category.items()},
        "residual_risk": weighted,
        "residual_max": ceiling,
        "residual_pct": round(100 * weighted / ceiling, 1),
        "assessment_coverage_pct": round(100 * coverage, 1),
        "unknowns": [r["control"] for r in unknowns],
        "required_total": len(required),
        "required_evidenced": required_evidenced,
        "required_unknown": [r["control"] for r in required_unknown],
        "required_gaps": [r["control"] for r in required if r["status"] == "gap"],
        "findings": [
            {"control": r["control"], "category": r["category"], "type": r["type"],
             "policy": r["policy"], "status": r["status"],
             "weight": WEIGHTS[(r["status"], r["policy"])],
             "evidence": r["evidence"]}
            for r in sorted(rows, key=lambda x: -WEIGHTS[(x["status"], x["policy"])])
        ],
    }


def render(result: dict, show: str | None) -> str:
    out: list[str] = []
    out.append("Controls assessment")
    out.append("=" * 68)
    out.append(f"controls assessed      {result['controls']}")
    for s in ("in_place", "gap", "unknown"):
        n = result["by_status"].get(s, 0)
        out.append(f"  {s:<20} {n:>3}")
    out.append("")
    out.append(f"assessment coverage    {result['assessment_coverage_pct']}%"
               f"   ({result['controls'] - len(result['unknowns'])} of "
               f"{result['controls']} controls have any evidence)")
    out.append(f"required controls      {result['required_total']}"
               f"   of which evidenced: {result['required_evidenced']}")
    out.append(f"residual risk          {result['residual_risk']} / "
               f"{result['residual_max']}  ({result['residual_pct']}%)")
    out.append("")

    if result["unknowns"]:
        out.append("NOT ASSESSED — no evidence either way, so no owner")
        for name in result["unknowns"]:
            tag = " (required)" if name in result["required_unknown"] else ""
            out.append(f"  - {name}{tag}")
        out.append("")

    if result["required_gaps"]:
        out.append("REQUIRED CONTROLS MISSING")
        for name in result["required_gaps"]:
            out.append(f"  - {name}")
        out.append("")

    out.append("findings by weight")
    for f in result["findings"]:
        if show and f["status"] != show:
            continue
        out.append(f"  [{f['weight']}] {f['status']:<9} {f['category'][:5]:<6} "
                   f"{f['control']}")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--file", default=str(DEFAULT))
    ap.add_argument("--json", action="store_true", help="emit JSON instead of text")
    ap.add_argument("--show", choices=sorted(VALID_STATUS), help="filter findings")
    ap.add_argument("--policy", choices=sorted(VALID_POLICY),
                    help="only count controls with this policy driver")
    args = ap.parse_args()

    path = Path(args.file)
    if not path.is_file():
        print(f"no such file: {path}", file=sys.stderr)
        return 2
    try:
        rows = load(path)
    except ValueError as exc:
        print(f"cannot read {path}: {exc}", file=sys.stderr)
        return 2

    if args.policy:
        rows = [r for r in rows if r["policy"] == args.policy]
        if not rows:
            print(f"no controls with policy={args.policy}", file=sys.stderr)
            return 2

    result = score(rows)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(render(result, args.show))

    return 1 if result["required_gaps"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
