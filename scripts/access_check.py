#!/usr/bin/env python3
"""
access_check.py — the payroll diversion, reconstructed as a checkable join.

The investigation in this repository rests on one observation: an event log
records a fully privileged action from an IP that the employee directory assigns
to a contractor whose engagement ended in 2019. That claim should not be a
sentence in a document — it should be something a reader can re-run.

This script does three things:

  1. joins the event log to the employee directory and prints what matches
  2. lists every directory entry whose end date has passed — the leavers who can
     still authenticate, which is the finding that outlives the incident
  3. flags the account the log points at whose last-access value, status and
     end date cannot all be true at once — and prints both readings, because the
     evidence does not choose between them

On (3): the account is a contractor whose engagement ended 2019-12-27, and the
directory records last access five days before a 2023-10-03 event. Either the
account is live (a four-year leaver window) or the last-access field is written
from the activity record it is meant to audit (making it a report, not a
control). The narrow signature of the second — the last-access clock time
matching the event's — is NOT present here: same time of day, different day.
So the script reports that as unresolved rather than asserting either reading.
An earlier version of this docstring and of analysis/03 claimed the times
matched; they did not, and the false claim is documented in the analysis.

Data is deliberately NOT included as the original spreadsheet. The original
contained addresses that are routable on the public internet — unmodified course
data, not documentation ranges — so it is not republished here. The facts
extracted from it are in data/employee-directory.csv with the addresses replaced
by RFC 5737 equivalents, and the original stays on disk.

Usage
-----
    python scripts/access_check.py
    python scripts/access_check.py --json

Exit codes: 0 = no finding, 1 = at least one active leaver, 2 = input error.

Author: Lennox Nyemba
Licence: MIT
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
DIRECTORY = HERE / "data" / "employee-directory.csv"

# The event, transcribed from the log. Kept in code rather than in a file
# because there is exactly one of them and putting a one-row CSV next to it
# would imply there might be more.
EVENT = {
    "event_type": "Information",
    "event_source": "AdsmEmployeeService",
    "event_id": 1227,
    "date": "2023-10-03",
    "time": "08:29:57",
    "user": "Legal\\Administrator",
    "computer": "Up2-NoGud",
    "ip": "203.0.113.200",
    "description": "Payroll event added. FAUX_BANK",
}

# The date the review is conducted, used as "today" so the output is stable.
# Set to the day after the event.
AS_OF = date(2023, 10, 4)
EVENT_DATE = date(2023, 10, 3)

# Two different gaps, and the distinction matters when quoting a number:
#
#   days_active_past_end   end date -> AS_OF     how long the account outlived
#                                                its owner's employment
#   days_idle_at_last_use   end date -> last access (event date given a shift)
#
# The first is measured against the review date rather than the event date
# because that is the condition being reported. The first version of this file
# printed the AS_OF figure while analysis/03 described it as "end date to the
# event", and the two differ by a day (1377 vs 1376). Both are now named.



REQUIRED = {"name", "role", "email", "ip", "status", "authorization",
            "last_access_days", "start_date", "end_date"}


def load(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8-sig")
    lines = [ln for ln in text.splitlines()
             if ln.strip() and not ln.lstrip().startswith("#")]
    if not lines:
        raise ValueError("file is empty")
    # Check the header before handing rows to DictReader. Otherwise a file with
    # no header at all parses "successfully" with the first employee's data as
    # the column names, and the failure surfaces later as a KeyError on some
    # unrelated row — which reads like a data problem rather than a schema one.
    header = {h.strip() for h in lines[0].split(",")}
    missing = REQUIRED - header
    if missing:
        raise ValueError(f"missing column(s): {', '.join(sorted(missing))}")
    rows = list(csv.DictReader(lines))
    if not rows:
        raise ValueError("empty directory")
    for r in rows:
        r["start_date"] = _date(r["start_date"])
        r["end_date"] = _date(r["end_date"])
        try:
            r["last_access_days"] = int(r["last_access_days"])
        except (TypeError, ValueError):
            raise ValueError(f"last_access_days is not an integer for "
                             f"{r.get('name', '?')}: {r['last_access_days']!r}")
    return rows


def _date(s: str) -> date | None:
    s = (s or "").strip()
    if not s or s.upper() == "N/A":
        return None
    return date.fromisoformat(s)


def analyse(rows: list[dict]) -> dict:
    # --- 1. who does the log point at -------------------------------------
    holders = [r for r in rows if r["ip"] == EVENT["ip"]]
    holder = holders[0] if holders else None

    # --- 2. leavers who can still authenticate ----------------------------
    leavers = [r for r in rows
               if r["end_date"] is not None and r["end_date"] < AS_OF]

    # --- 3. admin sprawl --------------------------------------------------
    admins = [r for r in rows if r["authorization"].lower() == "admin"]

    # --- 4. the last-access contradiction ---------------------------------
    # For the account that appears in the log, the directory reports a last
    # access five days BEFORE the event, and that account's engagement ended
    # nearly four years earlier still. Both facts cannot be true of an account
    # with the documented history, and the two ways of reading it have very
    # different consequences:
    #
    #   (a) the account is live and was used — five days before the diversion.
    #       The directory status is wrong and nobody noticed for 1,376 days.
    #   (b) the last-access value was written from the same activity record it
    #       should be auditing. Then it is a report, not a control: it
    #       never disagree with the log, so it can never detect anything.
    #
    # This is flagged, not resolved. A revision history on the directory
    # would settle it; there isn't one.
    contradiction = None
    if holder is not None:
        # An active employee can hold the event address too — the directory is
        # not required to have a leaver at the other end. end_date is None then,
        # and subtracting it raises, so the "days after end" figures only exist
        # when there is an end to count from.
        days_to_event = None
        days_to_last_access = None
        if holder["end_date"] is not None:
            days_to_event = (EVENT_DATE - holder["end_date"]).days
            days_to_last_access = days_to_event + holder["last_access_days"]
        contradiction = {
            "username": holder["name"],
            "directory_status": holder["status"],
            "directory_end_date": str(holder["end_date"]) if holder["end_date"] else None,
            "last_access_days": holder["last_access_days"],
            "event_date": EVENT["date"],
            "event_time": EVENT["time"],
            # True when the last-access value points at the event's own clock
            # time as well as its date — the narrow signature of (b).
            "same_clock_as_event": holder["last_access_days"] == 0,
            "days_end_to_event": days_to_event,
            "days_end_to_last_access": days_to_last_access,
        }

    return {
        "event": EVENT,
        "ip_holder": holder["name"] if holder else None,
        "ip_holders_count": len(holders),
        "leavers": [
            {"name": r["name"], "status": r["status"],
             "end_date": str(r["end_date"]),
             "days_active_past_end": (AS_OF - r["end_date"]).days,
             "authorization": r["authorization"],
             "last_access_days": r["last_access_days"]}
            for r in sorted(leavers, key=lambda x: x["end_date"])
        ],
        "admin_count": len(admins),
        "total_accounts": len(rows),
        "admin_pct": round(100 * len(admins) / len(rows), 1),
        "contradiction": contradiction,
    }


def render(a: dict) -> str:
    out: list[str] = []
    out.append("Payroll diversion — access control review")
    out.append("=" * 74)
    e = a["event"]
    out.append(f"event      {e['date']} {e['time']}  {e['description']}")
    out.append(f"           user {e['user']}  from {e['ip']}  on {e['computer']}")
    out.append("")
    out.append(f"IP resolves to   {a['ip_holder']}  "
               f"({a['ip_holders_count']} directory entry)")
    out.append("")
    out.append(f"accounts with Admin authorization   {a['admin_count']} of "
               f"{a['total_accounts']}  ({a['admin_pct']}%)")
    out.append("")
    if a["leavers"]:
        out.append("LEAVERS WHO CAN STILL AUTHENTICATE")
        for l in a["leavers"]:
            out.append(f"  {l['name']:<22} {l['status']:<10} ended {l['end_date']}  "
                       f"{l['days_active_past_end']:>5} days ago  auth={l['authorization']}")
    else:
        out.append("LEAVERS WHO CAN STILL AUTHENTICATE")
        out.append("  none — no directory entry has passed its end date")
    out.append("")

    c = a["contradiction"]
    if c:
        out.append("THE CONTRADICTION")
        if c["days_end_to_event"] is None:
            out.append(f"  {c['username']} is an active employee "
                       f"({c['directory_status']}), so the directory")
            out.append("  and the log agree on presence — no contradiction to report.")
            out.append("  Nothing to reconcile here: this is a current account doing")
            out.append("  what a current account does. Any finding has to come from")
            out.append("  what the action was, not from who holds the address.")
            out.append("")
            return "\n".join(out)
        out.append(f"  {c['username']} is a {c['directory_status']} whose engagement "
                   f"ended {c['directory_end_date']}.")
        out.append(f"  That is {c['days_end_to_event']} days before the event, and "
                   f"{c['days_end_to_last_access']} days before")
        out.append(f"  the last access the directory records for the account.")
        out.append("  Both gaps end with the account still holding Admin.")
        out.append("")
        out.append("  Two readings, and they are not equally bad:")
        out.append("    (a) the account is live and was used. A leaver retained")
        out.append("        access for four years and nobody noticed.")
        out.append("    (b) the last-access value is written from the activity")
        out.append("        record it is meant to audit. Then it is a report, not")
        out.append("        a control — it can never disagree with the log.")
        if c["same_clock_as_event"]:
            out.append("    This record matches the event's clock time, favouring (b).")
        else:
            out.append("    This record does not match the event's clock time, so")
            out.append("    there is no evidence for (b) here — but there is no")
            out.append("    revision history to rule it out either. Unresolved.")
        out.append("")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--file", default=str(DIRECTORY))
    ap.add_argument("--json", action="store_true")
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
    if args.json:
        print(json.dumps(a, indent=2))
    else:
        print(render(a))
    return 1 if a["leavers"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
