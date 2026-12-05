# Access control review — payroll diversion

One event in a log, one row in an employee directory, and a diversion attempt
against a bank account that was not the employee's. The interesting part is not
that it happened. It is how much of it cannot be determined from the evidence
that exists — and how quickly a confident-sounding conclusion outruns that
evidence.

```
python scripts/access_check.py
```

Exit 1 means at least one directory entry past its end date can still
authenticate.

---

## The event

```
2023-10-03 08:29:57   Event ID 1227 (Information)
AdsmEmployeeService →  "Payroll event added. FAUX_BANK"
user: Legal\Administrator     host: Up2-NoGud     from: 203.0.113.200
```

`203.0.113.200` is the RFC 5737 placeholder. The original exercise shipped a
real, routable address — resolving to a live organisation — which is why it is
not reproduced here. Everything below depends only on the *link* between the
address and a directory entry, not on the address's value.

---

## What the join gives you

```
IP resolves to   Robert Taylor Jr.  (1 directory entry)
accounts with Admin authorization   10 of 10  (100.0%)

LEAVERS WHO CAN STILL AUTHENTICATE
  Robert Taylor Jr.      Contractor ended 2019-12-27   1377 days ago  auth=Admin
  Joanne Phelps          Seasonal   ended 2020-01-31   1342 days ago  auth=Admin
  Lei Chu                Part-time  ended 2020-01-31   1342 days ago  auth=Admin
```

Those three lines are the finding that outlives the incident. Payroll diversion
is a one-off; three accounts belonging to people who have not worked here since
2019 and 2020, all holding Admin, is a standing condition. It is also not
detectable by anything in the botium-toys control set — no IDS would flag it,
because the account is not doing anything anomalous for an Admin account. The
only way to find it is to join the directory to the calendar.

The `10 of 10` figure is worth one sentence and no more. There are nine
distinct roles in this directory — office manager, graphic designer, legal
attorney, manufacturer, marketing — and one authorization value across all of
them. The field is fully populated and carries no information: its entropy is
zero. A directory where roles exist to distinguish permission levels, but the
permission field does not, will pass any access review that only checks whether
the field is populated.

---

## The contradiction, stated carefully

Robert Taylor Jr. is listed as Contractor, ended **2019-12-27**. The directory
records last access **5 days before** the 2023-10-03 event. Two different gaps
come out of that, and they are routinely quoted interchangeably:

- **1,376 days** — end date to the event. How long the account had outlived its
  owner's employment by the time of the diversion. The *governance* number.
- **1,371 days** — end date to the recorded last access (event date minus 5).
  How long the account had been live-but-unused at its last recorded use. The
  *activity* number.

The output above prints both, labelled, because an earlier version printed
**1,377** — the gap measured to the review date (2023-10-04) while the prose
beside it said "to the event". One day out, and the kind of error that survives
proofreading because all three numbers look right in isolation. The leaver
table still shows 1,377 in its `days ago` column, and that column is correct:
it is measured from today, not from the event. `access_check.py` names each
quantity now.

Two readings:

**(a) The account is live and was used.** A contractor retained working access
for nearly four years, five days before a bank-detail change from his recorded
address. The 1,376-day gap between end date and event is a process failure that
nobody noticed because nothing checks it.

**(b) `last access` is written from the activity record it is meant to audit.**
Then the field is a *report on* the log, not a *control over* it. It can never
disagree with authentication events, which means it can never detect one. Every
"last seen" column in every admin console has this property if it is populated
from the same event stream it is displayed next to, and almost no one checks.

An earlier draft of this analysis said the event happened "within one business
minute" of the recorded last access, and used that as evidence for (b). **That
was false.** The recorded last access is 08:29:57 five days earlier — the same
*clock time*, not the same *moment*. The clock-time match is real and it is
suspicious, but a coincidence of wall-clock seconds is exactly what a
time-of-day-consistent script produces, and it is not proof of anything. The
claim is now in the worksheet at the strength the evidence supports, which is
"either/or, unresolved."

The tool reports `same_clock_as_event` and deliberately returns **`false`** for
this record, because the days differ. If the field had been written by this
event, the days would match too. So there is no evidence for (b) here — and
no revision history to rule it out.

---

## What the log cannot tell you

Authentication asks *who*. Three separate answers are unavailable:

1. **Whether the human was Robert Taylor Jr.** The user field is
   `Legal\Administrator` — a shared, generic identity. Holding an IP in a
   directory is not proof of acting at a moment: NAT, DHCP leases and a shared
   workstation all break the link, and every one of them is plausible in an
   office.
2. **Whether the person was authorised to do that specific thing.**
   Authorization asks *what may you do*. Nothing recorded an approval step for
   the bank-detail change, so the answer is "the account was permitted to, and
   nobody asked why."
3. **What actually happened next.** Accountability asks *what did you do*.
   There is no session record, no MFA event, no approval log. There is one
   artefact and three ways to read it.

That mapping — authentication / authorization / accountability onto Notes /
Issues / Recommendation — is the whole worksheet in
[`data/access-control-worksheet.csv`](../data/access-control-worksheet.csv), and
it is the reason the three-column exercise is more useful than it looks.

---

## The controls that would have stopped it

In order of what actually prevents recurrence:

| control | what it stops | test that proves it |
|---|---|---|
| Second approver on bank-detail changes | the diversion itself | a privileged change with no second approval must not reach the bank file |
| Leaver process with a recorded disable time | the four-year leaver window (1,376 days) | pick a departed employee each quarter; confirm they cannot authenticate |
| Named identities instead of `Administrator` | the investigation's blind spot | every event in the payroll log names a person |
| MFA on payroll changes | credential reuse | a change from a new device requires a second factor |
| Least privilege on the payroll function | blast radius | a non-privileged account cannot reach the change screen |

The first row is the one that prevents this incident. The second is the one
that removes the condition underneath it, and it is the only row with a
machine-checkable state: today `access_check.py` exits **1**, and the target is
**0**. That is not proof the process works — it only proves the directory has
no leavers in it, which a process could achieve by accident. It is the one
control here that can be checked without asking anybody's opinion, which is a
weaker claim than "verifiable" and a much more useful one than "we recommend".

---

## Why this is a compliance finding, not just a security one

Three leavers holding Admin for four years is not a missing control that a
tool can supply. It is the absence of a *process with an owner*. In a regulated
environment it is the kind of finding that appears in an audit as "logical
access review not performed" — and it appears because nobody was assigned to do
it, not because someone did it badly.

That is the same gap that
[`01-controls-assessment.md`](01-controls-assessment.md) scores as `unknown`:
**Account management policies — not mentioned anywhere in the scope report.**
Two separate exercises, two separate source folders, and the same hole in both.
The Botium Toys audit never asked the question that would have found this.

---

## Limits

- **One event.** This is not incident reconstruction; it is what can be said
  from a single log line and a directory export.
- **The directory is assumed accurate** about end dates. If the HR feed is
  wrong, reading (a) evaporates — which is why the finding is written as a
  condition ("three entries past their end date still have Admin") rather than
  as an accusation against a named person.
- **Names are as the exercise had them.** They are almost certainly synthetic;
  the addresses and the email domain have been replaced regardless, because
  "probably synthetic" is not a good enough reason to print a stranger's name
  next to an accusation.
