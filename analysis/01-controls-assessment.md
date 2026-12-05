# Controls assessment — Botium Toys

Sixteen controls, 11 of them required, assessed against a scope report that
states its findings in plain English. This document is about what the report
does **not** say, and about which of the sixteen the company has actually
decided something about.

Re-run any number here with:

```
python scripts/audit.py
```

---

## The headline

```
controls assessed      16
  in_place               5
  gap                    9
  unknown                2
assessment coverage    87.5%   (14 of 16 controls have any evidence)
required controls      11   of which evidenced: 9
residual risk          30 / 48  (62.5%)
```

62.5% residual risk is the number a reader will remember, and on its own it is
close to meaningless. It is a weighted count of missing controls — it says
nothing about what those controls would have prevented, and it would fall if
the company bought nine cheap controls and ignored the expensive ones. The
three things below are the actual content.

Restricted to the 11 controls with a named legal or contractual driver, it is
worse:

```
python scripts/audit.py --policy required

controls assessed      11
  in_place               1     (the firewall)
  gap                    8
  unknown                2
assessment coverage    81.8%
residual risk          28 / 33  (84.8%)
```

The whole estate is 62.5% exposed; the part of it that a regulator would ask
about is 84.8% exposed. The difference is the five `recommended` controls, four
of which are in place — three physical (locks, CCTV, fire detection) and the
antivirus. Measuring the required set on its own is the honest comparison: it
removes the comfort of a complete CCTV install from a controls estate that
cannot encrypt a card number.

---

## 1. The split is administrative, not technical

| category | controls | not in place |
|---|---|---|
| administrative | 6 | **6 (100%)** |
| technical | 7 | 5 (71%) |
| physical | 3 | **0 (0%)** |

Physical security is complete. Locks, CCTV, fire detection — all present and
all of them the sort of thing a business installs because an insurer or a
landlord required it. Technical is two-thirds broken but has a firewall and
antivirus. Administrative is empty: no least privilege, no separation of
duties, no disaster recovery, and a password policy the report itself calls
"nominal".

That shape is diagnostic. The company buys things it can install and does not
write things it has to maintain. A firewall arrives in a box and then keeps
working; least privilege is a decision someone has to re-make every time a
person joins. The controls that are present are the ones that survive neglect.

It also predicts which remediation will fail. The cheap response to this
report is to buy an IDS and an encryption tool — both technical, both
purchasable, both leaving the 100% administrative gap untouched. The gap that
caused a card-data exposure is the one with no vendor.

---

## 2. `unknown` is not a soft `gap`

Two required controls are not mentioned anywhere in the scope report:

- Access control policies
- Account management policies

They score 2 each rather than 3, and they are printed separately, because they
are a different kind of finding. A gap has an owner — someone looked at least
privilege and decided, for reasons, not to implement it. An `unknown` has
nobody: the control was never assessed, so nobody has ever formed an opinion
about it. You cannot remediate it by buying anything, because no one has said
what it should look like.

Collapsing `unknown` into `gap` would raise residual risk from 62.5% to 66.7%
(32 of 48) — a four-point bump on a report that already reads as bad — while
making it less actionable. Keeping them apart costs a little score and names
two owners who currently do not exist. That trade is the point of the audit,
not a formatting choice.

Note where these two land: **account management policies** is exactly the
control whose absence produced the payroll diversion in
[`03`](03-access-control-review.md) — three leavers with live Admin accounts.
The Botium Toys audit never asks the question that would have found it.

---

## 3. The one control that is present and should not count

`Manual monitoring for legacy systems` is scored `gap` at weight 2, and the
evidence is worth reading closely:

> "While legacy systems are monitored and maintained, there is no regular
> schedule in place for these tasks and intervention methods are unclear."

Something is happening. It is not a control. A control has a defined check, a
defined interval, and a defined response when the check fails — this has none
of the three. It is scored as a gap rather than `in_place` for that reason, and
it is worth flagging because it is the shape most "partial" controls take in a
self-assessment: activity presented as assurance.

Compare `Password policies`, also a gap:

> "Although a password policy exists, its requirements are nominal and not in
> line with current minimum password complexity requirements."

A policy that requires nothing enforces nothing. The existence of a document is
not the control; the control is the enforcement of a standard, and the standard
is missing.

---

## What the score does not measure

**The eight missing required controls are not equally urgent.** Weighting all
`gap + required` at 3 treats "no backups" and "no IDS" as the same size of
problem. They are not. No backups is a data-loss risk that is unrecoverable;
no IDS is a detection risk that makes every other incident take longer to
notice. The weight table is a scheme for ranking a list, not an estimate of
loss.

**No control in this set would have caught a leaver.** Least privilege and
separation of duties appear in the Botium Toys scope as gaps. Neither is the
control that disables a departed user's account — that is `Account management
policies`, which the scope never mentions and which is therefore scored
`unknown`. The scope report and the payroll exercise in
[`03`](03-access-control-review.md) are separate source folders, and they
converge on the same hole: the control nobody was assigned owns.

**Nothing here is sequenced.** There is no cost column, no dependency column,
and no statement of what a control would prevent. A real remediation plan needs
all three, and this assessment deliberately does not invent them — the source
report gives no cost data, and numbers I made up would be worse than the gap
they filled.

**The scope is the report's, not mine.** Sixteen controls is what the exercise
asked about. NIST CSF has five functions and dozens of categories; ISO 27001
Annex A has 93 controls. A clean result on these sixteen would not mean the
company is secure. It would mean the sixteen questions were answered.
