# Risk register — commercial bank, funds asset

Five risks, each scored twice: once against the stated operating environment,
once re-scored against the controls the bank is described as already having.
The gap between the two scores is the finding.

```
python scripts/score_risks.py
```

---

## The two scores

```
id  risk                        L S   P      band   -> eL eS  eP      band  delta
R3  Financial records leak      3 3   9  critical   ->  3  3   9  critical      0
R1  Business email compromise   2 2   4    medium   ->  2  2   4    medium      0
R2  Compromised user database   2 3   6      high   ->  1  3   3    medium     -3
R4  Theft                       1 3   3    medium   ->  1  3   3    medium      0
R5  Supply chain disruption     1 2   2       low   ->  1  2   2       low      0

total priority reduction from existing controls: 3
```

Four of five risks are unchanged. A technique that never moves anything is not
analysis, so the first job is to be honest about that: this control set is thin,
and on this register it buys exactly one re-score.

---

## R2 — the one that moves, and why the original score was wrong

Original: likelihood 2, "customer data is poorly encrypted."

The bank holds roughly 2,200 customer accounts. That makes it a GLBA
financial institution, and the Safeguards Rule requires a written information
security program including encryption of customer information at rest. A bank
of that size does not have *no* encryption — it has encryption that is
misconfigured, or unverified, or applied to the wrong store.

So likelihood 2 was not scoring the environment. It was scoring the absence of
a control against the presence of a legal obligation, which double-counts the
weakness: the risk was inflated for being unencrypted and the remediation was
priced at implementing something that is already mandated.

Re-scored to likelihood 1: the failure required is a misconfiguration caught by
an annual audit, not an absence an attacker can walk into. Severity stays 3 —
2,000 individual and 200 commercial records is a notification event and a
regulatory finding either way, and encryption does not reduce the severity of a
breach that already happened.

**Priority 6 → 3. High → medium.** That is the entire measurable value of the
existing control set on this register.

---

## R3 — the one no control can move

> "A database server of backed up data is publicly accessible."

Likelihood 3, severity 3, priority 9, and it stays there. This is the most
important row in the register and the easiest to misread, because "publicly
accessible" sounds like a configuration problem that encryption or a firewall
would fix.

It is not. An internet-reachable host with no authentication in front of it
does not need to be *exploited* to leak — it needs to be *indexed*. A search
crawler is sufficient. There is no attacker step to detect and no behaviour to
profile, so an IDS does nothing, and encryption at rest does nothing because the
database is answering queries, not sitting on a disk.

The control that would move this is one the register does not contain: an
inventory of what is reachable from the internet, checked on a schedule. That
is a discovery control, not a protection control, and it is missing from the
assessment in [`01`](01-controls-assessment.md) entirely.

---

## R4 — severity 3, priority 3

Safe unlocked, likelihood 1, severity 3, priority 3. Level with any 2×2, and
behind a 2×3.

The multiplication is arithmetically right and the sequencing is wrong. A safe
left unlocked in a branch with public footfall is low-likelihood, but the loss —
cash, plus a Federal Reserve requirement breach, plus the fact that the failure
is *physical and immediately irreversible* — is not comparable to a payment that
can be recalled inside a window. Multiplying a catastrophic severity by a low
likelihood produces a number that ranks it with medium concerns.

Note that the sorted table hides this and re-sorting does not fix it. Sort by
effective priority and R4 sits third from the bottom; sort by inherent priority
and it sits fourth of five. Neither order tells a reader that the row has a
severity of 3. The trap is in the number, not in the sort — which is why the
tool prints the observation as a comparison (`level with any 2x2, behind a 2x3`)
rather than as a claim about row position. An earlier version of this script
said "ranked below a moderate risk" in both modes, and that sentence was false
as soon as `--sort inherent` was used.

This is the register's clearest limit: **L×S cannot express "low probability,
unbounded consequence."** The fix is not a different multiplier. It is a floor —
any risk at severity 3 goes into the respond-now queue regardless of its
product — and it has to be written down next to the matrix, because a floor
applied silently is a floor a reader cannot see.

I have flagged it rather than changed the score. Changing R4 to 2×3 would make
the arithmetic agree with my judgement and destroy the evidence that the
arithmetic disagrees.

---

## R1 — the risk the controls are blind to

Business email compromise, 2×2, unchanged after re-scoring.

Nothing in the control set touches it. The 2019–2023 wave of BEC is built on
supplier-invoice impersonation and mailbox forwarding rules — both of which look
like normal mail to a firewall, normal behaviour to antivirus, and normal
traffic to an IDS. The bank's stated controls are a firewall and an
antivirus; neither sees a message that was correctly delivered to the right
person from a lookalike domain.

The control that would help is out-of-band payment verification — a phone call
to a number already on file, for any change of bank details — and the register
does not contain it because the bank does not have it. Severity stays at 2
rather than 3 only because payments can be recalled inside a window; that
window is the real control, and it is a banking relationship, not a security
tool.

---

## R5 — filed in the wrong register

Supply chain disruption, 1×2, low. Coastal area, hurricanes plausible, cash
buffer sized for Federal Reserve requirements absorbs a short delay.

It is the only row here that is not a security risk. It is business continuity,
and filing it under a security register changes who owns the response — a
security team will look at it, shrug, and leave it at priority 2, when the
person who should own it is whoever runs logistics. Naming that is worth more
than the score.

---

## What this register is not

- **Not calibrated.** 1–3 on two axes is nine cells. It is a ranking device,
  not a probability model. Two analysts will disagree on most cells and both be
  defensible.
- **Not exhaustive.** Five risks on one asset class. The scope is the exercise's,
  not the bank's, and a real register for a bank would run to hundreds of rows.
- **Not a control audit.** It re-scores against controls the environment
  *describes*; it does not verify they work. R2's drop to likelihood 1 rests on
  a legal obligation being met, which is an assumption, not an observation — an
  assumption stated in the row and visible in the code.
