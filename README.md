# risk-and-compliance

Three governance exercises from a security course — a controls assessment, a
risk register, and an access-control incident review — rebuilt so that every
number in them can be re-derived by running the code.

Governance documents are usually the one part of a portfolio a reader cannot
check. They are prose, the prose cites figures, and the figures come from a
spreadsheet that is not in the repository. This one is different in a small
way: each of the three analyses has a script behind it, the script prints the
findings, and the findings in the text are the script's output.

```
python scripts/audit.py          # 16 controls  -> gaps, unknowns, residual risk
python scripts/score_risks.py    # 5 risks      -> inherent vs effective scoring
python scripts/access_check.py   # 1 event      -> who could have done it
```

No dependencies. Python 3.10+, standard library only. Exit code 1 from
`audit.py` and `access_check.py` means "findings present", not "the script
failed".

---

## The three artefacts

### 1. Controls assessment — `13` and `16`

A 16-control baseline for a fictional retailer, mapped to evidence quoted
verbatim from the scope report. The point is the `unknown` status: two required
controls are never mentioned in the report at all, and they are scored
separately from gaps because they are a different finding.

```
controls assessed      16
  in_place               5
  gap                    9
  unknown                2
assessment coverage    87.5%   (14 of 16 controls have any evidence)
residual risk          30 / 48  (62.5%)
```

The interesting result is not the 62.5%. It is the split by category:

| category | not in place |
|---|---|
| administrative | **6 of 6** |
| technical | 5 of 7 |
| physical | 0 of 3 |

Physical security is complete and administrative is empty. The company buys
what it can install and does not write what it has to maintain — and the cheap
remediation (buy an IDS, buy an encryption tool) leaves the 100% gap untouched.
→ [`analysis/01-controls-assessment.md`](analysis/01-controls-assessment.md)

### 2. Risk register — inherent vs effective

Five risks against one asset, each scored twice: once against the stated
operating environment, once re-scored against the controls the bank is
described as having. The distance between the two is what the existing controls
are worth.

```
R3  Financial records leak      3x3 = 9  critical  ->  9  critical    0
R1  Business email compromise   2x2 = 4  medium    ->  4  medium      0
R2  Compromised user database   2x3 = 6  high      ->  3  medium     -3
R4  Theft                       1x3 = 3  medium    ->  3  medium      0
R5  Supply chain disruption     1x2 = 2  low       ->  2  low         0
```

Four of five unchanged — this control set is thin and the register says so
rather than manufacturing a saving. Two things it surfaces instead:

- **R2's original score was wrong**, not merely conservative. It scored "no
  encryption" as a likelihood-2 condition when GLBA Safeguards makes at-rest
  encryption mandatory for a bank of this size. The re-score to 1 is the
  correction, and it is the only measurable value the control set produces.
- **R4 (severity 3, priority 3)** shows the register's structural limit:
  L×S cannot express "low probability, unbounded consequence", so a
  catastrophic risk sorts below a moderate one. The script flags it as an
  observation rather than silently changing the score, because changing it
  would erase the evidence that the method disagrees with the judgement.
→ [`analysis/02-risk-register.md`](analysis/02-risk-register.md)

### 3. Access control review — payroll diversion

One event log line, one employee directory, and a bank-detail change that
redirected payroll to an account nobody had seen before. The script joins the
two and reports what the join can and cannot establish.

```
IP resolves to   Robert Taylor Jr.  (1 directory entry)
accounts with Admin authorization   10 of 10  (100.0%)

LEAVERS WHO CAN STILL AUTHENTICATE
  Robert Taylor Jr.      Contractor ended 2019-12-27   1377 days ago  auth=Admin
  Joanne Phelps          Seasonal   ended 2020-01-31   1342 days ago  auth=Admin
  Lei Chu                Part-time  ended 2020-01-31   1342 days ago  auth=Admin
```

The event is one-off. **Three leavers holding Admin for four years is a
standing condition**, it is invisible to an IDS because the account is behaving
normally for an Admin, and the only way to find it is to join the directory to
the calendar. The control whose absence causes it — account management
policies — is the same control the Botium Toys audit never assessed.
→ [`analysis/03-access-control-review.md`](analysis/03-access-control-review.md)

---

## What was changed from the source material, and why

The original payroll spreadsheet assigned each employee a real, routable public
IPv4 address. That is normal for synthetic course data and it means the file
cannot be republished: those addresses resolve to real organisations, and
printing one beside a person's name is an accusation about a stranger.

| field | source | here | why |
|---|---|---|---|
| IP addresses | public IPv4 | RFC 5737 ranges | cannot name a stranger's network |
| Email domain | `erems.net` | `erems.example` | `.example` is reserved by RFC 2606 and can never be delegated |
| Last-access | `"8:29:57 am (5 days ago)"` | `-5` signed days | so the check can reason about it |

Nothing else is altered. Names, roles, statuses, dates, authorizations and the
contradictions between them are as the exercise had them — the contradictions
*are* the investigation. The address-to-person mapping is preserved (`203.0.113.200`
links the event to the same directory entry), so the join still works; it just
no longer names anybody.

A leak check is part of the repository's own review:

```
grep -rhoE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' . --include='*.py' --include='*.csv' --include='*.md'
```

Every address it prints must be inside `192.0.2.0/24`, `198.51.100.0/24` or
`203.0.113.0/24`. Currently: 13 addresses, all inside — the three network
prefixes quoted above are themselves the CIDR boundaries, not hosts.

---

## What these artefacts are not

- **Not calibrated.** A 1–3 scale on two axes is a ranking device, not a
  probability model. Two competent analysts will disagree on most cells.
- **Not exhaustive.** 16 controls and 5 risks are the exercises' scopes, not the
  organisations'. A real assessment of either company would be far larger.
- **Not verified.** The risk re-scoring assumes controls stated in the
  environment description actually work. That assumption is written into the
  row, not hidden in a comment.
- **Not a verdict on a person.** The directory records are treated as a
  condition to be fixed, not as evidence that a named individual did something.
  Reading (a) and reading (b) are both live; the tool prints both.

---

## Corrections made during the build

Kept visible because a governance document that has never been wrong is a
governance document nobody read.

- **"Within one business minute."** An early draft claimed the event happened
  in the same minute as the recorded last access, using it as proof the field
  was written from the event. False: the match is the same *clock time* five
  days earlier. The claim is now stated at the strength the evidence supports,
  and the tool reports `same_clock_as_event: false` rather than asserting it.
- **Three different day counts for one gap** (1,377 / 1,376 / 1,371), because
  one measurement was taken from the review date and described as "to the
  event". All three are now named and the prose matches the code.
- **The source address was still in the worksheet prose** after the directory
  had been sanitised — the leak check caught it, not a read-through. The same
  check then caught it again in the sentence you are reading now, because the
  first version of this bullet quoted the address to explain it. Saying "the
  address is gone" by printing the address is a mistake worth keeping in the
  list.
- **The risk bands table was missing 6**, so every 6 printed as `medium`, the
  same band as 4. It now raises on an unreachable score instead of guessing.
- **`--sort inherent` printed a false sentence.** The observation said R4 was
  "ranked below a moderate risk" when the table had just sorted it above one.
- **`access_check.py` crashed** when an active employee held the event address,
  because `end_date` was `N/A` and the date subtraction had nothing to subtract.
- **A header-less CSV parsed "successfully"**, treating the first employee as
  column names and failing later with a `KeyError` on an unrelated row.
- **The analysis claimed `access_check.py` "exits 0"** as evidence the leaver
  control works. It exits 1 — that is the finding. A control whose test passes
  before it is implemented is not being tested.

---

## Licence

MIT. See [LICENSE](LICENSE).

Source exercises: Google Cybersecurity Professional Certificate, courses 6 and
8 (sound the alarm: detection and response; automate cybersecurity tasks with
Python). The interpretations, the scoring scheme, the scripts and every error
in them are mine.
