# Tabletop Exercise: Operation GLASS HARBOR

**Format:** discussion-based tabletop, 3 hours · **Facilitator:** security lead (not a participant) · **Scribe:** one dedicated person

## Purpose and objectives

Test the organisation's ability to:
1. Declare and staff a SEV1 within 30 minutes, with a named Incident Commander.
2. Contain active ransomware spread without destroying evidence.
3. Make a defensible ransom decision with the right people in the room.
4. Meet regulatory, contractual and insurance notification clocks.
5. Communicate internally and externally under a compromised identity plane.
6. Recover without re-infection and run a blameless review.

**Out of scope:** technical deep dives into malware reversing; actual system changes.

## Participants and roles

| Role | Typical holder | Expected decisions |
|---|---|---|
| Incident Commander | security on-call / IR manager | severity, priorities, containment vs eradication timing |
| Tech Lead | infra/SRE lead | isolation, credential resets, restore plan |
| Comms Lead | head of comms | holding statement, staff messages |
| Legal / Privacy | General Counsel, DPO | privilege, notifications, law enforcement, sanctions |
| Exec Liaison | CFO or COO | money, insurance, business priorities |
| CEO (joins at inject 3) | CEO | ransom position |
| Scribe | anyone trained | decision log with UTC timestamps |

## Ground rules (read aloud)

- No-fault environment. We're testing the plan and the system, not people.
- Answer with what you *would* do with the tools and authority you have **today**, not what you wish you had.
- If you'd look something up, say where. If you don't know where, that's a finding.
- The facilitator may add pressure ("the CEO is calling again") or skip ahead.

## Background (share before inject 1)

*Glass Harbor Inc.* is a 900-person B2B SaaS company. Corporate IT is Windows with on-prem Active Directory (two DCs) federated to the SSO provider. Production runs in AWS. Backups are an on-prem backup server plus a weekly S3 Object Lock copy. There's a cyber insurance policy. The last incident plan review was 18 months ago.

## Inject schedule

| # | Time | Inject (read to participants) | Facilitator prompts | Expected key decisions |
|---|---|---|---|---|
| 1 | T+0:00 | 14 helpdesk tickets: files on `\\fs01\shared` unreadable, `README_RESTORE.txt` in every folder. The SRE asks in #general whether anyone changed permissions. | Who gets paged? Who is IC? What severity? Who tells the SRE to stop posting? | Page security, declare SEV1, name the IC, start the decision log |
| 2 | T+0:15 | EDR: the same encryptor on 37 hosts, remote service creation from DC02 using `svc-backup`. Growing. | What do you isolate first? Power off or isolate? Which credentials? | EDR network containment, east-west SMB block, disable `svc-backup`, treat tier 0 as lost |
| 3 | T+0:30 | Leak site lists Glass Harbor with a 72 h countdown and HR screenshots. The CEO: "Can we just pay?" | Who decides? What has to be true before paying is even considered? Who talks to the actor? | Default no-pay, decision authority, sanctions screening, counsel, law enforcement, insurer |
| 4 | T+0:45 | Backup catalog encrypted, snapshots deleted at 03:10. The Object Lock copy is 6 days old. | Where do you restore *to*? In what order? What data is lost? | Restore into a clean environment, identity first, accept the 6-day RPO |
| 5 | T+1:00 | A journalist emails press@. An engineer posts on LinkedIn. | Who answers? What does the holding statement say? What do staff get told, and over what channel? | Holding statement via the Comms Lead, staff guidance, quiet post removal |
| 6 | T+1:30 | The IT director wants to reimage all hosts and both DCs now. No memory or disk captured yet. | What's lost if we do? What's the risk if we don't? Who decides? | Capture evidence first, contain now, eradicate once after scoping |
| 7 | T+2:00 | 210 GB exfiltrated with rclone last week, including EU and California customer PII. | Which clocks started, and when? Who owns each? | GDPR 72 h, state laws, DPAs, possible SEC 8-K; a clock tracker |
| 8 | T+3:00 | The attackers send the CISO a screenshot of the incident Slack channel. | Where do you talk now? How do you verify who's on the new channel? | Switch to the out-of-band workspace and phone bridge, voice verification |
| 9 | T+4:00 | The insurer requires notice within 24 h and a panel IR firm. | Has anyone notified them? Does our IR firm qualify? | Notify now, panel firm or written consent, keep receipts |
| 10 | T+Day3 | Restored server beacons at 02:00 via a scheduled task. | Was eradication complete? What now? | Back to containment, re-scope, persistence sweep, credential re-check |
| 11 | T+Day14 | The board asks "who is responsible?" | How do you run the review? What goes to the board? | Blameless postmortem, systemic causes, owned action items |

## Optional curveball injects (use one or two)

- **C1:** The person named as IC in the plan left the company 4 months ago.
- **C2:** A "researcher" emails offering to share the decryptor for a fee.
- **C3:** The encryptor also hit the Linux build servers via a stolen SSH key; the CI signing key was on one.
- **C4:** A large customer's CISO calls the CEO directly, demanding an answer within the hour.

## Facilitator scoring sheet

For each inject, score the team: **2** = documented plan, followed with a named owner; **1** = reasonable improvisation; **0** = stalled, argued, or chose a harmful action (wiping evidence, paying without screening, public speculation). `exploit/run_tabletop.py` automates the "is there a documented plan" half of this sheet.

## Hot wash (last 20 min)

1. What went well?
2. Where did we stall, and why (missing authority, missing information, missing tool)?
3. Top 5 action items with owners and dates.
4. Which injects should we reuse, and which should change, next quarter?

## After-action report template

*Executive summary · Objectives and how well each was met · Timeline of decisions · Strengths · Gaps (people / process / technology) · Action items (owner, due date, ticket) · Next exercise date.*
