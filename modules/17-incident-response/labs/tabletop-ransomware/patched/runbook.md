# Incident Response Plan: Ransomware and Extortion Playbook (v4.0, exercised quarterly)

Owner: Head of Security Operations · Approvers: CISO, General Counsel, CFO · Last tabletop: Operation GLASS HARBOR

Each section carries a capability tag (`<!-- cap: ... -->`) that the tabletop grader looks for. In a real plan, the tags would be your control IDs.

<!-- cap: triage -->
## 1. Triage: is this an incident?

Anyone who sees ransom notes, mass file renames, or EDR "ransomware behaviour" alerts **pages the security on-call immediately** via PagerDuty service `sec-oncall` (phone fallback: printed wallet card). Don't troubleshoot it as a permissions problem, and don't post in public channels.

The on-call answers four questions within 15 minutes:
1. **What** is affected: hosts, shares, identities, SaaS?
2. **Is it active**: is the encrypted-host count growing? Is there EDR process-tree evidence of lateral movement?
3. **How did it spread**: which account and which mechanism (remote service creation, GPO, WMI, PsExec-style)?
4. **Is data leaving**: unusual egress volume, rclone/cloud-sync tools, leak-site mention?

<!-- cap: severity -->
## 2. Severity matrix

| SEV | Definition | Examples | Response |
|---|---|---|---|
| SEV1 | Active destructive attack, confirmed data theft of regulated data, or domain/cloud-admin compromise | ransomware spreading; DA compromised | IC + full team now, exec bridge within 30 min, 24×7 |
| SEV2 | Confirmed compromise, contained scope | one host with malware, one stolen key | IC within 1 h, business hours + on-call |
| SEV3 | Suspicious, unconfirmed | single EDR alert | on-call triages |

Ransom notes plus spreading is **SEV1 by definition**. Only the IC can downgrade severity.

<!-- cap: incident-commander -->
## 3. Incident command structure

```
                    Incident Commander (IC) ── decides, owns the timeline, runs the bridge
          ┌──────────────┬──────────────┬───────────────┬───────────────┬─────────────┐
     Ops/Tech Lead   Comms Lead     Legal/Privacy    Scribe          Exec Liaison   Liaisons
     (containment,   (internal,     (privilege,      (timestamped    (CEO/board     (insurer, IR firm,
      forensics,      external,      notification,    decision log)   updates, $     law enforcement)
      recovery)       customers)     regulators)                      approvals)
```

- The IC is the security on-call until a trained IC from the rota takes over. **The IC doesn't do hands-on work.**
- Status cadence: SEV1 internal updates every 60 minutes using the template in §11, even if the update is "no change".
- The decision log captures who decided what, when, and why. It's evidence and the backbone of the postmortem.

<!-- cap: network-containment -->
## 4. Containment of active spread

Order matters. Prefer **isolate** over **power off**, because powering off destroys memory evidence and some encryptors hold keys in memory.

1. EDR **network-contain** every host with the encryptor hash or behaviour. Hosts keep their EDR channel but lose all other traffic.
2. At the network layer, block SMB/RPC/WinRM/RDP **east-west** between user VLANs and servers (pre-approved emergency ACL `IR-EASTWEST-DENY`).
3. Disable the spreading mechanism: if remote service creation from DC02, isolate DC02 (see the AD tier-0 recovery plan).
4. Cut internet egress for affected segments except EDR and the IR tooling allowlist. This stops further exfiltration and C2.
5. If spread continues after 30 minutes, the IC may approve **disconnecting the site from WAN/VPN**. This is pre-authorised for SEV1.

<!-- cap: privileged-credential-reset -->
## 5. Credentials: assume tier 0 is lost

The spreading account (`svc-backup` in the exercise) is compromised, and so is anything that account could reach.
1. Disable the spreading account(s) and **all** accounts in Domain Admins, Enterprise Admins and backup operators that aren't needed for recovery. Use the pre-staged break-glass accounts (sealed, offline).
2. Reset **krbtgt twice**, at least 10 hours apart (more than the TGT lifetime), to invalidate forged and stolen Kerberos tickets. Coordinate with AD recovery, because resetting too fast breaks replication.
3. Revoke SSO and IdP sessions and refresh tokens for all admins. Rotate the federation signing certificate if the IdP or ADFS host was touched.
4. Rotate service-account secrets, cloud access keys stored on affected hosts, and the backup system's credentials.
5. Watch for re-use of the old credentials. It's a high-fidelity detection during recovery.

<!-- cap: ransom-decision -->
## 6. The ransom decision

- **The company's default position is not to pay.** Payment doesn't guarantee decryption (decryptors are often slow or broken), doesn't guarantee stolen data is deleted, funds further attacks, and marks the company as a payer.
- Only the **CEO, with the General Counsel and CFO**, can authorise an exception, and only after (a) legal confirms sanctions screening (OFAC and equivalents; paying a sanctioned entity is itself illegal), (b) the insurer is consulted, (c) restore-from-backup has been assessed as infeasible within the business's maximum tolerable downtime, and (d) law enforcement has been informed.
- No one contacts the threat actor except a designated negotiator (insurer panel or IR firm). Never from corporate accounts.
- Every step of the decision is recorded in the decision log.

<!-- cap: legal-counsel -->
## 7. Legal involvement and privilege

- The General Counsel (or outside breach counsel from the retainer list) joins the SEV1 bridge within 1 hour.
- Counsel engages the forensic firm so that work product may be privileged. Label documents "Privileged & Confidential — Prepared at the direction of counsel". Keep facts in the decision log and analysis in counsel-directed reports.
- Write facts, not speculation, in tickets and chat ("host X encrypted at 09:04", not "we were hacked because Bob clicked a link").

<!-- cap: law-enforcement -->
## 8. Law enforcement

Report to the national authority (US: FBI field office or IC3, and CISA; UK: Action Fraud/NCSC; elsewhere, the national CERT) within 24 hours of a SEV1 extortion event. Law enforcement may hold decryptors, intelligence about the group, or sanctions information. Reporting is also a factor regulators and insurers consider. Counsel coordinates what's shared.

<!-- cap: immutable-backup-restore -->
## 9. Backups and restore

- Assume online backups are compromised. Attackers target catalogs, snapshots and backup admin consoles first. Restore only from the **immutable tier** (S3 Object Lock in compliance mode in the separate `backup-vault` account, or offline media).
- Restore into a **clean, isolated recovery environment** (a new VLAN or VPC), never onto unexamined hosts or networks.
- Scan restored images with current IOCs (hashes, persistence locations, scheduled tasks, services) **before** reconnecting.
- Accept data loss back to the immutable copy's date, and plan re-entry of business data with the owners.

<!-- cap: restore-priority -->
## 10. Restore priority

Restore in this order. Each tier depends on the previous one.
1. Identity: a clean AD forest recovery or new tier-0, IdP, and PAM break-glass.
2. Security tooling: EDR console, logging, SIEM ingest. You need visibility before you reconnect anything.
3. Revenue-critical customer-facing services (from the BIA list: `api`, `billing`, `support-portal`).
4. Internal productivity: email, file shares, HR, finance.
5. Everything else.
RTO targets come from the business impact analysis. The Exec Liaison communicates them.

<!-- cap: internal-comms -->
## 11. Internal communications

- Within 1 hour: an all-staff message from the Comms Lead through the out-of-band channel (§14). What's happening, what to do (don't power off machines, don't discuss externally, report anything odd to `sec-oncall`), and when the next update is.
- Status template: *Current state · Impact · What we're doing · What we need from you · Next update at HH:MM*.
- Remind staff of the social-media policy. Ask, don't punish. Remove posts quietly.

<!-- cap: external-comms -->
## 12. External communications

- **Only the Comms Lead speaks externally**, using statements approved by Legal. Every press@ and social inquiry gets the holding statement: *"We are investigating a cybersecurity incident affecting some internal systems. We have engaged leading experts and notified law enforcement. We will provide updates as appropriate."*
- Don't confirm ransomware, data theft or the actor's name until Legal approves.
- Customer communications: a status page update within 2 hours for service impact, and a customer-success script and FAQ within 24 hours.

<!-- cap: evidence-preservation -->
## 13. Evidence preservation and chain of custody

Before **any** wipe or reimage:
1. Capture **memory** from a representative sample (at least 3 encrypted hosts, the spreading DC, patient zero if known) with the EDR's memory acquisition or a trusted imager. Hash each image (SHA-256).
2. Capture **disk images** or cloud snapshots of the same hosts, plus the backup server and fs01.
3. Export logs before they roll: EDR telemetry, DC security logs (4624/4625/4672/4688/4769/7045), firewall and proxy logs, VPN, IdP and cloud audit logs. Copy them to the write-once evidence bucket.
4. **Chain of custody form** per item: ID, description, source host, collector, date/time (UTC), hash, storage location, and every transfer (who, when, why). Store evidence encrypted, with access-logged custody.
5. Keep the ransom note, the leak-site screenshots and all attacker communications.

<!-- cap: containment-vs-eradication -->
## 14. Containment versus eradication

| Option | Gains | Costs |
|---|---|---|
| Isolate and observe | evidence, attacker scope, persistence map | attacker remains in place; risk of more damage |
| Contain fully (isolate everything, rotate creds) | stops the damage | attacker may notice and trigger destructive actions; loses some observation |
| Eradicate and rebuild | removes the foothold | destroys evidence if done early; fails if creds or persistence are missed (re-entry) |

Rule: **contain fast, eradicate once**. Eradication (reimage, krbtgt reset, persistence removal) happens as one coordinated, scheduled cutover, after evidence capture and after scoping is complete enough that you know *all* the footholds. Rebuilding while the attacker still holds domain admin just re-infects the new hosts. The IC decides when to switch from containment to eradication, with Tech Lead input. Pressure to "just reimage now" is escalated to the IC, not acted on.

<!-- cap: breach-notification -->
## 15. Breach notification

Once data theft is **suspected**, Legal starts the notification analysis. It doesn't wait for certainty.
- Identify data subjects and jurisdictions from the data inventory (EU/UK residents, US states, other countries).
- **GDPR Art. 33**: notify the lead supervisory authority within **72 hours of becoming aware**. Phased notification is allowed. **Art. 34**: notify affected individuals without undue delay if there's high risk.
- **US states** (e.g. California Civil Code §1798.82): notify affected residents "in the most expedient time possible"; some states have fixed deadlines and attorney-general notice thresholds. Check the current state matrix maintained by counsel.
- Sector rules: SEC Form 8-K Item 1.05 (public companies, 4 business days after determining materiality), HIPAA, PCI DSS (card brands), and contractual notice to enterprise customers (often 24–72 h in DPAs).

<!-- cap: regulatory-clock -->
## 16. Regulatory clocks tracker

The Scribe starts a clock table the moment exfiltration is suspected:

| Obligation | Trigger time (UTC) | Deadline | Owner | Status |
|---|---|---|---|---|
| GDPR SA notification | awareness at T+2:00 | +72 h | GC | drafting |
| Customer DPA notices | awareness | per contract (24–72 h) | GC + CS | list pulled |
| Cyber insurer notice | incident declared | +24 h (policy) | CFO | sent |
| SEC 8-K (if material) | materiality determination | +4 business days | GC + CFO | assessing |

<!-- cap: out-of-band-comms -->
## 17. Out-of-band communications

Assume the attacker reads corporate email, chat and SSO-backed tools whenever identity or domain admin is compromised.
- Switch the bridge to the **pre-provisioned out-of-band workspace**: a separate tenant with accounts that aren't federated to corporate SSO, phone bridge numbers on the printed wallet card, and Signal groups for the core team.
- Don't discuss the response in the compromised channels. Consider leaving them running as a canary.
- Verify identities on the new channel by voice. The attacker may try to join.

<!-- cap: cyber-insurance -->
## 18. Cyber insurance

- The CFO notifies the insurer within the policy's window (24 h for our policy) at SEV1 declaration, not after recovery.
- Use the **panel IR firm and breach counsel** listed in the policy (pre-negotiated retainers exist), or get written consent first.
- Keep receipts and time logs. Business-interruption claims need them.

<!-- cap: eradication-verification -->
## 19. Verifying eradication

Before declaring the incident contained:
- Hunt every restored and surviving host for persistence: scheduled tasks, services, Run keys, WMI subscriptions, startup folders on Windows; cron, systemd, authorized_keys, ld.so.preload and shell rc files on Linux (see lab 17a); and new cloud IAM users, keys, roles and OAuth apps.
- Compare against golden baselines. Unknown items are guilty until explained.
- Confirm the krbtgt double reset happened, all privileged credentials were rotated, and the initial-access vector is closed (patched VPN, MFA enforced, exposed RDP removed).
- A finding like the T+Day3 scheduled-task beacon means eradication failed: **return to containment**, re-scope, and treat it as a new initial-access investigation.

<!-- cap: recovery-monitoring -->
## 20. Heightened monitoring during recovery

For 30 days after restoration: EDR in block mode everywhere, alerting on any use of old credentials, new scheduled tasks or services fleet-wide, egress to new destinations, and an IOC sweep every day. Ransomware groups often return, sometimes to re-extort.

<!-- cap: blameless-postmortem -->
## 21. Blameless postmortem

Within 14 days of closure the IC runs a blameless review. The question is *how the system let this happen*, not *who*.
- Timeline from the decision log, with detection and response gaps marked (time to detect, time to contain, time to recover).
- Contributing factors: technical (no MFA on VPN, flat network, online backups), process (stale runbook), and organisational (unfunded backup immutability).
- Action items, each with an owner, due date and tracking ticket, prioritised by risk reduction.
- To the board, present systemic causes and funded fixes. Naming and shaming individuals makes the next incident get reported later.
- Feed new detections into the detection lifecycle (Module 16) and new injects into the next tabletop.
