# Appendix: macOS Security for Detection & Response Engineers (bonus)

> Every lab in this book runs in Linux, and that's deliberate: servers, containers and cloud workloads run Linux.
> But the laptops your company's engineers, executives and finance team carry are mostly **Macs**, and those
> laptops are where phishing lands, where infostealers harvest browser sessions and cloud credentials, and where
> an incident often starts. Detection and IR roles increasingly expect you to read a LaunchAgent plist, query a
> TCC database and pull a Unified Log as fluently as you read a systemd unit. You already own an Apple Silicon Mac,
> so this appendix turns it into a lab for the defender's view of macOS. Every hands-on step here is **read-only**.
>
> **Version caveat.** This is written against macOS 14 Sonoma, 15 Sequoia and 26 Tahoe (Apple jumped from 15 to 26
> in 2025). Apple changes security UI, log subsystems, database schemas and CLI flags often. Where a detail is
> known to vary by version, the text says so. Check anything you'll rely on in production against your fleet's
> actual release and the current *Apple Platform Security* guide.

## Learning objectives

- **Explain** how XNU, launchd, Mach-O, code signing, entitlements and the hardened runtime fit together.
- **Explain** what each platform protection (SIP/SSV, Gatekeeper, notarization, quarantine, XProtect, TCC, the App
  Sandbox, the Keychain, FileVault, the Secure Enclave, Lockdown Mode) stops, and what it doesn't.
- **Enumerate** macOS persistence locations and **detect** malicious items without drowning in false positives
  (lab 17d).
- **Query** the Unified Log, BTM, the quarantine events database, TCC.db and osquery on your own Mac.
- **Describe** how EDRs use the Endpoint Security framework, and which events matter for the common attack patterns.
- **Triage** a suspected-compromised Mac: what to collect, in what order, with which tools.
- **Read** basic ARM64 and explain what Pointer Authentication changes for exploitation.

## Prerequisites

Modules 03 (Linux internals), 16 (detection engineering) and 17 (incident response), plus lab 17a. You need a Mac
you administer. Everything else (osquery, optionally Objective-See's free tools) is installed in §11.

> **Safety rule for this whole appendix:** never disable SIP, Gatekeeper or FileVault to "make an exercise work".
> Nothing here needs it, and a Mac with SIP off is a different, much weaker platform. If an exercise asks for
> Full Disk Access, grant it to Terminal **temporarily** and remove it afterwards (§11.4).

---

## 1. Why macOS matters to a security engineer

```
   Linux servers (Modules 03, 13, 14)            Mac laptops (this appendix)
   ─────────────────────────────────             ─────────────────────────────────────────────
   managed by IaC, rebuilt often                 long-lived, personal, roam networks
   few humans log in                             one human, all day, clicking things
   creds: instance roles, k8s SAs                creds: browser cookies + SSO sessions, ~/.aws,
                                                 ~/.kube, ~/.ssh, password managers, Keychain
   telemetry: auditd/eBPF, cloud logs            telemetry: EDR via Endpoint Security, Unified Log
   IR: snapshot the volume, kill the node        IR: remote triage via EDR/MDM, user is waiting
```

* **Fleets.** Many tech companies ship Macs by default, so the "endpoint" in your EDR console is mostly macOS.
  Detection content written only for Windows leaves most of the fleet blind.
* **The laptop is the identity.** With SSO everywhere, a stolen browser cookie jar or a developer's `~/.aws/credentials`
  is worth more than local root. Infostealers (§7.1) target exactly this, and session theft often bypasses MFA.
* **"Macs don't get malware" is a stale belief.** Commodity macOS infostealers have been sold as a service since
  2023. Users who believe they're safe click "Open Anyway".
* **IR on laptops is different.** You usually can't image a laptop the way you snapshot an EBS volume. FileVault,
  the sealed system volume and Apple Silicon's lack of practical memory acquisition mean you triage **live, through
  the EDR or MDM, from logs and artifacts** (§9).

> **Interview tip:** If you're interviewing for D&R at a Mac-heavy company, expect "walk me through triaging a Mac
> that the EDR flagged for a suspicious LaunchAgent". §9 plus lab 17d is a complete answer.

---

## 2. Architecture

```
 ┌──────────────────────────────── user space ────────────────────────────────────────┐
 │  Apps (.app bundles)   CLI tools   XPC services   daemons/agents (launched by ↓)     │
 │  frameworks: Foundation/AppKit, Security.framework, dyld + dyld shared cache         │
 │  launchd (PID 1) ── spawns everything; owns Mach bootstrap namespace; reads plists   │
 │  system daemons: tccd (privacy), syspolicyd (Gatekeeper), securityd (Keychain),      │
 │                  endpointsecurityd, XProtect, logd (Unified Log), backgroundtaskmgmt │
 ├──────────────────────────────── XNU kernel ────────────────────────────────────────┤
 │  Mach: tasks, threads, ports & IPC, VM, scheduling                                   │
 │  BSD:  processes/UIDs, POSIX syscalls, VFS (APFS), sockets, MACF policy hooks        │
 │        ├─ AMFI (code signing enforcement)   ├─ Sandbox.kext   ├─ ES (event source)    │
 │  IOKit: drivers (kexts are deprecated → DriverKit/system extensions in user space)  │
 ├────────────────────────────── hardware ────────────────────────────────────────────┤
 │  Apple Silicon SoC: CPU (ARM64, PAC), Secure Enclave, Boot ROM → iBoot → kernel       │
 └────────────────────────────────────────────────────────────────────────────────────┘
```

**XNU** ("X is Not Unix") is a hybrid kernel: the **Mach** microkernel provides tasks, threads, virtual memory
and message-passing IPC over **Mach ports**, and a **BSD** layer (FreeBSD-derived) provides the Unix personality:
processes, UIDs, file descriptors, sockets, VFS. Security policy is enforced through **MACF** (the TrustedBSD
Mandatory Access Control Framework) hooks. AMFI, the Sandbox and other Apple policy modules plug into them.
Third-party kernel extensions are deprecated: on Apple Silicon, loading one requires lowering the boot policy
to *Reduced Security* in recoveryOS. Security vendors moved to **system extensions** (Endpoint Security,
Network Extension) that run in user space.

**launchd is PID 1.** It's init, cron, inetd and the Mach bootstrap server in one. Every daemon and agent is a
launchd **job** described by a property list (plist). Daemons run in the **system** domain (usually root);
agents run in a user's **gui/<uid>** domain. Most persistence on macOS is "convince launchd to run my job".
`launchctl print system` and `launchctl print gui/$(id -u)` show what's loaded right now, which may differ from
what's on disk.

**Mach-O** is the executable format (the counterpart of ELF from Module 03):

```
 Universal ("fat") file 0xCAFEBABE   ← optional wrapper: one slice per arch (arm64, x86_64)
 └─ Mach-O 64 header 0xFEEDFACF      cputype, filetype (EXECUTE, DYLIB, BUNDLE), flags (PIE…)
    ├─ load commands
    │   LC_SEGMENT_64 __PAGEZERO / __TEXT / __DATA_CONST / __DATA / __LINKEDIT
    │   LC_MAIN (entry point)   LC_LOAD_DYLIB / LC_LOAD_WEAK_DYLIB (dependencies)
    │   LC_RPATH (@rpath search dirs)   LC_CODE_SIGNATURE (→ blob in __LINKEDIT)
    │   LC_BUILD_VERSION (min OS)        LC_DYLD_CHAINED_FIXUPS (modern binding)
    └─ segment data
```

Inspect one with `file`, `lipo -info`, `otool -l` (load commands) and `otool -L` (linked libraries). Since macOS 11,
most system libraries no longer exist as individual files. They're pre-linked into the **dyld shared cache**, so
"`/usr/lib/libSystem.B.dylib` doesn't exist" is normal.

### 2.1 Code signing, entitlements and the hardened runtime

A code signature lives in a blob referenced by `LC_CODE_SIGNATURE`:

* a **CodeDirectory** of SHA-256 hashes for every 4 KiB or 16 KiB page of the binary, plus hashes of the Info.plist,
  resources and entitlements. The hash of the CodeDirectory itself is the **CDHash**, the binary's identity;
* **requirements** (a small language: "signed by Apple", "Team ID X and identifier Y");
* **entitlements**, key/value claims of capability;
* a CMS signature over the CodeDirectory, chaining to Apple (Developer ID, App Store, or Apple's own "Software
  Signing"). **Ad-hoc** signatures (`codesign -s -`) have hashes but no identity.

The kernel's **AMFI** verifies pages lazily as they're faulted in, and kills the process on a mismatch. **On Apple
Silicon all native arm64 code must be signed, at least ad-hoc.** The linker does this automatically, which is why
"it's signed" means nothing on its own. What matters is *who* signed it: check the **Team ID** and **Authority**.

**Entitlements** grant capabilities checked by the kernel and daemons: `com.apple.security.app-sandbox`,
`com.apple.developer.endpoint-security.client`, `com.apple.security.get-task-allow` (debuggable),
`com.apple.private.*` (Apple-only, enforced by AMFI). Restricted entitlements must be authorized by a
provisioning profile or Apple. Otherwise the binary won't launch.

The **hardened runtime** (opt-in for Developer ID apps, required for notarization) enables these restrictions:
DYLD environment variables are ignored, **library validation** is on (load only Apple-signed or same-Team-ID
libraries), unsigned executable memory isn't allowed, and debuggers can't attach. Each restriction can be relaxed
with an exception entitlement, and the exceptions are what an attacker looks for:

| Exception entitlement | Why an attacker cares |
|---|---|
| `com.apple.security.cs.disable-library-validation` | other people's dylibs can be injected (dylib hijack/proxying) and inherit the app's TCC grants |
| `com.apple.security.cs.allow-dyld-environment-variables` | `DYLD_INSERT_LIBRARIES` works against this app |
| `com.apple.security.get-task-allow` | any same-user process can get the task port, which means full control |
| `com.apple.security.cs.allow-unsigned-executable-memory` / `allow-jit` | shellcode has somewhere to live |

> **Pitfall:** A popular app with an FDA or camera grant **and** `disable-library-validation` is a TCC bypass
> waiting to happen: inject a dylib and you inherit its privacy permissions. Several published macOS CVEs follow
> exactly this pattern. Audit the apps you approve in PPPC profiles (§8) for these entitlements.

---

## 3. Platform protections

```
 download ─► quarantine xattr ─► first launch: Gatekeeper (signature + notarization + XProtect scan)
                                        │
                                  runs ─► AMFI page checks · hardened runtime · App Sandbox (if opted in)
                                        │
                     touches private data ─► TCC prompt / policy (camera, mic, Documents, FDA, …)
                                        │
                    tries to modify the OS ─► SIP + Signed System Volume say no
                                        │
                     later ─► XProtect Remediator scans; EDR (Endpoint Security) watches everything
 at rest: FileVault (keys tied to the Secure Enclave)       secrets: Keychain (+ Secure Enclave)
```

### 3.1 SIP and the Signed System Volume

**System Integrity Protection** (OS X 10.11) restricts even root. Root can't modify `/System`, `/usr` (except
`/usr/local`), `/bin`, `/sbin` or Apple-installed apps, can't attach debuggers to or inject into Apple-signed
platform processes, and can't load unsigned kexts. Since macOS 11, the system lives on a **Signed System Volume**:
a read-only APFS snapshot whose every block is covered by a Merkle-tree hash sealed by Apple and verified at boot.
User data lives on a separate **Data** volume, which is why `/Library`, `/Users`, `/private/var` and `/usr/local`
are writable and are where persistence goes. `csrutil status` shows SIP. You can only change it from recoveryOS,
and you shouldn't.

> **In production:** Alert on any Mac reporting SIP disabled (osquery `sip_config`, MDM inventory, or the EDR).
> Legitimate reasons are almost nonexistent outside kernel developers' test machines.

### 3.2 Gatekeeper, notarization and the quarantine attribute

When a **quarantine-aware** app (Safari, Chrome, Mail, Messages, AirDrop) writes a downloaded file, it sets the
extended attribute `com.apple.quarantine`, e.g. `0083;6745a1b2;Safari;5B1E…`. The fields are flags; a hex Unix
timestamp; the agent; and a UUID that keys a row in the per-user **QuarantineEventsV2** SQLite database, which
records the source URL. **`curl`, `scp`, `git`, tar extraction from the shell and most CLI tools don't set it.**
That one fact explains a lot of macOS malware tradecraft.

On the first launch of a quarantined executable, **Gatekeeper** (`syspolicyd`) checks:

1. the code signature is valid and from an identified developer (Developer ID) or the App Store;
2. the software is **notarized**: Apple's notary service scanned it and issued a ticket. The ticket is either
   *stapled* into the bundle or looked up online;
3. XProtect signatures don't match.

Unquarantined files skip this assessment. **App Translocation** runs quarantined apps launched from where they
were downloaded from a randomized read-only path, to defeat relative-path tricks.

The user override is the weak point. Before macOS 15, a Control-click → Open bypassed the Gatekeeper warning for
unsigned or unnotarized software. **macOS 15 removed that shortcut**: the user must go to *System Settings →
Privacy & Security → Open Anyway* and authenticate. Malware authors responded by walking users through those
settings with screenshots, or by skipping Gatekeeper entirely, making the user paste a `curl … | bash` into
Terminal (no quarantine, no Gatekeeper). See §7.2.

### 3.3 XProtect and XProtect Remediator

**XProtect** is Apple's built-in signature-based antimalware. It uses YARA rules (`XProtect.yara`) plus
bundle-ID/hash blocklists, checked by Gatekeeper at first launch, and, on recent versions, also when files
change and during periodic scans. **XProtect Remediator** (macOS 12.3+) runs scanners for specific families on a
schedule and removes what it finds. It replaced the older MRT. The bundles live under
`/Library/Apple/System/Library/CoreServices/` on recent releases. The exact location, update channel and the
`xprotect` command-line tool have changed between versions. Signatures update silently and separately from OS
updates.

> **Pitfall:** XProtect is a floor, not an EDR. It's signature-based, usually updated after a family is public,
> and doesn't give your SOC alerts. Treat it as a useful signal: XProtect Remediator detections appear in the
> Unified Log, and ES has an `XP_MALWARE_DETECTED` event on macOS 13+.

### 3.4 TCC: Transparency, Consent and Control

TCC gates access to **privacy-sensitive resources**, independently of Unix permissions. Root alone doesn't get you
in. Each grant is a row: *service × client (bundle ID or path) × decision*. The daemon `tccd` enforces it and
records decisions in SQLite:

| Database | Holds (typical, varies by version) | Protection |
|---|---|---|
| `~/Library/Application Support/com.apple.TCC/TCC.db` | per-user: Camera, Microphone, Documents/Desktop/Downloads folders, Automation (Apple Events), Contacts, Photos… | itself TCC-protected: reading it needs **Full Disk Access** |
| `/Library/Application Support/com.apple.TCC/TCC.db` | system-wide: **Full Disk Access** (`kTCCServiceSystemPolicyAllFiles`), Screen Recording, Accessibility, Input Monitoring | SIP-protected; even root can't write it |

The `access` table's key columns are `service`, `client`, `client_type` (0 = bundle ID, 1 = path), `auth_value`
(0 denied, 2 allowed, 3 limited), `auth_reason`, `indirect_object_identifier` (the target app for Automation) and
`last_modified` (Unix epoch). Column names changed in macOS 11 (`allowed` → `auth_value`), so check yours with
`.schema access`. Grants can also come from **MDM PPPC profiles**, which can pre-approve most services but can only
*deny* Camera/Microphone and let standard users approve Screen Recording. Those don't appear as normal user rows.

Why attackers care: **Full Disk Access** reads everything, including Mail, Messages, Safari data and other apps'
containers. **Accessibility** drives the UI, including clicking "Allow" on prompts. **Automation** of Finder or
System Events is a classic route to files without an FDA prompt. **Screen Recording** captures everything. §7.3
covers abuse.

### 3.5 App Sandbox

Apps with the `com.apple.security.app-sandbox` entitlement (required for the Mac App Store) run under a
**Seatbelt** profile: file access limited to their container `~/Library/Containers/<bundle-id>/` plus what the
user explicitly picks (via the Powerbox file dialog), and network, devices and IPC only with matching
entitlements. Most Developer ID apps aren't sandboxed. Sandbox escapes are a staple of macOS exploit chains
(browser renderer → sandbox escape → TCC bypass → persistence).

### 3.6 Keychain

Secrets are stored encrypted. The **login keychain** (`~/Library/Keychains/login.keychain-db`) is encrypted with a
key derived from the user's login password. The **data protection keychain** (used by iCloud Keychain and modern
APIs) is protected by keys tied to the Secure Enclave. `securityd` mediates access with per-item ACLs, which is
why apps prompt "X wants to use your confidential information". Infostealer tradecraft is to **copy
`login.keychain-db` and phish the login password**, then decrypt offline with tools like chainbreaker. That
bypasses both the ACL prompt and the Secure Enclave. Detections are in §7.1.

### 3.7 FileVault and the Secure Enclave

The **Secure Enclave** is a separate coprocessor with its own boot ROM and OS (sepOS). It generates and holds keys
that never leave it, processes Touch ID, enforces passcode retry limits, and wraps the volume encryption keys. On
Apple Silicon and T2 Macs, internal storage is **always** encrypted with hardware keys. **FileVault** adds the
requirement that a user credential unlocks those keys at boot. Without FileVault, a stolen powered-off Mac's data
is protected only by the hardware binding, not by a password. `fdesetup status` checks it. In fleets, MDM enforces
FileVault and **escrows the recovery key**. Secure Enclave keys (CryptoKit `SecureEnclave.P256`) are
non-exportable, which makes them good for device-bound credentials such as Platform SSO and passkeys.

### 3.8 Lockdown Mode

Lockdown Mode (macOS 13+) is an opt-in extreme hardening for people targeted by mercenary spyware. It blocks most
message attachment types and link previews, disables JIT JavaScript compilation in WebKit, blocks FaceTime from
unknown callers, requires approval for wired accessories, and **blocks configuration profile installation and MDM
enrollment**. The exact list grows with each release. It's not a fleet default, but you might recommend it for
executives or journalists, knowing it's incompatible with MDM enrollment.

---

## 4. Defense-in-depth summary

| Control | Layer | Stops | Does NOT stop |
|---|---|---|---|
| SIP + SSV | OS integrity | modifying the OS, injecting into Apple processes, even as root | persistence on the Data volume; abuse of user-level grants |
| Gatekeeper + notarization | first launch | unsigned/unnotarized quarantined apps, known-bad (via notary/XProtect) | user "Open Anyway"; unquarantined files (curl, scripts); signed-then-malicious developers |
| Quarantine xattr | provenance | (enables Gatekeeper; forensic origin URL) | tools that don't set it; `xattr -d` by the user |
| XProtect / Remediator | AV | known families | new or modified malware; gives no SOC visibility |
| TCC | privacy | silent access to camera, mic, user folders, FDA areas | users clicking Allow; inheritance via an approved parent (Terminal); injection into approved apps |
| App Sandbox | app containment | sandboxed app reaching outside its container | non-sandboxed apps (most Developer ID software) |
| Hardened runtime + library validation | process integrity | DYLD injection, foreign dylibs, unsigned code pages | apps that opt out via exception entitlements |
| Keychain ACLs | secret storage | other apps reading items silently | offline decryption of a copied keychain + phished password |
| FileVault + Secure Enclave | data at rest | stolen powered-off Mac | anything on an unlocked, running Mac |
| EDR (Endpoint Security) | detection | (visibility, blocking via AUTH events) | whatever your rules don't describe |
| MDM | fleet policy | drift from baseline, unmanaged settings | a compromised user session |

---

## 5. Persistence locations

Lab 17d builds an auditor for these. Prioritize by how often you'll see them in real incidents:

| Mechanism | Location | Runs as / when | ATT&CK | Notes |
|---|---|---|---|---|
| **LaunchAgent (user)** | `~/Library/LaunchAgents/*.plist` | user, at login | T1543.001 | most common in commodity malware: no root needed |
| **LaunchAgent (global)** | `/Library/LaunchAgents/*.plist` | every user, at their login | T1543.001 | needs root to write |
| **LaunchDaemon** | `/Library/LaunchDaemons/*.plist` | root (or `UserName`), at boot | T1543.004 | needs root; high impact |
| Apple's own | `/System/Library/Launch*`, `/Library/Apple/System/Library/Launch*` | — | — | sealed or SIP-protected: not writable without SIP off |
| **App-bundled** (SMAppService, 13+) | `*.app/Contents/Library/LaunchAgents|LaunchDaemons` | registered by the app | T1543 | plist uses `BundleProgram` relative to the app |
| **Login items** | BTM database (13+); older: `backgrounditems.btm`, `SMLoginItemSetEnabled` helpers | user, at login | T1547.015 | `sfltool dumpbtm` lists them |
| cron | `/usr/lib/cron/tabs/<user>` (→ `/private/var/at/tabs`) | user/root | T1053.003 | deprecated but still honored; `@reboot` works |
| periodic | `/etc/periodic/{daily,weekly,monthly}`, `/usr/local/etc/periodic` | root, daily/weekly | T1053 | rare, easy to overlook |
| **Shell startup** | `~/.zshenv`, `~/.zprofile`, `~/.zshrc`, `~/.zlogin`, `/etc/zshenv`, `/etc/zprofile`, `/etc/zshrc`; bash equivalents | each shell | T1546.004 | zsh is the default since 10.15; **`.zshenv` runs for every zsh, even non-interactive scripts** |
| Configuration profiles | installed `.mobileconfig` (`profiles list`; `/var/db/ConfigurationProfiles` with root) | system policy | T1176 / T1556 adjacent | proxy, root CA, DNS, browser policies; manual install needs user approval in Settings since macOS 11 |
| Authorization plugins | `/Library/Security/SecurityAgentPlugins/*.bundle` + `security authorizationdb` | inside the login flow | T1547.002 | sees cleartext passwords; legitimate for some IdP/MDM agents |
| Login/logout hooks | `com.apple.loginwindow` `LoginHook`/`LogoutHook` | root at login/logout | T1037.002 | deprecated for many years; support on current releases is unreliable, but still check |
| Dylib hijacking | weak or `@rpath` dylib that's missing in a writable dir, of an app that's already persistent | as the victim app | T1574.004 | stealthy: no new launchd item; mitigated by library validation |
| Browser extensions | Chrome `~/Library/Application Support/Google/Chrome/*/Extensions`, `ExtensionInstallForcelist` policy; Safari extensions ship inside apps | in the browser | T1176 | session/cookie theft without any OS-level persistence |
| Others | XPC services, Folder Actions, re-opened apps at login, Dock/`~/Library/Application Scripts`, emond (removed in recent releases) | — | — | see Wardle, *The Art of Mac Malware* vol. 1 ch. 2 |

**Anatomy of a malicious LaunchAgent** (this is lab 17d's implant 1):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key>             <string>com.apple.updates.agent-x7k2q</string>  <!-- masquerade + random suffix -->
  <key>ProgramArguments</key>  <array><string>/Users/Shared/.hidden/agent</string></array>  <!-- hidden, world-writable dir -->
  <key>RunAtLoad</key>         <true/>                                         <!-- run at login -->
  <key>KeepAlive</key>         <true/>                                         <!-- respawn if killed -->
  <key>StandardOutPath</key>   <string>/dev/null</string>
</dict></plist>
```

Other keys to read in every plist: `Program` (used if `ProgramArguments` is absent), `StartInterval` and
`StartCalendarInterval` (beaconing), `WatchPaths` and `QueueDirectories` (trigger on file changes),
`EnvironmentVariables` (look for `DYLD_INSERT_LIBRARIES`), `UserName`, `LimitLoadToSessionType`, and
`/bin/sh -c "<script>"` wrappers that hide the real payload.

**Background Task Management (macOS 13+).** BTM indexes login items, launch agents and launch daemons. When a new
one is registered, the user sees a "Background Items Added" notification, and items appear in *System Settings →
General → Login Items & Extensions* (the pane name varies by release). The database lives in
`/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-vN.btm`, where N varies by release.
`sudo sfltool dumpbtm` prints it. For EDRs, ES emits `BTM_LAUNCH_ITEM_ADD`/`REMOVE` events, the best single
persistence signal on modern macOS. MDM can push **managed login items** (`com.apple.servicemanagement` payload)
so users can't disable the EDR, and so approved items stop generating noise.

> **Interview tip:** "How would you detect masquerading LaunchAgents?" Don't say "labels starting with com.apple".
> Say: compare the **claimed identity** (label/bundle ID) with **unforgeable facts**: the program path (Apple's binaries
> are on the SSV or in `/Library/Apple`), the code-signing Authority/Team ID, and the quarantine/provenance of the binary.

---

## 6. Telemetry

### 6.1 The Unified Log

Since macOS 10.12, almost everything logs to the **Unified Log**: binary `.tracev3` files under
`/private/var/db/diagnostics` plus format strings in `/private/var/db/uuidtext`. Each entry carries a timestamp,
process, PID, **subsystem** (`com.apple.TCC`), **category**, level (default, info, debug, error, fault) and message.
Dynamic values are often **redacted as `<private>`** unless the logging code marks them public or an
Apple-signed profile enables private data, so you'll see `<private>` where you hoped for a path.

```bash
log show --last 1h --predicate 'process == "sudo"' --style compact
log show --last 2h --predicate 'subsystem == "com.apple.TCC"' --info | tail -50
log show --last 1d --predicate 'process == "syspolicyd"' --info | grep -i -E 'gatekeeper|notar|assess' | tail
log stream --predicate 'eventMessage CONTAINS[c] "authentication"' --info     # live; Ctrl-C to stop
log show --last 1d --predicate 'subsystem BEGINSWITH "com.apple.backgroundtaskmanagement"' --info  # BTM (subsystem name may vary)
sudo log collect --last 1d --output ~/Desktop/triage.logarchive   # for IR: a portable archive
log show ~/Desktop/triage.logarchive --predicate 'process == "sshd"'
```

Predicate fields include `process`, `processImagePath`, `sender`, `senderImagePath`, `subsystem`, `category`,
`eventMessage`, `eventType`, `messageType`. Operators include `==`, `CONTAINS[c]`, `BEGINSWITH` and `MATCHES`
(regex), combined with `AND`/`OR`. Subsystem names and message wording are **not a stable API**: Apple changes them
between releases, so detection content keyed on log strings needs regression tests on every macOS release (the
Module 16 discipline applies). Retention is limited by size, typically days to a few weeks for default-level
messages and less for info and debug, so collect early in an incident.

### 6.2 Endpoint Security: how EDRs see a Mac

The **Endpoint Security (ES) framework** (macOS 10.15+) replaced kernel extensions (KAuth, MACF kexts) for security
vendors. An ES client is a user-space **system extension** (or a daemon) with the
`com.apple.developer.endpoint-security.client` entitlement, which Apple grants per developer. It needs Full Disk
Access, usually pre-approved by MDM. It subscribes to event types:

```
 kernel (MACF hooks) ──► ES subsystem ──► client A (EDR)    ── NOTIFY events: after the fact, for telemetry
                                     └──► client B (DLP)    ── AUTH events:   kernel WAITS for allow/deny
                                                               (with a deadline; miss it and you're killed/defaulted)
```

| Event family (examples) | Use |
|---|---|
| `EXEC`, `FORK`, `EXIT` (with signing info, CDHash, Team ID, parent, responsible process) | process trees: osascript under an installer, curl under a DMG app |
| `OPEN`, `CREATE`, `RENAME`, `UNLINK`, `WRITE`, `SETEXTATTR`, `DELETEEXTATTR` | keychain/cookie file reads, quarantine removal, plist drops |
| `MMAP`, `GET_TASK`, `REMOTE_THREAD_CREATE`, `PTRACE` | injection |
| `BTM_LAUNCH_ITEM_ADD/REMOVE` (13+) | persistence, with the item and the process that registered it |
| `XP_MALWARE_DETECTED/REMEDIATED` (13+) | XProtect findings into your SIEM |
| `AUTHENTICATION`, `LOGIN_*`, `OPENSSH_LOGIN`, `SCREENSHARING_ATTACH` (13+) | auth and remote access |
| `PROFILE_ADD/REMOVE` (14+), `TCC_MODIFY`, `GATEKEEPER_USER_OVERRIDE` (15+) | config profile abuse, TCC grants, "Open Anyway" clicks |

Version numbers in the table are when each event appeared, as best we know. Check `EndpointSecurity/ESTypes.h`
in the SDK you build against. **`eslogger`** (macOS 13+, `sudo eslogger exec open`) prints ES events as JSON for
learning and debugging. It needs Full Disk Access for Terminal. AUTH events let an EDR **block** (deny an exec of an
unsigned binary from `/Users/Shared`), which is how Mac "prevention" works without kexts. Network visibility comes
from a separate **Network Extension** (content filter or DNS proxy).

### 6.3 osquery on macOS

osquery exposes the Mac as SQL tables: `launchd`, `startup_items`, `crontab`, `signature`, `extended_attributes`
(parses quarantine), `apps`, `sip_config`, `gatekeeper`, `xprotect_entries`, `disk_encryption`,
`chrome_extensions`, `safari_extensions`, `authorization_mechanisms`, `system_extensions` and more. With ES enabled
and FDA granted, it also has evented tables (`es_process_events`). Fleet managers (Fleet, Kolide and others) run
scheduled queries across thousands of Macs for **stack counting**: the LaunchAgent label present on 3 of 8,000
laptops is your lead. Queries are in §11.7.

---

## 7. Common attack patterns, at a defender's level

### 7.1 Infostealers (Atomic Stealer-style)

Atomic macOS Stealer (AMOS), sold as malware-as-a-service since 2023, and its many cousins and forks follow a
consistent flow:

```
 malvertising / fake "cracked app" / fake meeting app ─► DMG with instructions image
   ─► user runs it (Open Anyway, or pastes a Terminal command)
   ─► osascript: display dialog "macOS needs your password to update" with hidden answer   (password phish)
   ─► verifies it (e.g. dscl . authonly <user> <pw>)
   ─► collects: login.keychain-db, browser Cookies / Login Data / Web Data (Chromium, Firefox), crypto wallet
      extensions & apps, Notes, Desktop/Documents files by extension, Telegram data, ~/.ssh, cloud CLIs
   ─► stages in /tmp/<random>/ ─► ditto/zip ─► HTTP POST to C2 ─► often deletes itself; some add a LaunchAgent
```

Detections (EDR or ES rules):
* `osascript` with `display dialog` + `hidden answer` in its arguments, especially from an unsigned or ad-hoc
  signed parent, or from a process launched out of `/Volumes/*`.
* `dscl . authonly` from anything except known admin tooling.
* Reads of `login.keychain-db`, browser `Cookies`/`Login Data`, or wallet extension directories by a process that
  isn't the browser, `securityd`, or your backup agent (ES `OPEN` events).
* `security find-generic-password`/`dump-keychain` from a non-interactive parent.
* A burst of file reads followed by `ditto -c -k`/`zip` into `/tmp`, then `curl -X POST`/`--data-binary @…` to a
  recent domain or raw IP.
* Response: **assume every browser session and credential on the Mac is stolen.** Revoke sessions at the IdP,
  rotate cloud keys and SSH keys, and reset the password. Wiping the laptop alone isn't enough.

### 7.2 Fake installers and Gatekeeper bypass via user approval

Attackers don't defeat Gatekeeper. They talk the user past it: "Right-click → Open" images (pre-15), step-by-step
"Open Anyway" screenshots (15+), or "copy this command into Terminal" (ClickFix-style, which skips quarantine
entirely). Historical *technical* bypasses existed too (e.g. app bundles that skipped assessment, CVE-2021-30657;
archives or ACL tricks that dropped the quarantine attribute, CVE-2022-42821). Apple fixed them, but the class keeps
recurring.

Detections: ES `GATEKEEPER_USER_OVERRIDE` (15+), or syspolicyd log lines about user overrides on older releases.
Executions of **unnotarized** or **ad-hoc signed** binaries from `~/Downloads` or `/Volumes`. `xattr -d
com.apple.quarantine`/`xattr -c` in command lines. Terminal → `curl … | bash` process trees, where the shell's
parent is Terminal but the user was in a browser seconds ago. Quarantine events rows (§9) whose origin is a
lookalike domain.

### 7.3 TCC abuse

Patterns: **piggy-backing** (Terminal has FDA, so every script run in Terminal does too, which is why developers'
Macs are juicy); **injection** into an approved app that lacks library validation (§2.1); **Automation** (Apple
Events to Finder/System Events to copy protected files); **prompt spoofing** (a fake app named like a trusted one
asks for Accessibility); and **TCC bypass CVEs** (e.g. "powerdir", CVE-2021-30970, which redirected the home
directory to a fake TCC.db; "HM Surf", CVE-2024-44133, against Safari). Since the system TCC.db is SIP-protected,
direct DB edits need SIP disabled or a SIP bypass. The user TCC.db can be modified by anything that already has FDA.

Detections: ES `TCC_MODIFY` (15+) or `com.apple.TCC` Unified Log entries for grants to unexpected clients; writes to
any `TCC.db` by a process other than `tccd`; new FDA/Accessibility/Screen Recording grants on fleet inventory diffs
(osquery or MDM); `tccutil reset` executions; `osascript` targeting Finder with file-copy verbs.

### 7.4 Malicious LaunchAgents and other persistence

Covered in §5 and lab 17d. Detections: ES `BTM_LAUNCH_ITEM_ADD` where the program is unsigned or ad-hoc signed,
in a hidden or world-writable path, or has a `com.apple.*` label without Apple's signature. File creation in any
Launch* directory by a process that isn't an installer or your MDM. `launchctl load`/`bootstrap` from a script
parent. Fleet stack counting of labels and program paths.

> **In production:** Build these as *pairs*: a high-precision rule (BTM add + unsigned + hidden path → page someone)
> and a high-recall hunting query (all new BTM items fleet-wide this week → review). Module 16's precision/recall
> trade-off applies directly.

---

## 8. MDM and fleet hardening

**MDM** (Jamf Pro, Kandji, Intune, Mosyle, Workspace ONE…) manages Macs through Apple's MDM protocol and, more
and more, **Declarative Device Management**. **Automated Device Enrollment** (via Apple Business Manager) makes
corporate Macs enroll on first boot and become **supervised**, which unlocks stronger controls. Security-relevant
payloads:

* **PPPC (`com.apple.TCC.configuration-profile-policy`)**: pre-approve FDA for the EDR and backup agent. Grant
  narrowly: per bundle ID **plus code requirement**.
* **System extension policy**: allow the EDR's ES and Network Extension without user prompts. Allow only by Team ID
  and bundle ID.
* **Managed login items** (`com.apple.servicemanagement`, 13+): users can't disable the EDR in Login Items.
* **FileVault enforcement + recovery key escrow**; **firmware/boot policy**; **software update enforcement** with
  deadlines (DDM); **Platform SSO** (13+) to bind the local account to the IdP with Secure Enclave keys.
* Restrictions: block unapproved configuration profiles, restrict kexts, and disable sharing services.

**CIS Apple macOS Benchmark highlights** (the macOS Security Compliance Project, `mSCP`, maintained with NIST input,
generates profiles and audit scripts for CIS, 800-53 and others):

| Area | Control |
|---|---|
| Updates | automatic security updates and XProtect/background updates on; OS updates enforced with a deadline |
| Integrity | SIP on, Gatekeeper on (App Store + identified developers), FileVault on |
| Network | application firewall on (stealth mode as policy allows), Remote Login (SSH), Screen Sharing, Remote Management, File Sharing and remote Apple Events off unless required |
| Accounts | no guest account, no automatic login, screen saver/lock ≤ 15–20 min with password required immediately, password policy (or Platform SSO) |
| Privacy | limit ad tracking/analytics sharing per policy; Siri and iCloud features per data policy |
| Logging | security auditing/unified log retention adequate for IR; time sync on |
| Users | standard (non-admin) users where feasible, with elevation through an MDM "make me admin for 30 min" tool |

> **Pitfall:** Admin by default on developer Macs makes every infostealer's fake password dialog succeed, and lets
> malware write `/Library/LaunchDaemons`. Time-boxed elevation is one of the highest-value Mac fleet controls.

---

## 9. macOS incident response triage

Order of collection (most volatile first). Do it through the EDR's live-response shell or MDM where possible, and
isolate the Mac from the network (EDR containment) **after** grabbing volatile state, unless active exfiltration
forces your hand.

| # | Collect | How |
|---|---|---|
| 1 | Running processes, parents, signatures; network connections | EDR process tree; `ps -axo pid,ppid,user,lstart,command`; `lsof -nP -i`; `codesign -dv` on suspicious images |
| 2 | Loaded launchd jobs (may differ from disk) | `launchctl print system`, `launchctl print gui/<uid>` |
| 3 | **Unified Log** | `sudo log collect --last 3d --output case.logarchive` (do this early: retention is short) |
| 4 | **BTM dump** | `sudo sfltool dumpbtm > btm.txt` (never `sfltool resetbtm`: it destroys evidence) |
| 5 | Persistence locations | §5 checklist; lab 17d's `auditor.py --root / --btm btm.txt`; Objective-See **KnockKnock** |
| 6 | **Quarantine events** (what was downloaded, from where, by what) | `~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2` (SQLite) |
| 7 | TCC databases | user + system `TCC.db` (needs FDA/root) |
| 8 | Shell history | `~/.zsh_history`, `~/.zsh_sessions/`, `~/.bash_history` |
| 9 | Browser history, downloads, extensions | Chrome/Safari/Firefox profile directories |
| 10 | Install history, profiles, users | `/Library/Receipts/InstallHistory.plist`, `profiles list`, `dscl . list /Users` |
| 11 | File system timeline | FSEvents (`/.fseventsd`), APFS timestamps (birth time is available), `mdls` for `kMDItemWhereFroms` |
| 12 | Full system snapshot (if needed) | `sudo sysdiagnose` (big; includes logs and system state) |

**Tooling.** **Aftermath** (Jamf Threat Labs, open source) is a Swift collection-and-analysis tool. It gathers
persistence items, Unified Log extracts, browser data, shell history and file metadata into an archive, and can build
a timeline (`--analyze`). It needs root and FDA. Alternatives and complements: **Velociraptor** macOS artifacts,
**osquery**, **mac_apt** (offline analysis of images and collections), Objective-See's **KnockKnock** (persistence)
and **BlockBlock** (real-time persistence alerts), and your EDR's collection package.

```sql
-- Quarantine events: what this user downloaded, when, from where (read-only copy of the DB)
SELECT datetime(LSQuarantineTimeStamp + 978307200, 'unixepoch') AS ts,   -- Mac epoch (2001) → Unix
       LSQuarantineAgentName, LSQuarantineDataURLString, LSQuarantineOriginURLString
FROM LSQuarantineEvent ORDER BY LSQuarantineTimeStamp DESC LIMIT 25;
```

**Memory forensics** is largely out of reach on Apple Silicon for most teams: there's no supported acquisition path
without kexts, and Apple Silicon's protections make the old techniques impractical. Plan IR around **EDR telemetry
plus disk and log artifacts**. **Eradication** for commodity malware on an end-user Mac is usually **revoke the
identity, then wipe and re-provision** (ADE makes this an hour, not a day). Hunting the rest of the fleet for the
same indicators matters more than perfect cleanup of one laptop.

---

## 10. ARM64 for security engineers: a short primer

Your Mac's CPU is **AArch64** (ARMv8.x/9 with Apple extensions). Module 04 teaches exploitation on x86-64, so here's
the mapping:

| Concept | x86-64 (Module 04) | ARM64 (AArch64) |
|---|---|---|
| General registers | RAX…R15 (16) | **X0–X30** (64-bit), W0–W30 = low 32 bits; XZR/WZR = zero register |
| Stack / frame pointer | RSP / RBP | **SP** / **X29 (FP)** |
| Return address | pushed on the stack by `call` | **X30 (LR)**, set by `BL`; `RET` jumps to X30. Non-leaf functions spill LR to the stack, which is where overflows hit |
| Instruction pointer | RIP | PC (not a general register) |
| Arguments / return value | RDI, RSI, RDX, RCX, R8, R9 / RAX | **X0–X7** / X0 (X1); X8 = indirect result address |
| Callee-saved | RBX, RBP, R12–R15 | X19–X28, X29, X30 |
| Scratch | — | X9–X15; X16/X17 (IP0/IP1) used by linker stubs; **X18 reserved on Apple platforms** |
| Instructions | variable length | fixed 4 bytes; load/store architecture (`LDR`/`STR`, `LDP`/`STP` pairs) |
| macOS syscalls | `syscall`, number in RAX | `svc #0x80`, number in **X16** |

```asm
; a typical non-leaf function prologue/epilogue on arm64 (and arm64e with PAC)
pacibsp                     ; arm64e: sign LR with key IB, using SP as context
stp   x29, x30, [sp, #-16]! ; save FP and LR on the stack  ← a stack overflow can overwrite these
mov   x29, sp
...
ldp   x29, x30, [sp], #16   ; restore FP and (possibly corrupted) LR
retab                       ; arm64e: authenticate LR then return; a forged LR fails
```

Apple's ABI differs from generic AAPCS64 in small ways that matter when you read disassembly: variadic arguments
go on the stack, and X18 is off-limits.

**Pointer Authentication (PAC)** (ARMv8.3) signs pointers. `PACIA`/`PACIB`/`PACDA`/`PACDB` compute a short MAC from
the pointer, a 64-bit **context** (often SP) and a per-boot secret **key** (IA, IB, DA, DB, plus GA for generic
data). They store it in the pointer's unused upper bits. `AUT*` instructions verify and strip it. A forged or
replayed pointer produces an invalid address, or an immediate fault on CPUs with FPAC. Apple uses PAC in the
**arm64e** ABI for the kernel, system binaries and system libraries: signed return addresses, function pointers,
vtables and Objective-C method caches. That kills naive return-address overwrites and ROP in those processes, so
exploits instead need a **signing gadget**, a **PAC bypass**, or data-only attacks. Third-party apps are normally
compiled as plain **arm64**, not arm64e. As of recent releases, running third-party arm64e code requires a
preview-ABI boot argument, so an ordinary app's return addresses aren't PAC-protected even though the OS's are.
Check the current state before relying on it.

> **Stretch goal (after Module 04):** redo Module 04's stack-overflow lab on ARM64. The OrbStack Ubuntu VM from
> `00-setup/macos.md` is native arm64 Linux on your Mac, so build with `-fno-stack-protector -no-pie` and use gdb +
> GEF there. Learn the instruction set with **Azeria Labs' ARM assembly and exploitation tutorials**
> (azeria-labs.com, mostly 32-bit ARM, with the concepts carried over) and Maria Markstedter's book *Blue Fox: Arm
> Assembly Internals and Reverse Engineering* (AArch64). Then read about PAC bypasses in Apple's own security
> research blog and in Project Zero write-ups.

---

## 11. Hands-on: read-only exercises on your own Mac

> **Every command in this section only reads.** None of them need SIP disabled, and you must not disable it. A few
> need `sudo` or Full Disk Access, which is called out where it applies. Don't paste commands you don't understand,
> including these: read each one first. That's also the lesson of §7.2.

### 11.1 List LaunchAgents and LaunchDaemons

```bash
ls -la ~/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons
for f in ~/Library/LaunchAgents/*.plist /Library/LaunchAgents/*.plist /Library/LaunchDaemons/*.plist; do
  echo "== $f"; plutil -p "$f" | grep -E '"(Label|Program|ProgramArguments|RunAtLoad|KeepAlive|BundleProgram)"' -A3
done 2>/dev/null | less
launchctl print gui/$(id -u) | grep -E '^\s+[0-9-]+\s+[0-9-]+\s+' | head -40      # loaded jobs (format varies)
```

For each third-party item, ask: do I recognize the vendor? Where does the program live? Who signed it (§11.2)?
Then run lab 17d's auditor: `python3 patched/auditor.py --root /`.

### 11.2 Code signatures, entitlements and Gatekeeper assessment

```bash
codesign -dv --verbose=4 /Applications/Safari.app 2>&1 | grep -E 'Identifier|Authority|TeamIdentifier|Runtime|flags'
codesign -d --entitlements - /Applications/Safari.app            # entitlements (XML or a dict dump, by version)
codesign -dv --entitlements - /Applications/Slack.app 2>&1 | less # any third-party app you have
spctl -a -vv /Applications/Slack.app       # verdict + source, e.g. "accepted  source=Notarized Developer ID" or "Mac App Store"
spctl -a -vv -t install ~/Downloads/SomeInstaller.pkg            # for .pkg files
codesign -dv /bin/ls 2>&1 | grep -E 'Authority|Platform'          # Apple platform binary
```

Look for `flags=0x10000(runtime)` (hardened runtime), `TeamIdentifier`, and any `cs.disable-library-validation` or
`get-task-allow` entitlements. Compare an App Store app, a Developer ID app and a Homebrew binary
(`codesign -dv $(which jq)`). The last is probably ad-hoc or linker-signed.

### 11.3 The quarantine attribute and the quarantine events database

```bash
# download any small file with a browser, then:
xattr -l ~/Downloads/<file>                      # com.apple.quarantine: 0083;<hex time>;<agent>;<UUID>
mdls -name kMDItemWhereFroms ~/Downloads/<file>  # source URL(s) recorded by the browser
curl -sSo /tmp/viacurl.txt https://example.com && xattr -l /tmp/viacurl.txt   # (nothing: curl doesn't quarantine)

mkdir -p /tmp/qe && cp ~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2 /tmp/qe/qe.db
sqlite3 -readonly /tmp/qe/qe.db "SELECT datetime(LSQuarantineTimeStamp+978307200,'unixepoch'), \
  LSQuarantineAgentName, LSQuarantineDataURLString FROM LSQuarantineEvent ORDER BY 1 DESC LIMIT 15;"
```

Don't run `xattr -d` or `xattr -c` here: removing quarantine is precisely the behavior you're learning to detect.

### 11.4 Your own TCC database (needs Full Disk Access, temporarily)

1. *System Settings → Privacy & Security → Full Disk Access* → **+** → add **Terminal** (or iTerm), then quit and
   reopen it.
2. Work on a **copy**, so you never touch the live database:

```bash
mkdir -p /tmp/tcc && cp ~/Library/Application\ Support/com.apple.TCC/TCC.db* /tmp/tcc/
sqlite3 -readonly /tmp/tcc/TCC.db '.schema access'
sqlite3 -readonly /tmp/tcc/TCC.db "SELECT service, client, auth_value, indirect_object_identifier, \
  datetime(last_modified,'unixepoch') FROM access ORDER BY last_modified DESC;"
log show --last 1h --predicate 'subsystem == "com.apple.TCC"' --info | tail -30
```

3. Without FDA, the `cp` fails with "Operation not permitted". That's TCC protecting its own database, and a good
   demonstration of §3.4.
4. **Remove Terminal from Full Disk Access when you're done**, and `rm -rf /tmp/tcc`. A terminal with FDA
   permanently enabled is the piggy-backing risk from §7.3.

The system database (`/Library/Application Support/com.apple.TCC/TCC.db`, where FDA and Screen Recording grants
live) can be read the same way with `sudo` plus FDA. *Never* attempt to write either database.

### 11.5 Unified Log queries

```bash
log show --last 1h --predicate 'process == "sudo"' --style compact
log show --last 1h --predicate 'process == "loginwindow"' --style compact | tail -20
log show --last 1h --predicate 'subsystem == "com.apple.TCC" AND eventMessage CONTAINS[c] "AUTHREQ"' --info | tail
log show --last 1h --predicate 'process == "syspolicyd"' --info | tail -30
log stream --predicate 'process == "sudo"' --style compact      # in a second window, run `sudo -k; sudo true`
```

Notice the `<private>` redactions, and how message formats differ from what blog posts from older macOS versions
show.

### 11.6 BTM dump and Endpoint Security events

```bash
sudo sfltool dumpbtm | less          # read-only; NEVER run `sfltool resetbtm`
sudo sfltool dumpbtm > /tmp/btm.txt && python3 patched/auditor.py --root / --btm /tmp/btm.txt   # from lab 17d
# optional (macOS 13+, needs FDA for Terminal): watch ES events live, Ctrl-C to stop
sudo eslogger btm_launch_item_add exec | head -c 4000
```

Install or remove any app with a login item while `eslogger` runs and watch the BTM event appear.

### 11.7 osquery

```bash
brew install --cask osquery          # or the signed .pkg from osquery.io
osqueryi                             # interactive shell; runs as your user, read-only queries
```

```sql
SELECT label, program, program_arguments, run_at_load, keep_alive, path
  FROM launchd WHERE path NOT LIKE '/System/%' AND path NOT LIKE '/Library/Apple/%';
SELECT name, path, type, source, status FROM startup_items;
SELECT path, signed, identifier, team_identifier, authority FROM signature
  WHERE path IN (SELECT path FROM apps WHERE path LIKE '/Applications/%') LIMIT 20;
SELECT path, key, value FROM extended_attributes WHERE directory = '/Users/<you>/Downloads';
SELECT * FROM sip_config;   SELECT * FROM gatekeeper;   SELECT * FROM disk_encryption;
SELECT name, identifier, version, path FROM chrome_extensions;
```

Exit and, if you like, `brew uninstall --cask osquery`. Some tables (`mdm`, system-wide `crontab`, other users'
data) need `sudo osqueryi`. That's fine for reading, but understand what you're running as root.

---

## Common mistakes engineers make

* Trusting `com.apple.*` labels, or treating "signed" as "safe". Ad-hoc and attacker-owned Developer ID signatures
  are valid signatures. Check Authority and Team ID.
* Alerting on `RunAtLoad`/`KeepAlive`. Every updater uses them. Alert on *where* and *who*, not *how*.
* Forgetting `/Library/LaunchDaemons`, login items, `.zshenv`, cron and app-bundled agents. Covering only
  `~/Library/LaunchAgents` is lab 17d's naive auditor.
* Assuming Gatekeeper ran. Anything fetched by `curl` or a script has no quarantine attribute and was never assessed.
* Leaving Full Disk Access on Terminal forever, and giving developers permanent admin rights.
* Writing detections against Unified Log message strings without regression-testing them on each macOS release.
* Wiping the laptop and closing the ticket after an infostealer, without revoking the sessions, tokens and keys it
  stole.
* Disabling SIP "to debug something" on a corporate Mac.

---

## Interview questions

<details><summary>1. What's the difference between a LaunchAgent and a LaunchDaemon, and where does each live?</summary>

Both are launchd jobs defined by plists. A **LaunchDaemon** runs in the system domain, usually as root, starts at
boot and has no GUI session: `/Library/LaunchDaemons` (third-party) and `/System/Library/LaunchDaemons` (Apple, sealed).
A **LaunchAgent** runs in a user's GUI session as that user, at login: `~/Library/LaunchAgents` (one user, no root
needed to write, so it's commodity malware's favorite), `/Library/LaunchAgents` (all users, root to write), and
`/System/Library/LaunchAgents`. On macOS 13+ apps can also register agents and daemons bundled inside the app with
SMAppService, and all of them are tracked by Background Task Management.
</details>

<details><summary>2. A user downloaded an app with curl and ran it. Did Gatekeeper check it? Why or why not?</summary>

No. Gatekeeper's first-launch assessment (signature, notarization, XProtect) is triggered by the
`com.apple.quarantine` extended attribute, which quarantine-aware apps such as browsers set. `curl` doesn't set it,
so the binary is never assessed. On Apple Silicon it still needs at least an ad-hoc signature to run natively, but
that's trivial to produce. This is why "paste this curl command into Terminal" lures work, and why detections focus
on process lineage (Terminal → curl → sh) and unsigned or ad-hoc executions rather than on Gatekeeper.
</details>

<details><summary>3. What is TCC, where is its state, and why can't root just read ~/Documents of another user?</summary>

Transparency, Consent and Control is macOS's privacy permission layer, enforced by `tccd` independently of Unix
permissions. Decisions are stored in a per-user `TCC.db` (camera, microphone, folders, automation) and a system
`TCC.db` (Full Disk Access, Screen Recording, Accessibility), and MDM PPPC profiles can supply grants too. Access to
protected locations such as Documents, Desktop, Mail data and other apps' containers requires a TCC grant for the
*responsible* process. Root UID isn't enough, and the system database itself is SIP-protected. That's why tools
like EDRs need FDA, and why attackers seek FDA, piggy-back on approved apps like Terminal, or inject into apps
without library validation.
</details>

<details><summary>4. How does SIP differ from the Signed System Volume?</summary>

SIP is a runtime **policy**: even root can't write protected paths, inject into Apple platform processes, load
unsigned kexts or modify SIP-protected files such as the system TCC.db. The SSV (macOS 11+) is a cryptographic
**integrity** mechanism: the system volume is a read-only snapshot whose contents are hashed into a Merkle tree
sealed by Apple and verified at boot, so offline tampering is detected too. Together they mean persistence has to
live on the Data volume (`/Library`, `/Users`, `/private/var`, `/usr/local`), which narrows where defenders look.
</details>

<details><summary>5. How would you detect a malicious LaunchAgent masquerading as Apple, with few false positives?</summary>

Compare the claimed identity with facts the attacker can't forge cheaply. A `com.apple.*` label or bundle ID whose
program isn't under `/System`, `/usr` (excluding `/usr/local`), `/bin`, `/sbin` or `/Library/Apple`, or whose binary
isn't signed by Apple (`Authority=Software Signing`, no Team ID), is lying. Add path heuristics (hidden directories,
`/tmp`, `/Users/Shared`, `/var/folders`), plus the BTM add event and the process that registered it. Don't alert on
`RunAtLoad`/`KeepAlive` alone. Real-time: ES `BTM_LAUNCH_ITEM_ADD`. Fleet: stack counting of label and program
path. Lab 17d implements this.
</details>

<details><summary>6. Walk me through triaging a Mac the EDR flagged for an infostealer.</summary>

Scope and contain: pull the process tree and network connections from the EDR, then isolate the host. Preserve
volatile state: processes, `launchctl print` output, connections. Then collect `sudo log collect --last 3d`,
`sfltool dumpbtm`, persistence locations, QuarantineEventsV2 (how it arrived), shell history, browser downloads and
extensions, and TCC.db, using the EDR's live response or Aftermath. Determine what was accessible: keychain,
browser cookies and passwords, cloud CLIs, SSH keys, wallets. Respond to the **identity** first: revoke IdP
sessions, rotate credentials and keys, reset the password. Then wipe and re-provision via ADE. Hunt the fleet for
the same DMG hash, C2 domain, LaunchAgent label and osascript pattern, and feed the indicators and behaviors back
into detection content.
</details>

<details><summary>7. What is the Endpoint Security framework and how does an EDR use it?</summary>

It's Apple's supported user-space API (macOS 10.15+) for security products, replacing kernel extensions. An
entitled client (usually a system extension with FDA) subscribes to kernel-sourced events: exec, fork, file
open/create/rename, xattr changes, mmap, task port access, authentication, BTM launch items, XProtect detections,
TCC modifications and Gatekeeper overrides on newer versions. NOTIFY events are for telemetry. AUTH events make the
kernel wait for the client's allow or deny within a deadline, which is how EDRs block execution. Events include
signing information (CDHash, Team ID, platform binary) and the responsible process, which is what detection rules
key on.
</details>

<details><summary>8. What do the hardened runtime and library validation prevent, and how do attackers get around them?</summary>

The hardened runtime makes the process ignore `DYLD_*` environment variables, refuse unsigned executable memory,
block debugger attachment, and (with library validation) load only Apple-signed or same-Team-ID dylibs. Attackers
look for apps that opted out through exception entitlements (`disable-library-validation`,
`allow-dyld-environment-variables`, `get-task-allow`). Injecting into such an app runs code with *its* TCC grants
and identity. That's a recurring class of macOS TCC-bypass CVEs. Defenders should audit entitlements of apps they
pre-approve in PPPC profiles.
</details>

<details><summary>9. Where does a Mac record what was downloaded and from where?</summary>

In the `com.apple.quarantine` xattr on the file (flags; timestamp; agent; event UUID), in the file's Spotlight
metadata `kMDItemWhereFroms`, and in the per-user SQLite database
`~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2` (table `LSQuarantineEvent`: timestamp in Mac
absolute time, which is seconds since 2001-01-01, so add 978307200 for Unix time; agent; data and origin URLs).
Browser download histories are a fourth source. Files fetched by curl or scripts appear in none of the first three,
and that absence is itself evidence.
</details>

<details><summary>10. What does Pointer Authentication do, and does it protect every process on an Apple Silicon Mac?</summary>

PAC (ARMv8.3) puts a cryptographic MAC, computed from the pointer, a context value and a secret per-boot key, into
the pointer's unused high bits. `AUT*` instructions verify it before use, so overwritten return addresses or
function pointers fail authentication. Apple's arm64e ABI applies it to the kernel and system binaries (signed
return addresses, function pointers and vtables), forcing exploits toward signing gadgets, PAC bypasses or
data-only attacks. Third-party apps are normally built as plain arm64, and arm64e for third parties has required a
preview-ABI boot argument, so typical third-party processes don't get PAC-protected return addresses.
</details>

<details><summary>11. How would you harden a corporate Mac fleet in the first 90 days?</summary>

ADE enrollment so every Mac is supervised and managed from first boot. Enforce FileVault with key escrow,
Gatekeeper and SIP (alert on drift), automatic and enforced updates with deadlines, and firewall on. Disable
sharing services. Deploy an EDR with ES/NE system extensions, FDA via PPPC and managed login items so users can't
disable it. Move users to standard accounts with time-boxed elevation. Restrict profile installation. Use Platform
SSO to bind local accounts to the IdP. Add osquery/fleet inventory for stack counting. Baseline from the mSCP/CIS
benchmark, and measure compliance continuously.
</details>

<details><summary>12. Why is memory forensics rarely part of Mac IR, and what do you rely on instead?</summary>

On Apple Silicon, acquiring physical memory would require kernel-level access that SIP, the boot policy and
kext deprecation deliberately prevent, and there's no supported acquisition tool for most teams. IR relies on EDR
telemetry (ES process, file and network history), the Unified Log, persistence and BTM state, quarantine and
download provenance, shell and browser history, FSEvents and APFS timestamps, and, for eradication, identity
revocation plus re-provisioning.
</details>

---

## Further reading

* **Apple Platform Security** guide (support.apple.com/guide/security): the primary source for SIP/SSV, Secure
  Enclave, FileVault, Gatekeeper, notarization, XProtect and BTM. Re-read it each year.
* Patrick Wardle, **The Art of Mac Malware**, vol. 1 *Analysis* and vol. 2 *Detecting Malicious Software*
  (No Starch, and free online at taomm.org), and Objective-See's blog and tools (KnockKnock, BlockBlock,
  LuLu, TaskExplorer).
* Apple developer documentation: *Endpoint Security*, *Code Signing Services*, *Hardened Runtime*,
  *Notarizing macOS software*, *Service Management* (SMAppService), and `man launchd.plist`, `man log`,
  `man eslogger`, `man codesign`.
* Jamf Threat Labs research and the annual **Jamf Security 360** report (macOS threat trends); Jamf's
  **Aftermath** repository.
* **Red Canary Threat Detection Report** (annual; macOS techniques and detection guidance) and Red Canary's
  macOS research posts.
* CIS **Apple macOS Benchmark** and the **macOS Security Compliance Project** (github.com/usnistgov/macos_security).
* osquery schema (osquery.io/schema), filtered to darwin.
* Jonathan Levin, *\*OS Internals* (vol. I–III), for the deep XNU/launchd/security internals.
* ARM: Azeria Labs tutorials (azeria-labs.com); Maria Markstedter, *Blue Fox*; Arm's *Learn the architecture* guides on
  AArch64 and Pointer Authentication.
* MITRE ATT&CK for macOS (attack.mitre.org/matrices/enterprise/macos).

## Ethics & legal note

Run these exercises only on Macs you own or administer. Fleet hunting and triage of colleagues' laptops must go
through your organization's approved IR process, because they touch personal data (browser history, messages,
files) and are subject to privacy law and policy. Never disable platform protections on a device you don't own, and
don't execute real malware samples on your own Mac. Analyze samples in an isolated, disposable VM with networking
controlled, following the safety practices in Module 17.
